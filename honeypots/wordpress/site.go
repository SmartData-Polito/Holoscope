package main

import (
	"bufio"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

const httpTime = "Mon, 02 Jan 2006 15:04:05 GMT"

// Answer is a recorded HTTP answer. Headers keep the order in which the genuine server sent them.
type Answer struct {
	Status  string            `json:"status"`
	Headers [][2]string       `json:"headers"`
	Body    string            `json:"body"`
	lines   []string          // the body when Body is empty, in pieces that the answers share
	nonces  []string          // nonces in the body, of the session that recorded the answer
	pairs   []string          // replacements that rename adds to its own
	names   *strings.Replacer // replacements that encode applies to the body while it writes
}

// Site is a persona: the settings of the WordPress site and its recorded answers.
type Site struct {
	Host      string              `json:"host"`      // name used while recording, replaced by the name each client asks for
	Users     []string            `json:"users"`     // accounts that exist. The first one is the administrator.
	Unknown   string              `json:"unknown"`   // name of no account, used while recording
	Passwords map[string][]string `json:"passwords"` // accepted passwords of the accounts. Every other login fails.
	Plugins   map[string]string   `json:"plugins"`   // installed plugins and versions
	Ajax      map[string]string   `json:"ajax"`      // AJAX actions of the plugins and their answers
	answers   map[string]Answer
	pages     map[string][]page // recorded pages of the administration for each path
	key       []byte            // of the signatures in cookies
	number    atomic.Int64      // last identifier of a post, a file or a user
	installed paths             // files of the uploaded plugins, themes and media
}

// page is a recorded page of the administration.
type page struct {
	name  string // of the answer
	query url.Values
}

// required lists the answers that every persona must contain.
var required = []string{"front", "front-index", "login-form", "login-unknown-user", "login-known-user", "xmlrpc-get",
	"xmlrpc-list", "xmlrpc-login", "xmlrpc-multicall", "xmlrpc-pingback", "xmlrpc-unknown", "xmlrpc-broken",
	"rest-index", "rest-users", "rest-posts", "rest-unknown", "rest-batch-empty", "rest-batch", "rest-user-create",
	"admin", "admin-noslash", "ajax-get", "ajax-unknown", "admin-post", "config", "uploads-dir", "absent-page",
	"author-id", "author-page", "method-connect", "garbage"}

// requiredInside lists the answers that a persona with passwords must contain as well.
var requiredInside = []string{"login-accepted", "login-again", "logout", "xmlrpc-blogs", "xmlrpc-empty", "xmlrpc-post",
	"xmlrpc-multicall-accepted", "xmlrpc-upload", "xmlrpc-upload-refused", "admin-absent", "admin-expired", "ajax-news",
	"ajax-attachments", "ajax-heartbeat", "ajax-install-absent", "ajax-edited", "theme-edited", "editor-theme-absent",
	"editor-file-absent", "plugin-installed", "plugin-invalid", "plugin-broken", "plugin-not-zip", "plugin-empty",
	"plugin-too-large", "theme-installed", "theme-invalid", "theme-broken", "plugin-activated", "media-image", "media-other",
	"media-refused", "media-image-short", "media-refused-short", "media-too-large", "media-form", "user-created",
	"page:/wp-admin/", "page:/wp-admin/plugins.php"}

// decode reads a JSON file, which may be compressed as NAME.gz.
func decode(dir, name string, target any) error {
	for _, end := range []string{"", ".gz"} {
		f, err := os.Open(filepath.Join(dir, name+end))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return err
		}
		defer f.Close()
		var text io.Reader = f
		if end != "" {
			if text, err = gzip.NewReader(f); err != nil {
				return fmt.Errorf("%s%s: %w", name, end, err)
			}
		}
		if err := json.NewDecoder(text).Decode(target); err != nil {
			return fmt.Errorf("%s%s: %w", name, end, err)
		}
		return nil
	}
	return fmt.Errorf("%s: %w", filepath.Join(dir, name), fs.ErrNotExist)
}

// loadAnswers reads the recorded answers in one of the two forms that testdata/persona.py describes.
func loadAnswers(dir string) (map[string]Answer, error) {
	var packed struct {
		Pieces  []string `json:"pieces"`
		Answers map[string]struct {
			Status  string      `json:"status"`
			Headers [][2]string `json:"headers"`
			Body    []int       `json:"body"`
		} `json:"answers"`
	}
	answers := map[string]Answer{}
	if err := decode(dir, "answers.json", &packed); err != nil {
		return nil, err
	}
	if packed.Pieces == nil {
		return answers, decode(dir, "answers.json", &answers)
	}
	for name, p := range packed.Answers {
		a := Answer{Status: p.Status, Headers: p.Headers, lines: make([]string, len(p.Body))}
		for i, n := range p.Body {
			if n < 0 || n >= len(packed.Pieces) {
				return nil, fmt.Errorf("answers.json: %q has a piece %d of %d", name, n, len(packed.Pieces))
			}
			a.lines[i] = packed.Pieces[n]
		}
		answers[name] = a
	}
	return answers, nil
}

func loadSite(dir string) (*Site, error) {
	s := &Site{}
	if err := decode(dir, "persona.json", s); err != nil {
		return nil, err
	}
	if s.Host == "" || len(s.Users) == 0 {
		return nil, fmt.Errorf("persona.json: host and at least one user are required")
	}
	for user := range s.Passwords {
		if !slices.Contains(s.Users, user) {
			return nil, fmt.Errorf("persona.json: passwords of %q, who is not in users", user)
		}
	}
	var err error
	if s.answers, err = loadAnswers(dir); err != nil {
		return nil, err
	}
	names := required
	if len(s.Passwords) > 0 {
		names = append(slices.Clone(required), requiredInside...)
	}
	for _, name := range names {
		if s.answers[name].code() == 0 {
			return nil, fmt.Errorf("answers.json: no valid answer %q", name)
		}
	}
	s.prepare()
	return s, nil
}

// prepare completes a site after its answers are loaded.
func (s *Site) prepare() {
	if s.Unknown == "" {
		s.Unknown = "admin"
	}
	s.key = make([]byte, 32)
	rand.Read(s.key)
	s.number.Store(20)
	s.pages = map[string][]page{}
	for name, a := range s.answers {
		target, isPage := strings.CutPrefix(name, "page:")
		if !isPage && !slices.Contains(requiredInside, name) {
			continue
		}
		for _, line := range a.body() {
			a.nonces = append(a.nonces, nonces(line)...)
		}
		slices.Sort(a.nonces)
		a.nonces = slices.Compact(a.nonces)
		s.answers[name] = a
		if isPage {
			path, query, _ := strings.Cut(target, "?")
			values, _ := url.ParseQuery(query)
			s.pages[path] = append(s.pages[path], page{name, values})
		}
	}
}

// body returns the body in pieces.
func (a Answer) body() []string {
	if a.lines != nil {
		return a.lines
	}
	return []string{a.Body}
}

func (a Answer) text() string { return strings.Join(a.body(), "") }

func (a Answer) code() int {
	f := strings.Fields(a.Status)
	if len(f) < 2 {
		return 0
	}
	n, _ := strconv.Atoi(f[1])
	return n
}

// encode writes the answer in the header order of the recorded one.
func (a Answer) encode(w *bufio.Writer, r *Request, at time.Time, keep bool) {
	old := r.Version != "HTTP/1.1" && !r.Malformed
	size := 0
	for _, piece := range a.body() {
		if a.names != nil {
			n, _ := a.names.WriteString(io.Discard, piece)
			size += n
		} else {
			size += len(piece)
		}
	}
	w.WriteString(a.Status + "\r\n")
	closing := false
	for _, h := range a.Headers {
		switch strings.ToLower(h[0]) {
		case "date":
			h[1] = at.UTC().Format(httpTime)
		case "content-length":
			h[1] = strconv.Itoa(size)
		case "transfer-encoding":
			if old {
				h = [2]string{"Content-Length", strconv.Itoa(size)}
			}
		case "connection":
			closing = true
		}
		if r.Method == "HEAD" && a.chunked() && (strings.EqualFold(h[0], "Transfer-Encoding") || strings.EqualFold(h[0], "Vary")) {
			continue
		}
		w.WriteString(h[0] + ": " + h[1] + "\r\n")
	}
	if !keep && !closing {
		w.WriteString("Connection: close\r\n")
	}
	w.WriteString("\r\n")
	if r.Method == "HEAD" {
		return
	}
	body := func() {
		for _, piece := range a.body() {
			if a.names != nil {
				a.names.WriteString(w, piece)
			} else {
				w.WriteString(piece)
			}
		}
	}
	if a.chunked() && !old {
		if size > 0 {
			w.WriteString(strconv.FormatInt(int64(size), 16) + "\r\n")
			body()
			w.WriteString("\r\n")
		}
		w.WriteString("0\r\n\r\n")
	} else {
		body()
	}
}

func (a Answer) chunked() bool {
	for _, h := range a.Headers {
		if strings.EqualFold(h[0], "Transfer-Encoding") {
			return true
		}
	}
	return false
}

// replace returns a copy of the answer with the replacements applied to headers and body.
func (a Answer) replace(pairs ...string) Answer {
	c := a.rename(pairs...)
	c.Body, c.lines, c.pairs, c.names = c.names.Replace(a.text()), nil, nil, nil
	return c
}

// rename returns a copy of the answer with the replacements applied to the headers. encode applies them to the body,
// so that an answer in progress holds no copy of a recorded body.
func (a Answer) rename(pairs ...string) Answer {
	c := a.edit(pairs...)
	c.names = strings.NewReplacer(c.pairs...)
	for i, h := range c.Headers {
		c.Headers[i][1] = c.names.Replace(h[1])
	}
	return c
}

// edit returns a copy of the answer to which rename applies the replacements before its own.
func (a Answer) edit(pairs ...string) Answer {
	a.Headers, a.pairs = slices.Clone(a.Headers), append(slices.Clone(a.pairs), pairs...)
	return a
}

// header returns a copy of the answer with another value of a header that it has.
func (a Answer) header(name, value string) Answer {
	a = a.edit()
	for i, h := range a.Headers {
		if strings.EqualFold(h[0], name) {
			a.Headers[i][1] = value
		}
	}
	return a
}

// with returns a copy of the answer with another body.
func (a Answer) with(body string) Answer {
	a = a.edit()
	a.Body, a.lines, a.pairs = body, nil, nil
	return a
}

var (
	requestLine = regexp.MustCompile(`^([!-~]+) ([!-~]+) (HTTP/1\.[01])$`)
	validHost   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
	slashes     = regexp.MustCompile(`/{2,}`)
	adminPage   = regexp.MustCompile(`^/wp-admin/(?:network/|user/)?(?:[a-z0-9-]+\.php)?$`)
	pluginFile  = regexp.MustCompile(`^/wp-content/plugins/([^/]+)(/.*)?$`)
)

func parseHead(head []byte) *Request {
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")
	r := &Request{}
	m := requestLine.FindStringSubmatch(lines[0])
	if m == nil {
		r.Malformed = true
		return r
	}
	r.Method, r.Target, r.Version = m[1], m[2], m[3]
	for _, l := range lines[1:] {
		if l == "" {
			continue
		}
		name, value, ok := strings.Cut(l, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			r.Malformed = true
			continue
		}
		r.Headers = append(r.Headers, [2]string{name, strings.TrimSpace(value)})
	}
	r.Host = r.header("Host")
	if r.Host == "" && r.Version == "HTTP/1.1" {
		r.Malformed = true
	}
	target := r.Target
	if _, rest, ok := strings.Cut(target, "://"); ok && !strings.HasPrefix(target, "/") { // request for a proxy
		var path string
		r.Host, path, _ = strings.Cut(rest, "/")
		target = "/" + path
	}
	target, r.Query, _ = strings.Cut(target, "?")
	path, err := url.PathUnescape(target)
	if err != nil || r.Method != "CONNECT" && r.Target != "*" && !strings.HasPrefix(path, "/") {
		r.Malformed = true
	}
	r.Path = slashes.ReplaceAllString(path, "/")
	return r
}

// answer selects the recorded answer for a request and completes the event.
func (s *Site) answer(r *Request, e *Event) Answer {
	r.user, r.token = s.session(r)
	e.User = r.user
	name, a := s.route(r, e)
	e.Answer = name
	origin := s.origin(r)
	scheme, host, _ := strings.Cut(origin, "://")
	var pairs []string
	for _, n := range a.nonces {
		pairs = append(pairs, n, s.nonceOf(r.token, n))
	}
	if r.user != "" && r.user != s.Users[0] {
		for _, context := range [][2]string{{`display-name">`, "<"}, {`display-name'>`, "<"}, {`id="nickname" value="`, `"`},
			{`description" value="`, `"`}, {`"authorName":"`, `"`}} {
			pairs = append(pairs, context[0]+s.Users[0]+context[1], context[0]+r.user+context[1])
		}
	}
	if r.Secure {
		pairs = append(pairs, "http://"+s.Host, origin, `http:\/\/`+s.Host, `https:\/\/`+host)
	}
	a = a.rename(append(pairs, "http%3A%2F%2F"+s.Host, scheme+"%3A%2F%2F"+url.QueryEscape(host), s.Host, host)...)
	s.refresh(a, r, time.Now())
	return a
}

func (s *Site) route(r *Request, e *Event) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	absent := func() (string, Answer) { return named("absent-page") }
	query, _ := url.ParseQuery(r.Query)
	switch {
	case r.Malformed:
		return named("garbage")
	case r.Method == "CONNECT":
		return named("method-connect")
	case (r.Path == "/" || r.Path == "/index.php") && query.Has("rest_route"):
		return s.rest(query.Get("rest_route"), r)
	}
	switch r.Path {
	case "/", "*":
		if n, err := strconv.Atoi(query.Get("author")); err == nil {
			if n < 1 || n > len(s.Users) {
				return absent()
			}
			name, a := named("author-id")
			return name, a.replace("/author/"+s.Users[0]+"/", "/author/"+s.Users[n-1]+"/")
		}
		return named("front")
	case "/index.php":
		return named("front-index")
	case "/wp-login.php":
		return s.loginPage(r, e, query)
	case "/xmlrpc.php":
		return s.xmlrpc(r, e)
	case "/wp-admin":
		return named("admin-noslash")
	case "/wp-admin/admin-ajax.php":
		e.Action = query.Get("action")
		if action := r.form().Get("action"); action != "" {
			e.Action = action
		}
		if r.user != "" {
			if name, a, ok := s.ajax(r, e); ok {
				return name, a
			}
		}
		if body, ok := s.Ajax[e.Action]; ok {
			a := s.answers["ajax-unknown"].with(body)
			a.Status = "HTTP/1.1 200 OK"
			return "ajax-plugin", a
		}
		if r.Method == "POST" {
			return named("ajax-unknown")
		}
		return named("ajax-get")
	case "/wp-admin/admin-post.php":
		return named("admin-post")
	case "/wp-config.php", "/wp-content/", "/wp-content/plugins/", "/wp-content/themes/":
		return named("config")
	case "/wp-includes/", "/wp-content/uploads/":
		return named("uploads-dir")
	}
	if name, ok := static[r.Path]; ok && s.answers[name].code() != 0 {
		return named(name)
	}
	if r.Path == "/wp-json" || strings.HasPrefix(r.Path, "/wp-json/") {
		return s.rest(strings.TrimPrefix(r.Path, "/wp-json"), r)
	}
	if adminPage.MatchString(r.Path) && r.user != "" {
		return s.admin(r, e, query)
	}
	if adminPage.MatchString(r.Path) {
		name, a := named("admin")
		target := "http://" + s.Host + r.Path
		if r.Query != "" {
			target += "?" + r.Query
		}
		return name, a.replace("http%3A%2F%2F"+s.Host+"%2Fwp-admin%2F", url.QueryEscape(target))
	}
	if user, ok := strings.CutPrefix(strings.TrimSuffix(r.Path, "/"), "/author/"); ok && user == s.Users[0] {
		return named("author-page")
	}
	m := pluginFile.FindStringSubmatch(r.Path)
	if m != nil {
		e.Plugin = m[1]
	}
	if s.installed.has(r.Path) {
		return "uploaded-file", s.uploaded(r.Path)
	}
	for _, name := range []string{"file:" + r.Path, "file:" + r.Path + "?" + r.Query} {
		if a, ok := s.answers[name]; ok {
			return "file", a
		}
	}
	if m != nil {
		if _, ok := s.Plugins[m[1]]; !ok {
			_, a := absent()
			return "plugin-absent", a
		}
		recorded := s.answers["plugin:"+m[1]]
		switch {
		case strings.EqualFold(m[2], "/readme.txt") && recorded.code() != 0:
			return "plugin-readme", recorded
		case strings.HasSuffix(m[2], ".php"):
			return "plugin-file", s.answers["config"]
		case m[2] == "" || strings.HasSuffix(m[2], "/"):
			return "plugin-dir", s.answers["uploads-dir"]
		}
		_, a := absent()
		return "plugin-file", a
	}
	return absent()
}

// static maps paths to answers that do not depend on the request.
var static = map[string]string{
	"/wp-admin/install.php": "install", "/wp-admin/setup-config.php": "setup-config", "/readme.html": "readme",
	"/license.txt": "license", "/wp-cron.php": "cron", "/robots.txt": "robots", "/favicon.ico": "favicon",
	"/feed/": "feed",
}

func (s *Site) loginPage(r *Request, e *Event, query url.Values) (string, Answer) {
	form := r.form()
	if r.Method != "POST" || len(form) == 0 {
		switch {
		case r.user != "" && query.Get("action") == "logout":
			return "logout", s.answers["logout"]
		case r.user != "" && query.Get("action") == "" && !query.Has("reauth"):
			return "login-again", s.begin("login-again", r, r.user, false, query.Get("redirect_to"))
		}
		return "login-form", s.answers["login-form"]
	}
	e.Username, e.Password = form.Get("log"), form.Get("pwd")
	user := html.EscapeString(strings.TrimSpace(e.Username))
	if user == "" {
		return "login-form", s.answers["login-form"]
	}
	if account := s.login(e); account != "" {
		target := form.Get("redirect_to")
		if target == "" {
			target = query.Get("redirect_to")
		}
		return "login-accepted", s.begin("login-accepted", r, account, form.Get("rememberme") != "", target)
	}
	if s.known(e.Username) != "" {
		return "login-known-user", s.answers["login-known-user"].replace(
			"<strong>"+s.Users[0]+"</strong>", "<strong>"+user+"</strong>", `value="`+s.Users[0]+`"`, `value="`+user+`"`)
	}
	return "login-unknown-user", s.answers["login-unknown-user"].replace("<strong>"+s.Unknown+"</strong>", "<strong>"+user+"</strong>")
}

func (s *Site) rest(path string, r *Request) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	read := r.Method == "GET" || r.Method == "HEAD"
	switch path = strings.TrimSuffix(path, "/"); {
	case path == "" && read:
		return named("rest-index")
	case path == "/wp/v2/users" && read:
		return named("rest-users")
	case path == "/wp/v2/users" && r.Method == "POST":
		return named("rest-user-create")
	case path == "/wp/v2/posts" && read:
		return named("rest-posts")
	case path == "/batch/v1" && r.Method == "POST":
		var batch struct {
			Requests []json.RawMessage `json:"requests"`
		}
		if json.Unmarshal(r.Body, &batch) != nil || len(batch.Requests) == 0 {
			return named("rest-batch-empty")
		}
		name, a := named("rest-batch")
		a = a.replace()
		one := strings.TrimSuffix(strings.TrimPrefix(a.Body, `{"responses":[`), `]}`)
		a.Body = `{"responses":[` + strings.TrimSuffix(strings.Repeat(one+",", min(len(batch.Requests), 25)), ",") + `]}`
		return name, a
	}
	return named("rest-unknown")
}
