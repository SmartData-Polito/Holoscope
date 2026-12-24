package main

import (
	"bufio"
	"compress/gzip"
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
	"strconv"
	"strings"
	"time"
)

// Answer is a recorded HTTP answer. Headers keep the order in which the genuine server sent them.
type Answer struct {
	Status  string            `json:"status"`
	Headers [][2]string       `json:"headers"`
	Body    string            `json:"body"`
	names   *strings.Replacer // replacements that encode applies to the body while it writes
}

// Site is a persona: the settings of the WordPress site and its recorded answers.
type Site struct {
	Host    string            `json:"host"`    // name used while recording, replaced by the name each client asks for
	Users   []string          `json:"users"`   // accounts that exist. Every login fails.
	Plugins map[string]string `json:"plugins"` // installed plugins and versions
	Ajax    map[string]string `json:"ajax"`    // AJAX actions of the plugins and their answers
	answers map[string]Answer
}

// required lists the answers that every persona must contain.
var required = []string{"front", "front-index", "login-form", "login-unknown-user", "login-known-user", "xmlrpc-get",
	"xmlrpc-list", "xmlrpc-login", "xmlrpc-multicall", "xmlrpc-pingback", "xmlrpc-unknown", "xmlrpc-broken",
	"rest-index", "rest-users", "rest-posts", "rest-unknown", "rest-batch-empty", "rest-batch", "rest-user-create",
	"admin", "admin-noslash", "ajax-get", "ajax-unknown", "admin-post", "config", "uploads-dir", "absent-page",
	"author-id", "author-page", "method-connect", "garbage"}

// open returns the content of a file, which may be compressed as NAME.gz.
func open(dir, name string) (io.ReadCloser, error) {
	f, err := os.Open(filepath.Join(dir, name))
	if !errors.Is(err, fs.ErrNotExist) {
		return f, err
	}
	if f, err = os.Open(filepath.Join(dir, name+".gz")); err != nil {
		return nil, err
	}
	return gzip.NewReader(f)
}

func loadSite(dir string) (*Site, error) {
	s := &Site{}
	for name, target := range map[string]any{"persona.json": s, "answers.json": &s.answers} {
		f, err := open(dir, name)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		if err := json.NewDecoder(f).Decode(target); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	if s.Host == "" || len(s.Users) == 0 {
		return nil, fmt.Errorf("persona.json: host and at least one user are required")
	}
	for _, name := range required {
		if s.answers[name].code() == 0 {
			return nil, fmt.Errorf("answers.json: no valid answer %q", name)
		}
	}
	return s, nil
}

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
	size := len(a.Body)
	if a.names != nil {
		size, _ = a.names.WriteString(io.Discard, a.Body)
	}
	w.WriteString(a.Status + "\r\n")
	closing := false
	for _, h := range a.Headers {
		switch strings.ToLower(h[0]) {
		case "date":
			h[1] = at.UTC().Format("Mon, 02 Jan 2006 15:04:05 GMT")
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
		if a.names != nil {
			a.names.WriteString(w, a.Body)
		} else {
			w.WriteString(a.Body)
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
	c.Body, c.names = c.names.Replace(a.Body), nil
	return c
}

// rename returns a copy of the answer with the replacements applied to the headers. encode applies them to the body,
// so that an answer in progress holds no copy of a recorded body.
func (a Answer) rename(pairs ...string) Answer {
	r := strings.NewReplacer(pairs...)
	c := Answer{Status: a.Status, Headers: make([][2]string, len(a.Headers)), Body: a.Body, names: r}
	for i, h := range a.Headers {
		c.Headers[i] = [2]string{h[0], r.Replace(h[1])}
	}
	return c
}

var (
	requestLine = regexp.MustCompile(`^([!-~]+) ([!-~]+) (HTTP/1\.[01])$`)
	validHost   = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?$`)
	slashes     = regexp.MustCompile(`/{2,}`)
	xmlInner    = regexp.MustCompile(`<name>\s*methodName\s*</name>`)
	xmlString   = regexp.MustCompile(`<value>\s*(?:<string>)?([^<]*)(?:</string>)?\s*</value>`)
	xmlCall     = regexp.MustCompile(`(?s)  <value><struct>.*?</struct></value>\n`)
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
	name, a := s.route(r, e)
	e.Answer = name
	host := s.Host
	if validHost.MatchString(r.Host) && r.Method != "CONNECT" {
		host = r.Host
	}
	if r.Secure {
		return a.rename("http://"+s.Host, "https://"+host, "http%3A%2F%2F"+s.Host,
			"https%3A%2F%2F"+url.QueryEscape(host), `http:\/\/`+s.Host, `https:\/\/`+host, s.Host, host)
	}
	return a.rename("http%3A%2F%2F"+s.Host, "http%3A%2F%2F"+url.QueryEscape(host), s.Host, host)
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
		return s.login(r, e)
	case "/xmlrpc.php":
		return s.xmlrpc(r, e)
	case "/wp-admin":
		return named("admin-noslash")
	case "/wp-admin/admin-ajax.php":
		e.Action = query.Get("action")
		if form, err := url.ParseQuery(string(r.Body)); err == nil && form.Get("action") != "" {
			e.Action = form.Get("action")
		}
		if body, ok := s.Ajax[e.Action]; ok {
			a := s.answers["ajax-unknown"].replace()
			a.Status, a.Body = "HTTP/1.1 200 OK", body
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
	if m := pluginFile.FindStringSubmatch(r.Path); m != nil {
		e.Plugin = m[1]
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

func (s *Site) login(r *Request, e *Event) (string, Answer) {
	form, err := url.ParseQuery(string(r.Body))
	if r.Method != "POST" || err != nil && len(form) == 0 {
		return "login-form", s.answers["login-form"]
	}
	e.Username, e.Password = form.Get("log"), form.Get("pwd")
	user := html.EscapeString(strings.TrimSpace(e.Username))
	if user == "" {
		return "login-form", s.answers["login-form"]
	}
	for _, u := range s.Users {
		if strings.EqualFold(u, user) {
			return "login-known-user", s.answers["login-known-user"].replace(
				"<strong>"+s.Users[0]+"</strong>", "<strong>"+user+"</strong>", `value="`+s.Users[0]+`"`, `value="`+user+`"`)
		}
	}
	return "login-unknown-user", s.answers["login-unknown-user"].replace("<strong>admin</strong>", "<strong>"+user+"</strong>")
}

func (s *Site) xmlrpc(r *Request, e *Event) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	if r.Method != "POST" {
		return named("xmlrpc-get")
	}
	body := string(r.Body)
	_, method, _ := strings.Cut(body, "<methodName>")
	method, _, closed := strings.Cut(method, "</methodName>")
	method = strings.TrimSpace(method)
	if !closed || method == "" || len(method) > 100 || strings.Contains(method, "<") {
		return named("xmlrpc-broken")
	}
	e.Action = method
	switch {
	case method == "system.listMethods":
		return named("xmlrpc-list")
	case method == "pingback.ping":
		return named("xmlrpc-pingback")
	case method == "system.multicall":
		calls := len(xmlInner.FindAllStringIndex(body, maxCalls))
		name, a := named("xmlrpc-multicall")
		a = a.replace()
		if at := xmlCall.FindAllStringIndex(a.Body, -1); at != nil {
			one := a.Body[at[0][0]:at[0][1]]
			a.Body = a.Body[:at[0][0]] + strings.Repeat(one, calls) + a.Body[at[len(at)-1][1]:]
		}
		return name, a
	case strings.Contains(s.answers["xmlrpc-list"].Body, "<string>"+method+"</string>"):
		if v := xmlString.FindAllStringSubmatch(body, 3); len(v) >= 2 {
			e.Username, e.Password = html.UnescapeString(v[len(v)-2][1]), html.UnescapeString(v[len(v)-1][1])
			if len(v) == 3 && !strings.HasPrefix(method, "wp.getUsersBlogs") { // blog identifier, user, password
				e.Username, e.Password = html.UnescapeString(v[1][1]), html.UnescapeString(v[2][1])
			}
		}
		return named("xmlrpc-login")
	}
	name, a := named("xmlrpc-unknown")
	return name, a.replace("method no.such does", "method "+html.EscapeString(method)+" does")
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
