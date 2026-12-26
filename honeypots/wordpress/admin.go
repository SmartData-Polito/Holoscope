package main

import (
	"encoding/json"
	"fmt"
	"hash/maphash"
	"html"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// The administration of a site for a session: the recorded pages, and the answers to the requests that change a site.
// The honeypot changes nothing. It remembers the paths of the files that a client has uploaded, not their content.

const (
	maxPaths        = 20000 // remembered paths. A new one takes the place of the oldest.
	maxArchivePaths = 2000  // paths of one archive
)

// paths is a set of paths of limited size. It holds a hash of each path.
type paths struct {
	mutex  sync.Mutex
	seed   maphash.Seed
	known  map[uint64]bool
	oldest []uint64
	next   int
}

func (p *paths) add(path string) {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	if p.known == nil {
		p.known, p.seed = map[uint64]bool{}, maphash.MakeSeed()
	}
	h := maphash.String(p.seed, path)
	if p.known[h] {
		return
	}
	if len(p.oldest) < maxPaths {
		p.oldest = append(p.oldest, h)
	} else {
		delete(p.known, p.oldest[p.next])
		p.oldest[p.next], p.next = h, (p.next+1)%maxPaths
	}
	p.known[h] = true
}

func (p *paths) has(path string) bool {
	p.mutex.Lock()
	defer p.mutex.Unlock()
	return p.known != nil && p.known[maphash.String(p.seed, path)]
}

// install remembers the files of an archive, and their directories with a slash at the end.
func (s *Site) install(directory string, names []string) {
	added := map[string]bool{"//": true} // the parent of the first level
	s.installed.add(directory + "/")
	for _, name := range names {
		for part := "/" + name; !added[part]; part = path.Dir(strings.TrimSuffix(part, "/")) + "/" {
			if len(added) >= maxArchivePaths {
				return
			}
			added[part] = true
			s.installed.add(directory + part)
		}
	}
}

// types maps the name endings that WordPress accepts for a medium to the type of the file.
var types = map[string]string{
	"jpg": "image/jpeg", "jpeg": "image/jpeg", "jpe": "image/jpeg", "gif": "image/gif", "png": "image/png", "bmp": "image/bmp",
	"webp": "image/webp", "avif": "image/avif", "ico": "image/x-icon", "heic": "image/heic", "txt": "text/plain", "csv": "text/csv",
	"css": "text/css", "htm": "text/html", "html": "text/html", "js": "application/javascript", "mp3": "audio/mpeg",
	"wav": "audio/wav", "ogg": "audio/ogg", "mp4": "video/mp4", "mov": "video/quicktime", "avi": "video/avi", "pdf": "application/pdf",
	"zip": "application/zip", "gz": "application/x-gzip", "tar": "application/x-tar", "rar": "application/rar",
	"7z": "application/x-7z-compressed", "doc": "application/msword", "xls": "application/vnd.ms-excel",
	"docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
}

func ending(name string) string { return strings.ToLower(strings.TrimPrefix(path.Ext(name), ".")) }

// uploaded answers for a file or a directory that a client has uploaded: a script gives an empty page, as the scripts of
// installed plugins do, and any other file is empty. The answer never has the content of the file.
func (s *Site) uploaded(target string) Answer {
	switch {
	case strings.HasSuffix(target, "/"):
		return s.answers["uploads-dir"]
	case ending(target) == "php":
		return s.answers["config"]
	}
	kind := types[ending(target)]
	if kind == "" {
		kind = "application/octet-stream"
	}
	a := Answer{Status: "HTTP/1.1 200 OK"}
	for _, h := range s.answers["front"].Headers {
		if strings.EqualFold(h[0], "Date") || strings.EqualFold(h[0], "Server") {
			a.Headers = append(a.Headers, h)
		}
	}
	a.Headers = append(a.Headers, [2]string{"Accept-Ranges", "bytes"}, [2]string{"Content-Length", "0"}, [2]string{"Content-Type", kind})
	return a
}

var (
	unsafeName = regexp.MustCompile(`[^A-Za-z0-9._-]+`)
	dieMessage = regexp.MustCompile(`(?s)(<div class="wp-die-message">).*?(</div>)`)
	slugOnly   = regexp.MustCompile(`[^a-z0-9_-]`)
)

// cleanName returns the name under which the site would store a file: letters, digits, dots, underscores and hyphens.
func cleanName(name string) string {
	name = unsafeName.ReplaceAllString(strings.ReplaceAll(path.Base(strings.ReplaceAll(name, `\`, "/")), " ", "-"), "")
	if name = strings.Trim(name, ".-_"); name == "" {
		return "unnamed"
	}
	return name[:min(len(name), 100)]
}

// shown returns the name of a file for the text of a page.
func shown(name string) string {
	return html.EscapeString(path.Base(strings.ReplaceAll(name, `\`, "/")))
}

// inJSON returns a text as it is written between the quotation marks of a JSON string.
func inJSON(text string) string {
	quoted, _ := json.Marshal(text)
	return string(quoted[1 : len(quoted)-1])
}

// fail returns a recorded page for an error with another message.
func (s *Site) fail(status, message string) Answer {
	a := s.answers["editor-file-absent"]
	a = a.with(dieMessage.ReplaceAllString(a.text(), "${1}"+message+"${2}"))
	a.Status = "HTTP/1.1 " + status
	return a
}

const (
	notWritten    = "Failed to write file to disk."
	notAllowed    = "Sorry, you are not allowed to upload this file type."
	scriptTooLong = "The uploaded file exceeds the upload_max_filesize directive in php.ini."
)

func (r *Request) file(field string) *File {
	for i := range r.Files {
		if r.Files[i].Field == field {
			return &r.Files[i]
		}
	}
	return nil
}

// recorded returns the name of the recorded page for a path that has most parameters in common with the query. All
// parameters of the recorded page must be in the query.
func (s *Site) recorded(path string, query url.Values) string {
	best, most := "", -1
	for _, p := range s.pages[path] {
		same := len(p.query) > most
		for name := range p.query {
			same = same && query.Has(name) && p.query.Get(name) == query.Get(name)
		}
		if same {
			best, most = p.name, len(p.query)
		}
	}
	return best
}

// unrecorded lists the pages that every site has and that a persona can be without.
var unrecorded = []string{"comment.php", "customize.php", "link-manager.php", "media.php", "options-connectors.php", "post.php",
	"revision.php", "site-editor.php", "site-health.php", "term.php", "user-edit.php", "widgets.php"}

// admin answers a request of a session to a page of the administration.
func (s *Site) admin(r *Request, e *Event, query url.Values) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	moved := func(name, target string) (string, Answer) { return name, s.answers[name].header("Location", target) }
	form, file := r.form(), strings.TrimPrefix(r.Path, "/wp-admin/")
	either := func(name string) string {
		if form.Has(name) {
			return form.Get(name)
		}
		return query.Get(name)
	}
	action, origin := either("action"), s.origin(r)
	e.Action = action
	if e.BodyBytes > maxPost {
		return named("admin-expired")
	}
	switch file {
	case "async-upload.php":
		return s.media(r, action != "upload-attachment")
	case "media-new.php":
		if f := r.file("async-upload"); f != nil {
			switch {
			case types[ending(f.Name)] == "":
				return "media-refused", s.fail("500 Internal Server Error", notAllowed)
			case !f.Kept:
				return "media-too-large", s.fail("500 Internal Server Error", f.problem())
			}
			s.store(f)
			return named("media-form")
		}
	case "update.php":
		switch action {
		case "upload-plugin":
			return s.archive(r, "plugin")
		case "upload-theme":
			return s.archive(r, "theme")
		case "install-plugin", "install-theme":
			return "ajax-install-absent", s.fail("500 Internal Server Error", s.absentMessage())
		}
		return named("config")
	case "plugins.php":
		name := either("plugin")
		switch action {
		case "activate":
			if _, ok := s.Plugins[strings.Split(name, "/")[0]]; !ok && !s.installed.has("/wp-content/plugins/"+name) && name != "hello.php" {
				return "admin-absent", s.fail("500 Internal Server Error", "Plugin file does not exist.")
			}
			return named("plugin-activated")
		case "activate-selected":
			return named("plugin-activated")
		case "deactivate", "deactivate-selected":
			return moved("plugin-activated", origin+"/wp-admin/plugins.php?deactivate=true&plugin_status=all&paged=1&s=")
		}
	case "themes.php":
		if action == "activate" {
			return moved("plugin-activated", origin+"/wp-admin/themes.php?activated=true")
		}
	case "theme-editor.php", "plugin-editor.php":
		return s.editor(r, either)
	case "user-new.php":
		if action == "createuser" || action == "adduser" {
			return moved("user-created", fmt.Sprintf("users.php?update=add&id=%d", s.number.Add(1)))
		}
	case "options.php":
		if r.Method == "POST" {
			target, _, _ := strings.Cut(s.redirect(form.Get("_wp_http_referer"), r, "/wp-admin/options-general.php"), "?")
			if strings.HasPrefix(target, "/") {
				target = origin + target
			}
			return moved("plugin-activated", target+"?settings-updated=true")
		}
	case "post.php":
		if r.Method == "POST" {
			return moved("plugin-activated", fmt.Sprintf("%s/wp-admin/post.php?post=%d&action=edit&message=6", origin, s.number.Add(1)))
		}
		if name := s.recorded("/wp-admin/post-new.php", nil); name != "" && action == "edit" {
			return named(name)
		}
	}
	if name := s.recorded(r.Path, query); name != "" && (!query.Has("page") || strings.Contains(name, "page=")) {
		return named(name)
	}
	if s.pages[r.Path] != nil || file == "admin.php" {
		return named("admin-absent")
	}
	if slices.Contains(unrecorded, file) || strings.Contains(file, "/") {
		return "admin-refused", s.fail("403 Forbidden", "Sorry, you are not allowed to access this page.")
	}
	return named("absent-page")
}

// editor answers for the editors of themes and plugins.
func (s *Site) editor(r *Request, either func(string) string) (string, Answer) {
	owner := "theme"
	if strings.HasSuffix(r.Path, "/plugin-editor.php") {
		owner = "plugin"
	}
	name, file := either(owner), either("file")
	if r.Method == "POST" && either("action") == "update" {
		target := fmt.Sprintf("%s%s?a=1&%s=%s&file=%s", s.origin(r), r.Path, owner, url.QueryEscape(name), url.QueryEscape(file))
		return "theme-edited", s.answers["theme-edited"].header("Location", target)
	}
	query := url.Values{}
	if name != "" {
		query.Set(owner, name)
	}
	if file != "" && file != "style.css" && file != name { // the page without a file has the first one
		query.Set("file", file)
	}
	page := s.recorded(r.Path, query)
	found, _ := url.ParseQuery(page[strings.Index(page, "?")+1:])
	switch {
	case page == "" || name != "" && found.Get(owner) != name:
		return "editor-theme-absent", s.answers["editor-theme-absent"]
	case query.Has("file") && found.Get("file") != query.Get("file"):
		return "editor-file-absent", s.answers["editor-file-absent"]
	}
	return page, s.answers[page]
}

// problem returns the message for a file that is not kept.
func (f *File) problem() string {
	if f.Bytes > maxFile {
		return scriptTooLong
	}
	return notWritten
}

// archive answers to the upload of a plugin or a theme.
func (s *Site) archive(r *Request, kind string) (string, Answer) {
	named := func(name string) (string, Answer) { return name, s.answers[name] }
	f := r.file(kind + "zip")
	switch {
	case f != nil && ending(f.Name) != "zip":
		return named("plugin-not-zip")
	case f == nil || f.Bytes == 0:
		return named("plugin-empty")
	case !f.Kept:
		return "plugin-too-large", s.fail("500 Internal Server Error", f.problem())
	}
	title := []string{"sample-plugin.zip", shown(f.Name), "sample-theme.zip", shown(f.Name), "sample-other.zip", shown(f.Name)}
	a, err := examine(f.path, f.Name)
	switch {
	case err != nil:
		return named(kind + "-broken")
	case kind == "plugin" && a.main != "":
		s.install("/wp-content/plugins/"+a.slug, a.names)
		main := url.QueryEscape(a.slug + "/" + a.main)
		return "plugin-installed", s.answers["plugin-installed"].edit(append(title, "sample-plugin%2Fsample-plugin.php", main)...)
	case kind == "theme" && a.title != "":
		s.install("/wp-content/themes/"+a.slug, a.names)
		return "theme-installed", s.answers["theme-installed"].edit(append(title, "sample-theme", url.QueryEscape(a.slug),
			"Sample Theme", html.EscapeString(a.title))...)
	}
	return kind + "-invalid", s.answers[kind+"-invalid"].edit(title...)
}

// store remembers the address of a medium and returns its name, with a number after a name that exists.
func (s *Site) store(f *File) string {
	directory, name := time.Now().UTC().Format("/wp-content/uploads/2006/01/"), cleanName(f.Name)
	base, end := strings.TrimSuffix(name, path.Ext(name)), path.Ext(name)
	for n := 1; n < 100 && s.installed.has(directory+name); n++ {
		name = fmt.Sprintf("%s-%d%s", base, n, end)
	}
	s.installed.add(directory + name)
	return name
}

var (
	sampleFile  = regexp.MustCompile(`sample-(?:image|note)(?:-\d+)?\.(?:gif|txt)`)
	sampleTitle = regexp.MustCompile(`sample-(?:image|note)`)
	monthPath   = regexp.MustCompile(`(uploads(?:\\?/))\d{4}(\\?/)\d{2}(\\?/)`)
	mediaNumber = regexp.MustCompile(`("id":|post=)\d+`)
	mediaTime   = regexp.MustCompile(`("(?:date|modified)":)\d+`)
	mediaDate   = regexp.MustCompile(`("dateFormatted":")[^"]*`)
	mediaType   = regexp.MustCompile(`"mime":"[^"]*","type":"[^"]*","subtype":"[^"]*"`)
	mediaSize   = regexp.MustCompile(`"filesizeInBytes":\d+,"filesizeHumanReadable":"[^"]*"`)
	serverTime  = regexp.MustCompile(`("server_time":)\d+`)
	messageJSON = regexp.MustCompile(`"message":"[^"]*"`)
	xmlNumber   = regexp.MustCompile(`(<name>(?:attachment_id|id)</name><value><string>)\d+`)
	xmlOnly     = regexp.MustCompile(`(<string>)\d+(</string>)`)
	xmlTime     = regexp.MustCompile(`(<dateTime\.iso8601>)[^<]*`)
	xmlSize     = regexp.MustCompile(`(<name>filesize</name><value><int>)\d+`)
	xmlType     = regexp.MustCompile(`(<name>type</name><value><string>)[^<]*`)
	installName = regexp.MustCompile(`"slug":"[^"]*"`)
)

// placed puts the name of a medium and the current month in a recorded answer. The title is the name as sent.
func placed(text, name, sent string) string {
	text = sampleFile.ReplaceAllLiteralString(text, name)
	text = sampleTitle.ReplaceAllLiteralString(text, strings.TrimSuffix(cleanName(sent), path.Ext(name)))
	now := time.Now().UTC()
	return monthPath.ReplaceAllString(text, "${1}"+now.Format("2006")+"${2}"+now.Format("01")+"${3}")
}

// readable returns a size as WordPress writes it.
func readable(bytes int64) string {
	switch {
	case bytes >= 1<<20:
		return fmt.Sprintf("%d MB", (bytes+1<<19)>>20)
	case bytes >= 1<<10:
		return fmt.Sprintf("%d KB", (bytes+1<<9)>>10)
	}
	return fmt.Sprintf("%d B", bytes)
}

// media answers to the upload of a file to the media library, with an object or, for the short form, an identifier.
func (s *Site) media(r *Request, short bool) (string, Answer) {
	f := r.file("async-upload")
	if f == nil {
		return "admin-expired", s.answers["admin-expired"]
	}
	kind := types[ending(f.Name)]
	if message := f.problem(); kind == "" || !f.Kept {
		name := "media-too-large"
		if kind == "" {
			name, message = "media-refused", notAllowed
		}
		if short {
			a := s.answers["media-refused-short"]
			text := strings.ReplaceAll(a.text(), "sample-file.php", cleanName(f.Name))
			return name, a.with(strings.ReplaceAll(text, notAllowed, message))
		}
		a := s.answers["media-refused"]
		text := strings.Replace(a.text(), "sample-file.php", inJSON(shown(f.Name)), 1)
		return name, a.with(strings.Replace(text, notAllowed, message, 1))
	}
	stored, number, now := s.store(f), strconv.FormatInt(s.number.Add(1), 10), time.Now().UTC()
	if short {
		return "media-image-short", s.answers["media-image-short"].with(number).header("X-WP-Upload-Attachment-ID", number)
	}
	name := "media-other"
	if strings.HasPrefix(kind, "image/") {
		name = "media-image"
	}
	major, minor, _ := strings.Cut(kind, "/")
	a := s.answers[name]
	text := placed(a.text(), stored, f.Name)
	text = mediaNumber.ReplaceAllString(text, "${1}"+number)
	text = mediaTime.ReplaceAllString(text, "${1}"+strconv.FormatInt(now.Unix()*1000, 10))
	text = mediaDate.ReplaceAllString(text, "${1}"+now.Format("January 2, 2006"))
	text = mediaType.ReplaceAllLiteralString(text, fmt.Sprintf(`"mime":"%s\/%s","type":"%s","subtype":"%s"`, major, minor, major, minor))
	text = mediaSize.ReplaceAllLiteralString(text, fmt.Sprintf(`"filesizeInBytes":%d,"filesizeHumanReadable":"%s"`, f.Bytes, readable(f.Bytes)))
	return name, a.with(text).header("X-WP-Upload-Attachment-ID", number)
}

// absentMessage returns the recorded message for a plugin that wordpress.org does not have.
func (s *Site) absentMessage() string {
	var answer struct{ Data struct{ ErrorMessage string } }
	json.Unmarshal([]byte(s.answers["ajax-install-absent"].text()), &answer)
	return html.EscapeString(answer.Data.ErrorMessage)
}

// ajax answers the AJAX requests that only a session can make.
func (s *Site) ajax(r *Request, e *Event) (string, Answer, bool) {
	named := func(name string) (string, Answer, bool) { return name, s.answers[name], true }
	switch e.Action {
	case "edit-theme-plugin-file":
		return named("ajax-edited")
	case "dashboard-widgets":
		return named("ajax-news")
	case "query-attachments":
		return named("ajax-attachments")
	case "heartbeat":
		a := s.answers["ajax-heartbeat"]
		return "ajax-heartbeat", a.with(serverTime.ReplaceAllString(a.text(), "${1}"+strconv.FormatInt(time.Now().Unix(), 10))), true
	case "upload-attachment":
		name, a := s.media(r, false)
		return name, a, true
	case "install-plugin", "install-theme":
		a := s.answers["ajax-install-absent"]
		slug := slugOnly.ReplaceAllString(strings.ToLower(r.form().Get("slug")), "")
		text := installName.ReplaceAllLiteralString(a.text(), `"slug":"`+slug+`"`)
		return "ajax-install-absent", a.with(strings.Replace(text, `"install":"plugin"`, `"install":"`+e.Action[len("install-"):]+`"`, 1)), true
	}
	return "", Answer{}, false
}
