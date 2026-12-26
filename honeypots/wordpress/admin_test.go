package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"mime/multipart"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

const (
	encodedForm = "application/x-www-form-urlencoded"
	recordedOne = "a1b2c3d4e5" // a nonce in the recorded pages
	hostile     = `"><script>alert(1)</script>'\` + "`"
)

// administered is testSite with a password for each user, and answers in the form of the recorded ones.
func administered() *Site {
	s := testSite()
	s.Passwords = map[string][]string{"anna": {"garden", "summer"}, "bruno": {"tree"}}
	set := func(name, body string, headers ...[2]string) {
		status := "HTTP/1.1 200 " + name
		for _, h := range headers {
			if h[0] == "Location" {
				status = "HTTP/1.1 302 Found"
			}
		}
		s.answers[name] = Answer{Status: status, Body: body, Headers: append([][2]string{{"Date", ""}, {"Server", "Apache"},
			{"Content-Length", "0"}, {"Content-Type", "text/html"}}, headers...)}
	}
	for _, name := range requiredInside {
		set(name, name)
	}
	hash := strings.Repeat("ab", 16)
	session := [][2]string{{"Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/; HttpOnly"},
		{"Set-Cookie", "wordpress_" + hash + "=anna%7C1%7Ca%7Cb; path=/wp-admin; HttpOnly"},
		{"Set-Cookie", "wordpress_logged_in_" + hash + "=anna%7C1%7Ca%7Cb; path=/; HttpOnly"}, {"Location", "http://site.example/wp-admin/"}}
	set("login-accepted", "", session...)
	set("login-again", "", session...)
	set("logout", "", [2]string{"Set-Cookie", "wordpress_" + hash + "=%20; expires=Fri, 26 Dec 2025 09:44:38 GMT; Max-Age=0; path=/wp-admin"},
		[2]string{"Location", "http://site.example/wp-login.php?loggedout=true"})
	for _, name := range []string{"plugin-activated", "theme-edited", "user-created", "media-form"} {
		set(name, "", [2]string{"Location", "http://site.example/wp-admin/plugins.php?activate=true"})
	}
	menu := `<span class="display-name">anna</span> <a href="plugins.php?_wpnonce=` + recordedOne + `">http://site.example/</a> `
	for _, name := range []string{"page:/wp-admin/", "page:/wp-admin/plugins.php", "page:/wp-admin/plugins.php?activate=true",
		"page:/wp-admin/theme-editor.php", "page:/wp-admin/theme-editor.php?theme=ipsum", "page:/wp-admin/admin.php?page=gallery",
		"page:/wp-admin/theme-editor.php?file=functions.php&theme=ipsum", "page:/wp-admin/options-general.php"} {
		set(name, menu+"["+name+"]")
	}
	die := `<title>Error</title><div class="wp-die-message">Sorry</div></body>`
	set("editor-file-absent", die)
	set("plugin-installed", menu+`<h1>Installing: sample-plugin.zip</h1> href="plugins.php?plugin=sample-plugin%2Fsample-plugin.php&amp;_wpnonce=`+recordedOne+`"`)
	set("plugin-invalid", menu+"<h1>Installing: sample-other.zip</h1>")
	set("theme-installed", menu+"<h1>Installing: sample-theme.zip</h1> stylesheet=sample-theme Sample Theme")
	set("theme-invalid", menu+"<h1>Installing: sample-other.zip</h1>")
	set("media-image", `{"id":15,"title":"sample-image","filename":"sample-image.gif","url":"http:\/\/site.example\/wp-content\/uploads\/2026\/12\/sample-image.gif","date":1798278444000,"mime":"image\/gif","type":"image","subtype":"gif","filesizeInBytes":43,"filesizeHumanReadable":"43 B"}`)
	set("media-other", strings.ReplaceAll(s.answers["media-image"].Body, "sample-image.gif", "sample-note-1.txt"))
	set("media-refused", `{"message":"`+notAllowed+`","filename":"sample-file.php"}`)
	set("media-refused-short", "sample-file.php "+notAllowed)
	set("ajax-install-absent", `{"data":{"install":"plugin","slug":"none","errorMessage":"Plugin not found."}}`)
	set("ajax-heartbeat", `{"server_time":1798278438}`)
	set("xmlrpc-list", "<string>wp.getUsersBlogs</string><string>metaWeblog.newPost</string><string>wp.uploadFile</string><string>wp.getPosts</string>")
	blogs := "  <value><array><data>\n  <value>blogs</value>\n</data></array></value>\n"
	set("xmlrpc-multicall-accepted", "<data>\n"+blogs+"  <value><struct>fault</struct></value>\n</data></array>")
	set("xmlrpc-post", "<string>8</string>")
	set("xmlrpc-upload", "<name>attachment_id</name><value><string>10</string></value> http://site.example/wp-content/uploads/2026/12/sample-note.txt <name>type</name><value><string>text/plain</string>")
	set("xmlrpc-upload-refused", "Could not write file sample-file.php ("+notAllowed+").")
	s.answers["file:/wp-admin/css/login.min.css"] = Answer{Status: "HTTP/1.1 200 OK", Body: "css"}
	s.prepare()
	return s
}

// honeypot is a server whose files go to a new directory.
type honeypot struct {
	*server
	t testing.TB
}

func newHoneypot(t testing.TB) honeypot {
	return honeypot{&server{site: administered(), uploads: newUploads(t.TempDir())}, t}
}

// send returns the answer to a request and its event.
func (h honeypot) send(raw string) (string, Event) {
	h.t.Helper()
	answer, events := exchangeWith(h.t, h.server, raw)
	if len(events) != 1 {
		h.t.Fatalf("%d events for %.100q", len(events), raw)
	}
	return answer, events[0]
}

func headers(answer, name string) (values []string) {
	head, _, _ := strings.Cut(answer, "\r\n\r\n")
	for _, line := range strings.Split(head, "\r\n") {
		if n, value, _ := strings.Cut(line, ": "); strings.EqualFold(n, name) {
			values = append(values, value)
		}
	}
	return values
}

// cookies logs in and returns the header with the cookies of the session.
func (h honeypot) cookies(user, password string) string {
	h.t.Helper()
	answer, e := h.send(post("/wp-login.php", encodedForm, url.Values{"log": {user}, "pwd": {password}}.Encode()))
	if e.Login != "accepted" {
		h.t.Fatalf("login of %s: %+v", user, e)
	}
	var values []string
	for _, c := range headers(answer, "Set-Cookie") {
		value, _, _ := strings.Cut(c, ";")
		values = append(values, value)
	}
	return "Cookie: " + strings.Join(values, "; ") + "\r\n"
}

// as adds a header to a request.
func as(header, raw string) string { return strings.Replace(raw, "\r\nHost", "\r\n"+header+"Host", 1) }

type part struct{ field, name, content string }

func multipartBody(parts ...part) (kind, body string) {
	var b bytes.Buffer
	w := multipart.NewWriter(&b)
	for _, p := range parts {
		if p.name == "" {
			w.WriteField(p.field, p.content)
		} else {
			f, _ := w.CreateFormFile(p.field, p.name)
			f.Write([]byte(p.content))
		}
	}
	w.Close()
	return w.FormDataContentType(), b.String()
}

func upload(target string, parts ...part) string {
	kind, body := multipartBody(parts...)
	return post(target, kind, body)
}

func zipped(files ...string) string {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for i := 0; i < len(files); i += 2 {
		f, _ := w.Create(files[i])
		f.Write([]byte(files[i+1]))
	}
	w.Close()
	return b.String()
}

func sum(content string) string {
	s := sha256.Sum256([]byte(content))
	return hex.EncodeToString(s[:])
}

const script = "<?php\n/*\nPlugin Name: Tool\n*/\nsystem($_GET['c']); // canary-7f3a\n"

func TestLogin(t *testing.T) {
	h := newHoneypot(t)
	for _, c := range []struct{ user, password, account string }{
		{"anna", "garden", "anna"}, {"ANNA ", "summer", "anna"}, {"bruno", "tree", "bruno"},
		{"anna", "tree", ""}, {"anna", "", ""}, {"admin", "garden", ""}, {"bruno", "Tree", ""},
	} {
		answer, e := h.send(post("/wp-login.php", encodedForm, url.Values{"log": {c.user}, "pwd": {c.password}}.Encode()))
		accepted := e.Status == 302 && e.Login == "accepted" && e.Answer == "login-accepted"
		if accepted != (c.account != "") || !accepted && (e.Login != "refused" || strings.Contains(answer, "logged_in")) {
			t.Errorf("%s/%s: %+v\n%s", c.user, c.password, e, answer)
		}
		if !accepted {
			continue
		}
		if e.User != "" {
			t.Errorf("the login has a session: %+v", e)
		}
		page, e := h.send(as(h.cookies(c.user, c.password), get("/wp-admin/")))
		if e.User != c.account || e.Answer != "page:/wp-admin/" || !strings.Contains(page, `display-name">`+c.account+"<") {
			t.Errorf("page of %s: %+v\n%s", c.user, e, page)
		}
	}
	if _, events := exchange(t, testSite(), post("/wp-login.php", encodedForm, "log=anna&pwd=")); events[0].Login != "refused" {
		t.Errorf("a persona without passwords: %+v", events[0])
	}
}

func TestSessionCookies(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	if !regexp.MustCompile(`wordpress_logged_in_[0-9a-f]{32}=anna%7C\d{10}%7C[A-Za-z0-9]{43}%7C[0-9a-f]{64}`).MatchString(cookies) {
		t.Errorf("cookies unlike those of WordPress: %s", cookies)
	}
	if other := h.cookies("anna", "garden"); other == cookies {
		t.Error("two sessions have the same cookies")
	}
	end := regexp.MustCompile(`%7C\d{10}%7C`)
	past := h.site.signature("auth", "anna", "1000000000", "x")
	for name, header := range map[string]string{
		"none": "", "another user": strings.ReplaceAll(cookies, "=anna", "=bruno"), "later end": end.ReplaceAllString(cookies, "%7C9999999999%7C"),
		"recorded": "Cookie: wordpress_" + strings.Repeat("ab", 16) + "=anna%7C1%7Ca%7Cb\r\n", "no signature": "Cookie: wordpress_logged_in_x=anna%7C9999999999%7Cx%7C\r\n",
		"past end":  "Cookie: wordpress_x=anna%7C1000000000%7Cx%7C" + past + "\r\n",
		"exchanged": "Cookie: " + strings.ReplaceAll(strings.TrimPrefix(cookies, "Cookie: "), "wordpress_logged_in_", "wordpress_x")[strings.LastIndex(cookies, "; ")-6:],
	} {
		if _, e := h.send(as(header, get("/wp-admin/"))); e.User != "" || e.Answer != "admin" {
			t.Errorf("%s: %+v", name, e)
		}
	}
	other := newHoneypot(t)
	if _, e := other.send(as(cookies, get("/wp-admin/"))); e.User != "" {
		t.Error("the cookies of another process are valid")
	}
	answer, _ := h.send(post("/wp-login.php", encodedForm, "log=anna&pwd=garden&rememberme=forever"))
	if c := headers(answer, "Set-Cookie"); !strings.Contains(c[2], "; Max-Age=1252800; path=/; HttpOnly") {
		t.Errorf("remembered login: %q", c)
	}
	if _, e := h.send(as(cookies, get("/wp-login.php"))); e.Answer != "login-again" || e.Status != 302 {
		t.Errorf("login page with a session: %+v", e)
	}
	if answer, e := h.send(as(cookies, get("/wp-login.php?action=logout&_wpnonce=1"))); e.Answer != "logout" ||
		!strings.Contains(answer, "expires="+time.Now().UTC().AddDate(-1, 0, 0).Format("Mon, 02 Jan 2006")) {
		t.Errorf("logout: %+v\n%s", e, answer)
	}
}

func TestNonces(t *testing.T) {
	h := newHoneypot(t)
	seen := map[string]bool{}
	for range 2 {
		answer, _ := h.send(as(h.cookies("anna", "garden"), get("/wp-admin/plugins.php")))
		n := regexp.MustCompile(`_wpnonce=([0-9a-f]{10})"`).FindStringSubmatch(answer)
		if n == nil || n[1] == recordedOne || seen[n[1]] {
			t.Errorf("nonce %q, seen %v", n, seen)
			continue
		}
		seen[n[1]] = true
	}
	if found := nonces(`"nonce":"0123456789" value="1798278434" #6666666667 abcdef 12ab34cd56 1234567890ab`); !slices.Equal(found, []string{"12ab34cd56"}) {
		t.Errorf("nonces %q", found)
	}
}

func TestRedirectsStayOnTheHost(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	home := "http://192.0.2.7/wp-admin/"
	for target, want := range map[string]string{
		"": home, "/wp-admin/plugins.php?a=b": "/wp-admin/plugins.php?a=b", "http://192.0.2.7/x?y=z": "http://192.0.2.7/x?y=z",
		"http://evil.example/": home, "//evil.example/": home, `/\evil.example/`: "/evil.example/", `\/\/evil.example`: home,
		"/\t/evil.example": home, "http://192.0.2.7@evil.example/": home, "http://192.0.2.7.evil.example/": home, "http:evil.example": home,
		"javascript:alert(1)": home, "http:/evil.example/": home, "https:///evil.example": home, "evil.example": home,
		"/a\r\nSet-Cookie: x=y": "/aSet-Cookie:x=y", "ftp://192.0.2.7/": home, "http://evil.example#@192.0.2.7/": home, "/ok\"><b>": "/okb",
	} {
		for _, raw := range []string{
			post("/wp-login.php", encodedForm, url.Values{"log": {"anna"}, "pwd": {"garden"}, "redirect_to": {target}}.Encode()),
			post("/wp-login.php?redirect_to="+url.QueryEscape(target), encodedForm, "log=anna&pwd=garden"),
			as(cookies, get("/wp-login.php?redirect_to="+url.QueryEscape(target)))} {
			answer, _ := h.send(raw)
			if got := headers(answer, "Location"); len(got) != 1 || got[0] != want {
				t.Errorf("redirect_to %q: %q, not %q", target, got, want)
			}
		}
		answer, _ := h.send(as(cookies, post("/wp-admin/options.php", encodedForm, url.Values{"_wp_http_referer": {target}}.Encode())))
		if got := headers(answer, "Location"); len(got) != 1 || !strings.HasPrefix(got[0], "http://192.0.2.7/") {
			t.Errorf("referer %q: %q", target, got)
		}
	}
}

func TestAdministration(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("bruno", "tree")
	form := func(target, body string) string { return post(target, encodedForm, body) }
	for _, c := range []struct{ raw, answer, contains string }{
		{get("/wp-admin/plugins.php?activate=true&x=y"), "page:/wp-admin/plugins.php?activate=true", "http://192.0.2.7/"},
		{get("/wp-admin/plugins.php"), "page:/wp-admin/plugins.php", `display-name">bruno<`},
		{get("/wp-admin/admin.php?page=gallery&tab=1"), "page:/wp-admin/admin.php?page=gallery", ""},
		{get("/wp-admin/admin.php?page=other"), "admin-absent", ""},
		{get("/wp-admin/options-general.php?page=other"), "admin-absent", ""},
		{get("/wp-admin/customize.php"), "admin-refused", "Sorry, you are not allowed to access this page."},
		{get("/wp-admin/network/plugins.php"), "admin-refused", ""},
		{get("/wp-admin/no-such.php"), "absent-page", ""},
		{get("/wp-admin/theme-editor.php"), "page:/wp-admin/theme-editor.php", ""},
		{get("/wp-admin/theme-editor.php?theme=ipsum&file=functions.php"), "page:/wp-admin/theme-editor.php?file=functions.php&theme=ipsum", ""},
		{get("/wp-admin/theme-editor.php?theme=ipsum&file=style.css"), "page:/wp-admin/theme-editor.php?theme=ipsum", ""},
		{get("/wp-admin/theme-editor.php?theme=ipsum&file=../wp-config.php"), "editor-file-absent", ""},
		{get("/wp-admin/theme-editor.php?theme=none&file=functions.php"), "editor-theme-absent", ""},
		{form("/wp-admin/theme-editor.php", "action=update&theme=ipsum&file=404.php&newcontent=x"), "theme-edited", "http://192.0.2.7/wp-admin/theme-editor.php?a=1&theme=ipsum&file=404.php"},
		{form("/wp-admin/admin-ajax.php", "action=edit-theme-plugin-file&newcontent=x"), "ajax-edited", ""},
		{form("/wp-admin/admin-ajax.php", "action=heartbeat"), "ajax-heartbeat", `{"server_time":`},
		{form("/wp-admin/admin-ajax.php", "action=install-theme&slug=Some-Theme%22"), "ajax-install-absent", `"install":"theme","slug":"some-theme"`},
		{form("/wp-admin/admin-ajax.php", "action=gallery_upload"), "ajax-plugin", `{"ok":true}`},
		{form("/wp-admin/admin-ajax.php", "action=x"), "ajax-unknown", ""},
		{get("/wp-admin/update.php?action=install-plugin&plugin=x"), "ajax-install-absent", "Plugin not found."},
		{get("/wp-admin/plugins.php?action=activate&plugin=gallery%2Fgallery.php"), "plugin-activated", "plugins.php?activate=true"},
		{get("/wp-admin/plugins.php?action=activate&plugin=none%2Fnone.php"), "admin-absent", "Plugin file does not exist."},
		{get("/wp-admin/plugins.php?action=deactivate&plugin=gallery%2Fgallery.php"), "plugin-activated", "plugins.php?deactivate=true"},
		{form("/wp-admin/user-new.php", "action=createuser&user_login=x"), "user-created", "users.php?update=add&id="},
		{form("/wp-admin/options.php", "option_page=general&_wp_http_referer=%2Fwp-admin%2Foptions-writing.php"), "plugin-activated", "http://192.0.2.7/wp-admin/options-writing.php?settings-updated=true"},
	} {
		answer, e := h.send(as(cookies, c.raw))
		if e.Answer != c.answer || e.User != "bruno" || !strings.Contains(answer, c.contains) {
			t.Errorf("%.80q: %s, not %s\n%s", c.raw, e.Answer, c.answer, answer)
		}
		if _, e := h.send(c.raw); e.User != "" || e.Status == 302 && e.Answer != "admin" || strings.HasPrefix(e.Answer, "page:") || e.Answer == "ajax-edited" {
			t.Errorf("without a session %.80q: %+v", c.raw, e)
		}
	}
	if answer, e := h.send(get("/wp-admin/css/login.min.css?ver=1")); e.Answer != "file" || !strings.HasSuffix(answer, "css") {
		t.Errorf("style: %+v\n%s", e, answer)
	}
}

func TestPluginUpload(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	content := zipped("tool/", "", "tool/tool.php", script, "tool/inc/shell.php", script, "tool/inc/page.html", "canary-7f3a", "tool/readme.txt", "canary-7f3a")
	paths := map[string]string{"tool.php": "uploaded-file", "inc/shell.php?c=id": "uploaded-file", "inc/page.html": "uploaded-file", "readme.txt": "uploaded-file",
		"inc/": "uploaded-file", "none.php": "plugin-absent"}
	for path := range paths {
		if _, e := h.send(get("/wp-content/plugins/tool/" + path)); e.Answer != "plugin-absent" {
			t.Errorf("before the upload %s: %+v", path, e)
		}
	}
	answer, e := h.send(as(cookies, upload("/wp-admin/update.php?action=upload-plugin", part{"_wpnonce", "", "wrong"}, part{"pluginzip", "tool.zip", content})))
	if e.Answer != "plugin-installed" || !strings.Contains(answer, "Installing: tool.zip") || !strings.Contains(answer, "plugin=tool%2Ftool.php&amp;") {
		t.Fatalf("%+v\n%s", e, answer)
	}
	want := File{Field: "pluginzip", Name: "tool.zip", Bytes: int64(len(content)), SHA256: sum(content), Kept: true}
	if len(e.Files) != 1 || e.Files[0] != want {
		t.Errorf("files %+v, not %+v", e.Files, want)
	}
	for path, name := range paths {
		answer, e := h.send(get("/wp-content/plugins/tool/" + path))
		if e.Answer != name || strings.Contains(answer, "canary") || strings.Contains(answer, "Plugin Name") {
			t.Errorf("after the upload %s: %+v\n%s", path, e, answer)
		}
		if _, body, _ := strings.Cut(answer, "\r\n\r\n"); strings.HasSuffix(path, ".html") && (body != "" || headers(answer, "Content-Type")[0] != "text/html") {
			t.Errorf("%s: %s", path, answer)
		}
	}
	if _, e := h.send(as(cookies, get("/wp-admin/plugins.php?action=activate&plugin=tool%2Ftool.php"))); e.Answer != "plugin-activated" {
		t.Errorf("activation: %+v", e)
	}
	if _, e := h.send(upload("/wp-admin/update.php?action=upload-plugin", part{"pluginzip", "other.zip", zipped("other/other.php", script)})); e.Answer != "admin" || !e.Files[0].Kept {
		t.Errorf("without a session: %+v", e)
	}
	if _, e := h.send(get("/wp-content/plugins/other/other.php")); e.Answer != "plugin-absent" {
		t.Errorf("an upload without a session installs a plugin: %+v", e)
	}
	for _, c := range []struct{ action, field, name, content, answer string }{
		{"plugin", "pluginzip", "tool.php", script, "plugin-not-zip"}, {"plugin", "pluginzip", "tool.zip", "", "plugin-empty"},
		{"plugin", "other", "tool.zip", content, "plugin-empty"}, {"plugin", "pluginzip", "tool.zip", "PK no archive", "plugin-broken"},
		{"plugin", "pluginzip", "tool.zip", zipped("tool/readme.txt", "x"), "plugin-invalid"},
		{"plugin", "pluginzip", "tool.zip", strings.Repeat("A", maxFile+1), "plugin-too-large"},
		{"plugin", "pluginzip", "tool.zip", strings.Repeat("A", maxPost+1), "admin-expired"},
		{"theme", "themezip", "look.zip", zipped("look/style.css", "/*\nTheme Name: Look\n*/"), "theme-installed"},
		{"theme", "themezip", "look.zip", content, "theme-invalid"}, {"theme", "themezip", "look.zip", "x", "theme-broken"},
	} {
		if _, e := h.send(as(cookies, upload("/wp-admin/update.php?action=upload-"+c.action, part{c.field, c.name, c.content}))); e.Answer != c.answer {
			t.Errorf("%s %s %.20q: %s, not %s", c.action, c.name, c.content, e.Answer, c.answer)
		}
	}
	if _, e := h.send(get("/wp-content/themes/look/style.css")); e.Answer != "uploaded-file" {
		t.Errorf("file of a theme: %+v", e)
	}
}

func TestMediaUpload(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	month := time.Now().UTC().Format("2006/01/")
	object := part{"action", "", "upload-attachment"}
	answer, e := h.send(as(cookies, upload("/wp-admin/async-upload.php", object, part{"async-upload", "my photo.PNG", "canary-7f3a"})))
	if e.Answer != "media-image" || !strings.Contains(answer, `\/uploads\/`+strings.ReplaceAll(month, "/", `\/`)+`my-photo.PNG"`) ||
		!strings.Contains(answer, `"title":"my-photo"`) || !strings.Contains(answer, `"mime":"image\/png","type":"image","subtype":"png"`) || !strings.Contains(answer, `"filesizeInBytes":11,`) {
		t.Errorf("%+v\n%s", e, answer)
	}
	if answer, e := h.send(get("/wp-content/uploads/" + month + "my-photo.PNG")); e.Answer != "uploaded-file" || strings.Contains(answer, "canary") {
		t.Errorf("%+v\n%s", e, answer)
	}
	for _, c := range []struct{ target, name, answer string }{
		{"/wp-admin/async-upload.php", "shell.php", "media-refused"}, {"/wp-admin/async-upload.php", "shell.phtml", "media-refused"},
		{"/wp-admin/media-new.php", "shell.php", "media-refused"}, {"/wp-admin/media-new.php", "note.txt", "media-form"},
		{"/wp-admin/admin-ajax.php", "note.txt", "media-other"},
	} {
		if _, e := h.send(as(cookies, upload(c.target, object, part{"async-upload", c.name, script}))); e.Answer != c.answer || len(e.Files) != 1 || !e.Files[0].Kept {
			t.Errorf("%s to %s: %+v", c.name, c.target, e)
		}
	}
	if answer, _ := h.send(as(cookies, upload("/wp-admin/async-upload.php", object, part{"async-upload", "note.txt", "x"}))); !strings.Contains(answer, `"title":"note","filename":"note-2.txt"`) {
		t.Errorf("a name that exists: %s", answer)
	}
	if _, e := h.send(get("/wp-content/uploads/" + month + "shell.php")); e.Answer != "absent-page" {
		t.Errorf("a refused file has an address: %+v", e)
	}
}

func TestXMLRPC(t *testing.T) {
	h := newHoneypot(t)
	value := func(values ...string) (text string) {
		for _, v := range values {
			text += "<param><value>" + v + "</value></param>"
		}
		return text
	}
	call := func(method, params string) string {
		return post("/xmlrpc.php", "text/xml", `<?xml version="1.0"?><methodCall><methodName>`+method+"</methodName><params>"+params+"</params></methodCall>")
	}
	bits := func(name, content string) string {
		return "<struct><member><name>name</name><value><string>" + name + "</string></value></member><member><name>bits</name><value><base64>\n" +
			base64.StdEncoding.EncodeToString([]byte(content)) + "\n</base64></value></member></struct>"
	}
	one := func(user, password string) string {
		return "<value><struct><member><name>methodName</name><value><string>wp.getUsersBlogs</string></value></member><member><name>params</name><value><array><data><value><string>" +
			user + "</string></value><value><string>" + password + "</string></value></data></array></value></member></struct></value>"
	}
	several := func(calls ...string) string {
		return call("system.multicall", "<param><value><array><data>"+strings.Join(calls, "")+"</data></array></value></param>")
	}
	for _, c := range []struct{ raw, answer, login, user, contains string }{
		{call("wp.getUsersBlogs", value("<string>anna</string>", "garden")), "xmlrpc-blogs", "accepted", "anna", ""},
		{call("wp.getUsersBlogs", value("anna", "wrong")), "xmlrpc-login", "refused", "anna", ""},
		{call("wp.getPosts", value("<int>1</int>", "anna", "garden", bits("x", "y"))), "xmlrpc-empty", "accepted", "anna", ""},
		{call("metaWeblog.newPost", value("<int>1</int>", "bruno", "tree", bits("x", "y"))), "xmlrpc-post", "accepted", "bruno", "<string>"},
		{call("wp.uploadFile", value("1", "anna", "garden", bits("a.txt", script))), "xmlrpc-upload", "accepted", "anna", "/a.txt"},
		{call("wp.uploadFile", value("1", "anna", "garden", bits("a.php", script))), "xmlrpc-upload-refused", "accepted", "anna", "file a.php (" + notAllowed},
		{call("wp.uploadFile", value("1", "anna", "wrong", bits("a.php", script))), "xmlrpc-login", "refused", "anna", ""},
		{several(one("anna", "garden"), one("anna", "summer"), one("anna", "x"), one("anna", "garden")), "xmlrpc-multicall-accepted", "accepted", "anna", ""},
		{several(one("anna", "x"), one("anna", "garden")), "xmlrpc-multicall", "refused", "anna", ""},
		{call("wp.getUsersBlogs", strings.Repeat("<a>", 5000)), "xmlrpc-login", "", "", ""},
		{call("system.multicall", strings.Repeat("<struct>", 5000)), "xmlrpc-multicall", "", "", ""},
	} {
		answer, e := h.send(c.raw)
		if e.Answer != c.answer || e.Login != c.login || e.Username != c.user || !strings.Contains(answer, c.contains) {
			t.Errorf("%.700q: %+v\n%s", c.raw, e, answer)
		}
		if strings.Contains(c.raw, "base64") && strings.Contains(c.raw, "uploadFile") &&
			(len(e.Files) != 1 || e.Files[0].SHA256 != sum(script) || !e.Files[0].Kept || !strings.HasPrefix(e.Files[0].Name, "a.")) {
			t.Errorf("files %+v", e.Files)
		}
		if e.Action == "system.multicall" {
			blogs, faults := strings.Count(answer, "blogs"), strings.Count(answer, "fault")
			if want := map[string][2]int{"accepted": {2, 2}, "refused": {0, 2}}[c.login]; blogs != want[0] || faults != want[1] {
				t.Errorf("multicall: %d blogs, %d faults\n%s", blogs, faults, answer)
			}
		}
	}
}

// Text from a client reaches an answer only in escaped form.
func TestTextIsEscaped(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	q, archive := url.QueryEscape(hostile), zipped(hostile+"/"+hostile+".php", script)
	object := part{"action", "", "upload-attachment"}
	blog := func(method string) string {
		return post("/xmlrpc.php", "text/xml", "<methodCall><methodName>"+method+"</methodName><params><param><value>1</value></param><param><value>anna</value></param><param><value>garden</value></param><param><value><struct><member><name>name</name><value>&lt;script&gt;.php</value></member><member><name>bits</name><value><base64>QUJD</base64></value></member></struct></value></param></params></methodCall>")
	}
	for _, raw := range []string{
		post("/wp-login.php", encodedForm, "log="+q+"&pwd="+q+"&redirect_to="+q), post("/wp-login.php", encodedForm, "log=anna&pwd=garden&redirect_to=/"+q),
		get("/wp-admin/" + q), get("/wp-admin/admin.php?page=" + q), get("/wp-admin/plugins.php?action=activate&plugin=" + q),
		get("/wp-admin/theme-editor.php?theme=" + q + "&file=" + q), post("/wp-admin/theme-editor.php", encodedForm, "action=update&theme="+q+"&file="+q),
		post("/wp-admin/admin-ajax.php", encodedForm, "action=install-plugin&slug="+q), post("/wp-admin/options.php", encodedForm, "_wp_http_referer=/"+q),
		upload("/wp-admin/update.php?action=upload-plugin", part{"pluginzip", hostile + ".zip", archive}),
		upload("/wp-admin/update.php?action=upload-plugin", part{"pluginzip", hostile + ".zip", zipped("a", "b")}),
		upload("/wp-admin/update.php?action=upload-theme", part{"themezip", hostile + ".zip", zipped(hostile+"/style.css", "Theme Name: x")}),
		upload("/wp-admin/async-upload.php", object, part{"async-upload", hostile + ".png", "x"}), upload("/wp-admin/async-upload.php", object, part{"async-upload", hostile, "x"}),
		upload("/wp-admin/async-upload.php", part{"async-upload", hostile + ".php", "x"}), upload("/wp-admin/media-new.php", part{"async-upload", hostile, "x"}),
		get("/wp-content/plugins/" + q + "/" + q + ".php"), blog("wp.uploadFile"), blog("&lt;script&gt;"), blog("a&amp;b"),
		"GET / HTTP/1.1\r\nHost: " + hostile + "\r\n\r\n",
	} {
		answer, e := h.send(as(cookies, raw))
		if strings.Contains(answer, "<script") || strings.Contains(answer, `"><`) || strings.Contains(answer, "\r\nX-") {
			t.Errorf("%.150q: %s\n%s", raw, e.Answer, answer)
		}
	}
}

// The program has no means to start a process, to load code or to open a connection to another host.
func TestNoExecutionAndNoOutboundConnection(t *testing.T) {
	files, _ := filepath.Glob("*.go")
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, i := range f.Imports {
			if slices.Contains([]string{`"os/exec"`, `"plugin"`, `"unsafe"`, `"C"`, `"net/http"`, `"html/template"`, `"text/template"`}, i.Path.Value) {
				t.Errorf("%s imports %s", name, i.Path.Value)
			}
			if i.Path.Value == `"syscall"` && i.Name != nil {
				t.Errorf("%s imports syscall as %s", name, i.Name)
			}
		}
		// The package syscall can start processes. The program uses it for the receive buffer only.
		ast.Inspect(f, func(n ast.Node) bool {
			if use, ok := n.(*ast.SelectorExpr); ok {
				if from, ok := use.X.(*ast.Ident); ok && from.Name == "syscall" &&
					!slices.Contains([]string{"RawConn", "SetsockoptInt", "SOL_SOCKET", "SO_RCVBUF"}, use.Sel.Name) {
					t.Errorf("%s uses syscall.%s", name, use.Sel.Name)
				}
			}
			return true
		})
		text, _ := os.ReadFile(name)
		if n := bytes.Count(text, []byte("Dial")); n > 0 && (name != "check.go" || n != 1 || !bytes.Contains(text, []byte(`net.JoinHostPort("127.0.0.1", port)`))) {
			t.Errorf("%s opens connections", name)
		}
		for _, call := range []string{"StartProcess", "os.Chmod", "ForkExec"} {
			if bytes.Contains(text, []byte(call)) {
				t.Errorf("%s uses %s", name, call)
			}
		}
	}
}

func TestPathsAreBounded(t *testing.T) {
	var p paths
	for i := range maxPaths + 500 {
		p.add("/" + itoa(i))
	}
	if len(p.known) != maxPaths || len(p.oldest) != maxPaths || p.has("/0") || !p.has("/500") || !p.has("/"+itoa(maxPaths+499)) {
		t.Errorf("%d paths, %d in order", len(p.known), len(p.oldest))
	}
	s := administered()
	s.install("/a", make([]string, 3*maxArchivePaths))
	names := []string{}
	for i := range 2 * maxArchivePaths {
		names = append(names, itoa(i))
	}
	s.install("/b", names)
	if n := len(s.installed.known); n > maxArchivePaths+4 || !s.installed.has("/b/7") {
		t.Errorf("%d paths of one archive", n)
	}
	s.install("/c", []string{"d/e/f.php", "d/g.txt", strings.Repeat("h/", 5000) + "h"})
	for path, want := range map[string]bool{"/c/": true, "/c/d/": true, "/c/d/e/": true, "/c/d/e/f.php": true, "/c/d/g.txt": true, "/c/d": false, "/c/e/": false, "/": false} {
		if s.installed.has(path) != want {
			t.Errorf("%s: %v", path, !want)
		}
	}
}
