package main

import (
	"bytes"
	"compress/flate"
	"encoding/binary"
	"math/rand"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// stored returns the names and the contents in the directory of the uploads.
func (h honeypot) stored() map[string]string {
	found := map[string]string{}
	entries, _ := os.ReadDir(h.uploads.directory)
	for _, e := range entries {
		if e.Type().IsRegular() {
			content, _ := os.ReadFile(filepath.Join(h.uploads.directory, e.Name()))
			found[e.Name()] = string(content)
		}
	}
	if rest, _ := os.ReadDir(filepath.Join(h.uploads.directory, "partial")); len(rest) > 0 || h.uploads.open != 0 {
		h.t.Errorf("%d files and %d bytes remain in progress", len(rest), h.uploads.open)
	}
	return found
}

func TestFilesOfEveryRequestAreKept(t *testing.T) {
	binaryText := strings.Repeat("\r\n--\x00\xff\r\n-", 3000)
	chunked := func(method, target, kind, body string) string {
		raw := method + " " + target + " HTTP/1.1\r\nHost: a\r\nContent-Type: " + kind + "\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
		for len(body) > 0 {
			n := min(len(body), 7)
			raw, body = raw+itoa(n)+"\r\n"+body[:n]+"\r\n", body[n:]
		}
		return raw + "0\r\n\r\n"
	}
	kind, body := multipartBody(part{"action", "", "x"}, part{"up", "../../a.php", script}, part{"b[]", "b.bin", binaryText})
	edited := url.Values{"file": {"404.php"}, "newcontent": {script + "é &=+%"}, "action": {"update"}}
	for name, c := range map[string]struct {
		raw   string
		files []part
	}{
		"any path":       {upload("/wp-content/plugins/none/up.php", part{"file", "s.php", script}), []part{{"file", "s.php", script}}},
		"two":            {post("/", kind, body), []part{{"up", "../../a.php", script}, {"b[]", "b.bin", binaryText}}},
		"small pieces":   {chunked("POST", "/x", kind, body), []part{{"up", "../../a.php", script}, {"b[]", "b.bin", binaryText}}},
		"put":            {strings.Replace(post("/a.php", "text/plain", script), "POST", "PUT", 1), []part{{"body", "/a.php", script}}},
		"editor":         {post("/wp-admin/theme-editor.php", encodedForm, edited.Encode()), []part{{"newcontent", "404.php", edited.Get("newcontent")}}},
		"editor, pieces": {chunked("POST", "/wp-admin/admin-ajax.php", encodedForm, edited.Encode()), []part{{"newcontent", "404.php", edited.Get("newcontent")}}},
		"editor, parts":  {upload("/", part{"file", "", "a.php"}, part{"newcontent", "", script}), []part{{"newcontent", "a.php", script}}},
		"line feeds":     {post("/", "multipart/form-data; boundary=\"b c\"", "--b c\nContent-Disposition: form-data; filename=a.txt; name=f\n\nabc\n--b c--"), []part{{"f", "a.txt", "abc"}}},
		"no last line":   {post("/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a\"\r\n\r\nabc"), []part{{"f", "a", "abc"}}},
		"no file":        {upload("/", part{"a", "", "b"}), nil},
		"empty choice":   {post("/", "multipart/form-data; boundary=b", "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"\"\r\n\r\n\r\n--b--"), nil},
	} {
		h := newHoneypot(t)
		_, e := h.send(c.raw)
		if len(e.Files) != len(c.files) {
			t.Errorf("%s: %+v", name, e.Files)
			continue
		}
		stored := h.stored()
		for i, want := range c.files {
			if f := e.Files[i]; f.Field != want.field || f.Name != want.name || f.SHA256 != sum(want.content) || !f.Kept || f.Bytes != int64(len(want.content)) {
				t.Errorf("%s: %+v, not %.60q", name, f, want)
			}
			if stored[sum(want.content)] != want.content {
				t.Errorf("%s: another content is stored", name)
			}
		}
		if len(stored) != len(c.files) {
			t.Errorf("%s: %d files stored", name, len(stored))
		}
	}
}

func TestNamesOfStoredFiles(t *testing.T) {
	h := newHoneypot(t)
	for _, name := range []string{"/etc/passwd", "../x", "partial", ".htaccess", "a\x00b", strings.Repeat("a", 5000), sum("other")} {
		h.send(upload("/", part{"f", name, "content of " + name}))
	}
	for name, content := range h.stored() {
		if !regexp.MustCompile("^[0-9a-f]{64}$").MatchString(name) || name != sum(content) {
			t.Errorf("name %q", name)
		}
		if status, _ := os.Stat(filepath.Join(h.uploads.directory, name)); status.Mode().Perm()&0o111 != 0 {
			t.Errorf("%s has the mode %v", name, status.Mode())
		}
	}
}

func TestIncompleteFilesAreNotKept(t *testing.T) {
	h := newHoneypot(t)
	raw := upload("/", part{"f", "a.php", strings.Repeat("A", 5000)})
	_, e := h.send(raw[:len(raw)-1000])
	if len(e.Files) != 1 || e.Files[0].Kept || !e.Files[0].Truncated || e.Files[0].Bytes == 0 {
		t.Errorf("%+v", e.Files)
	}
	if n := len(h.stored()); n != 0 {
		t.Errorf("%d files stored", n)
	}
}

func TestSizeOfFiles(t *testing.T) {
	h := newHoneypot(t)
	cookies := h.cookies("anna", "garden")
	exact, large := strings.Repeat("A", maxFile), strings.Repeat("B", maxFile+1)
	_, e := h.send(upload("/", part{"a", "a", exact}))
	if !e.Files[0].Kept || !e.Truncated {
		t.Errorf("largest file: %+v", e.Files)
	}
	_, e = h.send(upload("/", part{"a", "a", large}))
	if f := e.Files[0]; f.Kept || f.SHA256 != sum(large) || f.Bytes != maxFile+1 {
		t.Errorf("larger file: %+v", f)
	}
	h.send(upload("/", part{"a", "a", strings.Repeat("C", maxFile)}))
	h.send(upload("/", part{"a", "a", strings.Repeat("D", maxFile)}))
	answer, e := h.send(as(cookies, upload("/wp-admin/update.php?action=upload-plugin", part{"pluginzip", "a.zip", zipped("a/a.php", script)})))
	if e.Files[0].Kept || !strings.Contains(answer, notWritten) {
		t.Errorf("full volume: %+v\n%s", e.Files, answer)
	}
	total := 0
	for _, content := range h.stored() {
		total += len(content)
	}
	if total != maxVolume {
		t.Errorf("%d bytes stored", total)
	}
	for name := range h.stored() { // as the sensor does
		os.Remove(filepath.Join(h.uploads.directory, name))
	}
	h.uploads.looked = time.Time{}
	if _, e = h.send(upload("/", part{"a", "a", "x"})); !e.Files[0].Kept {
		t.Errorf("after the sensor has removed the files: %+v", e.Files)
	}
}

func TestNumberOfFiles(t *testing.T) {
	h := newHoneypot(t)
	var parts []part
	for i := range 3 * maxFiles {
		parts = append(parts, part{"f", "f", itoa(i)})
	}
	if _, e := h.send(upload("/", parts...)); len(e.Files) != maxFiles {
		t.Errorf("%d files of one request", len(e.Files))
	}
	for i := range 3 {
		h.send(upload("/", part{"f", "same", "same"}))
		if n := len(h.stored()); n != maxFiles+1 {
			t.Errorf("upload %d of the same file: %d files", i+1, n)
		}
	}
	for i := range maxKept {
		os.WriteFile(filepath.Join(h.uploads.directory, itoa(i)), []byte("x"), 0o600)
	}
	h.uploads.looked = time.Time{}
	if _, e := h.send(upload("/", part{"f", "f", "new"})); e.Files[0].Kept {
		t.Error("the number of files has no limit")
	}
}

func TestUploadsWithoutDirectory(t *testing.T) {
	h := honeypot{&server{site: administered(), uploads: newUploads(filepath.Join(t.TempDir(), "none"))}, t}
	if _, e := h.send(upload("/", part{"f", "f", "x"})); len(e.Files) != 1 || e.Files[0].Kept || e.Files[0].SHA256 != sum("x") {
		t.Errorf("%+v", e.Files)
	}
}

// examined writes an archive to a file and examines it.
func examined(t *testing.T, content, name string) (*archive, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "a")
	os.WriteFile(path, []byte(content), 0o600)
	return examine(path, name)
}

func TestExamine(t *testing.T) {
	for _, c := range []struct {
		content, name, slug, main string
		title                     string
	}{
		{zipped("a/", "", "a/b.php", "<?php\n", "a/c.php", script), "x.zip", "a", "c.php", ""},
		{zipped("c.php", script), "my tool.zip", "my-tool", "c.php", ""},
		{zipped("a/c.php", script, "b/d.php", script), "x.zip", "x", "", ""},
		{zipped("a/b/c.php", script), "x.zip", "a", "", ""},
		{zipped("__MACOSX/a/x", "", "a/c.php", script), "x.zip", "a", "c.php", ""},
		{zipped("a/style.css", "/*\nTheme Name: A\n*/"), "x.zip", "a", "", "A"},
		{"text before" + zipped("a/c.php", script), "x.zip", "a", "c.php", ""},
		{zipped("../../a.php", script, "/a.php", script, `a\b.php`, script), "x.zip", "x", "", ""},
	} {
		a, err := examined(t, c.content, c.name)
		if err != nil || a.slug != c.slug || a.main != c.main || a.title != c.title {
			t.Errorf("%+v %v, not %+v", a, err, c)
		} else {
			for _, name := range a.names {
				if !filepath.IsLocal(name) {
					t.Errorf("name %q", name)
				}
			}
		}
	}
	good := zipped("a/c.php", script)
	for i := range len(good) { // an archive with a wrong byte gives an error or another result, never a panic
		examined(t, good[:i], "a.zip")
		for _, b := range []byte{0, 0x7f, 0xff} {
			examined(t, good[:i]+string(rune(b))[:1]+good[i+1:], "a.zip")
		}
	}
}

func TestExamineIsBounded(t *testing.T) {
	var many []string
	for i := range maxEntries + 1 {
		many = append(many, "a/"+itoa(i), "")
	}
	if _, err := examined(t, zipped(many...), "a.zip"); err != errArchive {
		t.Errorf("%d entries: %v", maxEntries+1, err)
	}
	if _, err := examined(t, zipped("a/"+strings.Repeat("b", 60000), "", "a/"+strings.Repeat("c", 60000), ""), "a.zip"); err != nil {
		t.Errorf("long names: %v", err)
	}
	// An archive of 130 KiB whose script has 128 MiB.
	var packed bytes.Buffer
	w, _ := flate.NewWriter(&packed, 9)
	zeros := make([]byte, 1<<20)
	for range 1 << 7 {
		w.Write(zeros)
	}
	w.Close()
	name := "a/a.php"
	local, central, end := make([]byte, 30), make([]byte, 46), make([]byte, 22)
	copy(local, "PK\x03\x04")
	copy(central, "PK\x01\x02")
	copy(end, "PK\x05\x06")
	binary.LittleEndian.PutUint16(local[26:], uint16(len(name)))
	binary.LittleEndian.PutUint16(central[10:], 8)
	binary.LittleEndian.PutUint32(central[20:], uint32(packed.Len()))
	binary.LittleEndian.PutUint16(central[28:], uint16(len(name)))
	binary.LittleEndian.PutUint16(end[10:], 1)
	binary.LittleEndian.PutUint32(end[12:], uint32(len(central)+len(name)))
	binary.LittleEndian.PutUint32(end[16:], uint32(len(local)+len(name)+packed.Len()))
	bomb := string(local) + name + packed.String() + string(central) + name + string(end)
	path := filepath.Join(t.TempDir(), "bomb")
	os.WriteFile(path, []byte(bomb), 0o600)
	f, _ := os.Open(path)
	defer f.Close()
	if text := unpack(f, 0, int64(packed.Len()), 8); len(text) != beginning {
		t.Errorf("%d bytes of %d unpacked", len(text), 1<<27)
	}
	start := time.Now()
	allocated := testing.AllocsPerRun(1, func() {
		if a, err := examine(path, "a.zip"); err != nil || a.main != "" || len(a.names) != 1 {
			t.Errorf("%+v %v", a, err)
		}
	})
	if d := time.Since(start); d > time.Second {
		t.Errorf("%v, %v allocations", d, allocated)
	}
}

// The search for the end of a part gives the same files for every division of the body.
func TestPartsInEveryDivision(t *testing.T) {
	content := "\r\n--b\r-\n--bound\r\n--boun\r\n\r\n"
	body := "before\r\n--boundary\r\nContent-Disposition: form-data; name=\"a\"; filename=\"a\"\r\n\r\n" + content +
		"\r\n--boundary\r\nContent-Disposition: form-data; name=\"x\"\r\n\r\ny\r\n--boundary\r\ncontent-disposition: form-data; filename=\"q\\\"r\"; name=\"b\"\r\nX: y\r\n\r\n" +
		"\r\n--boundary--\r\nafter --boundary\r\nContent-Disposition: form-data; name=\"c\"; filename=\"c\"\r\n\r\nno part"
	random := rand.New(rand.NewSource(1))
	for n := range 2000 {
		r := &Request{Method: "POST", Headers: [][2]string{{"Content-Type", "multipart/form-data; boundary=boundary"}}}
		x := (*uploads)(nil).extractor(r)
		for rest := body; rest != ""; {
			size := min(1+random.Intn(1+n%60), len(rest))
			x.write([]byte(rest[:size]))
			rest = rest[size:]
		}
		x.finish(true)
		if len(r.Files) != 2 || r.Files[0].SHA256 != sum(content) || r.Files[1].Name != `q\"r` || r.Files[1].Bytes != 0 || r.Fields.Get("x") != "y" {
			t.Fatalf("division %d: %+v %v", n, r.Files, r.Fields)
		}
	}
}

func FuzzUploads(f *testing.F) {
	kind, body := multipartBody(part{"action", "", "upload-attachment"}, part{"async-upload", "a.png", "x"}, part{"pluginzip", "a.zip", zipped("a/a.php", script)})
	for _, target := range []string{"/wp-admin/update.php?action=upload-plugin", "/wp-admin/async-upload.php", "/wp-admin/admin-ajax.php", "/x"} {
		f.Add("POST", target, kind, []byte(body))
	}
	f.Add("PUT", "/a", "", []byte("x"))
	f.Add("POST", "/xmlrpc.php", "text/xml", []byte("<methodName>wp.uploadFile</methodName><value>1</value><value>anna</value><value>garden</value><name>name</name><value>a.txt</value><base64>QUJD</base64>"))
	f.Add("POST", "/wp-admin/theme-editor.php", encodedForm, []byte("action=update&newcontent=%3C%3Fphp&file=a"))
	h := newHoneypot(f)
	cookies := h.cookies("anna", "garden")
	f.Fuzz(func(t *testing.T, method, target, kind string, body []byte) {
		if strings.ContainsAny(method+target+kind, "\r\n \t") || method == "" || target == "" {
			return
		}
		raw := as(cookies, post(target, kind, string(body)))
		answer, events := exchangeWith(t, h.server, method+strings.TrimPrefix(raw, "POST"))
		if len(events) == 0 || !strings.HasPrefix(answer, "HTTP/1.1 ") {
			t.Fatalf("%d events, %q", len(events), answer)
		}
		for name, content := range (honeypot{h.server, t}).stored() {
			if name != sum(content) {
				t.Fatalf("name %q", name)
			}
			os.Remove(filepath.Join(h.uploads.directory, name))
		}
	})
}
