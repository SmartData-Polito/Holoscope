package main

import (
	"bytes"
	"compress/flate"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"hash"
	"html"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Files from clients are data. The program writes them under their SHA-256, examines the directory of an archive, and
// has no way to run a file or to send its content to a client.

const (
	maxFile     = 8 << 20   // bytes of one file, upload_max_filesize in make-persona.sh
	maxPost     = 12 << 20  // bytes of a request to the administration, post_max_size in make-persona.sh
	maxVolume   = 24 << 20  // bytes of all files in the directory. The volume of the honeypot has 32 MiB.
	maxKept     = 1000      // files in the directory
	maxFiles    = 20        // files of one request, as in the default configuration of PHP
	maxFields   = 100       // fields of a multipart body that are read
	maxField    = 4 << 10   // bytes of such a field
	maxPartHead = 8 << 10   // bytes of the headers of a part
	maxName     = 255       // bytes of a name in the log
	maxEntries  = 5000      // entries of an archive that is examined
	maxIndex    = 512 << 10 // bytes of the directory of such an archive
	maxPath     = 1 << 10   // bytes of a path in it. Longer ones are left out.
	maxScripts  = 20        // files of an archive whose beginning is read
	beginning   = 8 << 10   // bytes of this beginning, as in WordPress
)

// File describes a file from a client.
type File struct {
	Field     string `json:"field"`
	Name      string `json:"name,omitempty"` // as sent
	Bytes     int64  `json:"bytes"`
	SHA256    string `json:"sha256"`
	Kept      bool   `json:"kept"`
	Truncated bool   `json:"truncated,omitempty"` // the request ended before the file
	path      string
}

// uploads is the directory of the kept files. Files in progress are in its directory "partial".
type uploads struct {
	directory string // empty: no file is kept
	mutex     sync.Mutex
	kept      int64 // bytes of the kept files at the last look. The sensor removes files at any time.
	files     int
	open      int64 // bytes of the files in progress
	looked    time.Time
}

func newUploads(directory string) *uploads {
	partial := filepath.Join(directory, "partial")
	os.RemoveAll(partial)
	if err := os.Mkdir(partial, 0o700); err != nil {
		log.Printf("files from clients are not kept: %v", err)
		return &uploads{}
	}
	return &uploads{directory: directory}
}

// look counts the kept files, at most once in a second. The caller holds the mutex.
func (u *uploads) look() {
	if time.Since(u.looked) < time.Second {
		return
	}
	u.kept, u.files, u.looked = 0, 0, time.Now()
	entries, _ := os.ReadDir(u.directory)
	for _, entry := range entries {
		if status, err := entry.Info(); err == nil && status.Mode().IsRegular() {
			u.kept, u.files = u.kept+status.Size(), u.files+1
		}
	}
}

// take reserves room for bytes of a file in progress.
func (u *uploads) take(n int64) bool {
	u.mutex.Lock()
	defer u.mutex.Unlock()
	u.look()
	if u.files >= maxKept || u.kept+u.open+n > maxVolume {
		return false
	}
	u.open += n
	return true
}

// incoming is a file in progress.
type incoming struct {
	File
	store *uploads
	sum   hash.Hash
	out   *os.File // nil before the first byte, and for a file that is not kept
	taken int64
}

func (u *uploads) create(field, name string) *incoming {
	return &incoming{File: File{Field: clip(field), Name: clip(name)}, store: u, sum: sha256.New()}
}

func (f *incoming) write(p []byte) {
	if len(p) == 0 {
		return
	}
	first := f.Bytes == 0
	f.sum.Write(p)
	f.Bytes += int64(len(p))
	if first && f.store != nil && f.store.directory != "" {
		var err error
		if f.out, err = os.CreateTemp(filepath.Join(f.store.directory, "partial"), ""); err != nil {
			log.Printf("file not kept: %v", err)
			f.out = nil
		}
	}
	if f.out == nil {
		return
	}
	if f.Bytes > maxFile || !f.store.take(int64(len(p))) {
		f.drop()
		return
	}
	f.taken += int64(len(p))
	if _, err := f.out.Write(p); err != nil {
		f.drop()
	}
}

// drop removes the file in progress.
func (f *incoming) drop() {
	if f.out == nil {
		return
	}
	f.out.Close()
	os.Remove(f.out.Name())
	f.out = nil
	f.store.mutex.Lock()
	f.store.open -= f.taken
	f.store.mutex.Unlock()
}

// finish keeps a complete file under its checksum.
func (f *incoming) finish(complete bool) File {
	f.SHA256, f.Truncated = hex.EncodeToString(f.sum.Sum(nil)), !complete
	if !complete {
		f.drop()
	}
	if f.out == nil {
		return f.File
	}
	f.out.Close()
	target := filepath.Join(f.store.directory, f.SHA256)
	f.store.mutex.Lock()
	defer f.store.mutex.Unlock()
	f.store.open -= f.taken
	if _, err := os.Lstat(target); err == nil { // the sensor takes a replaced file for a new one
		os.Remove(f.out.Name())
	} else if err := os.Rename(f.out.Name(), target); err != nil {
		os.Remove(f.out.Name())
		return f.File
	} else {
		f.store.kept, f.store.files = f.store.kept+f.Bytes, f.store.files+1
	}
	f.Kept, f.path = true, target
	return f.File
}

func clip(name string) string { return name[:min(len(name), maxName)] }

// extractor finds the files in the body of a request while the body arrives.
type extractor interface {
	write([]byte)
	finish(complete bool) // sets Files and Fields of the request
}

var boundary = regexp.MustCompile(`(?i)boundary=(?:"([^"]{1,200})"|([^";,\s]{1,200}))`)

// extractor returns nil for a request without a file that is known before its body has arrived.
func (u *uploads) extractor(r *Request) extractor {
	kind := strings.ToLower(r.header("Content-Type"))
	switch m := boundary.FindStringSubmatch(r.header("Content-Type")); {
	case m != nil && strings.HasPrefix(kind, "multipart/"):
		r.Fields = url.Values{}
		return &parts{request: r, store: u, delimiter: []byte("\n--" + m[1] + m[2]), state: content, rest: []byte("\n"), virtual: true}
	case r.Method == "PUT":
		return &whole{request: r, file: u.create("body", r.Path)}
	case r.Method == "POST" && r.Path == "/xmlrpc.php":
		return &encoded{request: r, store: u}
	case r.Method == "POST" && strings.HasPrefix(kind, "application/x-www-form-urlencoded"):
		return &form{request: r, store: u}
	}
	return nil
}

// whole is a body that is a file.
type whole struct {
	request *Request
	file    *incoming
}

func (w *whole) write(p []byte)       { w.file.write(p) }
func (w *whole) finish(complete bool) { w.request.add(w.file.finish(complete)) }

func (r *Request) add(f File) {
	if f.Name != "" || f.Bytes > 0 { // a form without a chosen file has an empty part
		r.Files = append(r.Files, f)
	}
}

// parts reads a multipart body. It holds the end of a piece that can be the beginning of a delimiter.
type parts struct {
	request   *Request
	store     *uploads
	delimiter []byte // with the line end before it
	state     int
	rest      []byte
	virtual   bool      // the first byte of rest is the line end that a delimiter at the start of a content needs
	file      *incoming // part in progress, when it is a file
	field     string    // name of the part in progress, when it is a field
	value     []byte
	files     int // parts so far
	fields    int
}

const (
	content = iota // before a delimiter: the content of a part, or the text before the first one
	line           // rest of the line of a delimiter
	head           // headers of a part
	ended
)

var parameter = regexp.MustCompile(`(?i)[;\s](name|filename)=(?:"((?:[^"\\\r\n]|\\.)*)"|([^";\s]*))`)

func (m *parts) write(p []byte) {
	if m.state == ended {
		return
	}
	m.rest = append(m.rest, p...)
	for {
		switch m.state {
		case content:
			at := bytes.Index(m.rest, m.delimiter)
			if at < 0 {
				// The line end before a delimiter is CR LF: one byte more is held.
				if n := len(m.rest) - len(m.delimiter) - 1; n > 0 {
					m.pass(m.rest[:n])
					m.rest = append(m.rest[:0], m.rest[n:]...)
				}
				return
			}
			end := at
			if end > 0 && m.rest[end-1] == '\r' {
				end--
			}
			m.pass(m.rest[:end])
			m.close(true)
			m.rest, m.state, m.virtual = m.rest[at+len(m.delimiter):], line, false
		case line:
			at := bytes.IndexByte(m.rest, '\n')
			if bytes.HasPrefix(m.rest, []byte("--")) || at < 0 && len(m.rest) > maxPartHead {
				m.state, m.rest = ended, nil
				return
			}
			if at < 0 {
				return
			}
			m.rest, m.state = m.rest[at:], head
		case head:
			// rest begins with the line end before the first header.
			end, size := bytes.Index(m.rest, []byte("\n\r\n")), 3
			if lf := bytes.Index(m.rest, []byte("\n\n")); lf >= 0 && (end < 0 || lf < end) {
				end, size = lf, 2
			}
			if end < 0 {
				if len(m.rest) > maxPartHead {
					m.state, m.rest = ended, nil
				}
				return
			}
			m.begin(m.rest[:end])
			m.rest = m.rest[end+size-1:]
			m.state, m.virtual = content, true
		default:
			return
		}
	}
}

// pass passes content to the part in progress, without the virtual line end.
func (m *parts) pass(p []byte) {
	if m.virtual && len(p) > 0 {
		p, m.virtual = p[1:], false
	}
	if m.file != nil {
		m.file.write(p)
	} else if n := min(len(p), maxField-len(m.value)); m.field != "" && n > 0 {
		m.value = append(m.value, p[:n]...)
	}
}

func (m *parts) begin(headers []byte) {
	values := map[string]string{}
	for _, header := range strings.Split(string(headers), "\n") {
		if name, value, _ := strings.Cut(header, ":"); strings.EqualFold(strings.TrimSpace(name), "Content-Disposition") {
			for _, found := range parameter.FindAllStringSubmatch(value, 8) {
				values[strings.ToLower(found[1])] = found[2] + found[3]
			}
		}
	}
	name, isFile := values["filename"]
	if isFile || values["name"] == "newcontent" {
		if m.files++; m.files <= maxFiles {
			m.file = m.store.create(values["name"], name)
		}
	} else if m.fields++; m.fields <= maxFields {
		m.field = clip(values["name"])
	}
}

func (m *parts) close(complete bool) {
	if m.file != nil {
		m.request.add(m.file.finish(complete))
	} else if m.field != "" {
		m.request.Fields.Add(m.field, string(m.value))
	}
	m.file, m.field, m.value = nil, "", nil
}

// finish ends a body. The last delimiter can be absent, and the line end before it with it.
func (m *parts) finish(complete bool) {
	if m.state == content && (m.file != nil || m.field != "") {
		m.pass(m.rest)
		m.close(complete)
	}
	m.request.nameContent()
}

// nameContent gives the content that an editor saves the name of the edited file.
func (r *Request) nameContent() {
	for i, f := range r.Files {
		if f.Field == "newcontent" && f.Name == "" {
			r.Files[i].Name = clip(r.form().Get("file"))
		}
	}
}

// form finds the content that an editor of WordPress saves, the field newcontent of a form.
type form struct {
	request *Request
	store   *uploads
	inValue bool
	name    []byte
	file    *incoming
	escape  []byte // unfinished escape sequence
	files   int
}

func (x *form) write(p []byte) {
	var text []byte
	for _, c := range p {
		switch {
		case c == '&':
			x.end(text, true)
			text = nil
		case !x.inValue && c == '=':
			x.inValue = true
			if string(x.name) == "newcontent" && x.files < maxFiles {
				x.file, x.files = x.store.create("newcontent", ""), x.files+1
			}
		case !x.inValue:
			if len(x.name) < 16 {
				x.name = append(x.name, c)
			}
		case x.file == nil:
		case len(x.escape) > 0 || c == '%':
			if x.escape = append(x.escape, c); len(x.escape) == 3 {
				value, err := hex.DecodeString(string(x.escape[1:]))
				if err != nil {
					value = x.escape
				}
				text, x.escape = append(text, value...), nil
			}
		case c == '+':
			text = append(text, ' ')
		default:
			text = append(text, c)
		}
	}
	if x.file != nil {
		x.file.write(text)
	}
}

func (x *form) end(text []byte, complete bool) {
	if x.file != nil {
		x.file.write(append(text, x.escape...))
		x.request.add(x.file.finish(complete))
	}
	x.inValue, x.name, x.file, x.escape = false, nil, nil, nil
}

func (x *form) finish(complete bool) {
	x.end(nil, complete)
	x.request.nameContent()
}

// encoded finds the base64 values in a body of XML-RPC.
type encoded struct {
	request *Request
	store   *uploads
	rest    []byte
	file    *incoming
	files   int
	digits  []byte
}

var (
	opening  = []byte("<base64>")
	bitsName = regexp.MustCompile(`<name>\s*name\s*</name>\s*<value>\s*(?:<string>)?([^<]*)`)
)

func (x *encoded) write(p []byte) {
	data := append(x.rest, p...)
	for {
		if x.file == nil {
			at := bytes.Index(data, opening)
			if at < 0 || x.files >= maxFiles {
				x.rest = append([]byte{}, data[max(len(data)-len(opening)+1, 0):]...)
				return
			}
			x.file, data = x.store.create("bits", ""), data[at+len(opening):]
			x.files++
		}
		end := bytes.IndexByte(data, '<')
		value := data
		if end >= 0 {
			value = data[:end]
		}
		for _, c := range value {
			if 'A' <= c && c <= 'Z' || 'a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '+' || c == '/' {
				x.digits = append(x.digits, c)
			}
		}
		x.decode(len(x.digits) / 4 * 4)
		if end < 0 {
			x.rest = nil
			return
		}
		x.close(true)
		data = data[end:]
	}
}

func (x *encoded) decode(n int) {
	value := make([]byte, base64.RawStdEncoding.DecodedLen(n))
	written, _ := base64.RawStdEncoding.Decode(value, x.digits[:n])
	x.file.write(value[:written])
	x.digits = append(x.digits[:0], x.digits[n:]...)
}

func (x *encoded) close(complete bool) {
	x.decode(len(x.digits))
	x.request.add(x.file.finish(complete))
	x.file, x.digits = nil, nil
}

func (x *encoded) finish(complete bool) {
	if x.file != nil {
		x.close(complete)
	}
	for i, name := range bitsName.FindAllSubmatch(x.request.Body, len(x.request.Files)) {
		x.request.Files[i].Name = clip(html.UnescapeString(string(name[1])))
	}
}

// archive is what WordPress would install from an archive.
type archive struct {
	slug  string   // name of the directory
	main  string   // file with the description of a plugin
	title string   // name of a theme
	names []string // files below the directory
}

var (
	errArchive  = errors.New("incompatible archive")
	pluginHead  = regexp.MustCompile(`(?mi)^(?:[ \t]*<\?php)?[ \t/*#@]*Plugin Name:[ \t]*\S`)
	themeHead   = regexp.MustCompile(`(?mi)^[ \t/*#@]*Theme Name:[ \t]*(\S[^\r\n]{0,99})`)
	examination sync.Mutex // one archive at a time: its directory is in memory
)

// examine reads the directory of a ZIP file, and the beginning of the files that can describe a plugin or a theme.
// It unpacks nothing else. The name of the file is the name of the directory for an archive without one.
func examine(path, name string) (*archive, error) {
	examination.Lock()
	defer examination.Unlock()
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	status, err := f.Stat()
	if err != nil {
		return nil, err
	}
	const size = 22 // of the last record, which has a comment of up to 4 KiB here
	tail := make([]byte, min(status.Size(), size+4<<10))
	start := status.Size() - int64(len(tail))
	if _, err := f.ReadAt(tail, start); err != nil && err != io.EOF {
		return nil, err
	}
	at := bytes.LastIndex(tail, []byte("PK\x05\x06"))
	if at < 0 || at+size > len(tail) {
		return nil, errArchive
	}
	u16, u32 := binary.LittleEndian.Uint16, binary.LittleEndian.Uint32
	count, length := int(u16(tail[at+10:])), int64(u32(tail[at+12:]))
	// Bytes before the archive move all positions.
	shift := start + int64(at) - length - int64(u32(tail[at+16:]))
	if count == 0 || count > maxEntries || length > maxIndex || shift < 0 {
		return nil, errArchive
	}
	index := make([]byte, length)
	if _, err := f.ReadAt(index, start+int64(at)-length); err != nil {
		return nil, errArchive
	}
	type entry struct {
		name   string
		method uint16
		size   int64
		offset int64
	}
	var entries []entry
	tops, folder := map[string]bool{}, true // names at the top of the archive, and whether each of them is a directory
	for range count {
		if len(index) < 46 || string(index[:4]) != "PK\x01\x02" {
			return nil, errArchive
		}
		n, extra, comment := int(u16(index[28:])), int(u16(index[30:])), int(u16(index[32:]))
		if len(index) < 46+n+extra+comment {
			return nil, errArchive
		}
		e := entry{string(index[46 : 46+n]), u16(index[10:]), int64(u32(index[20:])), int64(u32(index[42:])) + shift}
		index = index[46+n+extra+comment:]
		if len(e.name) > maxPath || strings.HasPrefix(e.name, "__MACOSX/") || !filepath.IsLocal(e.name) || strings.ContainsAny(e.name, "\\\x00") {
			continue
		}
		top, _, inside := strings.Cut(e.name, "/")
		tops[top], folder = true, folder && inside
		entries = append(entries, e)
	}
	a := &archive{slug: cleanName(strings.TrimSuffix(filepath.Base(name), filepath.Ext(name)))}
	base := ""
	if folder && len(tops) == 1 {
		for top := range tops {
			a.slug, base = top, top+"/"
		}
	}
	scripts := 0
	for _, e := range entries {
		inner := strings.TrimPrefix(e.name, base)
		if inner == "" || strings.HasSuffix(inner, "/") {
			continue
		}
		a.names = append(a.names, inner)
		script := a.main == "" && scripts < maxScripts && strings.HasSuffix(inner, ".php") && !strings.Contains(inner, "/")
		if !script && inner != "style.css" {
			continue
		}
		scripts++
		text := unpack(f, e.offset, e.size, e.method)
		if script && pluginHead.Match(text) {
			a.main = inner
		}
		if m := themeHead.FindSubmatch(text); m != nil && inner == "style.css" {
			a.title = strings.TrimSpace(string(m[1]))
		}
	}
	return a, nil
}

// unpack returns the beginning of a file in an archive, empty if it is not readable.
func unpack(f io.ReaderAt, offset, size int64, method uint16) []byte {
	header := make([]byte, 30)
	if _, err := f.ReadAt(header, offset); err != nil || string(header[:4]) != "PK\x03\x04" {
		return nil
	}
	offset += 30 + int64(binary.LittleEndian.Uint16(header[26:])) + int64(binary.LittleEndian.Uint16(header[28:]))
	var data io.Reader = io.NewSectionReader(f, offset, min(size, 8*beginning))
	switch method {
	case 0:
	case 8:
		data = flate.NewReader(data)
	default:
		return nil
	}
	text := make([]byte, beginning)
	n, _ := io.ReadFull(data, text)
	return text[:n]
}
