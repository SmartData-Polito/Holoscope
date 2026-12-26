package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

// testSite is a minimal persona: each answer contains its own name.
func testSite() *Site {
	s := &Site{Host: "site.example", Users: []string{"anna", "bruno"}, Plugins: map[string]string{"gallery": "1.0"},
		Ajax: map[string]string{"gallery_upload": `{"ok":true}`}, answers: map[string]Answer{}}
	for _, name := range append([]string{"plugin:gallery"}, required...) {
		s.answers[name] = Answer{Status: "HTTP/1.1 200 " + name, Body: name + " http://site.example/",
			Headers: [][2]string{{"Date", ""}, {"Content-Length", "0"}, {"Content-Type", "text/html"}}}
	}
	set := func(name, body string) { a := s.answers[name]; a.Body = body; s.answers[name] = a }
	set("login-known-user", `<strong>anna</strong> value="anna"`)
	set("login-unknown-user", `<strong>admin</strong> is not registered`)
	set("xmlrpc-list", "<string>wp.getUsersBlogs</string><string>metaWeblog.newPost</string>")
	one := "  <value><struct>fault</struct></value>\n"
	set("xmlrpc-multicall", "<data>\n"+one+one+"</data>")
	set("xmlrpc-unknown", "method no.such does not exist")
	set("rest-batch", `{"responses":[{"status":401}]}`)
	a := s.answers["admin"]
	a.Headers = append(a.Headers, [2]string{"Location", "http://site.example/wp-login.php?redirect_to=http%3A%2F%2Fsite.example%2Fwp-admin%2F&reauth=1"})
	s.answers["admin"] = a
	s.prepare()
	return s
}

func TestLoadSite(t *testing.T) {
	want := testSite()
	settings, _ := json.Marshal(want)
	answers, _ := json.Marshal(want.answers)
	var compressed bytes.Buffer
	z := gzip.NewWriter(&compressed)
	z.Write(answers)
	z.Close()
	packed := map[string]any{}
	for name, a := range want.answers {
		packed[name] = map[string]any{"status": a.Status, "headers": a.Headers, "body": []int{0, 1}}
	}
	packed["front"] = map[string]any{"status": "HTTP/1.1 200 OK", "body": []int{2, 1, 3, 1}}
	pieces, _ := json.Marshal(map[string]any{"pieces": []string{"a", "", "front http://", "site.example/"}, "answers": packed})
	packed["front"] = map[string]any{"status": "HTTP/1.1 200 OK", "body": []int{4}}
	outside, _ := json.Marshal(map[string]any{"pieces": []string{"a", "", "front http://", "site.example/"}, "answers": packed})
	for name, content := range map[string][]byte{"answers.json": answers, "answers.json.gz": compressed.Bytes(), "./answers.json": pieces} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "persona.json"), settings, 0o600)
		if _, err := loadSite(dir); err == nil {
			t.Error("a persona without answers is valid")
		}
		os.WriteFile(filepath.Join(dir, name), content, 0o600)
		if s, err := loadSite(dir); err != nil || s.Host != want.Host || s.answers["front"].text() != want.answers["front"].Body {
			t.Errorf("%s: %v", name, err)
		} else if len(s.key) != 32 || bytes.Equal(s.key, make([]byte, 32)) {
			t.Errorf("%s: the key of the sessions is not random", name)
		}
	}
	for text, settings := range map[string]string{
		"has a piece 4 of 4": `{"host":"a","users":["anna"]}`, "who is not in users": `{"host":"a","users":["anna"],"passwords":{"eve":["x"]}}`,
		`no valid answer "login-accepted"`: `{"host":"a","users":["anna"],"passwords":{"anna":["x"]}}`} {
		dir, content := t.TempDir(), answers
		if strings.Contains(text, "piece") {
			content = outside
		}
		os.WriteFile(filepath.Join(dir, "persona.json"), []byte(settings), 0o600)
		os.WriteFile(filepath.Join(dir, "answers.json"), content, 0o600)
		if _, err := loadSite(dir); err == nil || !strings.Contains(err.Error(), text) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

// memoryConn is a connection whose client has sent everything and waits for the answer.
type memoryConn struct {
	io.Reader
	bytes.Buffer
}

func (c *memoryConn) Read(b []byte) (int, error)  { return c.Reader.Read(b) }
func (c *memoryConn) Write(b []byte) (int, error) { return c.Buffer.Write(b) }
func (c *memoryConn) Close() error                { return nil }
func (c *memoryConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (c *memoryConn) RemoteAddr() net.Addr {
	return &net.TCPAddr{IP: net.IPv4(192, 0, 2, 1), Port: 4000}
}
func (c *memoryConn) SetDeadline(time.Time) error      { return nil }
func (c *memoryConn) SetReadDeadline(time.Time) error  { return nil }
func (c *memoryConn) SetWriteDeadline(time.Time) error { return nil }

// exchange sends raw bytes to the honeypot and returns what it sent back and logged.
func exchange(t testing.TB, site *Site, raw string) (string, []Event) {
	t.Helper()
	return exchangeWith(t, &server{site: site}, raw)
}

func exchangeWith(t testing.TB, s *server, raw string) (string, []Event) {
	t.Helper()
	var out bytes.Buffer
	c := &memoryConn{Reader: strings.NewReader(raw)}
	s.out = &out
	s.serve(c, false)
	var events []Event
	for d := json.NewDecoder(&out); d.More(); {
		var e Event
		if err := d.Decode(&e); err != nil {
			t.Fatalf("log is not valid JSON: %v", err)
		}
		events = append(events, e)
	}
	return c.String(), events
}

func post(path, kind, body string) string {
	return "POST " + path + " HTTP/1.1\r\nHost: 192.0.2.7\r\nContent-Type: " + kind + "\r\nContent-Length: " +
		itoa(len(body)) + "\r\nConnection: close\r\n\r\n" + body
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }
func get(target string) string {
	return "GET " + target + " HTTP/1.1\r\nHost: 192.0.2.7\r\nConnection: close\r\n\r\n"
}

func TestRoutes(t *testing.T) {
	call := func(method string) string { return "<methodCall><methodName>" + method + "</methodName></methodCall>" }
	for _, c := range []struct{ raw, answer, contains string }{
		{get("/"), "front", "http://192.0.2.7/"},
		{get("/?author=2"), "author-id", ""},
		{get("/?author=9"), "absent-page", ""},
		{get("//wp-login.php"), "login-form", ""},
		{get("/wp-admin/options.php?page=a b"), "garbage", ""},
		{get("/wp-admin/options.php?page=a"), "admin", "redirect_to=http%3A%2F%2F192.0.2.7%2Fwp-admin%2Foptions.php%3Fpage%3Da&"},
		{get("/wp-content/plugins/gallery/readme.txt"), "plugin-readme", "plugin:gallery"},
		{get("/wp-content/plugins/gallery/up/load.php"), "plugin-file", "config"},
		{get("/wp-content/plugins/other/readme.txt"), "plugin-absent", "absent-page"},
		{get("/wp-json/wp/v2/users/"), "rest-users", ""},
		{get("/?rest_route=/wp/v2/users"), "rest-users", ""},
		{get("/%zz"), "garbage", ""},
		{get("http://other.example/x"), "absent-page", "http://other.example/"},
		{post("/wp-admin/admin-ajax.php", "application/x-www-form-urlencoded", "action=gallery_upload"), "ajax-plugin", `{"ok":true}`},
		{post("/wp-admin/admin-ajax.php", "application/x-www-form-urlencoded", "action=x"), "ajax-unknown", ""},
		{post("/xmlrpc.php", "text/xml", call("system.listMethods")), "xmlrpc-list", ""},
		{post("/xmlrpc.php", "text/xml", call("a<b")), "xmlrpc-broken", ""},
		{post("/xmlrpc.php", "text/xml", call("a&b")), "xmlrpc-unknown", "method a&amp;b does"},
		{post("/wp-json/batch/v1", "application/json", `{"requests":[{},{},{}]}`), "rest-batch", `[{"status":401},{"status":401},{"status":401}]`},
		{post("/wp-json/batch/v1", "application/json", `{}`), "rest-batch-empty", ""},
	} {
		answer, events := exchange(t, testSite(), c.raw)
		if len(events) != 1 || events[0].Answer != c.answer || !strings.Contains(answer, c.contains) {
			t.Errorf("%.60q: got %+v\n%s", c.raw, events, answer)
		}
	}
}

func TestCredentials(t *testing.T) {
	for _, c := range []struct{ raw, user, password, contains string }{
		{post("/wp-login.php", "application/x-www-form-urlencoded", "log=Anna&pwd=a%26b"), "Anna", "a&b", `value="Anna"`},
		{post("/wp-login.php", "application/x-www-form-urlencoded", "log=%3Cscript%3E%0A&pwd=x"), "<script>\n", "x", "&lt;script&gt;"},
		{post("/xmlrpc.php", "text/xml", "<methodName>wp.getUsersBlogs</methodName><value><string>u</string></value><value>p</value>"), "u", "p", ""},
		{post("/xmlrpc.php", "text/xml", "<methodName>metaWeblog.newPost</methodName><value>1</value><value>u</value><value>p</value>"), "u", "p", ""},
	} {
		answer, events := exchange(t, testSite(), c.raw)
		if len(events) != 1 || events[0].Username != c.user || events[0].Password != c.password || !strings.Contains(answer, c.contains) {
			t.Errorf("%.80q: got %+v\n%s", c.raw, events, answer)
		}
	}
}

func TestMulticallSize(t *testing.T) {
	answer, _ := exchange(t, testSite(), post("/xmlrpc.php", "text/xml",
		"<methodName>system.multicall</methodName>"+strings.Repeat("<name>methodName</name>", 5)))
	if n := strings.Count(answer, "fault"); n != 5 {
		t.Errorf("5 calls, %d results", n)
	}
	answer, _ = exchange(t, testSite(), post("/xmlrpc.php", "text/xml",
		"<methodName>system.multicall</methodName>"+strings.Repeat("<name>methodName</name>", maxCalls+10)))
	if n := strings.Count(answer, "fault"); n != maxCalls {
		t.Errorf("%d calls, %d results", maxCalls+10, n)
	}
}

func TestEmptyLinesBeforeARequest(t *testing.T) {
	chunked := "POST /wp-login.php HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nlog=a\r\n0\r\n\r\n"
	for _, c := range []struct{ raw, answers string }{
		{chunked, "login-unknown-user"},
		{chunked + chunked, "login-unknown-user login-unknown-user"},
		{"\r\n\n" + get("/"), "front"},
		{chunked + "\r\n\r\n" + get("/x") + "\r\n", "login-unknown-user absent-page"},
		{"\r\n\r\n", "no-request"},
	} {
		_, events := exchange(t, testSite(), c.raw)
		var got []string
		for _, e := range events {
			got = append(got, e.Answer)
		}
		if strings.Join(got, " ") != c.answers {
			t.Errorf("%q: answers %v, not %s", c.raw, got, c.answers)
		}
	}
}

func TestLimits(t *testing.T) {
	big := strings.Repeat("A", maxStored+1000)
	answer, events := exchange(t, testSite(), post("/x", "text/plain", big))
	if e := events[0]; e.BodyBytes != int64(len(big)) || len(e.Body) > maxStored || len(e.Body) < maxStored-8<<10 || !e.Truncated || !strings.Contains(answer, "absent-page") {
		t.Errorf("large body: %d read, %d stored, truncated %v", e.BodyBytes, len(e.Body), e.Truncated)
	}
	_, events = exchange(t, testSite(), "GET / HTTP/1.1\r\nHost: a\r\nX: "+strings.Repeat("B", 2*maxHead)+"\r\n\r\n")
	if events[0].Answer != "garbage" {
		t.Errorf("long header: %q", events[0].Answer)
	}
	_, events = exchange(t, testSite(), strings.Repeat("GET / HTTP/1.1\r\nHost: a\r\n\r\n", maxRequests+10))
	if len(events) != maxRequests {
		t.Errorf("%d requests answered on one connection", len(events))
	}
}

func TestBodyMemoryIsReturned(t *testing.T) {
	s := &server{site: testSite(), out: io.Discard}
	for range 100 {
		s.serve(&memoryConn{Reader: strings.NewReader(post("/x", "text/plain", strings.Repeat("A", 200<<10)))}, false)
	}
	if n := s.bodies.used.Load(); n != 0 {
		t.Errorf("%d bytes still counted", n)
	}
	s.bodies.used.Store(maxMemory)
	c := &memoryConn{Reader: strings.NewReader(post("/x", "text/plain", "data"))}
	s.serve(c, false)
	if !strings.Contains(c.String(), "absent-page") {
		t.Errorf("no answer when the memory for bodies is used up: %q", c.String())
	}
}

// pieces records the largest write on a connection.
type pieces struct {
	memoryConn
	largest int
}

func (c *pieces) Write(b []byte) (int, error) {
	c.largest = max(c.largest, len(b))
	return c.memoryConn.Write(b)
}

// largeSite is testSite with a front page that the buffers of the system do not hold.
func largeSite(size int) *Site {
	site := testSite()
	a := site.answers["front"]
	a.Body = strings.Repeat("A", size)
	site.answers["front"] = a
	return site
}

func TestAnswerInPieces(t *testing.T) {
	for _, encoding := range []string{"Content-Length", "Transfer-Encoding"} {
		site := largeSite(200 << 10)
		a := site.answers["front"]
		a.Headers = [][2]string{{"Date", ""}, {encoding, "chunked"}}
		site.answers["front"] = a
		c := &pieces{memoryConn: memoryConn{Reader: strings.NewReader(get("/"))}}
		(&server{site: site, out: io.Discard}).serve(c, false)
		answer, err := http.ReadResponse(bufio.NewReader(&c.Buffer), nil)
		if err != nil {
			t.Fatalf("%s: %v", encoding, err)
		}
		if body, err := io.ReadAll(answer.Body); err != nil || len(body) != 200<<10 {
			t.Errorf("%s: body of %d bytes, %v", encoding, len(body), err)
		}
		if c.largest > answerPiece {
			t.Errorf("%s: one write of %d bytes", encoding, c.largest)
		}
	}
}

// waiting is a connection whose client has sent a request and takes no answer until release is closed.
type waiting struct {
	memoryConn
	blocked chan<- bool
	release <-chan bool
}

func (c *waiting) Write(b []byte) (int, error) {
	c.blocked <- true
	<-c.release
	return len(b), nil
}

func TestAnswersInProgressShareTheBody(t *testing.T) {
	const clients, size = 40, 1 << 20
	s := &server{site: largeSite(size), out: io.Discard}
	blocked, release := make(chan bool, clients), make(chan bool)
	var before, during runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	for range clients {
		go s.serve(&waiting{memoryConn: memoryConn{Reader: strings.NewReader(get("/"))}, blocked: blocked, release: release}, false)
	}
	for range clients {
		<-blocked
	}
	runtime.GC()
	runtime.ReadMemStats(&during)
	close(release)
	if held := int64(during.HeapAlloc) - int64(before.HeapAlloc); held > clients*size/2 {
		t.Errorf("%d answers of %d bytes in progress hold %d bytes", clients, size, held)
	}
}

// listening starts a honeypot on the loopback address and returns it with its address.
func listening(t *testing.T, site *Site, secure bool) (*server, string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	s := &server{site: site, out: io.Discard, sources: map[string]int{}, slots: make(chan struct{}, maxConnections)}
	var config *tls.Config
	if secure {
		cert, err := certificate(site.Host)
		if err != nil {
			t.Fatal(err)
		}
		config = &tls.Config{Certificates: []tls.Certificate{cert}}
	}
	go s.listen(l, config)
	return s, l.Addr().String()
}

// connect returns a client whose receive buffer has 4 KiB from the handshake on, and its TCP connection. The client
// speaks TLS when asked.
func connect(t *testing.T, address string, secure bool) (net.Conn, *net.TCPConn) {
	t.Helper()
	small := func(network, address string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) { syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, 4<<10) })
	}
	c, err := (&net.Dialer{Control: small}).Dial("tcp", address)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(5 * time.Second))
	if !secure {
		return c, c.(*net.TCPConn)
	}
	secured := tls.Client(c, &tls.Config{InsecureSkipVerify: true})
	if err := secured.Handshake(); err != nil {
		t.Fatal(err)
	}
	return secured, c.(*net.TCPConn)
}

// pair returns a client with a receive buffer of 4 KiB and the connection that the honeypot makes for it.
func pair(t *testing.T) (*net.TCPConn, *connection) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	_, client := connect(t, l.Addr().String(), false)
	accepted, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	return client, limit(accepted)
}

func TestSendBuffer(t *testing.T) {
	client, c := pair(t)
	raw, _ := c.Conn.(*net.TCPConn).SyscallConn()
	size, err := 0, error(nil)
	raw.Control(func(fd uintptr) { size, err = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_SNDBUF) })
	if err != nil || size != 2*sendBuffer { // Linux reports twice the size that is set
		t.Errorf("send buffer of %d bytes, %v", size, err)
	}
	c.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
	if n, err := c.Write(make([]byte, 8<<20)); err == nil {
		t.Errorf("the system takes %d bytes for a client that reads nothing", n)
	}
	c.Close()
	if received, _ := io.Copy(io.Discard, client); received >= sendBuffer {
		t.Errorf("%d bytes arrive after a failed write and the close", received)
	}
}

func TestClose(t *testing.T) {
	answer := make([]byte, sendBuffer/2)
	client, c := pair(t)
	c.Write(answer)
	c.Close()
	if received, err := io.Copy(io.Discard, client); received != int64(len(answer)) || err != nil {
		t.Errorf("after the close a client reads %d bytes of %d: %v", received, len(answer), err)
	}
}

func TestClientThatReadsNoAnswer(t *testing.T) {
	for _, secure := range []bool{false, true} {
		s, address := listening(t, largeSite(8<<20), secure)
		c, raw := connect(t, address, secure)
		requests := []byte(strings.Repeat("GET / HTTP/1.1\r\nHost: a\r\n\r\n", 1000))
		sent, err := 0, error(nil)
		for n := 0; err == nil; sent += n {
			n, err = c.Write(requests)
		}
		if errors.Is(err, os.ErrDeadlineExceeded) {
			t.Fatalf("TLS %v: the connection stays open after %d bytes of requests", secure, sent)
		}
		for end := time.Now().Add(2 * time.Second); len(s.slots) > 0 && time.Now().Before(end); {
			time.Sleep(10 * time.Millisecond)
		}
		if len(s.slots) > 0 {
			t.Errorf("TLS %v: the connection keeps its place after the disconnection", secure)
		}
		if received, _ := io.Copy(io.Discard, raw); received >= sendBuffer {
			t.Errorf("TLS %v: %d bytes of the answer arrive after the disconnection", secure, received)
		}
	}
}

func TestRequestsAheadOfAnswersThatAreRead(t *testing.T) {
	for _, secure := range []bool{false, true} {
		_, address := listening(t, largeSite(100<<10), secure)
		c, err := net.Dial("tcp", address)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		if secure {
			c = tls.Client(c, &tls.Config{InsecureSkipVerify: true})
		}
		upload := "POST / HTTP/1.1\r\nHost: a\r\nExpect: 100-continue\r\nContent-Length: 1048576\r\n\r\n" + strings.Repeat("B", 1<<20)
		ahead := strings.Repeat("GET / HTTP/1.1\r\nHost: a\r\nX: "+strings.Repeat("C", 2<<10)+"\r\n\r\n", maxRequests-1)
		go io.WriteString(c, upload+ahead)
		r := bufio.NewReader(c)
		for n := range maxRequests {
			answer, err := http.ReadResponse(r, nil)
			if err == nil && answer.StatusCode == 100 {
				answer, err = http.ReadResponse(r, nil)
			}
			if err != nil {
				t.Fatalf("TLS %v: answer %d of %d: %v", secure, n+1, maxRequests, err)
			}
			if body, err := io.ReadAll(answer.Body); err != nil || len(body) != 100<<10 {
				t.Fatalf("TLS %v: answer %d has a body of %d bytes, %v", secure, n+1, len(body), err)
			}
		}
	}
}

func FuzzExchange(f *testing.F) {
	f.Add(get("/wp-json/"))
	f.Add(post("/xmlrpc.php", "text/xml", "<methodName>system.multicall</methodName>"))
	f.Add("POST /wp-login.php HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nlog=a\r\n0\r\n\r\n")
	f.Add("GET /\xff\xfe HTTP/1.0\r\n\r\n")
	f.Add(post("/xmlrpc.php", "text/xml", "<methodName>wp.getUsersBlogs</methodName><params><param><value>a</value></param><param><value>b</value></param></params>"))
	site := testSite()
	f.Fuzz(func(t *testing.T, raw string) {
		answer, events := exchange(t, site, raw)
		if len(events) == 0 {
			t.Fatalf("no event for %q", raw)
		}
		if answer != "" {
			if _, err := http.ReadResponse(bufio.NewReader(strings.NewReader(strings.TrimPrefix(answer, "HTTP/1.1 100 Continue\r\n\r\n"))), nil); err != nil {
				t.Fatalf("invalid answer to %q: %v\n%s", raw, err, answer)
			}
		}
	})
}

func TestSocketOptions(t *testing.T) {
	l, err := bind("127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	client, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	c, err := l.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	enabled, size := -1, 0
	if err := raw.Control(func(fd uintptr) {
		enabled, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
		size, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF)
	}); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatalf("SO_KEEPALIVE is %d", enabled)
	}
	if size != 2*receiveBuffer { // Linux reports the double value
		t.Fatalf("SO_RCVBUF is %d", size)
	}
}
