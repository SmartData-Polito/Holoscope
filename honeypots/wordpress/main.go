// Command wordpress is a WordPress honeypot. It replays the answers recorded from a genuine WordPress site
// (a persona, see make-persona.sh) and writes every request to standard output as one JSON object per line.
// Data from clients is logged and compared with the recorded requests. Files from clients are kept in a directory.
package main

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"math/big"
	"net"
	"net/http/httputil"
	"net/url"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"
)

const (
	maxHead        = 32 << 10         // bytes of request line and headers
	maxBody        = 16 << 20         // bytes of body that are read and hashed
	maxStored      = 256 << 10        // bytes of body that are written to the log
	maxMemory      = 16 << 20         // bytes of body held at one time for all connections
	maxCalls       = 500              // results in the answer to one system.multicall
	maxConnections = 256              // simultaneous connections. More are closed at once.
	maxPerSource   = 32               // simultaneous connections of one client address
	maxRequests    = 100              // requests per connection, as in the default configuration of Apache
	idleTimeout    = 5 * time.Second  // wait for the next request
	requestTimeout = 60 * time.Second // whole exchange of one request
	sendBuffer     = 64 << 10         // bytes of answers that the system holds for a client until it reads them
	receiveBuffer  = 64 << 10         // bytes from a client that the system holds until the program reads them
	answerPiece    = 16 << 10         // bytes of an answer in one write
	maxAhead       = 64 << 10         // bytes of requests held for a connection while earlier requests are answered
	stallTime      = time.Second / 10 // wait of a write for the client. Then more than maxAhead ends the connection.
)

// Event describes one request. Field names follow ECS where a short equivalent exists.
type Event struct {
	Time       string      `json:"@timestamp"`
	Session    string      `json:"session"`
	Sequence   int         `json:"sequence"`
	SourceIP   string      `json:"source_ip"`
	SourcePort int         `json:"source_port"`
	TLS        bool        `json:"tls"`
	SNI        string      `json:"tls_sni,omitempty"`
	Method     string      `json:"method,omitempty"`
	Target     string      `json:"target,omitempty"` // as sent, query included
	Version    string      `json:"http_version,omitempty"`
	Headers    [][2]string `json:"headers,omitempty"`
	HeadRaw    string      `json:"head_base64,omitempty"` // malformed requests and non-UTF-8 headers
	Body       string      `json:"body,omitempty"`
	BodyRaw    string      `json:"body_base64,omitempty"` // bodies that are not UTF-8
	BodyBytes  int64       `json:"body_bytes"`
	BodySHA256 string      `json:"body_sha256,omitempty"`
	Truncated  bool        `json:"body_truncated,omitempty"`
	Answer     string      `json:"answer"` // name of the recorded answer: the kind of probe
	Status     int         `json:"status"`
	Username   string      `json:"username,omitempty"`
	Password   string      `json:"password,omitempty"`
	Login      string      `json:"login,omitempty"` // accepted or refused
	User       string      `json:"user,omitempty"`  // account of the session that sent the request
	Plugin     string      `json:"plugin,omitempty"`
	Action     string      `json:"action,omitempty"` // AJAX action, XML-RPC method or action of a page
	Files      []File      `json:"files,omitempty"`  // files in the body
}

// Request is a parsed HTTP request. Parsing is lenient: whatever Apache would refuse is marked as malformed.
type Request struct {
	Method, Target, Version string
	Host, Path, Query       string
	Headers                 [][2]string
	Body                    []byte
	Malformed, Secure       bool
	Fields                  url.Values // fields of a multipart body
	Files                   []File     // files in the body
	user, token             string     // of the session
}

// form returns the fields of the body.
func (r *Request) form() url.Values {
	if r.Fields != nil {
		return r.Fields
	}
	values, _ := url.ParseQuery(string(r.Body))
	return values
}

func (r *Request) header(name string) string {
	for _, h := range r.Headers {
		if strings.EqualFold(h[0], name) {
			return h[1]
		}
	}
	return ""
}

// memory counts the bytes of request bodies held by all connections.
type memory struct{ used atomic.Int64 }

func (m *memory) take(n int) bool {
	if m.used.Add(int64(n)) > maxMemory {
		m.used.Add(int64(-n))
		return false
	}
	return true
}

// connection limits the memory that one client occupies in the buffers of the system, which no limit of the program
// counts. The send buffer has a fixed size, so the system holds sendBuffer bytes of answers that the client does not
// read. bind sets the size of the receive buffer. fill takes the bytes of the client as they arrive, so that requests
// sent during an answer do not wait in the receive buffer, and holds maxAhead bytes. A client that sends more while a
// write has waited stallTime for it is disconnected.
type connection struct {
	net.Conn
	mutex   sync.Mutex
	changed *sync.Cond
	ahead   []byte    // read from the client and not yet returned by Read
	failed  error     // ended the reading
	writing time.Time // start of the write in progress
	reset   bool      // Close discards the bytes that the system has not sent
	closed  bool
}

var errAhead = errors.New("requests sent without reading the answers")

func limit(c net.Conn) *connection {
	if t, ok := c.(*net.TCPConn); ok {
		t.SetWriteBuffer(sendBuffer)
	}
	l := &connection{Conn: c}
	l.changed = sync.NewCond(&l.mutex)
	go l.fill()
	return l
}

// fill reads from the client until an error. With maxAhead bytes held it waits for Read, and TCP flow control slows the
// client down, unless a write is stalled.
func (c *connection) fill() {
	piece := make([]byte, 4<<10)
	for {
		n, err := c.Conn.Read(piece)
		c.mutex.Lock()
		for len(c.ahead)+n > maxAhead && !c.closed && !c.stalled() {
			c.changed.Wait()
		}
		if c.closed {
			n = 0
		} else if len(c.ahead)+n > maxAhead {
			n, err, c.reset = 0, errAhead, true
		}
		c.ahead = append(c.ahead, piece[:n]...)
		if err != nil {
			c.failed = err
		}
		c.changed.Broadcast()
		c.mutex.Unlock()
		if err == errAhead {
			log.Printf("%s disconnected: %v", c.RemoteAddr(), err)
			c.Close()
		}
		if err != nil {
			return
		}
	}
}

// stalled reports whether the write in progress has waited stallTime. Before that time it schedules a wake-up of fill.
// The caller holds the mutex.
func (c *connection) stalled() bool {
	if c.writing.IsZero() {
		return false
	}
	wait := stallTime - time.Since(c.writing)
	if wait > 0 {
		time.AfterFunc(wait, c.changed.Broadcast)
	}
	return wait <= 0
}

func (c *connection) Read(p []byte) (int, error) {
	c.mutex.Lock()
	defer c.mutex.Unlock()
	for len(c.ahead) == 0 && c.failed == nil {
		c.changed.Wait()
	}
	if len(c.ahead) == 0 {
		return 0, c.failed
	}
	n := copy(p, c.ahead)
	c.ahead = c.ahead[:copy(c.ahead, c.ahead[n:])]
	c.changed.Broadcast()
	return n, nil
}

func (c *connection) Write(p []byte) (int, error) {
	c.mutex.Lock()
	c.writing = time.Now()
	c.changed.Broadcast()
	c.mutex.Unlock()
	n, err := c.Conn.Write(p)
	c.mutex.Lock()
	c.writing = time.Time{}
	c.reset = c.reset || err != nil
	c.mutex.Unlock()
	return n, err
}

// Close closes the connection. After a failed write and for a client that sends requests and reads no answer it resets
// the connection, and the system discards the bytes that it has not sent.
func (c *connection) Close() error {
	c.mutex.Lock()
	c.closed = true
	if t, ok := c.Conn.(*net.TCPConn); ok && c.reset {
		t.SetLinger(0)
	}
	c.changed.Broadcast()
	c.mutex.Unlock()
	return c.Conn.Close()
}

type server struct {
	site    *Site
	out     io.Writer
	mutex   sync.Mutex // guards out and sources
	sources map[string]int
	slots   chan struct{}
	bodies  memory
	uploads *uploads
}

// admit counts the connections of a client address and refuses those above the limit.
func (s *server) admit(address string) bool {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.sources[address] >= maxPerSource {
		return false
	}
	s.sources[address]++
	return true
}

func (s *server) release(address string) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if s.sources[address]--; s.sources[address] == 0 {
		delete(s.sources, address)
	}
}

// write writes an event with the body of its request. One event at a time is encoded, because its text has several
// times the size of the body.
func (s *server) write(e *Event, body []byte) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	if utf8.Valid(body) {
		e.Body = string(body)
	} else {
		e.BodyRaw = base64.StdEncoding.EncodeToString(body)
	}
	if err := json.NewEncoder(s.out).Encode(e); err != nil {
		log.Printf("event not written: %v", err)
	}
	e.Body, e.BodyRaw = "", ""
}

// skipEmptyLines discards the line ends before a request line (RFC 9112, section 2.2). The end of a chunked body leaves one.
// It returns an error if no request follows.
func skipEmptyLines(r *bufio.Reader) error {
	for {
		b, err := r.Peek(1)
		if err != nil {
			return err
		}
		if b[0] != '\r' && b[0] != '\n' {
			return nil
		}
		r.Discard(1)
	}
}

// readHead returns the request line and headers, without the empty line that ends them.
func readHead(r *bufio.Reader) ([]byte, error) {
	var head []byte
	for {
		line, err := r.ReadSlice('\n')
		head = append(head, line...)
		if len(head) > maxHead {
			return head[:maxHead], errors.New("head too long")
		}
		if err != nil && !errors.Is(err, bufio.ErrBufferFull) {
			return head, err
		}
		if err == nil && len(strings.TrimRight(string(line), "\r\n")) == 0 && len(head) > len(line) {
			return head[:len(head)-len(line)], nil
		}
	}
}

// readBody reads and hashes the body, stores its first bytes in the request and gives all of it to the search for files.
func readBody(r *bufio.Reader, req *Request, e *Event, m *memory, u *uploads) error {
	var src io.Reader
	length := int64(-1)
	if strings.Contains(strings.ToLower(req.header("Transfer-Encoding")), "chunked") {
		src = httputil.NewChunkedReader(r)
	} else if v := req.header("Content-Length"); v != "" {
		n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
		if err != nil || n < 0 {
			req.Malformed = true
			return errors.New("invalid length")
		}
		src, length = io.LimitReader(r, n), n
	} else {
		return nil
	}
	sum := sha256.New()
	files := u.extractor(req)
	buffer := make([]byte, 4<<10)
	var err error
	for err == nil && e.BodyBytes < maxBody {
		var n int
		n, err = src.Read(buffer)
		sum.Write(buffer[:n])
		e.BodyBytes += int64(n)
		if files != nil && n > 0 {
			files.write(buffer[:n])
		}
		if n > 0 && !e.Truncated && len(req.Body)+n <= maxStored && m.take(n) {
			req.Body = append(req.Body, buffer[:n]...)
		} else if n > 0 {
			e.Truncated = true
		}
	}
	if files != nil {
		files.finish(err == io.EOF && (length < 0 || e.BodyBytes == length))
		e.Files = req.Files
	}
	if err == io.EOF {
		err = nil
	}
	if e.BodyBytes > 0 {
		e.BodySHA256 = hex.EncodeToString(sum.Sum(nil))
	}
	if err == nil && e.BodyBytes >= maxBody {
		err = errors.New("body too long")
	}
	return err
}

func (s *server) serve(c net.Conn, secure bool) {
	defer c.Close()
	defer func() {
		if p := recover(); p != nil {
			log.Printf("request dropped: %v", p)
		}
	}()
	id := make([]byte, 8)
	rand.Read(id)
	addr, _ := c.RemoteAddr().(*net.TCPAddr)
	base := Event{Session: hex.EncodeToString(id), TLS: secure}
	if addr != nil {
		base.SourceIP, base.SourcePort = addr.IP.String(), addr.Port
	}
	c.SetDeadline(time.Now().Add(requestTimeout))
	if t, ok := c.(*tls.Conn); ok {
		if err := t.Handshake(); err != nil {
			e := base
			e.Time, e.Answer = now(), "tls-failed"
			s.write(&e, nil)
			return
		}
		base.SNI = t.ConnectionState().ServerName
	}
	r := bufio.NewReaderSize(c, 8<<10)
	w := bufio.NewWriterSize(c, answerPiece)
	for n := 1; n <= maxRequests; n++ {
		if n > 1 {
			c.SetReadDeadline(time.Now().Add(idleTimeout))
		}
		if err := skipEmptyLines(r); err != nil {
			if n == 1 {
				e := base
				e.Time, e.Answer = now(), "no-request"
				s.write(&e, nil)
			}
			return
		}
		c.SetDeadline(time.Now().Add(requestTimeout))
		e := base
		e.Time, e.Sequence = now(), n
		head, err := readHead(r)
		req := parseHead(head)
		req.Secure = secure
		if err != nil {
			req.Malformed = true
		}
		if !req.Malformed {
			if strings.EqualFold(req.header("Expect"), "100-continue") {
				io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
			}
			err = readBody(r, req, &e, &s.bodies, s.uploads)
		}
		e.Method, e.Target, e.Version, e.Headers = req.Method, req.Target, req.Version, req.Headers
		if req.Malformed || !utf8.Valid(head) {
			e.HeadRaw = base64.StdEncoding.EncodeToString(head)
		}
		answer := s.site.answer(req, &e)
		keep := err == nil && !req.Malformed && req.Version == "HTTP/1.1" && n < maxRequests &&
			!strings.EqualFold(req.header("Connection"), "close")
		e.Status = answer.code()
		s.write(&e, req.Body)
		s.bodies.used.Add(int64(-len(req.Body)))
		req.Body = nil
		answer.encode(w, req, time.Now(), keep)
		if w.Flush() != nil || !keep {
			return
		}
	}
}

func now() string { return time.Now().UTC().Format("2006-01-02T15:04:05.000000Z") }

// listen serves the connections of one port, with TLS when it gets a configuration.
func (s *server) listen(l net.Listener, config *tls.Config) error {
	for {
		c, err := l.Accept()
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() || errors.Is(err, net.ErrClosed) {
				return err
			}
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		address, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		if !s.admit(address) {
			c.Close()
			continue
		}
		select {
		case s.slots <- struct{}{}:
			go func() {
				defer func() { s.release(address); <-s.slots }()
				if config == nil {
					s.serve(limit(c), false)
				} else {
					s.serve(tls.Server(limit(c), config), true)
				}
			}()
		default:
			s.release(address)
			c.Close()
		}
	}
}

// certificate returns a self-signed certificate for the name of the site.
func certificate(name string) (tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	start := time.Now().Add(-90 * 24 * time.Hour)
	t := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, DNSNames: []string{name},
		NotBefore: start, NotAfter: start.AddDate(10, 0, 0)}
	der, err := x509.CreateCertificate(rand.Reader, t, t, &key.PublicKey, key)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, err
}

// bind listens on the address without TCP keepalive, which Go enables with a probe every 15 s. The deadlines of a
// connection end it earlier, and gVisor sends the probes of a connection for a minute after its close.
// The listening socket gives its receive buffer to the connections, so the limit is valid before the program accepts
// them. A client sees it in the TCP window, which stays near the 64 KiB that Linux announces.
func bind(address string) (net.Listener, error) {
	config := net.ListenConfig{KeepAlive: -1, Control: func(_, _ string, c syscall.RawConn) error {
		var failed error
		err := c.Control(func(fd uintptr) {
			failed = syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_RCVBUF, receiveBuffer)
		})
		return errors.Join(err, failed)
	}}
	return config.Listen(context.Background(), "tcp", address)
}

func main() {
	persona := flag.String("persona", "/persona", "directory with persona.json and answers.json")
	plain := flag.String("http", ":8080", "address for HTTP")
	secure := flag.String("https", ":8443", "address for HTTPS. An empty value disables it.")
	kept := flag.String("uploads", "/uploads", "directory for the files from clients. An empty value disables it.")
	checking := flag.Bool("check", false, "test that the running program accepts connections, and end with 0 if it does")
	flag.Parse()
	if *checking {
		if err := check(checkTimeout, *plain, *secure); err != nil {
			log.Fatal(err)
		}
		return
	}
	site, err := loadSite(*persona)
	if err != nil {
		log.Fatal(err)
	}
	s := &server{site: site, out: os.Stdout, sources: map[string]int{}, slots: make(chan struct{}, maxConnections)}
	if *kept != "" {
		s.uploads = newUploads(*kept)
	}
	failed := make(chan error)
	l, err := bind(*plain)
	if err != nil {
		log.Fatal(err)
	}
	go func() { failed <- s.listen(checked{l}, nil) }()
	if *secure != "" {
		cert, err := certificate(site.Host)
		if err != nil {
			log.Fatal(err)
		}
		t, err := bind(*secure)
		if err != nil {
			log.Fatal(err)
		}
		config := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS10}
		go func() { failed <- s.listen(checked{t}, config) }()
	}
	log.Printf("persona %q, %d users, %d plugins", site.Host, len(site.Users), len(site.Plugins))
	log.Fatal(<-failed)
}
