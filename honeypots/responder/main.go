// Command responder completes TCP connections, reads the first message of the client, logs it as one JSON line and
// closes. The sensor redirects all TCP ports of a range to it. The packet capture contains the port that the client
// contacted, and the address and port of the client identify the connection.
package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"log"
	"net"
	"os"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	maxMessage     = 4 << 10
	maxConnections = 2000 // More are closed at once. They remain in the packet capture.
)

// Event describes one connection.
type Event struct {
	Time       string `json:"@timestamp"`
	SourceIP   string `json:"source_ip"`
	SourcePort int    `json:"source_port"`
	Bytes      int    `json:"bytes"`
	Data       string `json:"data,omitempty"`
	DataRaw    string `json:"data_base64,omitempty"` // messages that are not UTF-8
	End        string `json:"end"`                   // data, closed, timeout or reset
	Duration   int64  `json:"duration_ms"`
}

type responder struct {
	timeout time.Duration
	mutex   sync.Mutex
	out     *json.Encoder
}

func (r *responder) serve(c net.Conn) {
	defer c.Close()
	start := time.Now()
	e := Event{Time: start.UTC().Format("2006-01-02T15:04:05.000000Z"), End: "data"}
	if a, ok := c.RemoteAddr().(*net.TCPAddr); ok {
		e.SourceIP, e.SourcePort = a.IP.String(), a.Port
	}
	c.SetDeadline(start.Add(r.timeout))
	message := make([]byte, maxMessage)
	n, err := c.Read(message)
	var ne net.Error
	switch {
	case n > 0:
		e.Bytes = n
		if utf8.Valid(message[:n]) {
			e.Data = string(message[:n])
		} else {
			e.DataRaw = base64.StdEncoding.EncodeToString(message[:n])
		}
	case errors.Is(err, io.EOF):
		e.End = "closed"
	case errors.As(err, &ne) && ne.Timeout():
		e.End = "timeout"
	default:
		e.End = "reset"
	}
	e.Duration = time.Since(start).Milliseconds()
	r.mutex.Lock()
	defer r.mutex.Unlock()
	r.out.Encode(e)
}

func (r *responder) listen(l net.Listener, limit int) error {
	slots := make(chan struct{}, limit)
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return err
		}
		if err != nil {
			log.Printf("accept: %v", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				r.serve(c)
			}()
		default:
			c.Close()
		}
	}
}

// bind listens on the address without TCP keepalive, which Go enables with a probe every 15 s. The deadlines of a
// connection end it earlier, and gVisor sends the probes of a connection for a minute after its close.
func bind(address string) (net.Listener, error) {
	config := net.ListenConfig{KeepAlive: -1}
	return config.Listen(context.Background(), "tcp", address)
}

func main() {
	address := flag.String("listen", ":30000", "address to listen on")
	timeout := flag.Duration("timeout", 5*time.Second, "time to wait for the first message")
	checking := flag.Bool("check", false, "test that the running program accepts connections, and end with 0 if it does")
	flag.Parse()
	if *checking {
		if err := check(checkTimeout, *address); err != nil {
			log.Fatal(err)
		}
		return
	}
	l, err := bind(*address)
	if err != nil {
		log.Fatal(err)
	}
	r := &responder{timeout: *timeout, out: json.NewEncoder(os.Stdout)}
	log.Fatal(r.listen(checked{l}, maxConnections))
}
