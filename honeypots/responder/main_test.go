package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net"
	"syscall"
	"testing"
	"time"
)

func exchange(t *testing.T, limit int, client func(*net.TCPConn)) []Event {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	r := &responder{timeout: 200 * time.Millisecond, out: json.NewEncoder(&out)}
	go r.listen(l, limit)
	c, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	client(c.(*net.TCPConn))
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	if answer, err := io.ReadAll(c); len(answer) > 0 {
		t.Errorf("unexpected answer %q (%v)", answer, err)
	}
	c.Close()
	l.Close()
	time.Sleep(50 * time.Millisecond)
	r.mutex.Lock()
	defer r.mutex.Unlock()
	var events []Event
	for d := json.NewDecoder(&out); d.More(); {
		var e Event
		if err := d.Decode(&e); err != nil {
			t.Fatal(err)
		}
		events = append(events, e)
	}
	return events
}

func TestEvents(t *testing.T) {
	for name, c := range map[string]struct {
		client         func(*net.TCPConn)
		end, data, raw string
	}{
		"text":    {func(c *net.TCPConn) { c.Write([]byte("GET / HTTP/1.0\r\n\r\n")) }, "data", "GET / HTTP/1.0\r\n\r\n", ""},
		"binary":  {func(c *net.TCPConn) { c.Write([]byte{0x16, 0x03, 0xff}) }, "data", "", "FgP/"},
		"closed":  {func(c *net.TCPConn) { c.CloseWrite() }, "closed", "", ""},
		"timeout": {func(c *net.TCPConn) {}, "timeout", "", ""},
	} {
		events := exchange(t, 10, c.client)
		if len(events) != 1 || events[0].End != c.end || events[0].Data != c.data || events[0].DataRaw != c.raw {
			t.Errorf("%s: %+v", name, events)
		}
	}
}

func TestConnectionLimit(t *testing.T) {
	if events := exchange(t, 0, func(*net.TCPConn) {}); len(events) != 0 {
		t.Errorf("connection above the limit was served: %+v", events)
	}
}

func TestConnectionsHaveNoKeepalive(t *testing.T) {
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
	enabled := -1
	if err := raw.Control(func(fd uintptr) {
		enabled, _ = syscall.GetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_KEEPALIVE)
	}); err != nil {
		t.Fatal(err)
	}
	if enabled != 0 {
		t.Fatalf("SO_KEEPALIVE is %d", enabled)
	}
}
