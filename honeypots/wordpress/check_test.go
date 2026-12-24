package main

import (
	"net"
	"testing"
	"time"
)

// client is a connection with the address of a client outside the pod.
type client struct{ net.Conn }

func (client) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(203, 0, 113, 5), Port: 40000} }

// outside is a listener whose connections have the address of a client outside the pod.
type outside struct{ net.Listener }

func (l outside) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return client{c}, nil
}

func listener(t *testing.T) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	return l
}

func TestCheckPassesAndReachesNoProgram(t *testing.T) {
	l := listener(t)
	taken := make(chan net.Conn, 1)
	go func() {
		for {
			c, err := checked{l}.Accept()
			if err != nil {
				return
			}
			taken <- c
		}
	}()
	if err := check(time.Second, l.Addr().String(), ""); err != nil {
		t.Fatalf("check of a program that accepts: %v", err)
	}
	select {
	case c := <-taken:
		t.Errorf("the program got the connection of the check from %s", c.RemoteAddr())
	case <-time.After(100 * time.Millisecond):
	}
}

func TestCheckFailsWithoutAccept(t *testing.T) {
	l := listener(t)
	if err := check(200*time.Millisecond, l.Addr().String()); err == nil {
		t.Error("check passed although the program accepts no connection")
	}
	address := l.Addr().String()
	l.Close()
	if err := check(200*time.Millisecond, address); err == nil {
		t.Error("check passed although the port is closed")
	}
}

func TestConnectionsOfClientsReachTheProgram(t *testing.T) {
	l := listener(t)
	go net.Dial("tcp", l.Addr().String())
	l.(*net.TCPListener).SetDeadline(time.Now().Add(2 * time.Second))
	c, err := checked{outside{l}}.Accept()
	if err != nil {
		t.Fatalf("the connection of a client was not returned: %v", err)
	}
	c.Close()
}
