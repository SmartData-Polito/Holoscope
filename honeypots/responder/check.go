package main

import (
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

// checkTimeout is the time that the check waits for one port.
const checkTimeout = 3 * time.Second

// checked is a listener that keeps the connections of the check away from the program. A connection from a loopback
// address comes from inside the pod: the packets of clients have their public address. Accept closes it at once, so it
// takes no place of a client and writes no event.
type checked struct{ net.Listener }

func (l checked) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return c, err
		}
		if a, ok := c.RemoteAddr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() {
			return c, nil
		}
		c.Close()
	}
}

// check connects to the port of each listening address on loopback and waits until the program closes the connection.
// It returns an error when a port accepts no connection, or when the program does not take the connection in time.
func check(timeout time.Duration, addresses ...string) error {
	for _, address := range addresses {
		if address == "" {
			continue
		}
		_, port, err := net.SplitHostPort(address)
		if err != nil {
			return err
		}
		c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", port), timeout)
		if err != nil {
			return err
		}
		c.SetDeadline(time.Now().Add(timeout))
		_, err = c.Read(make([]byte, 1))
		c.Close()
		if !errors.Is(err, io.EOF) {
			return fmt.Errorf("port %s: the program has not taken the connection: %v", port, err)
		}
	}
	return nil
}
