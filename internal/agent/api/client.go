package api

import (
	"bufio"
	"context"
	"encoding/json"
	"net"
	"sync"
	"time"
)

// Client talks to one socket path, one connection per call.
type Client struct{ path string }

// Dial checks the socket is reachable and returns a client for it.
func Dial(path string) (*Client, error) {
	c, err := net.DialTimeout("unix", path, 5*time.Second)
	if err != nil {
		return nil, err
	}
	_ = c.Close()
	return &Client{path: path}, nil
}

// Do sends one request and reads one reply.
func (c *Client) Do(req Request) (Reply, error) {
	timeout := 5 * time.Second
	if req.Op == OpReclaim {
		timeout = 60 * time.Second
	}
	conn, err := net.DialTimeout("unix", c.path, timeout)
	if err != nil {
		return Reply{}, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	return roundTrip(conn, bufio.NewReader(conn), req)
}

func roundTrip(conn net.Conn, br *bufio.Reader, req Request) (Reply, error) {
	var rep Reply
	b, err := json.Marshal(req)
	if err != nil {
		return rep, err
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return rep, err
	}
	line, err := br.ReadBytes('\n')
	if err != nil {
		return rep, err
	}
	err = json.Unmarshal(line, &rep)
	return rep, err
}

// Exec opens an exec session. On a refused reply it closes the connection and
// returns the reply with a nil error. On success the machine stays held until
// release is called (or the process dies).
func (c *Client) Exec(ctx context.Context) (release func(), rep Reply, err error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.path)
	if err != nil {
		return nil, rep, err
	}
	// Unblock the round trip if ctx ends while we wait for the reply.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	rep, err = roundTrip(conn, bufio.NewReader(conn), Request{Op: OpExec})
	if !stop() {
		// ctx fired first; the connection is already closed.
		err = ctx.Err()
	}
	if err != nil {
		_ = conn.Close()
		return nil, rep, err
	}
	if !rep.OK {
		_ = conn.Close()
		return func() {}, rep, nil
	}
	var once sync.Once
	return func() { once.Do(func() { _ = conn.Close() }) }, rep, nil
}
