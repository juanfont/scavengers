package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"

	"github.com/juanfont/scavengers/internal/agent/gate"
)

func unknownOp() Reply { return Reply{Error: "unknown op"} }

// ServeHook serves the hook socket until Accept fails. It returns nil when
// the listener was closed.
func ServeHook(l net.Listener, admit func(gate.Admission) error) error {
	return serve(l, func(c net.Conn, br *bufio.Reader) {
		req, ok := readRequest(c, br)
		if !ok {
			return
		}
		rep := unknownOp()
		if req.Op == OpAdmit {
			err := admit(gate.Admission{ID: req.ID, Namespace: req.Namespace, Pod: req.Pod})
			if err != nil {
				rep = Reply{Error: err.Error()}
			} else {
				rep = Reply{OK: true}
			}
		}
		writeReply(c, rep)
	})
}

// ServeOwner serves the owner socket until Accept fails. It returns nil when
// the listener was closed.
func ServeOwner(l net.Listener, h OwnerHandler) error {
	return serve(l, func(c net.Conn, br *bufio.Reader) {
		req, ok := readRequest(c, br)
		if !ok {
			return
		}
		switch req.Op {
		case OpStatus:
			writeReply(c, h.Status())
		case OpPause:
			writeReply(c, h.Pause())
		case OpResume:
			writeReply(c, h.Resume())
		case OpRelease:
			writeReply(c, h.Release())
		case OpReclaim:
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			go func() { drain(br); cancel() }()
			writeReply(c, h.Reclaim(ctx))
		case OpExec:
			serveExec(c, br, h)
		default:
			writeReply(c, unknownOp())
		}
	})
}

func serveExec(c net.Conn, br *bufio.Reader, h OwnerHandler) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	closed := make(chan struct{})
	go func() { drain(br); cancel(); close(closed) }()

	session, rep := h.BeginExec(ctx)
	if session != "" {
		defer h.EndExec(session)
	}
	writeReply(c, rep)
	if !rep.OK {
		return
	}
	<-closed
}

// drain reads until the peer closes or errors.
func drain(r io.Reader) { _, _ = io.Copy(io.Discard, r) }

func serve(l net.Listener, handle func(net.Conn, *bufio.Reader)) error {
	for {
		c, err := l.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		go func() {
			defer c.Close()
			handle(c, bufio.NewReaderSize(c, 4096))
		}()
	}
}

func readRequest(c net.Conn, br *bufio.Reader) (Request, bool) {
	var req Request
	line, err := br.ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return req, false
	}
	if len(line) > maxLine || json.Unmarshal(line, &req) != nil {
		writeReply(c, Reply{Error: "bad request"})
		return req, false
	}
	return req, true
}

func writeReply(c net.Conn, rep Reply) {
	b, err := json.Marshal(rep)
	if err != nil {
		return
	}
	_, _ = c.Write(append(b, '\n'))
}
