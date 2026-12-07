package api

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"time"

	"github.com/juanfont/scavengers/internal/agent/gate"
)

const readTimeout = 10 * time.Second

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
			err := admit(gate.Admission{ID: req.ID, Namespace: req.Namespace, Pod: req.Pod, PodUID: req.PodUID})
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
			// Detached from the connection: a reclaim runs to completion
			// even if the client goes away. The reply write just fails.
			writeReply(c, h.Reclaim(context.Background()))
		case OpExec:
			serveExec(c, br, h)
		default:
			writeReply(c, unknownOp())
		}
	})
}

func serveExec(c net.Conn, br *bufio.Reader, h OwnerHandler) {
	closed := make(chan struct{})
	go func() { drain(br); close(closed) }()

	// BeginExec is not cancelled when the connection closes. If it closed
	// meanwhile, closed is already shut and EndExec runs right after.
	session, rep := h.BeginExec(context.Background())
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
	_ = c.SetReadDeadline(time.Now().Add(readTimeout))
	defer c.SetReadDeadline(time.Time{})
	var line []byte
	for {
		part, err := br.ReadSlice('\n')
		line = append(line, part...)
		if len(line) > maxLine {
			writeReply(c, Reply{Error: "bad request"})
			return req, false
		}
		if err == nil {
			break
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if len(line) == 0 {
			return req, false
		}
		break
	}
	if json.Unmarshal(line, &req) != nil {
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
