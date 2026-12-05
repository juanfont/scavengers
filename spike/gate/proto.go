package main

import (
	"encoding/json"
	"fmt"
	"net"
	"time"
)

// request and reply are one JSON object each way per connection.
type request struct {
	Op        string `json:"op"` // admit, reclaim, release, status
	ID        string `json:"id,omitempty"`
	Namespace string `json:"namespace,omitempty"`
	Pod       string `json:"pod,omitempty"`
	Container string `json:"container,omitempty"`
}

type reply struct {
	OK       bool              `json:"ok"`
	Error    string            `json:"error,omitempty"`
	Open     bool              `json:"open"`
	Reason   string            `json:"reason,omitempty"`
	Inflight []string          `json:"inflight,omitempty"`
	Phases   map[string]string `json:"phases,omitempty"`
	Killed   []string          `json:"killed,omitempty"`
}

func call(socket string, req request, timeout time.Duration) (reply, error) {
	var rep reply
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return rep, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if err := json.NewEncoder(c).Encode(req); err != nil {
		return rep, err
	}
	if err := json.NewDecoder(c).Decode(&rep); err != nil {
		return rep, fmt.Errorf("reading reply: %w", err)
	}
	return rep, nil
}
