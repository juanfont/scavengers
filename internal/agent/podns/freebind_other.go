//go:build !linux

package podns

import "syscall"

func freebind(_, _ string, _ syscall.RawConn) error { return nil }
