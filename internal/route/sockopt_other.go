//go:build !linux

package route

import (
	"errors"
	"syscall"
)

func socketControl(string, uint32) func(string, string, syscall.RawConn) error {
	return func(string, string, syscall.RawConn) error {
		return errors.New("outbound interface and mark are only supported on Linux")
	}
}
