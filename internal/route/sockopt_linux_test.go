package route

import (
	"context"
	"net"
	"os"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"

	"paqet/internal/conf"
)

// Needs root (CAP_NET_ADMIN for SO_MARK, CAP_NET_RAW for SO_BINDTODEVICE).
func TestDirectSetsMarkAndInterface(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	o := newDirect(&conf.Outbound{Name: "d", Type: "direct", Interface: "lo", Mark: 0x50})
	for _, network := range []string{TCP, UDP} {
		var c net.Conn
		var err error
		if network == TCP {
			c, err = o.DialTCP(context.Background(), "u", echoTCP(t))
		} else {
			c, err = o.DialUDP(context.Background(), "u", echoUDP(t))
		}
		if err != nil {
			t.Fatal(err)
		}
		sc, err := c.(interface {
			SyscallConn() (syscall.RawConn, error)
		}).SyscallConn()
		if err != nil {
			t.Fatal(err)
		}
		var mark int
		var dev string
		sc.Control(func(fd uintptr) {
			mark, _ = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK)
			dev, _ = unix.GetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE)
		})
		c.Close()
		if mark != 0x50 || dev != "lo" {
			t.Fatalf("%s: mark=%#x dev=%q", network, mark, dev)
		}
	}
}
