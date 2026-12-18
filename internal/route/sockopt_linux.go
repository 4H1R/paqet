package route

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// socketControl binds sockets to iface and/or sets their firewall mark.
// Binding to a device routes through it even without a route in the main
// table (a WireGuard interface with Table = off); a mark selects a policy
// routing table (ip rule add fwmark ...).
func socketControl(iface string, mark uint32) func(string, string, syscall.RawConn) error {
	return func(_, _ string, c syscall.RawConn) error {
		var serr error
		err := c.Control(func(fd uintptr) {
			if mark != 0 {
				if serr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); serr != nil {
					return
				}
			}
			if iface != "" {
				serr = unix.BindToDevice(int(fd), iface)
			}
		})
		if err != nil {
			return err
		}
		return serr
	}
}
