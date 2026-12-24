package socket

import (
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/conf"
)

// PacketConn is a net.PacketConn over raw TCP frames.
//
// It also implements kcp-go's PacketPusher, which kcp-go prefers over
// ReadFrom: a goroutine decodes each frame and hands kcp-go the payload
// straight from the capture buffer.
type PacketConn struct {
	local         *Addr
	send          *sendHandle
	recv          *recvHandle
	readDeadline  atomic.Value
	writeDeadline atomic.Value

	recvFn  atomic.Pointer[func([]byte, net.Addr, error)]
	pushMu  sync.Mutex
	pushing bool // guarded by pushMu

	closeOnce sync.Once
	ownPort   int // to give back to ports on Close; 0 if configured
}

// New opens a PacketConn on cfg. A zero cfg.Port is replaced with a random
// one that no other open PacketConn of this process has.
func New(cfg *conf.Network) (*PacketConn, error) {
	ownPort := 0
	if cfg.Port == 0 {
		ownPort = ports.take()
		cfg.Port = ownPort
	}
	rx, tx, err := openBackend(cfg)
	if err != nil {
		ports.release(ownPort)
		return nil, err
	}
	return &PacketConn{
		local: localAddr(cfg),
		send:  newSendHandle(cfg, tx),
		recv:  newRecvHandle(rx, cfg.Port),

		ownPort: ownPort,
	}, nil
}

// LastReceived is when the last payload arrived; zero if none has.
func (c *PacketConn) LastReceived() time.Time {
	if ns := c.recv.last.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return time.Time{}
}

// ReceiveRate returns about how many payloads per second arrive currently.
// Sent data counts too, by its acknowledgments.
func (c *PacketConn) ReceiveRate() int {
	return c.recv.recent.perSecond(time.Now().UnixNano())
}

// Received returns how many payloads have arrived.
func (c *PacketConn) Received() uint64 { return c.recv.recent.total.Load() }

// ForgetReceiveRate starts ReceiveRate over, for when what was received is
// known to have ended. Traffic that goes on shows up again within moments.
func (c *PacketConn) ForgetReceiveRate() { c.recv.recent.reset() }

// localAddr is the configured source address (IPv4 preferred) on cfg.Port.
func localAddr(cfg *conf.Network) *Addr {
	ip := net.IPv4zero
	if cfg.IPv4.Addr != nil {
		ip = cfg.IPv4.Addr.IP
	} else if cfg.IPv6.Addr != nil {
		ip = cfg.IPv6.Addr.IP
	}
	return NewAddr(ip, cfg.Port)
}

// SetPacketReceiver implements kcp-go's PacketPusher. fn is never called
// concurrently, and b is only valid during the call.
func (c *PacketConn) SetPacketReceiver(fn func(b []byte, addr net.Addr, err error)) {
	if fn == nil {
		c.recvFn.Store(nil)
		c.recv.src.wake()
		return
	}
	c.recvFn.Store(&fn)
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	if !c.pushing {
		c.pushing = true
		go c.pushLoop()
	}
}

// MorePending reports whether another packet is already waiting. It may only
// be called by the packet receiver, about the time after the current packet;
// kcp-go uses it to acknowledge several packets at once.
func (c *PacketConn) MorePending() bool { return c.recv.src.pending() }

func (c *PacketConn) pushLoop() {
	for {
		fn := c.recvFn.Load()
		if fn == nil {
			if c.stopPushing() {
				return
			}
			continue
		}
		err := c.recv.read(func(p []byte, from *Addr) { (*fn)(p, from, nil) })
		if err == nil || skippable(err) {
			continue
		}
		if fn := c.recvFn.Load(); fn != nil {
			(*fn)(nil, nil, err)
		}
		c.pushMu.Lock()
		c.pushing = false
		c.pushMu.Unlock()
		return
	}
}

// stopPushing ends the push loop unless a receiver was set meanwhile.
func (c *PacketConn) stopPushing() bool {
	c.pushMu.Lock()
	defer c.pushMu.Unlock()
	if c.recvFn.Load() != nil {
		return false
	}
	c.pushing = false
	return true
}

// ReadFrom copies the next payload into data. It must not be used while a
// packet receiver is set.
func (c *PacketConn) ReadFrom(data []byte) (n int, addr net.Addr, err error) {
	for {
		if deadlinePassed(&c.readDeadline) {
			return 0, nil, os.ErrDeadlineExceeded
		}
		err := c.recv.read(func(p []byte, from *Addr) {
			n, addr = copy(data, p), from
		})
		if !skippable(err) {
			return n, addr, err
		}
	}
}

func (c *PacketConn) WriteTo(data []byte, addr net.Addr) (n int, err error) {
	if deadlinePassed(&c.writeDeadline) {
		return 0, os.ErrDeadlineExceeded
	}
	dst, ok := AddrOf(addr)
	if !ok {
		return 0, net.InvalidAddrError("invalid address")
	}
	if err := c.send.write(data, dst); err != nil {
		return 0, err
	}
	return len(data), nil
}

func deadlinePassed(v *atomic.Value) bool {
	d, ok := v.Load().(time.Time)
	return ok && !d.IsZero() && !time.Now().Before(d)
}

func (c *PacketConn) Close() error {
	c.closeOnce.Do(func() {
		c.recv.close()
		c.send.close()
		ports.release(c.ownPort)
	})
	return nil
}

func (c *PacketConn) LocalAddr() net.Addr {
	if c.local == nil {
		return nil // never wrap a nil *Addr: its String would panic
	}
	return c.local
}

func (c *PacketConn) SetDeadline(t time.Time) error {
	c.readDeadline.Store(t)
	c.writeDeadline.Store(t)
	return nil
}

func (c *PacketConn) SetReadDeadline(t time.Time) error {
	c.readDeadline.Store(t)
	return nil
}

func (c *PacketConn) SetWriteDeadline(t time.Time) error {
	c.writeDeadline.Store(t)
	return nil
}

func (c *PacketConn) SetDSCP(int) error { return nil }

func (c *PacketConn) SetClientTCPF(addr net.Addr, f []conf.TCPF) {
	c.send.setClientTCPF(addr, f)
}

func (c *PacketConn) DeleteClientTCPF(addr net.Addr) {
	c.send.deleteClientTCPF(addr)
}
