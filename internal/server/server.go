package server

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"paqet/internal/conf"
	"paqet/internal/flog"
	"paqet/internal/pkg/memtrim"
	"paqet/internal/route"
	"paqet/internal/stats"
	"paqet/internal/tnet"
	"paqet/internal/tnet/kcp"
)

type Server struct {
	cfg      *conf.Conf
	listener *kcp.Listener
	router   atomic.Pointer[route.Router]

	mu    sync.Mutex
	conns map[tnet.Conn]struct{} // live client sessions, for stats
}

func New(cfg *conf.Conf) (*Server, error) {
	s := &Server{cfg: cfg, conns: make(map[tnet.Conn]struct{})}
	r, err := route.New(&cfg.Access)
	if err != nil {
		return nil, err
	}
	s.router.Store(r)
	return s, nil
}

func (s *Server) Start(ctx context.Context) error {
	var users []*kcp.User
	if s.cfg.Access.Enabled() {
		var err error
		if users, err = kcp.NewUsers(s.cfg.Users); err != nil {
			return err
		}
	}
	listener, err := kcp.Listen(s.cfg.Transport.KCP, s.cfg.Network, users)
	if err != nil {
		return fmt.Errorf("could not start KCP listener: %w", err)
	}
	s.listener = listener
	flog.Infof("server listening for packets on :%d", s.cfg.Listen.Addr.Port)
	logAccess(&s.cfg.Access)

	go s.listen(ctx, listener)
	go s.watchInterface(ctx)
	go memtrim.Run(ctx, stats.Traffic)
	context.AfterFunc(ctx, func() { listener.Close() })
	if s.cfg.Log.StatsInterval > 0 {
		go stats.Run(ctx, s.cfg.Log.StatsInterval, s.sessions)
		if listener.MultiUser() {
			go s.userStats(ctx, s.cfg.Log.StatsInterval)
		}
	}
	if listener.MultiUser() {
		go s.watchThrottle(ctx)
	}

	return nil
}

func logAccess(a *conf.Access) {
	if a.Enabled() {
		names := make([]string, len(a.Users))
		for i, u := range a.Users {
			names[i] = u.Name + "→" + u.Outbound
		}
		flog.Infof("multi-user mode: %d users (%s)", len(names), strings.Join(names, ", "))
	}
	if len(a.Rules) > 0 {
		flog.Infof("routing: %d rules, %d outbounds", len(a.Rules), len(a.Outbounds))
	}
}

// Reload applies the users, outbounds and rules of cfg. Sessions of users
// that were removed or whose key changed are closed; everything else keeps
// running. Other settings need a restart.
func (s *Server) Reload(cfg *conf.Conf) error {
	if cfg.Access.Enabled() != s.listener.MultiUser() {
		return fmt.Errorf("switching between single-key and multi-user mode needs a restart")
	}
	r, err := route.New(&cfg.Access)
	if err != nil {
		return err
	}
	var users []*kcp.User
	if s.listener.MultiUser() {
		if users, err = kcp.NewUsers(cfg.Users); err != nil {
			return err
		}
	}
	s.router.Store(r)
	if users != nil {
		s.listener.SetUsers(users)
		current := make(map[*kcp.User]bool)
		for _, u := range s.listener.Users() {
			current[u] = true
		}
		var closed int
		for _, c := range s.sessions() {
			if kc, ok := c.(*kcp.Conn); ok && kc.User != nil && !current[kc.User] {
				kc.Close()
				closed++
			}
		}
		if closed > 0 {
			flog.Infof("reload closed %d sessions of removed or changed users", closed)
		}
	}
	logAccess(&cfg.Access)
	flog.Infof("configuration reloaded (users, outbounds, rules)")
	return nil
}

func (s *Server) listen(ctx context.Context, listener tnet.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return
			default:
			}
			if errors.Is(err, kcp.ErrDead) {
				// Nothing more can arrive on this socket. Exit so the service
				// manager starts a fresh server.
				flog.Fatalf("cannot receive packets any more: %v", err)
			}
			flog.Debugf("rejected a session: %v", err)
			continue
		}
		flog.Infof("accepted new connection from %s%s (local: %s)", conn.RemoteAddr(), userTag(userOf(conn)), conn.LocalAddr())

		s.track(conn, true)
		go func() {
			defer s.track(conn, false)
			defer conn.Close()
			defer s.listener.DeleteClientTCPF(conn.RemoteAddr())
			s.handleConn(ctx, conn)
		}()
	}
}

// watchInterface exits when the network interface was re-created. The packet
// sockets are bound to the old one and would stay deaf without an error.
func (s *Server) watchInterface(ctx context.Context) {
	name := s.cfg.Network.Interface_
	started := s.cfg.Network.Interface.Index
	t := time.NewTicker(5 * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if i, err := net.InterfaceByName(name); err == nil && i.Index != started {
				flog.Fatalf("network interface %s was re-created; exiting so the service restarts on the new one", name)
			}
		}
	}
}

func userOf(c tnet.Conn) string {
	if kc, ok := c.(*kcp.Conn); ok {
		return kc.UserName()
	}
	return ""
}

// userTag is " [user]" for logs, or "" in single-key mode.
func userTag(user string) string {
	if user == "" {
		return ""
	}
	return " [" + user + "]"
}

func (s *Server) track(conn tnet.Conn, add bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if add {
		s.conns[conn] = struct{}{}
	} else {
		delete(s.conns, conn)
	}
}

func (s *Server) sessions() []tnet.Conn {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]tnet.Conn, 0, len(s.conns))
	for c := range s.conns {
		out = append(out, c)
	}
	return out
}

// userStats logs sessions and wire traffic per user.
func (s *Server) userStats(ctx context.Context, interval time.Duration) {
	t := time.NewTicker(interval)
	defer t.Stop()
	type tot struct{ rx, tx uint64 }
	prev := map[*kcp.User]tot{}
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			secs := now.Sub(last).Seconds()
			last = now
			count := map[string]int{}
			for _, c := range s.sessions() {
				if u := userOf(c); u != "" && !c.IsClosed() {
					count[u]++
				}
			}
			users := slices.SortedFunc(slices.Values(s.listener.Users()), func(a, b *kcp.User) int {
				return strings.Compare(a.Name, b.Name)
			})
			next := map[*kcp.User]tot{}
			var parts []string
			for _, u := range users {
				cur := tot{u.RxBytes.Load(), u.TxBytes.Load()}
				p := prev[u]
				next[u] = cur
				if count[u.Name] == 0 && cur == p {
					continue
				}
				parts = append(parts, fmt.Sprintf("%s[sessions=%d rx=%.2fMbit/s tx=%.2fMbit/s total=%s/%s]",
					u.Name, count[u.Name],
					float64(cur.rx-p.rx)*8/secs/1e6, float64(cur.tx-p.tx)*8/secs/1e6,
					human(cur.rx), human(cur.tx)))
			}
			prev = next
			if len(parts) > 0 {
				flog.Statsf("users %s", strings.Join(parts, " "))
			}
		}
	}
}

// watchThrottle warns when packets from unknown addresses go untried, which
// means someone is sending more of them than any client would.
func (s *Server) watchThrottle(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	var prev uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if n := s.listener.Throttled(); n > prev {
				flog.Warnf("dropped %d packets from unknown addresses in the last minute without trying every key (a flood of invalid packets?); known clients are unaffected", n-prev)
				prev = n
			}
		}
	}
}

func human(b uint64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%dB", b)
	}
	div, exp := uint64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f%ciB", float64(b)/float64(div), "KMGTPE"[exp])
}
