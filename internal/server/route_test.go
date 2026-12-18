package server

import (
	"net"
	"testing"

	"github.com/goccy/go-yaml"

	"paqet/internal/conf"
	"paqet/internal/route"
)

type fakeStrm struct{ net.Conn }

func (fakeStrm) SID() int             { return 1 }
func (fakeStrm) RemoteAddr() net.Addr { return &net.TCPAddr{} }

// The stream handlers must route with the network names rules use.
func TestRouteForMatchesNetworkRules(t *testing.T) {
	var a conf.Access
	if err := yaml.Unmarshal([]byte(`
rules:
  - {network: udp, outbound: block}
  - {network: tcp, port: 8081, redirect: ":8080"}
`), &a); err != nil {
		t.Fatal(err)
	}
	if errs := conf.ValidateAccess(&a, nil); len(errs) > 0 {
		t.Fatal(errs)
	}
	r, err := route.New(&a)
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{}
	s.router.Store(r)

	if d, ok := s.routeFor(fakeStrm{}, "", route.UDP, "1.2.3.4:53"); !ok || d.Outbound.Name() != "block" {
		t.Errorf("UDP went to %s, want block", d.Outbound.Name())
	}
	if d, ok := s.routeFor(fakeStrm{}, "", route.TCP, "1.2.3.4:8081"); !ok || d.Addr != "1.2.3.4:8080" || d.Outbound.Name() != "direct" {
		t.Errorf("TCP went to %s %s, want direct 1.2.3.4:8080", d.Outbound.Name(), d.Addr)
	}
}
