package conf

import "testing"

func TestKCPWindowDefaults(t *testing.T) {
	for _, tc := range []struct {
		name           string
		in             KCP
		role           string
		sndwnd, rcvwnd int
	}{
		{"preset client", KCP{Mode: "fast2"}, "client", 8192, 8192},
		{"preset server", KCP{}, "server", 8192, 8192},
		{"explicit", KCP{Sndwnd: 100, Rcvwnd: 200}, "client", 100, 200},
		// Nothing limits the rate here, so the window must stay small.
		{"manual client", KCP{Mode: "manual", NoCongestion: 1}, "client", 128, 8192},
		{"manual server", KCP{Mode: "manual", NoCongestion: 1}, "server", 1024, 8192},
		{"manual, rate-based", KCP{Mode: "manual", NoCongestion: 2}, "client", 8192, 8192},
	} {
		k := tc.in
		k.setDefaults(tc.role)
		if k.Sndwnd != tc.sndwnd || k.Rcvwnd != tc.rcvwnd {
			t.Errorf("%s: windows %d/%d, want %d/%d", tc.name, k.Sndwnd, k.Rcvwnd, tc.sndwnd, tc.rcvwnd)
		}
		if k.Smuxbuf < 4*k.Streambuf {
			t.Errorf("%s: a few paused streams of %d bytes fill smuxbuf %d", tc.name, k.Streambuf, k.Smuxbuf)
		}
	}
}
