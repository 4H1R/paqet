package kcp

import "testing"

func TestMostOf(t *testing.T) {
	for _, c := range []struct {
		name    string
		bytes   uint32
		packets uint64
		want    bool
	}{
		{"download alone", 3 << 20, 2700, true},
		{"upload alone, fewer ACKs", 25 << 20, 6000, true},
		{"small request", 10 << 10, 10, false},
		{"small download next to a big one", 300 << 10, 4000, false},
		{"one of three equal downloads", 3 << 20, 8000, false},
	} {
		if got := mostOf(c.bytes, c.packets); got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, got, c.want)
		}
	}
}
