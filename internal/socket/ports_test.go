package socket

import "testing"

func TestPortsDiffer(t *testing.T) {
	var s portSet
	seen := make(map[int]bool)
	for range portCount {
		p := s.take()
		if p < portMin || p > 65535 || seen[p] {
			t.Fatalf("port %d is out of range or was handed out before", p)
		}
		seen[p] = true
	}
	s.release(40000)
	if p := s.take(); p != 40000 {
		t.Fatalf("got port %d, want 40000, the only free one", p)
	}
}
