package socket

import (
	"math/rand"
	"sync"
)

const (
	portMin   = 32768
	portCount = 32768
)

// portSet hands out random source ports that differ from each other. Two
// connections of one process on the same port look the same to the server,
// which leaves one of them dead.
type portSet struct {
	mu   sync.Mutex
	used map[int]struct{}
}

var ports portSet

// take returns a random port that is not in use. If all are, it returns one of
// those.
func (s *portSet) take() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.used == nil {
		s.used = make(map[int]struct{})
	}
	start := rand.Intn(portCount)
	for i := range portCount {
		p := portMin + (start+i)%portCount
		if _, ok := s.used[p]; !ok {
			s.used[p] = struct{}{}
			return p
		}
	}
	return portMin + start
}

func (s *portSet) release(p int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.used, p)
}
