package socket

import (
	"errors"
	"testing"
)

// A full interface queue must look like packet loss, not like a dead socket:
// kcp-go gives up a session on the first send error it sees.
func TestQueueFull(t *testing.T) {
	for msg, want := range map[string]bool{
		"send: No buffer space available": true,
		"send: Network is down":           false,
		"send: Message too long":          false,
	} {
		if got := queueFull(errors.New(msg)); got != want {
			t.Errorf("queueFull(%q) = %v, want %v", msg, got, want)
		}
	}
}
