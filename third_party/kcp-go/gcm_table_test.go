package kcp

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"fmt"
	"math/rand/v2"
	"testing"
)

func gcmPair(t testing.TB, key []byte) (std, table cipher.AEAD) {
	t.Helper()
	block, err := aes.NewCipher(key)
	if err != nil {
		t.Fatal(err)
	}
	if std, err = cipher.NewGCM(block); err != nil {
		t.Fatal(err)
	}
	return std, newTableGCM(block)
}

func randBytes(rng *rand.ChaCha8, n int) []byte {
	b := make([]byte, n)
	rng.Read(b)
	return b
}

// Both implementations must produce the same bytes and open each other's.
func TestTableGCMMatchesStdlib(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{1})
	for _, keyLen := range []int{16, 24, 32} {
		for range 4 {
			std, table := gcmPair(t, randBytes(rng, keyLen))
			for n := range 1600 {
				nonce, plain := randBytes(rng, 12), randBytes(rng, n)
				var ad []byte
				if n%3 == 0 {
					ad = randBytes(rng, n%53)
				}
				want := std.Seal(nil, nonce, plain, ad)
				if got := table.Seal(nil, nonce, plain, ad); !bytes.Equal(got, want) {
					t.Fatalf("key %d, %d bytes: Seal differs", keyLen, n)
				}
				got, err := table.Open(nil, nonce, want, ad)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("key %d, %d bytes: Open: %v", keyLen, n, err)
				}
			}
		}
	}
}

// The transport seals and opens in place, behind a nonce in the same buffer.
func TestTableGCMInPlace(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{2})
	std, table := gcmPair(t, randBytes(rng, 16))
	for _, n := range []int{0, 1, 24, 96, 97, 1300} {
		buf := make([]byte, 12+n, 12+n+16)
		rng.Read(buf)
		plain := bytes.Clone(buf[12:])
		want := std.Seal(bytes.Clone(buf[:12]), buf[:12], plain, nil)
		got := table.Seal(buf[:12], buf[:12], buf[12:], nil)
		if &got[0] != &buf[0] || !bytes.Equal(got, want) {
			t.Fatalf("%d bytes: in-place Seal differs", n)
		}
		opened, err := table.Open(got[12:12], got[:12], got[12:], nil)
		if err != nil || !bytes.Equal(opened, plain) {
			t.Fatalf("%d bytes: in-place Open: %v", n, err)
		}
		// Too little room: the result must move and keep the prefix.
		moved := table.Seal(want[:12:12], want[:12], plain, nil)
		if !bytes.Equal(moved, want) {
			t.Fatalf("%d bytes: Seal into a full slice differs", n)
		}
	}
}

func TestTableGCMRejects(t *testing.T) {
	rng := rand.NewChaCha8([32]byte{3})
	_, table := gcmPair(t, randBytes(rng, 16))
	nonce, ad := randBytes(rng, 12), []byte("ad")
	sealed := table.Seal(nil, nonce, randBytes(rng, 100), ad)
	for i := range sealed {
		bad := bytes.Clone(sealed)
		bad[i] ^= 1 << (i % 8)
		if _, err := table.Open(nil, nonce, bad, ad); err == nil {
			t.Fatalf("a changed byte %d was accepted", i)
		}
	}
	for n := range gcmTag + 1 {
		if _, err := table.Open(nil, nonce, sealed[:n], ad); err == nil {
			t.Fatalf("%d bytes were accepted", n)
		}
	}
	if _, err := table.Open(nil, nonce, sealed, nil); err == nil {
		t.Fatal("wrong additional data was accepted")
	}
}

// To see what the standard library does without the instructions, run with
// GODEBUG=cpu.pclmulqdq=off (amd64) or GODEBUG=cpu.pmull=off (arm64).
func BenchmarkGCM(b *testing.B) {
	std, table := gcmPair(b, make([]byte, 16))
	for _, v := range []struct {
		name string
		aead cipher.AEAD
	}{{"stdlib", std}, {"table", table}} {
		for _, n := range []int{24, 1300} {
			b.Run(fmt.Sprintf("%s/%d", v.name, n), func(b *testing.B) {
				buf, nonce := make([]byte, n, n+16), make([]byte, 12)
				b.SetBytes(int64(n))
				b.ReportAllocs()
				for b.Loop() {
					v.aead.Seal(buf[:0], nonce, buf[:n], nil)
				}
			})
		}
	}
}
