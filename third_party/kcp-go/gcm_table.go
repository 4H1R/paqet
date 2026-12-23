package kcp

// paqet patch: AES-GCM for CPUs without carry-less multiplication.
//
// Go's AES-GCM is fast only if the CPU offers both AES and carry-less
// multiplication. Without the second it falls back to code that handles one
// block at a time and authenticates 4 bits at a time, about 60 MB/s. Many
// virtual servers are in that position: QEMU's and Proxmox's generic CPU
// models pass AES through but not PCLMULQDQ.
//
// This version leaves encryption to crypto/cipher's CTR mode, which uses the
// AES instructions, and authenticates 16 bytes per step from tables of 64 KB
// per key. The output is standard AES-GCM. Like Go's own fallback it looks up
// secret-dependent table entries, so it is not constant time.

import (
	"crypto/cipher"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"runtime"

	"golang.org/x/sys/cpu"
)

// hasFastGCM reports whether crypto/cipher's AES-GCM uses CPU instructions
// here. The conditions are those of crypto/internal/fips140/aes/gcm. Only
// architectures on which newTableGCM was measured to be faster say no.
func hasFastGCM() bool {
	switch {
	case runtime.GOARCH == "amd64":
		return cpu.X86.HasAES && cpu.X86.HasPCLMULQDQ && cpu.X86.HasSSE41 && cpu.X86.HasSSSE3
	case runtime.GOARCH == "arm64" && runtime.GOOS == "linux":
		return cpu.ARM64.HasAES && cpu.ARM64.HasPMULL
	}
	return true
}

const (
	gcmBlock = 16
	gcmNonce = 12
	gcmTag   = 16

	// Up to this size, encrypting block by block costs less than setting up
	// a CTR stream. Most ACK packets are below it.
	gcmShort = 6 * gcmBlock
)

var errGCMOpen = errors.New("cipher: message authentication failed")

// gf128 is an element of GCM's field, as the big-endian halves of a block:
// the first bit of the block is the top bit of hi.
type gf128 struct{ hi, lo uint64 }

// mulX multiplies by x: a shift towards the last bit of the block.
func (a gf128) mulX() gf128 {
	carry := -(a.lo & 1)
	return gf128{a.hi>>1 ^ carry&(0xe1<<56), a.lo>>1 | a.hi<<63}
}

type tableGCM struct {
	block cipher.Block
	// t[i][b] is H times the block that holds b at byte i and is zero
	// elsewhere.
	t [gcmBlock][256]gf128
}

// newTableGCM returns AES-GCM with the standard nonce and tag sizes.
func newTableGCM(block cipher.Block) cipher.AEAD {
	g := &tableGCM{block: block}
	var h [gcmBlock]byte
	block.Encrypt(h[:], h[:])
	p := gf128{binary.BigEndian.Uint64(h[:]), binary.BigEndian.Uint64(h[8:])}
	for i := range g.t {
		t := &g.t[i]
		for bit := 0x80; bit > 0; bit >>= 1 {
			t[bit] = p
			p = p.mulX()
		}
		for b := 1; b < 256; b++ {
			low := b & -b
			t[b] = gf128{t[b^low].hi ^ t[low].hi, t[b^low].lo ^ t[low].lo}
		}
	}
	return g
}

func (g *tableGCM) NonceSize() int { return gcmNonce }
func (g *tableGCM) Overhead() int  { return gcmTag }

// step returns (hi, lo) times H.
func (g *tableGCM) step(hi, lo uint64) (uint64, uint64) {
	t := &g.t
	e0, e1 := &t[0][byte(hi>>56)], &t[1][byte(hi>>48)]
	e2, e3 := &t[2][byte(hi>>40)], &t[3][byte(hi>>32)]
	e4, e5 := &t[4][byte(hi>>24)], &t[5][byte(hi>>16)]
	e6, e7 := &t[6][byte(hi>>8)], &t[7][byte(hi)]
	e8, e9 := &t[8][byte(lo>>56)], &t[9][byte(lo>>48)]
	e10, e11 := &t[10][byte(lo>>40)], &t[11][byte(lo>>32)]
	e12, e13 := &t[12][byte(lo>>24)], &t[13][byte(lo>>16)]
	e14, e15 := &t[14][byte(lo>>8)], &t[15][byte(lo)]
	return e0.hi ^ e1.hi ^ e2.hi ^ e3.hi ^ e4.hi ^ e5.hi ^ e6.hi ^ e7.hi ^
			e8.hi ^ e9.hi ^ e10.hi ^ e11.hi ^ e12.hi ^ e13.hi ^ e14.hi ^ e15.hi,
		e0.lo ^ e1.lo ^ e2.lo ^ e3.lo ^ e4.lo ^ e5.lo ^ e6.lo ^ e7.lo ^
			e8.lo ^ e9.lo ^ e10.lo ^ e11.lo ^ e12.lo ^ e13.lo ^ e14.lo ^ e15.lo
}

// absorb adds data, padded with zeros to whole blocks, to the hash.
func (g *tableGCM) absorb(hi, lo uint64, data []byte) (uint64, uint64) {
	for len(data) >= gcmBlock {
		hi ^= binary.BigEndian.Uint64(data)
		lo ^= binary.BigEndian.Uint64(data[8:])
		hi, lo = g.step(hi, lo)
		data = data[gcmBlock:]
	}
	if len(data) > 0 {
		var last [gcmBlock]byte
		copy(last[:], data)
		hi ^= binary.BigEndian.Uint64(last[:])
		lo ^= binary.BigEndian.Uint64(last[8:])
		hi, lo = g.step(hi, lo)
	}
	return hi, lo
}

// tag authenticates ciphertext and ad. ctr holds the nonce; its counter is
// overwritten.
func (g *tableGCM) tag(ctr *[gcmBlock]byte, ciphertext, ad []byte) (tag [gcmTag]byte) {
	hi, lo := g.absorb(0, 0, ad)
	hi, lo = g.absorb(hi, lo, ciphertext)
	hi, lo = g.step(hi^uint64(len(ad))*8, lo^uint64(len(ciphertext))*8)

	binary.BigEndian.PutUint32(ctr[gcmNonce:], 1)
	g.block.Encrypt(tag[:], ctr[:])
	binary.BigEndian.PutUint64(tag[:], binary.BigEndian.Uint64(tag[:])^hi)
	binary.BigEndian.PutUint64(tag[8:], binary.BigEndian.Uint64(tag[8:])^lo)
	return tag
}

// crypt encrypts or decrypts src into dst. ctr holds the nonce; its counter
// is overwritten.
func (g *tableGCM) crypt(ctr *[gcmBlock]byte, dst, src []byte) {
	binary.BigEndian.PutUint32(ctr[gcmNonce:], 2)
	if len(src) > gcmShort {
		// CTR carries into the nonce only after 2^32 blocks, which Seal and
		// Open rule out.
		cipher.NewCTR(g.block, ctr[:]).XORKeyStream(dst, src)
		return
	}
	var mask [gcmBlock]byte
	for n := uint32(3); len(src) > 0; n++ {
		g.block.Encrypt(mask[:], ctr[:])
		k := subtle.XORBytes(dst, src, mask[:])
		dst, src = dst[k:], src[k:]
		binary.BigEndian.PutUint32(ctr[gcmNonce:], n)
	}
}

func (g *tableGCM) check(nonce []byte, n int) {
	if len(nonce) != gcmNonce {
		panic("kcp: incorrect GCM nonce length")
	}
	if uint64(n) > (1<<32-2)*gcmBlock {
		panic("kcp: message too large for GCM")
	}
}

func (g *tableGCM) Seal(dst, nonce, plaintext, ad []byte) []byte {
	g.check(nonce, len(plaintext))
	var ctr [gcmBlock]byte
	copy(ctr[:], nonce)
	ret, out := extendSlice(dst, len(plaintext)+gcmTag)
	g.crypt(&ctr, out[:len(plaintext)], plaintext)
	tag := g.tag(&ctr, out[:len(plaintext)], ad)
	copy(out[len(plaintext):], tag[:])
	return ret
}

func (g *tableGCM) Open(dst, nonce, ciphertext, ad []byte) ([]byte, error) {
	g.check(nonce, len(ciphertext))
	if len(ciphertext) < gcmTag {
		return nil, errGCMOpen
	}
	n := len(ciphertext) - gcmTag
	var ctr [gcmBlock]byte
	copy(ctr[:], nonce)
	want := g.tag(&ctr, ciphertext[:n], ad)
	if subtle.ConstantTimeCompare(want[:], ciphertext[n:]) != 1 {
		return nil, errGCMOpen
	}
	ret, out := extendSlice(dst, n)
	g.crypt(&ctr, out, ciphertext[:n])
	return ret, nil
}

// extendSlice returns b with n more bytes, and those bytes, reusing b's
// memory if it has room.
func extendSlice(b []byte, n int) (all, added []byte) {
	if total := len(b) + n; cap(b) >= total {
		all = b[:total]
	} else {
		all = make([]byte, total)
		copy(all, b)
	}
	return all, all[len(b):]
}
