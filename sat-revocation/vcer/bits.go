package vcer

import (
	"encoding/hex"
	"fmt"
	"strings"
)

// Depth is the tree height in bits; leaves are addressed by their full
// SHA-256 value, exactly like VCER's hash_depth = 256 configuration.
const Depth = 256

// pos is a 256-bit big-endian integer: VCER's hashf.get_int(hash).
type pos [32]byte

// posOf mirrors hashf.get_int: hex string -> integer, empty string -> 0.
func posOf(h string) pos {
	var p pos
	if h == "" {
		return p
	}
	b, err := hex.DecodeString(h)
	if err != nil || len(b) > 32 {
		panic(fmt.Sprintf("vcer: invalid hash %q", h))
	}
	copy(p[32-len(b):], b)
	return p
}

// bit returns bit i counted from the least significant bit (Python: (x >> i) & 1).
func (p pos) bit(i int) int {
	return int(p[31-i/8]>>(uint(i)%8)) & 1
}

func (p pos) withBit(i int, v int) pos {
	mask := byte(1) << (uint(i) % 8)
	if v == 1 {
		p[31-i/8] |= mask
	} else {
		p[31-i/8] &^= mask
	}
	return p
}

// normalize clears the low (Depth - depth) bits, the key VCER uses for an
// inner node at the given depth (0 = root, Depth = leaf).
func (p pos) normalize(depth int) pos {
	for i := 0; i < Depth-depth; i++ {
		p[31-i/8] &^= 1 << (uint(i) % 8)
	}
	return p
}

func (p pos) xor(q pos) pos {
	for i := range p {
		p[i] ^= q[i]
	}
	return p
}

func (p pos) and(q pos) pos {
	for i := range p {
		p[i] &= q[i]
	}
	return p
}

// Bitmap is VCER's path_bm: bit i (from the LSB) is set when the sibling at
// leaf-distance i is non-empty and therefore present in the PoI list.
type Bitmap = pos

// BitmapHex encodes a bitmap like Python's '%x' of the integer ('0' for zero).
func BitmapHex(b Bitmap) string {
	s := strings.TrimLeft(hex.EncodeToString(b[:]), "0")
	if s == "" {
		return "0"
	}
	return s
}

// ParseBitmap is the inverse of BitmapHex.
func ParseBitmap(s string) (Bitmap, error) {
	var b Bitmap
	if s == "" || s == "0" {
		return b, nil
	}
	if len(s)%2 == 1 {
		s = "0" + s
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) > 32 {
		return b, fmt.Errorf("vcer: invalid bitmap %q", s)
	}
	copy(b[32-len(raw):], raw)
	return b, nil
}
