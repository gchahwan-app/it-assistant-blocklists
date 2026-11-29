// Package packs reads and writes block-list packs.
//
// A pack is a sorted list of 6-byte domain fingerprints (the first six bytes
// of SHA-256 of the lower-case domain). A domain is in a pack when it, or any
// parent domain, has its fingerprint in the list. Fingerprints keep the files
// small and mean a pack cannot be read back as a list of websites.
package packs

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"os"
	"sort"
)

const (
	Magic   = "ITAP1\n"
	KeySize = 6
	header  = len(Magic) + 4
)

// Key is one domain fingerprint.
type Key [KeySize]byte

// KeyOf returns the fingerprint of a lower-case domain with no trailing dot.
func KeyOf(domain string) Key {
	s := sha256.Sum256([]byte(domain))
	var k Key
	copy(k[:], s[:KeySize])
	return k
}

// Pack is a loaded block list.
type Pack struct {
	data  []byte // count records of KeySize bytes, sorted
	count int
}

func (p *Pack) Count() int {
	if p == nil {
		return 0
	}
	return p.count
}

// Has reports whether the fingerprint is in the pack.
func (p *Pack) Has(k Key) bool {
	if p == nil || p.count == 0 {
		return false
	}
	i := sort.Search(p.count, func(i int) bool {
		return bytes.Compare(p.data[i*KeySize:(i+1)*KeySize], k[:]) >= 0
	})
	return i < p.count && bytes.Equal(p.data[i*KeySize:(i+1)*KeySize], k[:])
}

// Parse checks and loads pack bytes.
func Parse(b []byte) (*Pack, error) {
	if len(b) < header || string(b[:len(Magic)]) != Magic {
		return nil, errors.New("not a block-list pack")
	}
	n := int(binary.BigEndian.Uint32(b[len(Magic):header]))
	if n < 0 || len(b) != header+n*KeySize {
		return nil, errors.New("block-list pack is the wrong size")
	}
	d := b[header:]
	for i := 1; i < n; i++ {
		if bytes.Compare(d[(i-1)*KeySize:i*KeySize], d[i*KeySize:(i+1)*KeySize]) >= 0 {
			return nil, errors.New("block-list pack is not sorted")
		}
	}
	return &Pack{data: d, count: n}, nil
}

// Load reads a pack file.
func Load(path string) (*Pack, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(b)
}

// Build makes pack bytes from a set of domains. It returns the bytes and the
// number of distinct fingerprints.
func Build(domains map[string]struct{}) ([]byte, int) {
	keys := make([]Key, 0, len(domains))
	for d := range domains {
		keys = append(keys, KeyOf(d))
	}
	sort.Slice(keys, func(i, j int) bool { return bytes.Compare(keys[i][:], keys[j][:]) < 0 })
	out := make([]byte, header, header+len(keys)*KeySize)
	copy(out, Magic)
	n := 0
	var last Key
	for i, k := range keys {
		if i > 0 && k == last {
			continue
		}
		out = append(out, k[:]...)
		last = k
		n++
	}
	binary.BigEndian.PutUint32(out[len(Magic):header], uint32(n))
	return out, n
}
