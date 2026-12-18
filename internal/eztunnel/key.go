package eztunnel

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/blake2s"
)

// Tunnel key format mirrors upstream: 24 data symbols from a
// 32-symbol alphabet plus one Blake2s check symbol, grouped 5x5.
const keyAlphabet = "0123456789abcdefghjkmnpqrstvwxyz"

func keyCheckSymbol(data string) byte {
	h, _ := blake2s.New256(nil)
	h.Write([]byte("eztunnel tunnel key check\x00"))
	h.Write([]byte(data))
	sum := h.Sum(nil)
	return keyAlphabet[sum[0]&31]
}

// GenerateKey returns a fresh tunnel key in display form.
func GenerateKey() (string, error) {
	buf := make([]byte, 24)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, v := range buf {
		b.WriteByte(keyAlphabet[v&31])
	}
	return FormatKey(b.String()), nil
}

// FormatKey renders 24 data symbols as five groups of five with
// the check symbol appended.
func FormatKey(data string) string {
	all := data + string(keyCheckSymbol(data))
	var groups []string
	for i := 0; i < len(all); i += 5 {
		groups = append(groups, all[i:i+5])
	}
	return strings.Join(groups, "-")
}

// ParseKey validates a tunnel key as typed/pasted and returns the
// canonical display form.
func ParseKey(text string) (string, error) {
	var symbols []byte
	for _, r := range strings.ToLower(text) {
		switch r {
		case '-', ' ', '\t':
			continue
		case 'o':
			r = '0'
		case 'i', 'l':
			r = '1'
		}
		if !strings.ContainsRune(keyAlphabet, r) {
			return "", fmt.Errorf("tunnel key contains invalid character %q", r)
		}
		symbols = append(symbols, byte(r))
	}
	if len(symbols) != 25 {
		return "", errors.New("tunnel key must be five groups of five symbols")
	}
	data := string(symbols[:24])
	if symbols[24] != keyCheckSymbol(data) {
		return "", errors.New("tunnel key has a typo (check symbol mismatch)")
	}
	return FormatKey(data), nil
}
