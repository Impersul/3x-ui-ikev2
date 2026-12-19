package openconnectserver

import (
	"crypto/rand"
	"crypto/sha512"
	"fmt"
	"sort"
	"strings"
)

// Passwords never reach disk in plaintext. The ocpasswd file holds one
// "username:groupname:encoded-password" line per client (the format
// ocserv's plain auth and the ocpasswd tool use), where the encoded
// password is a SHA512-crypt ($6$) hash — the same hash libcrypt and
// ocpasswd produce, generated here so the panel never shells out with a
// plaintext password on argv/stdin.

const cryptAlphabet = "./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

func cryptBase64(b []byte, n int) string {
	var out strings.Builder
	v := uint32(b[0])<<16 | uint32(b[1])<<8 | uint32(b[2])
	for i := 0; i < n; i++ {
		out.WriteByte(cryptAlphabet[v&0x3f])
		v >>= 6
	}
	return out.String()
}

// SHA512Crypt returns the $6$ crypt hash of password with the given salt
// (max 16 chars from the crypt alphabet) and rounds (clamped 1000-999999999,
// 5000 default when rounds <= 0). Implements the SHA-crypt specification
// (Ulrich Drepper) exactly as libcrypt does.
func SHA512Crypt(password, salt string, rounds int) string {
	if len(salt) > 16 {
		salt = salt[:16]
	}
	if rounds <= 0 {
		rounds = 5000
	}
	if rounds < 1000 {
		rounds = 1000
	}
	if rounds > 999999999 {
		rounds = 999999999
	}
	pw := []byte(password)
	saltB := []byte(salt)

	// Digest B: hash(password + salt + password).
	h := sha512.New()
	h.Write(pw)
	h.Write(saltB)
	h.Write(pw)
	digestB := h.Sum(nil)

	// Digest A.
	h = sha512.New()
	h.Write(pw)
	h.Write(saltB)
	for remaining := len(pw); remaining > 0; {
		n := min(remaining, sha512.Size)
		h.Write(digestB[:n])
		remaining -= n
	}
	for i := len(pw); i > 0; i >>= 1 {
		if i&1 == 1 {
			h.Write(digestB)
		} else {
			h.Write(pw)
		}
	}
	digestA := h.Sum(nil)

	// P sequence: hash of password repeated len(password) times, tiled.
	h = sha512.New()
	for range pw {
		h.Write(pw)
	}
	digestP := h.Sum(nil)
	pSeq := make([]byte, 0, len(pw))
	for len(pSeq) < len(pw) {
		pSeq = append(pSeq, digestP...)
	}
	pSeq = pSeq[:len(pw)]

	// S sequence: hash of salt repeated 16+digestA[0] times, tiled.
	h = sha512.New()
	for i := 0; i < 16+int(digestA[0]); i++ {
		h.Write(saltB)
	}
	digestS := h.Sum(nil)
	sSeq := make([]byte, 0, len(saltB))
	for len(sSeq) < len(saltB) {
		sSeq = append(sSeq, digestS...)
	}
	sSeq = sSeq[:len(saltB)]

	// Main rounds.
	digest := digestA
	for i := range rounds {
		h = sha512.New()
		if i&1 == 1 {
			h.Write(pSeq)
		} else {
			h.Write(digest)
		}
		if i%3 != 0 {
			h.Write(sSeq)
		}
		if i%7 != 0 {
			h.Write(pSeq)
		}
		if i&1 == 1 {
			h.Write(digest)
		} else {
			h.Write(pSeq)
		}
		digest = h.Sum(nil)
	}

	var out strings.Builder
	out.WriteString("$6$")
	if rounds != 5000 {
		fmt.Fprintf(&out, "rounds=%d$", rounds)
	}
	out.WriteString(salt)
	out.WriteString("$")
	// Permuted base64 output, per the SHA-crypt spec.
	triples := [][3]int{
		{0, 21, 42},
		{22, 43, 1},
		{44, 2, 23},
		{3, 24, 45},
		{25, 46, 4},
		{47, 5, 26},
		{6, 27, 48},
		{28, 49, 7},
		{50, 8, 29},
		{9, 30, 51},
		{31, 52, 10},
		{53, 11, 32},
		{12, 33, 54},
		{34, 55, 13},
		{56, 14, 35},
		{15, 36, 57},
		{37, 58, 16},
		{59, 17, 38},
		{18, 39, 60},
		{40, 61, 19},
		{62, 20, 41},
	}
	for _, t := range triples {
		out.WriteString(cryptBase64([]byte{digest[t[0]], digest[t[1]], digest[t[2]]}, 4))
	}
	out.WriteString(cryptBase64([]byte{0, 0, digest[63]}, 2))
	return out.String()
}

func randomSalt() (string, error) {
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	var b strings.Builder
	for _, c := range raw {
		b.WriteByte(cryptAlphabet[int(c)%len(cryptAlphabet)])
	}
	return b.String(), nil
}

// RenderPasswdFile renders the ocpasswd file ocserv plain auth reads.
// Group name is left empty (no per-group config); session caps are
// enforced by max-same-clients plus the panel job.
func RenderPasswdFile(clients []Client) (string, error) {
	sorted := append([]Client(nil), clients...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Username < sorted[j].Username })
	seen := map[string]bool{}
	var b strings.Builder
	for _, c := range sorted {
		if err := ValidateClient(c); err != nil {
			return "", err
		}
		if seen[c.Username] {
			return "", fmt.Errorf("openconnect: duplicate username %q", c.Username)
		}
		seen[c.Username] = true
		salt, err := randomSalt()
		if err != nil {
			return "", err
		}
		fmt.Fprintf(&b, "%s:*:%s\n", c.Username, SHA512Crypt(c.Password, salt, 0))
	}
	return b.String(), nil
}
