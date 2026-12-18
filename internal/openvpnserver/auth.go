package openvpnserver

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
)

// Passwords never reach disk in plaintext. The users file holds one
// "username:saltHex:hashHex" line per client where
// hash = SHA-256(saltHex + ":" + password); the auth script recomputes
// it and compares in constant time. (bcrypt is not in go.mod, and a
// salted SHA-256 keeps the verify script dependency-free.)

// HashPassword returns the users-file hash for one salt/password pair.
func HashPassword(saltHex, password string) string {
	sum := sha256.Sum256([]byte(saltHex + ":" + password))
	return hex.EncodeToString(sum[:])
}

// RenderUsersFile renders the hashed credential file the auth script reads.
func RenderUsersFile(clients []Client) (string, error) {
	sorted := append([]Client(nil), clients...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Username < sorted[j].Username })
	seen := map[string]bool{}
	var b strings.Builder
	b.WriteString("# Managed by 3x-ui — hashed OpenVPN credentials, do not edit.\n")
	for _, c := range sorted {
		if err := ValidateClient(c); err != nil {
			return "", err
		}
		if seen[c.Username] {
			return "", fmt.Errorf("openvpn: duplicate username %q", c.Username)
		}
		seen[c.Username] = true
		salt := make([]byte, 16)
		if _, err := rand.Read(salt); err != nil {
			return "", err
		}
		saltHex := hex.EncodeToString(salt)
		fmt.Fprintf(&b, "%s:%s:%s\n", c.Username, saltHex, HashPassword(saltHex, c.Password))
	}
	return b.String(), nil
}

// AuthScript renders the auth-user-pass-verify script. OpenVPN calls it
// as "<script> <tempfile>" (via-file) with username and password on the
// first two lines; exit 0 accepts. It never logs the password. The
// users-file path is baked in; it is manager-controlled, never user input.
func AuthScript(usersPath string) string {
	return `#!/usr/bin/env python3
# Managed by 3x-ui - verifies OpenVPN username/password against hashed
# credentials. Do not edit; regenerated from the OpenVPN inbound.
import hashlib
import hmac
import sys

USERS_FILE = ` + fmt.Sprintf("%q", usersPath) + `


def main():
    try:
        with open(sys.argv[1], "r", encoding="utf-8", errors="strict") as fh:
            lines = fh.read().splitlines()
        username = lines[0].strip()
        password = lines[1] if len(lines) > 1 else ""
    except Exception:
        return 1
    if not username or not password:
        return 1
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as fh:
            entries = fh.read().splitlines()
    except Exception:
        return 1
    for entry in entries:
        entry = entry.strip()
        if not entry or entry.startswith("#"):
            continue
        parts = entry.split(":")
        if len(parts) != 3:
            continue
        user, salt, expected = parts
        if not hmac.compare_digest(user, username):
            continue
        digest = hashlib.sha256((salt + ":" + password).encode()).hexdigest()
        return 0 if hmac.compare_digest(digest, expected) else 1
    return 1


if __name__ == "__main__":
    sys.exit(main())
`
}
