package dnstunnel

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Client identity is deterministic: a per-server master secret plus
// the client ID and a rotate counter derive the zone label and one
// seed via HMAC-SHA256. The seed backs all three engines: Soar's
// Ed25519 keypair directly, Cotten/MasterDNS hex keys via further
// HMAC derivations. Nothing per-client is stored, so no DB migration
// is needed; bumping the client's dnstunnelRotate counter issues a
// fresh zone+keys and kills all old profiles at once. Losing or
// replacing the master secret invalidates every issued profile (same
// shape as losing the IKEv2 CA). If a client's ID field is edited,
// its profiles change too — the ID is the identity input.

// Identity is one client's derived zone and engine keys.
type Identity struct {
	Label string // single DNS label under the base zone
	Zone  string // Label + "." + baseZone (Soar zone)
	Seed  []byte // 32-byte seed backing every engine key
	// Soar Ed25519 keypair derived from Seed.
	PrivateKey ed25519.PrivateKey
	PublicKey  ed25519.PublicKey
	// CottenKey/MasterDNSKey are hex HMAC derivations from Seed
	// (encryption_method 5 = AES-256-GCM in profiles).
	CottenKey    string
	MasterDNSKey string
}

// EngineZone is the DNS zone one engine serves for this client:
// Soar directly under the account zone, Cotten/MasterDNS under
// their internal labels (no extra operator DNS records).
func (id Identity) EngineZone(engine string) string {
	switch engine {
	case EngineCotten:
		return "cot." + id.Zone
	case EngineMasterDNS:
		return "mdns-1." + id.Zone
	default:
		return id.Zone
	}
}

// labelLen caps the zone label at 26 chars (16 bytes of HMAC output in
// base32), matching the account-label size stock clients are used to.
const labelLen = 26

var labelEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// DeriveIdentity derives the identity for one client. inboundID is
// part of the input so the same client ID on a recreated inbound does
// not silently resurrect an old profile.
func DeriveIdentity(master []byte, inboundID int, clientID string, rotate int, baseZone string) Identity {
	zoneMAC := hmac.New(sha256.New, master)
	zoneMAC.Write([]byte("zone|" + strconv.Itoa(inboundID) + "|" + clientID + "|" + strconv.Itoa(rotate)))
	label := strings.ToLower(labelEncoding.EncodeToString(zoneMAC.Sum(nil)))
	if len(label) > labelLen {
		label = label[:labelLen]
	}
	seedMAC := hmac.New(sha256.New, master)
	seedMAC.Write([]byte("seed|" + strconv.Itoa(inboundID) + "|" + clientID + "|" + strconv.Itoa(rotate)))
	seed := seedMAC.Sum(nil)
	priv := ed25519.NewKeyFromSeed(seed)
	return Identity{
		Label:        label,
		Zone:         label + "." + normalizeDNSName(baseZone),
		Seed:         seed,
		PrivateKey:   priv,
		PublicKey:    priv.Public().(ed25519.PublicKey),
		CottenKey:    engineKey(seed, "CottenDNS"),
		MasterDNSKey: engineKey(seed, "MasterDNS"),
	}
}

// engineKey derives one engine's hex key from the account seed.
// Same shape as WhiteDNS's derivation (profile carries the key, so
// cross-panel derivation compatibility is not required).
func engineKey(seed []byte, engine string) string {
	mac := hmac.New(sha256.New, seed)
	mac.Write([]byte("dnstunnel " + engine + " account key v1"))
	return hex.EncodeToString(mac.Sum(nil))
}

// MasterKeyPath is where the master secret lives inside the panel data
// dir (config.GetDBFolderPath()/dnstunnel).
func MasterKeyPath(dataDir string) string {
	return filepath.Join(dataDir, "master.key")
}

// LoadOrCreateMasterSecret reads the 32-byte master secret, generating
// and persisting it (0600) on first use.
func LoadOrCreateMasterSecret(dataDir string) ([]byte, error) {
	path := MasterKeyPath(dataDir)
	if data, err := os.ReadFile(path); err == nil {
		if len(data) != 32 {
			return nil, fmt.Errorf("dnstunnel: master key %s is %d bytes, want 32; refusing to regenerate (would invalidate all profiles)", path, len(data))
		}
		return data, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dataDir, 0o750); err != nil {
		return nil, err
	}
	// O_EXCL so two racing first-starts cannot each mint a secret and
	// overwrite the other's; the loser re-reads the winner's file.
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadOrCreateMasterSecret(dataDir)
		}
		return nil, err
	}
	if _, err := f.Write(secret); err != nil {
		_ = f.Close()
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}
	return secret, nil
}
