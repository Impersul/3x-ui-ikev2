package dnstunnel

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// ProfileLink renders one engine's import link for a client, in the
// whitedns.profile v1 schema stock clients accept (WhiteDNS app for
// all three; Hiddify for soar/masterdns): base64url JSON pointing at
// the client's personal engine zone + key. Links are bearer
// credentials — anyone holding one spends the client's shared quota
// until the profile is rotated or the client disabled.
func ProfileLink(settings Settings, engine, email string, id Identity) (string, error) {
	settings = settings.WithDefaults()
	if id.Zone == "" {
		return "", errors.New("dnstunnel: profile needs a client zone")
	}
	profile := map[string]any{
		"id":        email + ":" + engine,
		"name":      email,
		"resolvers": settings.Resolvers,
	}
	var scheme string
	switch engine {
	case EngineSoar:
		scheme = "soar"
		profile["id"] = email
		profile["server"] = map[string]any{
			"domain":     id.EngineZone(engine),
			"public_key": base64.StdEncoding.EncodeToString(id.PublicKey),
		}
		// Client-side defaults matching what stock apps ship with;
		// the server enforces its own session/stream caps regardless.
		profile["soarSettings"] = map[string]any{
			"transport":            "auto",
			"discovery":            true,
			"discoveryWant":        2,
			"discoveryConcurrency": 2,
			"discoveryPaceMs":      1000,
			"safeQName":            101,
			"maxQName":             253,
			"maxAnswer":            1232,
			"holdMs":               500,
			"maxInflight":          128,
			"maxPathWindow":        32,
			"maxStreams":           128,
			"streamWindowKiB":      256,
			"sendBufferKiB":        64,
			"sessionIdleSeconds":   90,
			"dialTimeoutSeconds":   90,
		}
	case EngineCotten:
		scheme = "cottendns"
		profile["engine"] = "cottendns"
		profile["server"] = map[string]any{
			"domain":            id.EngineZone(engine),
			"encryption_key":    id.CottenKey,
			"encryption_method": 5,
		}
	case EngineMasterDNS:
		scheme = "masterdns"
		profile["engine"] = "masterdns"
		profile["server"] = map[string]any{
			"domain":            id.EngineZone(engine),
			"encryption_key":    id.MasterDNSKey,
			"encryption_method": 5,
		}
	default:
		return "", fmt.Errorf("dnstunnel: unknown engine %q", engine)
	}
	raw, err := json.Marshal(map[string]any{
		"schema":  "whitedns.profile",
		"version": 1,
		"profile": profile,
	})
	if err != nil {
		return "", err
	}
	return scheme + "://" + base64.RawURLEncoding.EncodeToString(raw), nil
}
