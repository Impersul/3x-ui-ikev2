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
		soarSettings, err := soarProfileSettings(settings)
		if err != nil {
			return "", err
		}
		profile["soarSettings"] = soarSettings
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

// soarProfileSettings renders the client-side soarSettings block.
// The server enforces its own session/stream caps regardless; these
// values decide whether the client can get through restrictive
// resolvers at all. Discovery is deliberately gentle in every
// preset (want 1, concurrency 1, 1500ms pace — the values working
// WhiteDNS-panel profiles ship): aggressive discovery plus
// max-size qnames/answers stalls on some Iranian operators even
// though the same server connects elsewhere. Presets then scale
// payload size and parallelism up from the stability floor.
// settings must already be through WithDefaults.
func soarProfileSettings(settings Settings) (map[string]any, error) {
	var country string
	switch settings.SoarCountry {
	case SoarCountryIR:
		country = "IR"
	case SoarCountryGlobal:
		country = ""
	default:
		return nil, fmt.Errorf("dnstunnel: soarCountry %q must be %q or %q",
			settings.SoarCountry, SoarCountryIR, SoarCountryGlobal)
	}
	// Per-preset payload/parallelism; discovery stays at the
	// gentle values below in all three presets.
	var maxQName, maxAnswer, maxInflight, maxPathWindow int
	switch settings.SoarPreset {
	case SoarPresetStability:
		maxQName, maxAnswer, maxInflight, maxPathWindow = 101, 512, 32, 8
	case SoarPresetBalanced:
		maxQName, maxAnswer, maxInflight, maxPathWindow = 180, 896, 64, 16
	case SoarPresetPerformance:
		maxQName, maxAnswer, maxInflight, maxPathWindow = 253, 1232, 128, 32
	default:
		return nil, fmt.Errorf("dnstunnel: soarPreset %q must be %q, %q or %q",
			settings.SoarPreset, SoarPresetStability, SoarPresetBalanced, SoarPresetPerformance)
	}
	return map[string]any{
		"country":              country,
		"transport":            "auto",
		"discovery":            true,
		"discoveryWant":        1,
		"discoveryConcurrency": 1,
		"discoveryPaceMs":      1500,
		"safeQName":            101,
		"maxQName":             maxQName,
		"maxAnswer":            maxAnswer,
		"holdMs":               500,
		"maxInflight":          maxInflight,
		"maxPathWindow":        maxPathWindow,
		"maxStreams":           128,
		"streamWindowKiB":      256,
		"sendBufferKiB":        64,
		"sessionIdleSeconds":   90,
		"dialTimeoutSeconds":   90,
	}, nil
}
