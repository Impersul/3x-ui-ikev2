package vlessreverse

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// ArvanClient talks to the ArvanCloud CDN DNS API. Authorization is
// the API token as-is (no Bearer prefix), per Arvan docs. The token
// is never logged or included in errors.
type ArvanClient struct {
	BaseURL string // default https://napi.arvancloud.ir; overridable for tests
	Token   string
	HTTP    *http.Client
}

const DefaultArvanBaseURL = "https://napi.arvancloud.ir"

func (c *ArvanClient) base() string {
	if c.BaseURL != "" {
		return strings.TrimSuffix(c.BaseURL, "/")
	}
	return DefaultArvanBaseURL
}

func (c *ArvanClient) httpClient() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	return &http.Client{Timeout: 30 * time.Second}
}

func (c *ArvanClient) do(ctx context.Context, method, path string, body any) (int, []byte, error) {
	var reader io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			return 0, nil, err
		}
		reader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base()+path, reader)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Authorization", c.Token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := c.httpClient().Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("arvan api request failed: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode, raw, nil
}

// arvanError extracts a short message without echoing request data.
func arvanError(op string, status int, raw []byte) error {
	msg := ""
	var parsed struct {
		Message string `json:"message"`
		Errors  any    `json:"errors"`
	}
	if json.Unmarshal(raw, &parsed) == nil {
		msg = parsed.Message
	}
	if msg == "" {
		msg = strings.TrimSpace(string(raw))
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg != "" {
		return fmt.Errorf("arvan %s failed (HTTP %d): %s", op, status, msg)
	}
	return fmt.Errorf("arvan %s failed (HTTP %d)", op, status)
}

// CreateTXT creates a TXT record; name is relative to zone
// (e.g. "_acme-challenge" or "_acme-challenge.sub"). Returns record id.
func (c *ArvanClient) CreateTXT(ctx context.Context, zone, name, value string) (string, error) {
	if strings.TrimSpace(c.Token) == "" {
		return "", fmt.Errorf("arvan api token is required")
	}
	payload := map[string]any{
		"type":           "txt",
		"name":           name,
		"value":          map[string]any{"text": value},
		"ttl":            600,
		"upstream_https": "default",
		"ip_filter_mode": map[string]any{
			"count": "single", "geo_filter": "none", "order": "none",
		},
	}
	path := "/cdn/4.0/domains/" + url.PathEscape(zone) + "/dns-records"
	status, raw, err := c.do(ctx, http.MethodPost, path, payload)
	if err != nil {
		return "", err
	}
	if status != http.StatusCreated {
		return "", arvanError("create TXT record", status, raw)
	}
	var parsed struct {
		Data struct {
			ID json.RawMessage `json:"id"`
		} `json:"data"`
	}
	if json.Unmarshal(raw, &parsed) != nil || len(parsed.Data.ID) == 0 {
		return "", fmt.Errorf("arvan create TXT record: unexpected response")
	}
	var idStr string
	if json.Unmarshal(parsed.Data.ID, &idStr) == nil && idStr != "" {
		return idStr, nil
	}
	var idNum json.Number
	dec := json.NewDecoder(bytes.NewReader(parsed.Data.ID))
	dec.UseNumber()
	if dec.Decode(&idNum) == nil {
		return idNum.String(), nil
	}
	return strings.Trim(string(parsed.Data.ID), `"`), nil
}

// DeleteTXT removes a record by id. Missing records are not an error
// for cleanup purposes (404 treated as success).
func (c *ArvanClient) DeleteTXT(ctx context.Context, zone, id string) error {
	path := "/cdn/4.0/domains/" + url.PathEscape(zone) +
		"/dns-records/" + url.PathEscape(id)
	status, raw, err := c.do(ctx, http.MethodDelete, path, nil)
	if err != nil {
		return err
	}
	if status == http.StatusOK || status == http.StatusNotFound {
		return nil
	}
	return arvanError("delete TXT record", status, raw)
}

// ArvanProvider adapts ArvanClient to the ACME DNSProvider interface.
type ArvanProvider struct {
	Client *ArvanClient
	Zone   string
	Domain string // full domain being validated (for relative name)
}

func (p *ArvanProvider) Present(ctx context.Context, rec TxtRecord) (string, error) {
	zone := p.Zone
	if zone == "" {
		zone = RegistrableZone(p.Domain)
	}
	name := TXTRecordNameRelative(p.Domain, zone)
	return p.Client.CreateTXT(ctx, zone, name, rec.Value)
}

func (p *ArvanProvider) Cleanup(ctx context.Context, rec TxtRecord, id string) error {
	if id == "" {
		return nil
	}
	zone := p.Zone
	if zone == "" {
		zone = RegistrableZone(p.Domain)
	}
	return p.Client.DeleteTXT(ctx, zone, id)
}
