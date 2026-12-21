// Package team connects a device to an AgentV Shield team dashboard:
// enrolment, upload of redacted event metadata, and signed policy pull.
//
// Nothing leaves the machine unless the user enrols the device
// (`agentv team join`). Uploaded events carry metadata only (no
// details) unless the organisation's signed policy opts in to content,
// which is always the already-redacted form.
package team

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentv-dev/agentv-shield/daemon/config"
)

// State is this device's enrolment, kept in <dataDir>/team.json (0600).
type State struct {
	URL       string `json:"url"`
	OrgID     string `json:"org_id"`
	OrgName   string `json:"org_name"`
	DeviceID  string `json:"device_id"`
	PolicyKey string `json:"policy_key"` // Ed25519 public key (base64), pinned at enrolment
	// Cursor is the store sequence number of the last uploaded event.
	Cursor        int64     `json:"cursor"`
	PolicyVersion int64     `json:"policy_version"`
	EnrolledAt    time.Time `json:"enrolled_at"`
	LastSync      time.Time `json:"last_sync,omitempty"`
	LastError     string    `json:"last_error,omitempty"`
	Uploaded      int64     `json:"uploaded"`
	// Revoked is set when the dashboard no longer accepts this device.
	Revoked bool `json:"revoked,omitempty"`
}

const (
	stateFile  = "team.json"
	policyFile = "org-policy.json"
)

// secretName is the keystore entry of the device secret (tests override it
// so they never touch a real enrolment).
var secretName = "team-device-secret"

// Load returns the enrolment, or nil if the device is not enrolled.
func Load(dir string) (*State, error) {
	b, err := os.ReadFile(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s State
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("team.json: %w", err)
	}
	return &s, nil
}

// Save writes the enrolment atomically.
func Save(dir string, s *State) error {
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, stateFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, stateFile))
}

// Remove deletes the enrolment, the stored policy and the device secret.
func Remove(dir string) error {
	config.DeleteSecrets(secretName)
	_ = os.Remove(filepath.Join(dir, "."+secretName+".key"))
	_ = os.Remove(filepath.Join(dir, policyFile))
	err := os.Remove(filepath.Join(dir, stateFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}

// DeviceToken is the device's credential for the dashboard: a random
// secret kept in the OS keystore. The dashboard stores only its hash.
func DeviceToken(dir string) (string, error) {
	b, _, err := config.Secret(dir, secretName)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// CheckURL accepts https URLs, and http only for loopback hosts (a
// dashboard on the same machine, e.g. for evaluation).
func CheckURL(raw string) (string, error) {
	u, err := url.Parse(strings.TrimRight(strings.TrimSpace(raw), "/"))
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("invalid dashboard URL %q", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("dashboard URL must not contain credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		host := u.Hostname()
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return "", fmt.Errorf("dashboard URL must use https (http is allowed only for localhost)")
		}
	default:
		return "", fmt.Errorf("dashboard URL must use https")
	}
	return u.String(), nil
}

// Policy is an organisation's device policy.
type Policy struct {
	OrgID    string    `json:"org_id"`
	Version  int64     `json:"version"`
	IssuedAt time.Time `json:"issued_at"`
	// Rules sets a rule's mode on every device: watch | enforce | off.
	Rules map[string]string `json:"rules"`
	// TrustedDomains are added to each device's own list.
	TrustedDomains []string `json:"trusted_domains"`
	// UploadContent sends events' redacted details, not only metadata.
	UploadContent bool `json:"upload_content"`
}

// SignedPolicy is the policy as sent: the exact JSON bytes that were
// signed (base64), and an Ed25519 signature over them.
type SignedPolicy struct {
	Payload string `json:"payload"`
	Sig     string `json:"sig"`
}

// Verify checks the signature against the pinned organisation key and
// that the policy is for this organisation.
func Verify(sp SignedPolicy, keyB64, orgID string) (*Policy, error) {
	key, err := base64.StdEncoding.DecodeString(keyB64)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return nil, errors.New("invalid pinned organisation key")
	}
	payload, err := base64.StdEncoding.DecodeString(sp.Payload)
	if err != nil {
		return nil, errors.New("policy payload is not base64")
	}
	sig, err := base64.StdEncoding.DecodeString(sp.Sig)
	if err != nil || !ed25519.Verify(ed25519.PublicKey(key), payload, sig) {
		return nil, errors.New("policy signature does not match the organisation key")
	}
	var p Policy
	if err := json.Unmarshal(payload, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if p.OrgID != orgID {
		return nil, fmt.Errorf("policy is for another organisation")
	}
	for id, m := range p.Rules {
		if m != "watch" && m != "enforce" && m != "off" {
			return nil, fmt.Errorf("policy: rule %s has invalid mode %q", id, m)
		}
	}
	return &p, nil
}

// LoadPolicy returns the stored organisation policy, re-verified against
// the pinned key (a policy file edited on disk is ignored), or nil.
func LoadPolicy(dir string, st *State) (*Policy, error) {
	if st == nil {
		return nil, nil
	}
	b, err := os.ReadFile(filepath.Join(dir, policyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var sp SignedPolicy
	if err := json.Unmarshal(b, &sp); err != nil {
		return nil, fmt.Errorf("org-policy.json: %w", err)
	}
	return Verify(sp, st.PolicyKey, st.OrgID)
}

func savePolicy(dir string, sp SignedPolicy) error {
	b, _ := json.Marshal(sp)
	tmp := filepath.Join(dir, policyFile+".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, policyFile))
}

// MergeModes overlays the organisation's rule modes on the local ones.
func MergeModes(local map[string]string, p *Policy) map[string]string {
	out := map[string]string{}
	for k, v := range local {
		out[k] = v
	}
	if p != nil {
		for k, v := range p.Rules {
			out[k] = v
		}
	}
	return out
}

// DeviceInfo describes the device to the dashboard.
type DeviceInfo struct {
	Hostname string `json:"hostname"`
	OS       string `json:"os"`
	Arch     string `json:"arch"`
	User     string `json:"user"`
	Version  string `json:"version"`
}

// EnrollResponse is the dashboard's answer to an enrolment.
type EnrollResponse struct {
	OrgID     string `json:"org_id"`
	OrgName   string `json:"org_name"`
	DeviceID  string `json:"device_id"`
	PolicyKey string `json:"policy_key"`
}

// Client talks to the dashboard's device API.
type Client struct {
	Base  string
	Token string
	HTTP  *http.Client
}

// ErrRevoked means the dashboard no longer accepts this device.
var ErrRevoked = errors.New("this device was removed from the organisation")

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return c.HTTP
	}
	// No proxy from the environment: the device's own gateway must not
	// see (or loop) its uploads.
	return &http.Client{Timeout: 30 * time.Second, Transport: &http.Transport{Proxy: nil, TLSHandshakeTimeout: 10 * time.Second, ResponseHeaderTimeout: 20 * time.Second}}
}

func (c *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.Base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "agentv-device")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	resp, err := c.httpc().Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusGone {
		return ErrRevoked
	}
	if resp.StatusCode/100 != 2 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(b, &e)
		if e.Error == "" {
			e.Error = strings.TrimSpace(string(b))
			if len(e.Error) > 200 {
				e.Error = e.Error[:200]
			}
		}
		return fmt.Errorf("dashboard: %s: %s", resp.Status, e.Error)
	}
	if out != nil {
		if err := json.Unmarshal(b, out); err != nil {
			return fmt.Errorf("dashboard: unexpected answer: %w", err)
		}
	}
	return nil
}

// Enroll registers this device with an enrolment token from the dashboard.
func (c *Client) Enroll(ctx context.Context, enrolToken string, info DeviceInfo) (*EnrollResponse, error) {
	var r EnrollResponse
	in := map[string]any{"token": enrolToken, "device_secret": c.Token, "device": info}
	tok := c.Token
	c.Token = "" // the secret goes in the body once, not as a bearer
	err := c.do(ctx, http.MethodPost, "/api/v1/enroll", in, &r)
	c.Token = tok
	if err == ErrRevoked {
		return nil, errors.New("the enrolment token is invalid, expired or used up")
	}
	if err != nil {
		return nil, err
	}
	if r.DeviceID == "" || r.OrgID == "" {
		return nil, errors.New("dashboard: incomplete enrolment answer")
	}
	if k, err := base64.StdEncoding.DecodeString(r.PolicyKey); err != nil || len(k) != ed25519.PublicKeySize {
		return nil, errors.New("dashboard: invalid organisation policy key")
	}
	return &r, nil
}

// UploadResponse tells the device the current policy version.
type UploadResponse struct {
	Accepted      int   `json:"accepted"`
	PolicyVersion int64 `json:"policy_version"`
}

// Upload sends a batch of events (may be empty: a heartbeat).
func (c *Client) Upload(ctx context.Context, info DeviceInfo, events []UploadEvent) (*UploadResponse, error) {
	var r UploadResponse
	if events == nil {
		events = []UploadEvent{}
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/device/events", map[string]any{"device": info, "events": events}, &r)
	return &r, err
}

// Policy fetches the signed organisation policy.
func (c *Client) Policy(ctx context.Context) (SignedPolicy, error) {
	var sp SignedPolicy
	err := c.do(ctx, http.MethodGet, "/api/v1/device/policy", nil, &sp)
	return sp, err
}

// Leave tells the dashboard this device is leaving (best effort).
func (c *Client) Leave(ctx context.Context) error {
	return c.do(ctx, http.MethodPost, "/api/v1/device/leave", map[string]any{}, nil)
}
