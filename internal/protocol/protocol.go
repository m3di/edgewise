// Package protocol defines the wire types shared by the edgewise hub, agents
// and MCP bridge, plus parameter validation and proposal signing.
//
// The core rule of edgewise lives here: a device publishes a manifest of the
// typed actions it is willing to take, and the hub (and any AI behind it) can
// only *propose* one of those actions with parameters that fit the manifest.
// The device re-validates everything and its owner approves or rejects.
package protocol

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// Version is the edgewise release version.
const Version = "0.2.0"

// Risk levels an action can declare.
const (
	RiskLow    = "low"
	RiskMedium = "medium"
	RiskHigh   = "high"
)

// AdviceAction is the built-in action every device offers: show a
// recommendation to the owner without changing anything.
const AdviceAction = "advice"

// Proposal statuses.
const (
	StatusPending   = "pending"   // created, not yet fetched by the device
	StatusDelivered = "delivered" // fetched by the device, waiting for the owner
	StatusApproved  = "approved"  // owner approved, executing
	StatusRejected  = "rejected"  // owner (or the agent's own checks) rejected it
	StatusSucceeded = "succeeded" // executed, exit 0
	StatusFailed    = "failed"    // executed, failed
	StatusExpired   = "expired"   // nobody decided before it expired
)

// Terminal reports whether a status is final.
func Terminal(status string) bool {
	switch status {
	case StatusRejected, StatusSucceeded, StatusFailed, StatusExpired:
		return true
	}
	return false
}

var nameRe = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)

// ParamSpec describes one parameter of an action.
type ParamSpec struct {
	Type        string   `json:"type"` // string | text | int | bool
	Description string   `json:"description,omitempty"`
	Enum        []string `json:"enum,omitempty"`    // string: allowed values
	Pattern     string   `json:"pattern,omitempty"` // string: regexp the whole value must match
	Min         *int64   `json:"min,omitempty"`     // int
	Max         *int64   `json:"max,omitempty"`     // int
	Optional    bool     `json:"optional,omitempty"`
}

// ActionSpec is one typed action a device is willing to take.
type ActionSpec struct {
	Name        string               `json:"name"`
	Description string               `json:"description"`
	Risk        string               `json:"risk"`
	Params      map[string]ParamSpec `json:"params,omitempty"`
	// Rollback names another action of the same device that undoes this one.
	Rollback string `json:"rollback,omitempty"`
}

// Manifest is the set of actions a device offers.
type Manifest struct {
	Actions []ActionSpec `json:"actions"`
}

// AdviceSpec returns the built-in advice action.
func AdviceSpec() ActionSpec {
	return ActionSpec{
		Name:        AdviceAction,
		Description: "Show a recommendation to the device owner. Changes nothing on the device; the owner acknowledges or dismisses it.",
		Risk:        RiskLow,
	}
}

// Find returns the action with the given name.
func (m Manifest) Find(name string) (ActionSpec, bool) {
	for _, a := range m.Actions {
		if a.Name == name {
			return a, true
		}
	}
	return ActionSpec{}, false
}

// Names returns the action names in manifest order.
func (m Manifest) Names() []string {
	out := make([]string, 0, len(m.Actions))
	for _, a := range m.Actions {
		out = append(out, a.Name)
	}
	return out
}

// Validate checks that the manifest is well formed.
func (m Manifest) Validate() error {
	seen := map[string]bool{}
	for _, a := range m.Actions {
		if !nameRe.MatchString(a.Name) {
			return fmt.Errorf("action %q: name must match %s", a.Name, nameRe)
		}
		if seen[a.Name] {
			return fmt.Errorf("action %q: declared twice", a.Name)
		}
		seen[a.Name] = true
		switch a.Risk {
		case RiskLow, RiskMedium, RiskHigh:
		default:
			return fmt.Errorf("action %q: risk must be low, medium or high", a.Name)
		}
		for pn, ps := range a.Params {
			if !nameRe.MatchString(pn) {
				return fmt.Errorf("action %q: parameter name %q must match %s", a.Name, pn, nameRe)
			}
			switch ps.Type {
			case "string":
				if ps.Pattern != "" {
					if _, err := compilePattern(ps.Pattern); err != nil {
						return fmt.Errorf("action %q parameter %q: bad pattern: %v", a.Name, pn, err)
					}
				}
			case "text", "int", "bool":
			default:
				return fmt.Errorf("action %q parameter %q: type must be string, text, int or bool", a.Name, pn)
			}
		}
	}
	for _, a := range m.Actions {
		if a.Rollback != "" && !seen[a.Rollback] {
			return fmt.Errorf("action %q: rollback action %q is not declared", a.Name, a.Rollback)
		}
	}
	return nil
}

func compilePattern(p string) (*regexp.Regexp, error) {
	return regexp.Compile(`^(?:` + p + `)$`)
}

// MaxStringParam is the longest string parameter value accepted.
const MaxStringParam = 256

// MaxTextParam is the longest text parameter (multi-line, such as a patch).
const MaxTextParam = 256 << 10

// ValidateParams checks params against an action's parameter specs. Unknown
// parameters, missing required ones and values out of spec are rejected.
func ValidateParams(spec ActionSpec, params map[string]any) error {
	for k := range params {
		if _, ok := spec.Params[k]; !ok {
			return fmt.Errorf("unknown parameter %q", k)
		}
	}
	names := make([]string, 0, len(spec.Params))
	for n := range spec.Params {
		names = append(names, n)
	}
	slices.Sort(names)
	for _, name := range names {
		ps := spec.Params[name]
		v, ok := params[name]
		if !ok || v == nil {
			if ps.Optional {
				continue
			}
			return fmt.Errorf("missing parameter %q", name)
		}
		switch ps.Type {
		case "string":
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", name)
			}
			if len(s) > MaxStringParam {
				return fmt.Errorf("parameter %q is longer than %d bytes", name, MaxStringParam)
			}
			if !utf8.ValidString(s) {
				return fmt.Errorf("parameter %q is not valid UTF-8", name)
			}
			for _, r := range s {
				if unicode.IsControl(r) {
					return fmt.Errorf("parameter %q contains control characters", name)
				}
			}
			if len(ps.Enum) > 0 && !slices.Contains(ps.Enum, s) {
				return fmt.Errorf("parameter %q must be one of %v", name, ps.Enum)
			}
			if ps.Pattern != "" {
				re, err := compilePattern(ps.Pattern)
				if err != nil {
					return fmt.Errorf("parameter %q: bad pattern in manifest: %v", name, err)
				}
				if !re.MatchString(s) {
					return fmt.Errorf("parameter %q must match %s", name, ps.Pattern)
				}
			}
		case "text":
			s, ok := v.(string)
			if !ok {
				return fmt.Errorf("parameter %q must be a string", name)
			}
			if len(s) > MaxTextParam {
				return fmt.Errorf("parameter %q is longer than %d bytes", name, MaxTextParam)
			}
			if !utf8.ValidString(s) {
				return fmt.Errorf("parameter %q is not valid UTF-8", name)
			}
			for _, r := range s {
				if unicode.IsControl(r) && r != '\n' && r != '\t' {
					return fmt.Errorf("parameter %q contains control characters other than newline and tab", name)
				}
			}
		case "int":
			n, ok := AsInt(v)
			if !ok {
				return fmt.Errorf("parameter %q must be an integer", name)
			}
			if ps.Min != nil && n < *ps.Min {
				return fmt.Errorf("parameter %q must be >= %d", name, *ps.Min)
			}
			if ps.Max != nil && n > *ps.Max {
				return fmt.Errorf("parameter %q must be <= %d", name, *ps.Max)
			}
		case "bool":
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("parameter %q must be a boolean", name)
			}
		default:
			return fmt.Errorf("parameter %q: unsupported type %q in manifest", name, ps.Type)
		}
	}
	return nil
}

// AsInt converts a JSON-decoded number to an integer if it is one.
func AsInt(v any) (int64, bool) {
	switch n := v.(type) {
	case float64:
		if n != math.Trunc(n) || math.Abs(n) > 1<<53 {
			return 0, false
		}
		return int64(n), true
	case int:
		return int64(n), true
	case int64:
		return n, true
	case json.Number:
		i, err := n.Int64()
		return i, err == nil
	}
	return 0, false
}

// DeviceInfo identifies a device.
type DeviceInfo struct {
	Name         string `json:"name"`
	Hostname     string `json:"hostname"`
	Kind         string `json:"kind"` // laptop, raspberry-pi, watch, server, ...
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	AgentVersion string `json:"agent_version"`
}

// Telemetry is a snapshot of device state. Every field is best effort.
type Telemetry struct {
	At             time.Time `json:"at"`
	CPUs           int       `json:"cpus,omitempty"`
	Load1          float64   `json:"load1,omitempty"`
	Load5          float64   `json:"load5,omitempty"`
	Load15         float64   `json:"load15,omitempty"`
	MemTotalMB     uint64    `json:"mem_total_mb,omitempty"`
	MemAvailableMB uint64    `json:"mem_available_mb,omitempty"`
	DiskTotalGB    float64   `json:"disk_total_gb,omitempty"`
	DiskFreeGB     float64   `json:"disk_free_gb,omitempty"`
	UptimeSec      int64     `json:"uptime_sec,omitempty"`
	TempC          *float64  `json:"temp_c,omitempty"`
	Battery        *Battery  `json:"battery,omitempty"`
	TopProcesses   []Process `json:"top_processes,omitempty"`
}

// Battery state.
type Battery struct {
	Percent float64 `json:"percent"`
	State   string  `json:"state,omitempty"` // charging, discharging, full, ...
}

// Process is one entry of the top-processes list.
type Process struct {
	PID  int     `json:"pid"`
	Name string  `json:"name"`
	CPU  float64 `json:"cpu_pct"`
	Mem  float64 `json:"mem_pct"`
}

// Proposal is a signed suggestion for a device to run one of its actions.
type Proposal struct {
	ID             string         `json:"id"`
	DeviceID       string         `json:"device_id"`
	Action         string         `json:"action"`
	Params         map[string]any `json:"params"`
	Rationale      string         `json:"rationale"`
	ExpectedEffect string         `json:"expected_effect,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	ExpiresAt      time.Time      `json:"expires_at"`
	Signature      string         `json:"signature"`
}

const sigDomain = "edgewise/proposal/v1\n"

func (p Proposal) signingBytes() ([]byte, error) {
	c := p
	c.Signature = ""
	if c.Params == nil {
		c.Params = map[string]any{}
	}
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	return append([]byte(sigDomain), b...), nil
}

// Sign sets p.Signature using the hub's key.
func (p *Proposal) Sign(key ed25519.PrivateKey) error {
	b, err := p.signingBytes()
	if err != nil {
		return err
	}
	p.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(key, b))
	return nil
}

// Verify checks p.Signature against the hub's public key.
func (p Proposal) Verify(pub ed25519.PublicKey) error {
	sig, err := base64.StdEncoding.DecodeString(p.Signature)
	if err != nil {
		return errors.New("signature is not base64")
	}
	b, err := p.signingBytes()
	if err != nil {
		return err
	}
	if !ed25519.Verify(pub, b, sig) {
		return errors.New("signature does not match the pinned hub key")
	}
	return nil
}

// Decision is the owner's answer to a proposal.
type Decision struct {
	Approved bool      `json:"approved"`
	Reason   string    `json:"reason,omitempty"`
	At       time.Time `json:"at"`
}

// Outcome is the result of executing an approved proposal.
type Outcome struct {
	OK         bool       `json:"ok"`
	ExitCode   int        `json:"exit_code"`
	Output     string     `json:"output,omitempty"`
	Error      string     `json:"error,omitempty"`
	DurationMS int64      `json:"duration_ms"`
	After      *Telemetry `json:"after,omitempty"`
	At         time.Time  `json:"at"`
}

// ProposalRecord is the hub's view of a proposal and what happened to it.
type ProposalRecord struct {
	Proposal
	Status      string     `json:"status"`
	DeliveredAt *time.Time `json:"delivered_at,omitempty"`
	Decision    *Decision  `json:"decision,omitempty"`
	Outcome     *Outcome   `json:"outcome,omitempty"`
}

// EnrollRequest registers a new device with the hub.
type EnrollRequest struct {
	Token string     `json:"token"`
	Info  DeviceInfo `json:"info"`
}

// EnrollResponse carries the device's credentials and the hub key to pin.
type EnrollResponse struct {
	DeviceID     string `json:"device_id"`
	DeviceSecret string `json:"device_secret"`
	HubPublicKey string `json:"hub_public_key"`
}

// ReportRequest is a device's periodic check-in.
type ReportRequest struct {
	Info      DeviceInfo `json:"info"`
	Manifest  Manifest   `json:"manifest"`
	Telemetry Telemetry  `json:"telemetry"`
}

// NewID returns a random identifier with a prefix, such as dev_1a2b....
func NewID(prefix string) string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return prefix + "_" + hex.EncodeToString(b)
}

// NewSecret returns a random 256-bit secret, URL-safe base64.
func NewSecret() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// EncodeKey encodes a public key for the wire.
func EncodeKey(pub ed25519.PublicKey) string { return base64.StdEncoding.EncodeToString(pub) }

// DecodeKey decodes a public key from the wire.
func DecodeKey(s string) (ed25519.PublicKey, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != ed25519.PublicKeySize {
		return nil, errors.New("invalid ed25519 public key")
	}
	return ed25519.PublicKey(b), nil
}

// Fingerprint is a short human-comparable form of a public key.
func Fingerprint(pub ed25519.PublicKey) string {
	sum := sha256.Sum256(pub)
	h := hex.EncodeToString(sum[:8])
	return h[0:4] + "-" + h[4:8] + "-" + h[8:12] + "-" + h[12:16]
}

// Clean makes untrusted text safe to show in a terminal or store: it drops
// control characters (except newline and tab), bidi overrides and invalid
// UTF-8, and truncates to max bytes when max > 0.
func Clean(s string, max int) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\n' || r == '\t':
		case r == utf8.RuneError, unicode.IsControl(r):
			continue
		case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F:
			continue
		}
		if max > 0 && b.Len()+utf8.RuneLen(r) > max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return b.String()
}
