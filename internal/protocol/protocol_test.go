package protocol

import (
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestValidateParams(t *testing.T) {
	lo, hi := int64(0), int64(10)
	spec := ActionSpec{Name: "x", Risk: RiskLow, Params: map[string]ParamSpec{
		"mode":  {Type: "string", Enum: []string{"a", "b"}},
		"n":     {Type: "int", Min: &lo, Max: &hi},
		"label": {Type: "string", Pattern: "[a-z]+", Optional: true},
		"on":    {Type: "bool", Optional: true},
		"patch": {Type: "text", Optional: true},
	}}
	cases := []struct {
		name   string
		params map[string]any
		want   string // "" means valid
	}{
		{"ok", map[string]any{"mode": "a", "n": float64(3)}, ""},
		{"ok all", map[string]any{"mode": "b", "n": float64(10), "label": "abc", "on": true}, ""},
		{"missing", map[string]any{"n": float64(3)}, `missing parameter "mode"`},
		{"unknown", map[string]any{"mode": "a", "n": float64(3), "x": 1}, "unknown parameter"},
		{"enum", map[string]any{"mode": "c", "n": float64(3)}, "must be one of"},
		{"fraction", map[string]any{"mode": "a", "n": 3.5}, "integer"},
		{"too big", map[string]any{"mode": "a", "n": float64(11)}, "<= 10"},
		{"pattern", map[string]any{"mode": "a", "n": float64(1), "label": "a;rm -rf"}, "must match"},
		{"bool type", map[string]any{"mode": "a", "n": float64(1), "on": "true"}, "boolean"},
		{"control", map[string]any{"mode": "a\n", "n": float64(1)}, "control"},
		{"text ok", map[string]any{"mode": "a", "n": float64(1), "patch": "--- a/x\n+++ b/x\n\tline\n"}, ""},
		{"text esc", map[string]any{"mode": "a", "n": float64(1), "patch": "x\x1b[2J"}, "control"},
	}
	for _, c := range cases {
		err := ValidateParams(spec, c.params)
		if c.want == "" && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: got %v, want error containing %q", c.name, err, c.want)
		}
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(nil)
	now := time.Now().UTC().Truncate(time.Second)
	p := Proposal{ID: "prp_1", DeviceID: "dev_1", Action: "x",
		Params: map[string]any{"n": float64(3), "mode": "a<&>"}, Rationale: "because",
		CreatedAt: now, ExpiresAt: now.Add(time.Hour)}
	if err := p.Sign(priv); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(p)
	var got Proposal
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatal(err)
	}
	if err := got.Verify(pub); err != nil {
		t.Fatalf("verify after round trip: %v", err)
	}
	got.Params["n"] = float64(4)
	if got.Verify(pub) == nil {
		t.Fatal("tampered params verified")
	}
	other, _, _ := ed25519.GenerateKey(nil)
	if p.Verify(other) == nil {
		t.Fatal("verified with the wrong key")
	}
}

func TestManifestValidate(t *testing.T) {
	bad := []Manifest{
		{Actions: []ActionSpec{AdviceSpec(), AdviceSpec()}},
		{Actions: []ActionSpec{{Name: "x", Risk: "extreme"}}},
		{Actions: []ActionSpec{{Name: "X", Risk: RiskLow}}},
		{Actions: []ActionSpec{{Name: "x", Risk: RiskLow, Rollback: "y"}}},
		{Actions: []ActionSpec{{Name: "x", Risk: RiskLow, Params: map[string]ParamSpec{"p": {Type: "string", Pattern: "("}}}}},
		{Actions: []ActionSpec{{Name: "x", Risk: RiskLow, Params: map[string]ParamSpec{"p": {Type: "float"}}}}},
	}
	for i, m := range bad {
		if m.Validate() == nil {
			t.Errorf("manifest %d: expected an error", i)
		}
	}
	good := Manifest{Actions: []ActionSpec{AdviceSpec(), {Name: "on", Risk: RiskMedium, Rollback: "off"}, {Name: "off", Risk: RiskLow}}}
	if err := good.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestClean(t *testing.T) {
	if got := Clean("a\x1b[2Jb\u202Ec\x07\nd", 0); got != "a[2Jbc\nd" {
		t.Fatalf("got %q", got)
	}
	if got := Clean("abcdef", 3); got != "abc…" {
		t.Fatalf("got %q", got)
	}
}
