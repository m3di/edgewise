package agent

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/m3di/edgewise/internal/protocol"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "agent.json")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestLoadConfigRejectsUnsafeSetups(t *testing.T) {
	cases := map[string]string{
		"auto-approve medium risk": `{"hub":"http://h","auto_approve":["x"],"actions":[{"name":"x","risk":"medium","command":["true"]}]}`,
		"unknown placeholder":      `{"hub":"http://h","actions":[{"name":"x","risk":"low","command":["echo","{{nope}}"]}]}`,
		"partial placeholder":      `{"hub":"http://h","actions":[{"name":"x","risk":"low","params":{"p":{"type":"string"}},"command":["sh","-c","echo {{p}}"]}]}`,
		"empty command":            `{"hub":"http://h","actions":[{"name":"x","risk":"low"}]}`,
		"shadows advice":           `{"hub":"http://h","actions":[{"name":"advice","risk":"low","command":["true"]}]}`,
		"typo field":               `{"hub":"http://h","actoins":[]}`,
		"bad hub":                  `{"hub":"ftp://h","actions":[]}`,
	}
	for name, body := range cases {
		if _, err := LoadConfig(writeConfig(t, body)); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
	c, err := LoadConfig(writeConfig(t, `{"hub":"http://h/","auto_approve":["advice","x"],"actions":[{"name":"x","risk":"low","command":["true"]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if c.Hub != "http://h" || len(c.Manifest().Actions) != 2 {
		t.Fatalf("unexpected config %+v", c)
	}
}

func TestBuildCommand(t *testing.T) {
	a := &LocalAction{
		ActionSpec: protocol.ActionSpec{Name: "x", Risk: protocol.RiskLow, Params: map[string]protocol.ParamSpec{
			"svc": {Type: "string"}, "n": {Type: "int"}, "opt": {Type: "string", Optional: true},
		}},
		Command: []string{"systemctl", "restart", "{{svc}}", "{{opt}}", "--n", "{{n}}"},
	}
	argv, env := buildCommand(a, map[string]any{"svc": "nginx; rm -rf /", "n": float64(3)})
	want := []string{"systemctl", "restart", "nginx; rm -rf /", "--n", "3"}
	if !slices.Equal(argv, want) {
		t.Fatalf("argv %q, want %q", argv, want)
	}
	if strings.Join(env, ",") != "EDGEWISE_PARAM_N=3,EDGEWISE_PARAM_SVC=nginx; rm -rf /" {
		t.Fatalf("env %q", env)
	}
}

func TestCollectDoesNotPanic(t *testing.T) {
	tm := Collect()
	if tm.CPUs == 0 {
		t.Fatal("no CPU count")
	}
}

func TestExampleConfigsAreValid(t *testing.T) {
	files, _ := filepath.Glob("../../examples/*.json")
	if len(files) == 0 {
		t.Fatal("no example configs found")
	}
	for _, f := range files {
		if _, err := LoadConfig(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestTextParamsOnlyOnStdin(t *testing.T) {
	bad := `{"hub":"http://h","actions":[{"name":"x","risk":"medium","params":{"p":{"type":"text"}},"command":["git","apply"]}]}`
	if _, err := LoadConfig(writeConfig(t, bad)); err == nil {
		t.Fatal("text parameter not on stdin was accepted")
	}
	a := &LocalAction{
		ActionSpec: protocol.ActionSpec{Name: "x", Params: map[string]protocol.ParamSpec{"p": {Type: "text"}}},
		Stdin:      "p", Command: []string{"git", "apply", "-"},
	}
	argv, env := buildCommand(a, map[string]any{"p": "--- a\n+++ b\n"})
	if len(env) != 0 || !slices.Equal(argv, []string{"git", "apply", "-"}) {
		t.Fatalf("text leaked into argv/env: %q %q", argv, env)
	}
}
