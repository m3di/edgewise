// Package agent is the edge side: it reports telemetry and its manifest,
// fetches proposals, verifies and re-validates them, asks the owner, and runs
// only what the owner approved, using commands defined in its own config.
package agent

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/m3di/edgewise/internal/protocol"
)

// State is what the agent remembers after enrolling. Keep it private.
type State struct {
	Hub          string `json:"hub"`
	DeviceID     string `json:"device_id"`
	DeviceSecret string `json:"device_secret"`
	HubPublicKey string `json:"hub_public_key"`
}

// Agent runs one device's side of edgewise.
type Agent struct {
	cfg         *Config
	st          State
	pub         ed25519.PublicKey
	http        *http.Client
	in          *bufio.Reader
	out         io.Writer
	interactive bool
	seen        map[string]bool
	log         *log.Logger
}

// Run enrolls if needed, then reports and handles proposals until ctx ends.
func Run(ctx context.Context, cfg *Config) error {
	a := &Agent{
		cfg:         cfg,
		http:        &http.Client{Timeout: 90 * time.Second, Transport: transport(cfg)},
		in:          bufio.NewReader(os.Stdin),
		out:         os.Stdout,
		interactive: stdinIsTerminal(),
		seen:        map[string]bool{},
		log:         log.New(os.Stderr, "agent: ", log.LstdFlags),
	}
	if err := a.loadOrEnroll(ctx); err != nil {
		return err
	}
	if !a.interactive {
		a.log.Printf("stdin is not a terminal: only auto_approve actions %v can run; everything else is rejected", cfg.AutoApprove)
	}
	go a.reportLoop(ctx)
	a.pollLoop(ctx)
	return nil
}

func (a *Agent) info() protocol.DeviceInfo {
	host, _ := os.Hostname()
	return protocol.DeviceInfo{
		Name: a.cfg.Name, Hostname: host, Kind: a.cfg.Kind,
		OS: runtime.GOOS, Arch: runtime.GOARCH, AgentVersion: protocol.Version,
	}
}

func (a *Agent) do(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.cfg.Hub+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.st.DeviceID != "" {
		req.Header.Set("Authorization", "Bearer "+a.st.DeviceID+"."+a.st.DeviceSecret)
	}
	resp, err := a.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(data, &e)
		return fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, protocol.Clean(e.Error, 300))
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}

func (a *Agent) loadOrEnroll(ctx context.Context) error {
	b, err := os.ReadFile(a.cfg.StateFile)
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &a.st); err != nil {
			return fmt.Errorf("%s: %w", a.cfg.StateFile, err)
		}
		if a.st.Hub != a.cfg.Hub {
			return fmt.Errorf("%s was enrolled with hub %s, config says %s; delete the state file to enroll again", a.cfg.StateFile, a.st.Hub, a.cfg.Hub)
		}
		if a.pub, err = protocol.DecodeKey(a.st.HubPublicKey); err != nil {
			return fmt.Errorf("%s: %w", a.cfg.StateFile, err)
		}
		a.log.Printf("device %s, hub key %s", a.st.DeviceID, protocol.Fingerprint(a.pub))
		return nil
	case !errors.Is(err, fs.ErrNotExist):
		return err
	}

	token := os.Getenv("EDGEWISE_ENROLL_TOKEN")
	if token == "" {
		token = a.cfg.EnrollToken
	}
	if token == "" {
		return errors.New("not enrolled yet: set EDGEWISE_ENROLL_TOKEN (or enroll_token in the config) to the hub's enroll token")
	}
	var resp protocol.EnrollResponse
	if err := a.do(ctx, "POST", "/v1/agent/enroll", protocol.EnrollRequest{Token: token, Info: a.info()}, &resp); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	if a.pub, err = protocol.DecodeKey(resp.HubPublicKey); err != nil {
		return fmt.Errorf("enroll: %w", err)
	}
	a.st = State{Hub: a.cfg.Hub, DeviceID: resp.DeviceID, DeviceSecret: resp.DeviceSecret, HubPublicKey: resp.HubPublicKey}
	if err := os.MkdirAll(filepath.Dir(a.cfg.StateFile), 0o700); err != nil {
		return err
	}
	sb, _ := json.MarshalIndent(a.st, "", "  ")
	if err := os.WriteFile(a.cfg.StateFile, sb, 0o600); err != nil {
		return err
	}
	a.log.Printf("enrolled as %s; pinned hub key %s (compare with the hub's startup output)", a.st.DeviceID, protocol.Fingerprint(a.pub))
	return nil
}

func (a *Agent) report(ctx context.Context) error {
	return a.do(ctx, "POST", "/v1/agent/report", protocol.ReportRequest{
		Info: a.info(), Manifest: a.cfg.Manifest(), Telemetry: Collect(),
	}, nil)
}

func (a *Agent) reportLoop(ctx context.Context) {
	tick := time.NewTicker(a.cfg.interval)
	defer tick.Stop()
	for {
		if err := a.report(ctx); err != nil && ctx.Err() == nil {
			a.log.Printf("report: %v", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

func (a *Agent) pollLoop(ctx context.Context) {
	backoff := time.Second
	for ctx.Err() == nil {
		var list []protocol.Proposal
		if err := a.do(ctx, "GET", "/v1/agent/proposals?wait=30", nil, &list); err != nil {
			if ctx.Err() != nil {
				return
			}
			a.log.Printf("poll: %v (retrying in %s)", err, backoff)
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			backoff = min(backoff*2, time.Minute)
			continue
		}
		backoff = time.Second
		for _, p := range list {
			a.handle(ctx, p)
		}
	}
}

// check returns why a proposal must be refused, or "" if it is acceptable.
func (a *Agent) check(p protocol.Proposal) string {
	if err := p.Verify(a.pub); err != nil {
		return err.Error()
	}
	if p.DeviceID != a.st.DeviceID {
		return "proposal is for another device"
	}
	if time.Now().After(p.ExpiresAt) {
		return "proposal expired"
	}
	spec, ok := a.cfg.Manifest().Find(p.Action)
	if !ok {
		return fmt.Sprintf("this device does not offer action %q", p.Action)
	}
	if err := protocol.ValidateParams(spec, p.Params); err != nil {
		return "parameters: " + err.Error()
	}
	return ""
}

func (a *Agent) handle(ctx context.Context, p protocol.Proposal) {
	if a.seen[p.ID] {
		return
	}
	a.seen[p.ID] = true
	if reason := a.check(p); reason != "" {
		a.log.Printf("refused %s: %s", protocol.Clean(p.ID, 40), reason)
		if err := a.decide(ctx, p.ID, false, "agent refused: "+reason); err != nil {
			a.log.Printf("decision: %v", err)
		}
		return
	}
	spec, _ := a.cfg.Manifest().Find(p.Action)
	approved, reason := a.approve(p, spec)
	if err := a.decide(ctx, p.ID, approved, reason); err != nil {
		a.log.Printf("decision for %s not recorded, will ask again: %v", p.ID, err)
		delete(a.seen, p.ID)
		return
	}
	if !approved {
		return
	}
	o := a.execute(ctx, p)
	if p.Action != protocol.AdviceAction {
		status := "succeeded"
		if !o.OK {
			status = "failed: " + o.Error
		}
		fmt.Fprintf(a.out, "→ %s %s\n", p.Action, status)
		if o.Output != "" {
			fmt.Fprintln(a.out, indent(o.Output, "  "))
		}
	}
	if err := a.do(ctx, "POST", "/v1/agent/proposals/"+p.ID+"/outcome", o, nil); err != nil {
		a.log.Printf("outcome for %s: %v", p.ID, err)
	}
}

func (a *Agent) decide(ctx context.Context, id string, approved bool, reason string) error {
	return a.do(ctx, "POST", "/v1/agent/proposals/"+id+"/decision", protocol.Decision{Approved: approved, Reason: reason}, nil)
}

func (a *Agent) show(p protocol.Proposal, spec protocol.ActionSpec) {
	w := a.out
	fmt.Fprintf(w, "\n──── edgewise proposal %s ────\n", protocol.Clean(p.ID, 40))
	if p.Action == protocol.AdviceAction {
		fmt.Fprintf(w, "advice:   %s\n", indent(protocol.Clean(p.Rationale, 4000), "          "))
	} else {
		fmt.Fprintf(w, "action:   %s  (risk: %s)\n", spec.Name, spec.Risk)
		if spec.Description != "" {
			fmt.Fprintf(w, "          %s\n", spec.Description)
		}
		if len(p.Params) > 0 {
			keys := make([]string, 0, len(p.Params))
			for k := range p.Params {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			parts := make([]string, 0, len(keys))
			var blocks []string
			for _, k := range keys {
				v := protocol.Clean(paramString(p.Params[k]), 0)
				if spec.Params[k].Type == "text" || strings.Contains(v, "\n") {
					blocks = append(blocks, fmt.Sprintf("%s (%d lines):\n  │ %s", k, strings.Count(v, "\n")+1, indent(v, "  │ ")))
					continue
				}
				parts = append(parts, k+"="+v)
			}
			if len(parts) > 0 {
				fmt.Fprintf(w, "params:   %s\n", strings.Join(parts, " "))
			}
			for _, b := range blocks {
				fmt.Fprintf(w, "%-10s%s\n", "", b)
			}
		}
		fmt.Fprintf(w, "why:      %s\n", indent(protocol.Clean(p.Rationale, 4000), "          "))
	}
	if p.ExpectedEffect != "" {
		fmt.Fprintf(w, "expected: %s\n", indent(protocol.Clean(p.ExpectedEffect, 4000), "          "))
	}
	fmt.Fprintf(w, "expires:  %s\n", p.ExpiresAt.Local().Format("15:04"))
}

func (a *Agent) approve(p protocol.Proposal, spec protocol.ActionSpec) (bool, string) {
	if a.cfg.autoApproves(p.Action) {
		if a.interactive || p.Action == protocol.AdviceAction {
			a.show(p, spec)
			fmt.Fprintln(a.out, "(auto-approved by local policy)")
		}
		return true, "auto-approved by local policy"
	}
	if !a.interactive {
		return false, "nobody at the device to approve it (agent is not attached to a terminal)"
	}
	a.show(p, spec)
	prompt := "Approve? [y/N] "
	if p.Action == protocol.AdviceAction {
		prompt = "Acknowledge? [y/N] "
	}
	fmt.Fprint(a.out, prompt)
	line, err := a.in.ReadString('\n')
	if err != nil {
		return false, "no answer from the owner"
	}
	if ans := strings.ToLower(strings.TrimSpace(line)); ans == "y" || ans == "yes" {
		return true, "approved by owner"
	}
	fmt.Fprint(a.out, "Reason (optional, sent back to the advisor): ")
	reason, _ := a.in.ReadString('\n')
	reason = strings.TrimSpace(reason)
	if reason == "" {
		reason = "rejected by owner"
	}
	return false, reason
}

func (a *Agent) execute(ctx context.Context, p protocol.Proposal) protocol.Outcome {
	start := time.Now()
	if p.Action == protocol.AdviceAction {
		return protocol.Outcome{OK: true, Output: "owner acknowledged the advice", At: time.Now().UTC()}
	}
	la := a.cfg.local(p.Action)
	if la == nil { // cannot happen after check
		return protocol.Outcome{Error: "unknown action"}
	}
	timeout := 60 * time.Second
	if la.TimeoutSeconds > 0 {
		timeout = time.Duration(la.TimeoutSeconds) * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	argv, env := buildCommand(la, p.Params)
	cmd := exec.CommandContext(cctx, argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), append(env, "EDGEWISE_PROPOSAL_ID="+p.ID)...)
	if la.Dir != "" {
		cmd.Dir, _ = expandHome(la.Dir)
	}
	if la.Stdin != "" {
		if v, ok := p.Params[la.Stdin]; ok && v != nil {
			in := paramString(v)
			if la.Params[la.Stdin].Type == "text" && !strings.HasSuffix(in, "\n") {
				in += "\n" // patches and most text tools need the final newline
			}
			cmd.Stdin = strings.NewReader(in)
		}
	}
	limit := 8000
	if la.MaxOutputBytes > 0 {
		limit = la.MaxOutputBytes
	}
	buf := &capBuffer{max: limit}
	cmd.Stdout, cmd.Stderr = buf, buf
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()

	o := protocol.Outcome{OK: err == nil, Output: buf.String(), DurationMS: time.Since(start).Milliseconds()}
	var ee *exec.ExitError
	switch {
	case errors.As(err, &ee):
		o.ExitCode = ee.ExitCode()
		o.Error = ee.Error()
	case err != nil:
		o.ExitCode = -1
		o.Error = err.Error()
	}
	if cctx.Err() == context.DeadlineExceeded {
		o.Error = fmt.Sprintf("timed out after %s", timeout)
	}
	// Let the change settle, then measure, so the advisor can compare.
	select {
	case <-ctx.Done():
	case <-time.After(3 * time.Second):
		after := Collect()
		o.After = &after
	}
	o.At = time.Now().UTC()
	return o
}

type capBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	if room := c.max - c.buf.Len(); room > 0 {
		if len(p) > room {
			c.buf.Write(p[:room])
			c.truncated = true
		} else {
			c.buf.Write(p)
		}
	} else if len(p) > 0 {
		c.truncated = true
	}
	return len(p), nil
}

func (c *capBuffer) String() string {
	s := c.buf.String()
	if c.truncated {
		s += "\n…(output truncated)"
	}
	return s
}

// stdinIsTerminal reports whether someone can answer prompts on stdin.
// /dev/null is also a character device, so it is ruled out explicitly.
func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	if null, err := os.Stat(os.DevNull); err == nil && os.SameFile(fi, null) {
		return false
	}
	return true
}

func indent(s, pad string) string {
	return strings.ReplaceAll(strings.TrimRight(s, "\n"), "\n", "\n"+pad)
}
