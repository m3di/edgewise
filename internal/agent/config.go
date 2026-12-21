package agent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/m3di/edgewise/internal/protocol"
)

// LocalAction is an action the device owner defines in the agent config: the
// typed spec the hub sees, plus the command that runs it, which the hub never
// sees or changes.
type LocalAction struct {
	protocol.ActionSpec
	// Command is the argv to run. An argument that is exactly "{{param}}" is
	// replaced by that parameter's value (or dropped if an optional parameter
	// is absent). Every parameter is also passed as EDGEWISE_PARAM_<NAME>; in
	// "sh -c" scripts, use the environment variable, quoted.
	Command        []string `json:"command"`
	TimeoutSeconds int      `json:"timeout_seconds,omitempty"`
	// Dir is the working directory ("~/" is expanded). Default: the agent's.
	Dir string `json:"dir,omitempty"`
	// Stdin names a parameter whose value is written to the command's stdin.
	// A "text" parameter (multi-line, such as a patch) must be passed this way.
	Stdin string `json:"stdin,omitempty"`
	// MaxOutputBytes caps the output sent back (default 8000, at most 1 MiB).
	MaxOutputBytes int `json:"max_output_bytes,omitempty"`
}

// Config is the agent's configuration file.
type Config struct {
	Hub string `json:"hub"`
	// HubCommand, if set, is run for every connection to the hub, and its
	// stdin/stdout carry the connection (like ssh's ProxyCommand). Use it to
	// reach a hub through, for example, "kubectl exec -i ... edgewise relay".
	HubCommand  []string      `json:"hub_command,omitempty"`
	EnrollToken string        `json:"enroll_token,omitempty"`
	Name        string        `json:"name,omitempty"`
	Kind        string        `json:"kind,omitempty"`
	Interval    string        `json:"interval,omitempty"`
	StateFile   string        `json:"state_file,omitempty"`
	AutoApprove []string      `json:"auto_approve,omitempty"`
	Actions     []LocalAction `json:"actions"`

	interval time.Duration
}

var (
	placeholderRe = regexp.MustCompile(`^\{\{([a-z][a-z0-9_]*)\}\}$`)
)

// LoadConfig reads and validates an agent config file.
func LoadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) validate() error {
	u, err := url.Parse(c.Hub)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("hub must be an http(s) URL, got %q", c.Hub)
	}
	c.Hub = strings.TrimRight(c.Hub, "/")
	if c.Interval == "" {
		c.Interval = "60s"
	}
	if c.interval, err = time.ParseDuration(c.Interval); err != nil || c.interval < 5*time.Second {
		return fmt.Errorf("interval must be a duration of at least 5s, got %q", c.Interval)
	}
	if c.Name == "" {
		c.Name, _ = os.Hostname()
	}
	if c.Kind == "" {
		c.Kind = "device"
	}
	if c.StateFile == "" {
		dir, err := os.UserConfigDir()
		if err != nil {
			return fmt.Errorf("state_file not set and no user config dir: %w", err)
		}
		c.StateFile = filepath.Join(dir, "edgewise", "agent-state.json")
	}
	for _, a := range c.Actions {
		if a.Name == protocol.AdviceAction {
			return fmt.Errorf("action name %q is built in", a.Name)
		}
		if len(a.Command) == 0 {
			return fmt.Errorf("action %q: command is empty", a.Name)
		}
		for _, arg := range a.Command {
			if m := placeholderRe.FindStringSubmatch(arg); m != nil {
				if _, ok := a.Params[m[1]]; !ok {
					return fmt.Errorf("action %q: placeholder %s names no declared parameter", a.Name, arg)
				}
			} else if strings.Contains(arg, "{{") {
				return fmt.Errorf("action %q: a placeholder must be a whole argument (%q); inside sh -c use \"$EDGEWISE_PARAM_NAME\"", a.Name, arg)
			}
		}
		if a.TimeoutSeconds < 0 {
			return fmt.Errorf("action %q: timeout_seconds must be positive", a.Name)
		}
		if a.MaxOutputBytes < 0 || a.MaxOutputBytes > 1<<20 {
			return fmt.Errorf("action %q: max_output_bytes must be between 0 and 1048576", a.Name)
		}
		if a.Stdin != "" {
			if _, ok := a.Params[a.Stdin]; !ok {
				return fmt.Errorf("action %q: stdin names no declared parameter %q", a.Name, a.Stdin)
			}
		}
		for pn, ps := range a.Params {
			if ps.Type == "text" && a.Stdin != pn {
				return fmt.Errorf("action %q: text parameter %q must be passed on stdin (\"stdin\": %q)", a.Name, pn, pn)
			}
		}
		if a.Dir != "" {
			if _, err := expandHome(a.Dir); err != nil {
				return fmt.Errorf("action %q: dir: %w", a.Name, err)
			}
		}
	}
	m := c.Manifest()
	if err := m.Validate(); err != nil {
		return err
	}
	for _, name := range c.AutoApprove {
		spec, ok := m.Find(name)
		if !ok {
			return fmt.Errorf("auto_approve: no action %q", name)
		}
		if spec.Risk != protocol.RiskLow {
			return fmt.Errorf("auto_approve: %q is %s risk; only low-risk actions can be auto-approved", name, spec.Risk)
		}
	}
	return nil
}

// Manifest is what the device publishes to the hub.
func (c *Config) Manifest() protocol.Manifest {
	m := protocol.Manifest{Actions: []protocol.ActionSpec{protocol.AdviceSpec()}}
	for _, a := range c.Actions {
		m.Actions = append(m.Actions, a.ActionSpec)
	}
	return m
}

func (c *Config) local(name string) *LocalAction {
	for i := range c.Actions {
		if c.Actions[i].Name == name {
			return &c.Actions[i]
		}
	}
	return nil
}

func (c *Config) autoApproves(name string) bool { return slices.Contains(c.AutoApprove, name) }

func expandHome(p string) (string, error) {
	if p == "~" || strings.HasPrefix(p, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, strings.TrimPrefix(p, "~")), nil
	}
	return p, nil
}

// buildCommand turns a local action and validated params into argv and env.
// Text parameters go only to stdin, never into argv or the environment.
func buildCommand(a *LocalAction, params map[string]any) (argv, env []string) {
	for _, arg := range a.Command {
		if m := placeholderRe.FindStringSubmatch(arg); m != nil {
			v, ok := params[m[1]]
			if !ok || v == nil {
				continue
			}
			argv = append(argv, paramString(v))
			continue
		}
		argv = append(argv, arg)
	}
	for k, v := range params {
		if v != nil && a.Params[k].Type != "text" {
			env = append(env, "EDGEWISE_PARAM_"+strings.ToUpper(k)+"="+paramString(v))
		}
	}
	slices.Sort(env)
	return argv, env
}

func paramString(v any) string {
	if n, ok := protocol.AsInt(v); ok {
		return fmt.Sprint(n)
	}
	return fmt.Sprint(v)
}
