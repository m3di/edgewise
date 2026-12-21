// Command edgewise runs the hub, an edge agent, or the MCP bridge.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/m3di/edgewise/internal/agent"
	"github.com/m3di/edgewise/internal/hub"
	"github.com/m3di/edgewise/internal/mcp"
	"github.com/m3di/edgewise/internal/protocol"
)

const usage = `edgewise: edge devices ask, an AI advises, the owner decides.

Usage:
  edgewise hub   [--listen 127.0.0.1:7777] [--data DIR] [--tls-cert F --tls-key F]
  edgewise agent [--config edgewise-agent.json]
  edgewise mcp   [--hub http://127.0.0.1:7777] [--token-file FILE]
  edgewise call  <tool> ['{"json":"args"}']   run one MCP tool once (list_devices, get_device, ...)
  edgewise relay [--to 127.0.0.1:7777]      pipe stdin/stdout to the hub (target of an agent's hub_command)
  edgewise telemetry    print this machine's telemetry snapshot
  edgewise version

Environment:
  EDGEWISE_ENROLL_TOKEN  agent: the hub's enroll token, for the first run
  EDGEWISE_HUB           mcp: hub URL
  EDGEWISE_ADMIN_TOKEN   mcp: operator token (default: read from the hub data dir)
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "hub":
		err = runHub(ctx, os.Args[2:])
	case "agent":
		err = runAgent(ctx, os.Args[2:])
	case "mcp":
		err = runMCP(ctx, os.Args[2:])
	case "call":
		err = runCall(ctx, os.Args[2:])
	case "relay":
		err = runRelay(os.Args[2:])
	case "telemetry":
		b, _ := json.MarshalIndent(agent.Collect(), "", "  ")
		fmt.Println(string(b))
	case "version", "--version":
		fmt.Println("edgewise", protocol.Version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "edgewise:", err)
		os.Exit(1)
	}
}

func defaultHubDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return ".edgewise-hub"
	}
	return filepath.Join(d, "edgewise", "hub")
}

func runHub(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("hub", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:7777", "address to listen on")
	data := fs.String("data", defaultHubDir(), "data directory (keys, tokens, state)")
	cert := fs.String("tls-cert", "", "TLS certificate file")
	key := fs.String("tls-key", "", "TLS key file")
	_ = fs.Parse(args)

	h, sec, err := hub.Open(*data)
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "edgewise hub %s\n  data:        %s\n  key:         %s\n", protocol.Version, sec.Dir, sec.Fingerprint)
	if sec.Created {
		fmt.Fprintf(os.Stderr, "  enroll token: %s\n  (also in %s; the operator token is in %s)\n",
			sec.EnrollToken, filepath.Join(sec.Dir, "enroll_token"), filepath.Join(sec.Dir, "admin_token"))
	}
	tls := *cert != "" && *key != ""
	if host, _, err := net.SplitHostPort(*listen); err == nil && !tls {
		if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
			fmt.Fprintln(os.Stderr, "  WARNING: listening beyond loopback over plain HTTP; tokens travel unencrypted. Use --tls-cert/--tls-key or a TLS proxy.")
		}
	}
	srv := &http.Server{Addr: *listen, Handler: h.Handler(), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 2 * time.Minute}
	errc := make(chan error, 1)
	go func() {
		if tls {
			errc <- srv.ListenAndServeTLS(*cert, *key)
		} else {
			errc <- srv.ListenAndServe()
		}
	}()
	fmt.Fprintf(os.Stderr, "  listening:   %s\n", *listen)
	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil && !errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	return nil
}

func runAgent(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("agent", flag.ExitOnError)
	cfgPath := fs.String("config", "edgewise-agent.json", "agent config file")
	_ = fs.Parse(args)
	cfg, err := agent.LoadConfig(*cfgPath)
	if err != nil {
		return err
	}
	return agent.Run(ctx, cfg)
}

func operatorClient(name string, args []string) (*mcp.Client, []string, error) {
	fs := flag.NewFlagSet(name, flag.ExitOnError)
	hubURL := fs.String("hub", envOr("EDGEWISE_HUB", "http://127.0.0.1:7777"), "hub URL")
	tokenFile := fs.String("token-file", filepath.Join(defaultHubDir(), "admin_token"), "file holding the operator token")
	_ = fs.Parse(args)
	token := os.Getenv("EDGEWISE_ADMIN_TOKEN")
	if token == "" {
		b, err := os.ReadFile(*tokenFile)
		if err != nil {
			return nil, nil, fmt.Errorf("no operator token: set EDGEWISE_ADMIN_TOKEN or --token-file (%v)", err)
		}
		token = strings.TrimSpace(string(b))
	}
	return mcp.NewClient(*hubURL, token), fs.Args(), nil
}

func runMCP(ctx context.Context, args []string) error {
	c, _, err := operatorClient("mcp", args)
	if err != nil {
		return err
	}
	return mcp.Serve(ctx, os.Stdin, os.Stdout, c)
}

func runCall(ctx context.Context, args []string) error {
	c, rest, err := operatorClient("call", args)
	if err != nil {
		return err
	}
	if len(rest) < 1 || len(rest) > 2 {
		return errors.New("usage: edgewise call [--hub URL] <tool> ['{json arguments}']  (use - to read arguments from stdin)")
	}
	var raw json.RawMessage
	if len(rest) == 2 {
		arg := rest[1]
		if arg == "-" {
			b, err := io.ReadAll(os.Stdin)
			if err != nil {
				return err
			}
			arg = string(b)
		}
		if !json.Valid([]byte(arg)) {
			return errors.New("arguments must be a JSON object")
		}
		raw = json.RawMessage(arg)
	}
	out, err := mcp.CallTool(ctx, c, rest[0], raw)
	if err != nil {
		return err
	}
	fmt.Println(out)
	return nil
}

// runRelay connects stdin/stdout to the hub's TCP address. An agent reaches a
// hub that is not exposed to the network by running this through a channel it
// opens itself, such as: kubectl exec -i <pod> -- edgewise relay.
func runRelay(args []string) error {
	fs := flag.NewFlagSet("relay", flag.ExitOnError)
	to := fs.String("to", "127.0.0.1:7777", "hub address")
	_ = fs.Parse(args)
	conn, err := net.DialTimeout("tcp", *to, 10*time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(conn, os.Stdin); done <- struct{}{} }()
	go func() { _, _ = io.Copy(os.Stdout, conn); done <- struct{}{} }()
	<-done // either side closing ends the relay
	return nil
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}
