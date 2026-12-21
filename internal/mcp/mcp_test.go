package mcp

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/m3di/edgewise/internal/hub"
)

func TestServeListsToolsAndCallsHub(t *testing.T) {
	h, sec, err := hub.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	h.Log = log.New(io.Discard, "", 0)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"list_devices","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"get_device","arguments":{"device_id":"dev_missing"}}}`,
	}, "\n") + "\n"
	pr, pw := io.Pipe()
	go func() {
		_ = Serve(context.Background(), strings.NewReader(in), pw, NewClient(srv.URL, sec.AdminToken))
		pw.Close()
	}()

	got := map[string]map[string]any{}
	sc := bufio.NewScanner(pr)
	for sc.Scan() {
		var m map[string]any
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		id, _ := json.Marshal(m["id"])
		got[string(id)] = m
	}
	if len(got) != 4 {
		t.Fatalf("want 4 responses (notification gets none), got %d", len(got))
	}
	tl := got["2"]["result"].(map[string]any)["tools"].([]any)
	if len(tl) != 5 {
		t.Fatalf("want 5 tools, got %d", len(tl))
	}
	if r := got["3"]["result"].(map[string]any); r["isError"] == true {
		t.Fatalf("list_devices failed: %v", r)
	}
	if r := got["4"]["result"].(map[string]any); r["isError"] != true {
		t.Fatalf("get_device on a missing device should be a tool error: %v", r)
	}
}
