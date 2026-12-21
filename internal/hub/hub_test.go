package hub

import (
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/m3di/edgewise/internal/protocol"
)

func TestFullFlow(t *testing.T) {
	dir := t.TempDir()
	h, sec, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	h.Log = log.New(io.Discard, "", 0)
	srv := httptest.NewServer(h.Handler())
	defer srv.Close()

	call := func(method, path, token string, body, out any) int {
		t.Helper()
		var rd io.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rd = bytes.NewReader(b)
		}
		req, _ := http.NewRequest(method, srv.URL+path, rd)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		if out != nil && resp.StatusCode < 300 && resp.StatusCode != http.StatusNoContent {
			if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
				t.Fatal(err)
			}
		}
		return resp.StatusCode
	}

	info := protocol.DeviceInfo{Name: "pi", OS: "linux", Arch: "arm64"}
	if c := call("POST", "/v1/agent/enroll", "", protocol.EnrollRequest{Token: "nope", Info: info}, nil); c != 403 {
		t.Fatalf("enroll with bad token: %d", c)
	}
	var er protocol.EnrollResponse
	if c := call("POST", "/v1/agent/enroll", "", protocol.EnrollRequest{Token: sec.EnrollToken, Info: info}, &er); c != 200 {
		t.Fatalf("enroll: %d", c)
	}
	dev := er.DeviceID + "." + er.DeviceSecret
	pub, err := protocol.DecodeKey(er.HubPublicKey)
	if err != nil {
		t.Fatal(err)
	}

	manifest := protocol.Manifest{Actions: []protocol.ActionSpec{protocol.AdviceSpec(), {
		Name: "restart_service", Risk: protocol.RiskMedium,
		Params: map[string]protocol.ParamSpec{"service": {Type: "string", Enum: []string{"nginx"}}},
	}}}
	if c := call("POST", "/v1/agent/report", dev, protocol.ReportRequest{Info: info, Manifest: manifest}, nil); c != 204 {
		t.Fatalf("report: %d", c)
	}
	if c := call("POST", "/v1/agent/report", er.DeviceID+".wrong", protocol.ReportRequest{Info: info, Manifest: manifest}, nil); c != 401 {
		t.Fatalf("report with wrong secret: %d", c)
	}

	op := sec.AdminToken
	if c := call("GET", "/v1/devices", "", nil, nil); c != 401 {
		t.Fatalf("devices without token: %d", c)
	}
	var devices []DeviceView
	if c := call("GET", "/v1/devices", op, nil, &devices); c != 200 || len(devices) != 1 || !devices[0].Online {
		t.Fatalf("devices: %d %+v", c, devices)
	}

	base := "/v1/devices/" + er.DeviceID + "/proposals"
	if c := call("POST", base, op, ProposeRequest{Action: "rm_rf", Rationale: "x"}, nil); c != 400 {
		t.Fatalf("unknown action: %d", c)
	}
	if c := call("POST", base, op, ProposeRequest{Action: "restart_service", Params: map[string]any{"service": "sshd"}, Rationale: "x"}, nil); c != 400 {
		t.Fatalf("param outside enum: %d", c)
	}
	if c := call("POST", base, op, ProposeRequest{Action: "restart_service", Params: map[string]any{"service": "nginx"}}, nil); c != 400 {
		t.Fatalf("missing rationale: %d", c)
	}
	var rec protocol.ProposalRecord
	if c := call("POST", base, op, ProposeRequest{Action: "restart_service", Params: map[string]any{"service": "nginx"}, Rationale: "nginx leaks memory"}, &rec); c != 201 {
		t.Fatalf("propose: %d", c)
	}

	var list []protocol.Proposal
	if c := call("GET", "/v1/agent/proposals?wait=1", dev, nil, &list); c != 200 || len(list) != 1 {
		t.Fatalf("poll: %d %d", c, len(list))
	}
	if err := list[0].Verify(pub); err != nil {
		t.Fatalf("verify delivered proposal: %v", err)
	}

	path := "/v1/agent/proposals/" + rec.ID
	if c := call("POST", path+"/outcome", dev, protocol.Outcome{OK: true}, nil); c != 409 {
		t.Fatalf("outcome before approval: %d", c)
	}
	if c := call("POST", path+"/decision", dev, protocol.Decision{Approved: true}, nil); c != 204 {
		t.Fatalf("decision: %d", c)
	}
	if c := call("POST", path+"/decision", dev, protocol.Decision{Approved: false}, nil); c != 409 {
		t.Fatalf("second decision: %d", c)
	}
	if c := call("POST", path+"/outcome", dev, protocol.Outcome{OK: true, Output: "done"}, nil); c != 204 {
		t.Fatalf("outcome: %d", c)
	}
	var got protocol.ProposalRecord
	if c := call("GET", "/v1/proposals/"+rec.ID+"?wait=1", op, nil, &got); c != 200 || got.Status != protocol.StatusSucceeded {
		t.Fatalf("get proposal: %d %s", c, got.Status)
	}

	h2, _, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(h2.st.Devices) != 1 || h2.st.Proposals[rec.ID].Status != protocol.StatusSucceeded {
		t.Fatal("state not persisted")
	}
}
