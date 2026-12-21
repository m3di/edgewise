// Package hub is the middle node: devices enroll, report telemetry and their
// action manifest, and long-poll for proposals; an operator (usually an AI
// harness through the MCP bridge) reads devices and creates proposals.
//
// The hub can only create proposals that fit a device's manifest. It never
// executes anything itself, and devices re-check everything it sends.
package hub

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/m3di/edgewise/internal/protocol"
)

const (
	historyLen      = 120
	maxBody         = 4 << 20
	maxOutput       = 1 << 20
	onlineWindow    = 3 * time.Minute
	defaultTTL      = 60 // minutes
	maxTTL          = 24 * 60
	maxRationale    = 4000
	maxAgentWait    = 60 * time.Second
	maxOperatorWait = 120 * time.Second
)

// Device is the hub's record of an enrolled device.
type Device struct {
	ID         string               `json:"id"`
	SecretHash string               `json:"secret_hash"`
	Info       protocol.DeviceInfo  `json:"info"`
	Manifest   protocol.Manifest    `json:"manifest"`
	Telemetry  *protocol.Telemetry  `json:"telemetry,omitempty"`
	History    []protocol.Telemetry `json:"history,omitempty"`
	EnrolledAt time.Time            `json:"enrolled_at"`
	LastSeen   time.Time            `json:"last_seen"`
}

type state struct {
	Devices   map[string]*Device                  `json:"devices"`
	Proposals map[string]*protocol.ProposalRecord `json:"proposals"`
}

// Hub holds all state. Create it with Open.
type Hub struct {
	mu      sync.Mutex
	st      state
	dir     string
	key     ed25519.PrivateKey
	enroll  string
	admin   string
	changed chan struct{}

	// Now is the clock, replaceable in tests.
	Now func() time.Time
	// Log receives operational messages.
	Log *log.Logger
}

// Secrets describes the hub's credentials, for printing on first start.
type Secrets struct {
	Dir         string
	EnrollToken string
	AdminToken  string
	Fingerprint string
	Created     bool
}

// Open loads (or initializes) a hub from its data directory.
func Open(dir string) (*Hub, Secrets, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, Secrets{}, err
	}
	h := &Hub{
		dir:     dir,
		changed: make(chan struct{}),
		Now:     func() time.Time { return time.Now().UTC() },
		Log:     log.New(os.Stderr, "hub: ", log.LstdFlags),
	}
	seedHex, c1, err := loadOrCreate(filepath.Join(dir, "hub.key"), func() string {
		s := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(s); err != nil {
			panic(err)
		}
		return hex.EncodeToString(s)
	})
	if err != nil {
		return nil, Secrets{}, err
	}
	seed, err := hex.DecodeString(seedHex)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, Secrets{}, errors.New("hub.key is corrupt")
	}
	h.key = ed25519.NewKeyFromSeed(seed)
	var c2, c3 bool
	if h.enroll, c2, err = loadOrCreate(filepath.Join(dir, "enroll_token"), protocol.NewSecret); err != nil {
		return nil, Secrets{}, err
	}
	if h.admin, c3, err = loadOrCreate(filepath.Join(dir, "admin_token"), protocol.NewSecret); err != nil {
		return nil, Secrets{}, err
	}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	switch {
	case err == nil:
		if err := json.Unmarshal(b, &h.st); err != nil {
			return nil, Secrets{}, fmt.Errorf("state.json: %w", err)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return nil, Secrets{}, err
	}
	if h.st.Devices == nil {
		h.st.Devices = map[string]*Device{}
	}
	if h.st.Proposals == nil {
		h.st.Proposals = map[string]*protocol.ProposalRecord{}
	}
	return h, Secrets{
		Dir: dir, EnrollToken: h.enroll, AdminToken: h.admin,
		Fingerprint: protocol.Fingerprint(h.PublicKey()), Created: c1 || c2 || c3,
	}, nil
}

func loadOrCreate(path string, gen func() string) (string, bool, error) {
	b, err := os.ReadFile(path)
	if err == nil {
		return strings.TrimSpace(string(b)), false, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return "", false, err
	}
	v := gen()
	if err := os.WriteFile(path, []byte(v+"\n"), 0o600); err != nil {
		return "", false, err
	}
	return v, true, nil
}

// PublicKey is the key devices pin to verify proposals.
func (h *Hub) PublicKey() ed25519.PublicKey { return h.key.Public().(ed25519.PublicKey) }

func (h *Hub) saveLocked() {
	b, err := json.MarshalIndent(h.st, "", "  ")
	if err != nil {
		h.Log.Printf("save: %v", err)
		return
	}
	tmp := filepath.Join(h.dir, "state.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		h.Log.Printf("save: %v", err)
		return
	}
	if err := os.Rename(tmp, filepath.Join(h.dir, "state.json")); err != nil {
		h.Log.Printf("save: %v", err)
	}
}

// signalLocked wakes every long-poll waiter.
func (h *Hub) signalLocked() {
	close(h.changed)
	h.changed = make(chan struct{})
}

// Handler returns the hub's HTTP API.
func (h *Hub) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "version": protocol.Version})
	})
	// Device API.
	mux.HandleFunc("POST /v1/agent/enroll", h.enrollH)
	mux.HandleFunc("POST /v1/agent/report", h.device(h.reportH))
	mux.HandleFunc("GET /v1/agent/proposals", h.device(h.pollH))
	mux.HandleFunc("POST /v1/agent/proposals/{id}/decision", h.device(h.decisionH))
	mux.HandleFunc("POST /v1/agent/proposals/{id}/outcome", h.device(h.outcomeH))
	// Operator API (the MCP bridge uses this).
	mux.HandleFunc("GET /v1/devices", h.operator(h.listDevicesH))
	mux.HandleFunc("GET /v1/devices/{id}", h.operator(h.getDeviceH))
	mux.HandleFunc("POST /v1/devices/{id}/proposals", h.operator(h.proposeH))
	mux.HandleFunc("GET /v1/proposals", h.operator(h.listProposalsH))
	mux.HandleFunc("GET /v1/proposals/{id}", h.operator(h.getProposalH))
	return mux
}

// ---- auth ----

func bearer(r *http.Request) string {
	v := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(v, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	return ""
}

func hashSecret(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func eq(a, b string) bool { return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1 }

type deviceHandler func(w http.ResponseWriter, r *http.Request, deviceID string)

func (h *Hub) device(next deviceHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, secret, ok := strings.Cut(bearer(r), ".")
		if !ok {
			httpError(w, http.StatusUnauthorized, "device credentials required")
			return
		}
		h.mu.Lock()
		d := h.st.Devices[id]
		valid := d != nil && eq(d.SecretHash, hashSecret(secret))
		h.mu.Unlock()
		if !valid {
			httpError(w, http.StatusUnauthorized, "unknown device or wrong secret")
			return
		}
		next(w, r, id)
	}
}

func (h *Hub) operator(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !eq(bearer(r), h.admin) {
			httpError(w, http.StatusUnauthorized, "operator token required")
			return
		}
		next(w, r)
	}
}

// ---- helpers ----

func readJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		httpError(w, http.StatusBadRequest, "invalid JSON body: "+err.Error())
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func queryInt(r *http.Request, name string, def, lo, hi int) int {
	v, err := strconv.Atoi(r.URL.Query().Get(name))
	if err != nil {
		return def
	}
	return max(lo, min(hi, v))
}

func cleanInfo(i protocol.DeviceInfo) protocol.DeviceInfo {
	return protocol.DeviceInfo{
		Name: protocol.Clean(i.Name, 64), Hostname: protocol.Clean(i.Hostname, 128),
		Kind: protocol.Clean(i.Kind, 32), OS: protocol.Clean(i.OS, 32),
		Arch: protocol.Clean(i.Arch, 32), AgentVersion: protocol.Clean(i.AgentVersion, 32),
	}
}

func (h *Hub) expireLocked(rec *protocol.ProposalRecord) bool {
	if (rec.Status == protocol.StatusPending || rec.Status == protocol.StatusDelivered) && h.Now().After(rec.ExpiresAt) {
		rec.Status = protocol.StatusExpired
		return true
	}
	return false
}

// sortedProposalsLocked returns proposals, newest first, optionally for one device.
func (h *Hub) sortedProposalsLocked(deviceID string) []*protocol.ProposalRecord {
	var out []*protocol.ProposalRecord
	for _, p := range h.st.Proposals {
		if deviceID == "" || p.DeviceID == deviceID {
			out = append(out, p)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.After(out[j].CreatedAt)
		}
		return out[i].ID > out[j].ID
	})
	return out
}

// ---- device API ----

func (h *Hub) enrollH(w http.ResponseWriter, r *http.Request) {
	var req protocol.EnrollRequest
	if !readJSON(w, r, &req) {
		return
	}
	if !eq(req.Token, h.enroll) {
		httpError(w, http.StatusForbidden, "wrong enroll token")
		return
	}
	now := h.Now()
	id, secret := protocol.NewID("dev"), protocol.NewSecret()
	d := &Device{
		ID: id, SecretHash: hashSecret(secret), Info: cleanInfo(req.Info),
		Manifest:   protocol.Manifest{Actions: []protocol.ActionSpec{protocol.AdviceSpec()}},
		EnrolledAt: now, LastSeen: now,
	}
	h.mu.Lock()
	h.st.Devices[id] = d
	h.saveLocked()
	h.mu.Unlock()
	h.Log.Printf("enrolled %s (%s, %s/%s)", id, d.Info.Name, d.Info.OS, d.Info.Arch)
	writeJSON(w, http.StatusOK, protocol.EnrollResponse{
		DeviceID: id, DeviceSecret: secret, HubPublicKey: protocol.EncodeKey(h.PublicKey()),
	})
}

func (h *Hub) reportH(w http.ResponseWriter, r *http.Request, id string) {
	var req protocol.ReportRequest
	if !readJSON(w, r, &req) {
		return
	}
	if err := req.Manifest.Validate(); err != nil {
		httpError(w, http.StatusBadRequest, "manifest: "+err.Error())
		return
	}
	if _, ok := req.Manifest.Find(protocol.AdviceAction); !ok {
		req.Manifest.Actions = append([]protocol.ActionSpec{protocol.AdviceSpec()}, req.Manifest.Actions...)
	}
	t := req.Telemetry
	t.At = h.Now()
	for i := range t.TopProcesses {
		t.TopProcesses[i].Name = protocol.Clean(t.TopProcesses[i].Name, 64)
	}
	if len(t.TopProcesses) > 20 {
		t.TopProcesses = t.TopProcesses[:20]
	}
	if t.Battery != nil {
		t.Battery.State = protocol.Clean(t.Battery.State, 32)
	}
	h.mu.Lock()
	d := h.st.Devices[id]
	d.Info = cleanInfo(req.Info)
	d.Manifest = req.Manifest
	d.Telemetry = &t
	d.History = append(d.History, t)
	if len(d.History) > historyLen {
		d.History = d.History[len(d.History)-historyLen:]
	}
	d.LastSeen = t.At
	h.saveLocked()
	h.mu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) pollH(w http.ResponseWriter, r *http.Request, id string) {
	wait := time.Duration(queryInt(r, "wait", 0, 0, int(maxAgentWait/time.Second))) * time.Second
	deadline := time.Now().Add(wait)
	for {
		h.mu.Lock()
		list := h.openForDeviceLocked(id)
		ch := h.changed
		h.mu.Unlock()
		if len(list) > 0 || !time.Now().Before(deadline) {
			writeJSON(w, http.StatusOK, list)
			return
		}
		timer := time.NewTimer(time.Until(deadline))
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}

// openForDeviceLocked returns undecided proposals for a device, oldest first,
// marking new ones delivered.
func (h *Hub) openForDeviceLocked(id string) []protocol.Proposal {
	now := h.Now()
	dirty := false
	var recs []*protocol.ProposalRecord
	for _, rec := range h.st.Proposals {
		if rec.DeviceID != id {
			continue
		}
		if h.expireLocked(rec) {
			dirty = true
		}
		switch rec.Status {
		case protocol.StatusPending:
			rec.Status = protocol.StatusDelivered
			rec.DeliveredAt = &now
			dirty = true
			recs = append(recs, rec)
		case protocol.StatusDelivered:
			recs = append(recs, rec)
		}
	}
	if d := h.st.Devices[id]; d != nil {
		d.LastSeen = now
	}
	if dirty {
		h.saveLocked()
	}
	sort.Slice(recs, func(i, j int) bool { return recs[i].CreatedAt.Before(recs[j].CreatedAt) })
	out := make([]protocol.Proposal, 0, len(recs))
	for _, rec := range recs {
		out = append(out, rec.Proposal)
	}
	return out
}

func (h *Hub) decisionH(w http.ResponseWriter, r *http.Request, id string) {
	var d protocol.Decision
	if !readJSON(w, r, &d) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.st.Proposals[r.PathValue("id")]
	if rec == nil || rec.DeviceID != id {
		httpError(w, http.StatusNotFound, "no such proposal")
		return
	}
	if h.expireLocked(rec) {
		h.saveLocked()
		h.signalLocked()
	}
	if rec.Status != protocol.StatusPending && rec.Status != protocol.StatusDelivered {
		httpError(w, http.StatusConflict, "proposal is "+rec.Status)
		return
	}
	d.Reason = protocol.Clean(d.Reason, 1000)
	d.At = h.Now()
	rec.Decision = &d
	if d.Approved {
		rec.Status = protocol.StatusApproved
	} else {
		rec.Status = protocol.StatusRejected
	}
	h.saveLocked()
	h.signalLocked()
	h.Log.Printf("%s %s on %s", rec.ID, rec.Status, id)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Hub) outcomeH(w http.ResponseWriter, r *http.Request, id string) {
	var o protocol.Outcome
	if !readJSON(w, r, &o) {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	rec := h.st.Proposals[r.PathValue("id")]
	if rec == nil || rec.DeviceID != id {
		httpError(w, http.StatusNotFound, "no such proposal")
		return
	}
	if rec.Status != protocol.StatusApproved {
		httpError(w, http.StatusConflict, "proposal is "+rec.Status)
		return
	}
	o.Output = protocol.Clean(o.Output, maxOutput)
	o.Error = protocol.Clean(o.Error, 2000)
	o.At = h.Now()
	rec.Outcome = &o
	if o.OK {
		rec.Status = protocol.StatusSucceeded
	} else {
		rec.Status = protocol.StatusFailed
	}
	if o.After != nil {
		t := *o.After
		t.At = o.At
		o.After = &t
		if d := h.st.Devices[id]; d != nil {
			d.Telemetry = &t
			d.History = append(d.History, t)
			if len(d.History) > historyLen {
				d.History = d.History[len(d.History)-historyLen:]
			}
		}
	}
	h.saveLocked()
	h.signalLocked()
	h.Log.Printf("%s %s on %s", rec.ID, rec.Status, id)
	w.WriteHeader(http.StatusNoContent)
}

// ---- operator API ----

// DeviceView is what operators see of a device (no secrets).
type DeviceView struct {
	ID              string                    `json:"id"`
	Info            protocol.DeviceInfo       `json:"info"`
	Online          bool                      `json:"online"`
	LastSeen        time.Time                 `json:"last_seen"`
	EnrolledAt      time.Time                 `json:"enrolled_at"`
	Actions         []string                  `json:"actions,omitempty"`
	Manifest        *protocol.Manifest        `json:"manifest,omitempty"`
	Telemetry       *protocol.Telemetry       `json:"telemetry,omitempty"`
	History         []protocol.Telemetry      `json:"history,omitempty"`
	RecentProposals []protocol.ProposalRecord `json:"recent_proposals,omitempty"`
}

func (h *Hub) viewLocked(d *Device) DeviceView {
	return DeviceView{
		ID: d.ID, Info: d.Info, LastSeen: d.LastSeen, EnrolledAt: d.EnrolledAt,
		Online: h.Now().Sub(d.LastSeen) < onlineWindow, Telemetry: d.Telemetry,
	}
}

func (h *Hub) listDevicesH(w http.ResponseWriter, r *http.Request) {
	h.mu.Lock()
	out := make([]DeviceView, 0, len(h.st.Devices))
	for _, d := range h.st.Devices {
		v := h.viewLocked(d)
		v.Actions = d.Manifest.Names()
		out = append(out, v)
	}
	h.mu.Unlock()
	sort.Slice(out, func(i, j int) bool { return out[i].Info.Name < out[j].Info.Name })
	writeJSON(w, http.StatusOK, out)
}

func (h *Hub) getDeviceH(w http.ResponseWriter, r *http.Request) {
	n := queryInt(r, "history", 10, 0, historyLen)
	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.st.Devices[r.PathValue("id")]
	if d == nil {
		httpError(w, http.StatusNotFound, "no such device")
		return
	}
	v := h.viewLocked(d)
	m := d.Manifest
	v.Manifest = &m
	if n > 0 && len(d.History) > 0 {
		v.History = d.History[max(0, len(d.History)-n):]
	}
	for i, rec := range h.sortedProposalsLocked(d.ID) {
		if i == 10 {
			break
		}
		h.expireLocked(rec)
		v.RecentProposals = append(v.RecentProposals, *rec)
	}
	writeJSON(w, http.StatusOK, v)
}

// ProposeRequest is the body of POST /v1/devices/{id}/proposals.
type ProposeRequest struct {
	Action         string         `json:"action"`
	Params         map[string]any `json:"params"`
	Rationale      string         `json:"rationale"`
	ExpectedEffect string         `json:"expected_effect"`
	TTLMinutes     int            `json:"ttl_minutes"`
}

func (h *Hub) proposeH(w http.ResponseWriter, r *http.Request) {
	var req ProposeRequest
	if !readJSON(w, r, &req) {
		return
	}
	req.Rationale = strings.TrimSpace(req.Rationale)
	if req.Rationale == "" {
		httpError(w, http.StatusBadRequest, "rationale is required: the owner decides based on it")
		return
	}
	if len(req.Rationale) > maxRationale || len(req.ExpectedEffect) > maxRationale {
		httpError(w, http.StatusBadRequest, fmt.Sprintf("rationale and expected_effect are limited to %d bytes", maxRationale))
		return
	}
	if req.Params == nil {
		req.Params = map[string]any{}
	}
	ttl := req.TTLMinutes
	if ttl <= 0 {
		ttl = defaultTTL
	}
	ttl = min(ttl, maxTTL)

	h.mu.Lock()
	defer h.mu.Unlock()
	d := h.st.Devices[r.PathValue("id")]
	if d == nil {
		httpError(w, http.StatusNotFound, "no such device")
		return
	}
	spec, ok := d.Manifest.Find(req.Action)
	if !ok {
		httpError(w, http.StatusBadRequest, fmt.Sprintf("device does not offer action %q; it offers %v", req.Action, d.Manifest.Names()))
		return
	}
	if err := protocol.ValidateParams(spec, req.Params); err != nil {
		httpError(w, http.StatusBadRequest, err.Error())
		return
	}
	now := h.Now().Truncate(time.Second)
	p := protocol.Proposal{
		ID: protocol.NewID("prp"), DeviceID: d.ID, Action: req.Action, Params: req.Params,
		Rationale: protocol.Clean(req.Rationale, 0), ExpectedEffect: protocol.Clean(strings.TrimSpace(req.ExpectedEffect), 0),
		CreatedAt: now, ExpiresAt: now.Add(time.Duration(ttl) * time.Minute),
	}
	if err := p.Sign(h.key); err != nil {
		httpError(w, http.StatusInternalServerError, err.Error())
		return
	}
	rec := &protocol.ProposalRecord{Proposal: p, Status: protocol.StatusPending}
	h.st.Proposals[p.ID] = rec
	h.saveLocked()
	h.signalLocked()
	h.Log.Printf("%s proposed for %s: %s", p.ID, d.ID, p.Action)
	writeJSON(w, http.StatusCreated, rec)
}

func (h *Hub) listProposalsH(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	status := q.Get("status")
	limit := queryInt(r, "limit", 20, 1, 200)
	h.mu.Lock()
	defer h.mu.Unlock()
	dirty := false
	out := []protocol.ProposalRecord{}
	for _, rec := range h.sortedProposalsLocked(q.Get("device_id")) {
		if h.expireLocked(rec) {
			dirty = true
		}
		if status != "" && rec.Status != status {
			continue
		}
		if len(out) < limit {
			out = append(out, *rec)
		}
	}
	if dirty {
		h.saveLocked()
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *Hub) getProposalH(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	wait := time.Duration(queryInt(r, "wait", 0, 0, int(maxOperatorWait/time.Second))) * time.Second
	deadline := time.Now().Add(wait)
	for {
		h.mu.Lock()
		rec := h.st.Proposals[id]
		var cp protocol.ProposalRecord
		if rec != nil {
			if h.expireLocked(rec) {
				h.saveLocked()
			}
			cp = *rec
		}
		ch := h.changed
		h.mu.Unlock()
		if rec == nil {
			httpError(w, http.StatusNotFound, "no such proposal")
			return
		}
		if protocol.Terminal(cp.Status) || !time.Now().Before(deadline) {
			writeJSON(w, http.StatusOK, cp)
			return
		}
		timer := time.NewTimer(min(time.Until(deadline), time.Until(cp.ExpiresAt)+time.Second))
		select {
		case <-ch:
		case <-timer.C:
		case <-r.Context().Done():
			timer.Stop()
			return
		}
		timer.Stop()
	}
}
