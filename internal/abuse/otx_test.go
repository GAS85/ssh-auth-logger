package abuse

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"
)

// ── test server ──────────────────────────────────────────────────────────────

type otxReq struct {
	method string
	path   string
	header http.Header
	raw    []byte
}

func (r otxReq) create(t *testing.T) otxCreateBody {
	t.Helper()
	var b otxCreateBody
	if err := json.Unmarshal(r.raw, &b); err != nil {
		t.Fatalf("invalid create body: %v\n%s", err, r.raw)
	}
	return b
}

func (r otxReq) edit(t *testing.T) otxEditBody {
	t.Helper()
	var b otxEditBody
	if err := json.Unmarshal(r.raw, &b); err != nil {
		t.Fatalf("invalid edit body: %v\n%s", err, r.raw)
	}
	return b
}

type otxServer struct {
	*httptest.Server
	mu     sync.Mutex
	status int
	reply  string // response body
	reqs   []otxReq

	onRequest func() // called while handling a request, without the lock held
}

func newOTXServer(t *testing.T) *otxServer {
	t.Helper()
	s := &otxServer{status: 200, reply: `{"id":"pulse123"}`}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.reqs = append(s.reqs, otxReq{r.Method, r.URL.Path, r.Header.Clone(), raw})
		status, reply, hook := s.status, s.reply, s.onRequest
		s.mu.Unlock()
		if hook != nil {
			hook()
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(reply))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *otxServer) setStatus(code int) {
	s.mu.Lock()
	s.status = code
	s.mu.Unlock()
}

func (s *otxServer) requests() []otxReq {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]otxReq(nil), s.reqs...)
}

func newOTXForTest(baseURL string, mods ...func(*otxBackend)) *otxBackend {
	b := &otxBackend{
		apiKey:     "otx-secret",
		baseURL:    baseURL,
		pulseName:  "test pulse",
		public:     true,
		tlp:        "white",
		tags:       []string{"honeypot"},
		batchSize:  2,
		flushEvery: time.Hour,
		httpClient: &http.Client{Timeout: 5 * time.Second},
	}
	for _, m := range mods {
		m(b)
	}
	return b
}

func (b *otxBackend) queued() []otxIndicator {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]otxIndicator(nil), b.batch...)
}

func (b *otxBackend) currentPulse() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.pulseID
}

func otxRep(ip, proto string) Report { return Report{IP: ip, Protocol: proto} }

// ── Sanitize / Name ──────────────────────────────────────────────────────────

func TestOTX_NeverKeepsCredentials(t *testing.T) {
	b := newOTXForTest("")
	if u, p := b.Policy().Apply("root", "hunter2"); u != "" || p != "" {
		t.Errorf("got (%q,%q), OTX must not retain credentials", u, p)
	}
	if b.Name() != "OTX" {
		t.Errorf("Name() = %q", b.Name())
	}
}

// ── Report: conversion and batching ──────────────────────────────────────────

func TestOTX_ReportQueuesIndicators(t *testing.T) {
	b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10; b.role = "scanning_host" })
	b.Report(otxRep("198.51.100.7", "SSH"))
	b.Report(otxRep("2001:db8::1", "Telnet"))

	q := b.queued()
	if len(q) != 2 {
		t.Fatalf("queued %d, want 2", len(q))
	}
	if q[0].Indicator != "198.51.100.7" || q[0].Type != "IPv4" || q[0].Role != "scanning_host" {
		t.Errorf("ipv4 indicator = %+v", q[0])
	}
	if q[1].Indicator != "2001:db8::1" || q[1].Type != "IPv6" {
		t.Errorf("ipv6 indicator = %+v", q[1])
	}
	if !strings.Contains(q[0].Title, "SSH") || !strings.Contains(q[1].Title, "Telnet") {
		t.Errorf("titles should name the protocol: %q / %q", q[0].Title, q[1].Title)
	}
	if q[0].Description != "" || q[1].Description != "" {
		t.Errorf("without OTX_REPORT_* settings nothing but the IP is shared: %q / %q", q[0].Description, q[1].Description)
	}
}

func TestOTX_ReportIgnoresInvalidIPAndDuplicates(t *testing.T) {
	logs := captureLogs(t)
	b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10 })

	b.Report(otxRep("not-an-ip", "SSH"))
	if len(b.queued()) != 0 {
		t.Fatal("invalid IP must not be queued")
	}
	logs.waitFor(t, "invalid IP")

	b.Report(otxRep("198.51.100.7", "SSH"))
	b.Report(otxRep("198.51.100.7", "Telnet"))
	if n := len(b.queued()); n != 1 {
		t.Errorf("duplicate IP queued, got %d entries", n)
	}
}

func TestOTX_ReportWaitsForFullBatch(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL)

	b.Report(otxRep("198.51.100.1", "SSH"))
	if len(srv.requests()) != 0 {
		t.Fatal("submitted before the batch was full")
	}
	b.Report(otxRep("198.51.100.2", "SSH"))
	if len(srv.requests()) != 1 {
		t.Fatalf("got %d requests, want 1 once the batch is full", len(srv.requests()))
	}
	if len(b.queued()) != 0 {
		t.Error("queue should be empty after a successful submit")
	}
}

// ── wire format ──────────────────────────────────────────────────────────────

func TestOTX_FirstBatchCreatesPulseThenPatches(t *testing.T) {
	logs := captureLogs(t)
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.role = "scanning_host" })

	b.Report(otxRep("198.51.100.1", "SSH"))
	b.Report(otxRep("198.51.100.2", "SSH"))

	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests", len(reqs))
	}
	r := reqs[0]
	if r.method != http.MethodPost || r.path != "/api/v1/pulses/create" {
		t.Errorf("first request = %s %s", r.method, r.path)
	}
	if r.header.Get("X-OTX-API-KEY") != "otx-secret" {
		t.Errorf("api key header = %q", r.header.Get("X-OTX-API-KEY"))
	}
	if r.header.Get("Content-Type") != "application/json" || r.header.Get("User-Agent") == "" {
		t.Errorf("headers = %v", r.header)
	}
	c := r.create(t)
	if c.Name != "test pulse" || !c.Public || c.TLP != "white" || len(c.Tags) != 1 || len(c.Indicators) != 2 {
		t.Errorf("create body = %+v", c)
	}
	if len(c.References) != 1 || c.References[0] != "https://github.com/GAS85/ssh-auth-logger" {
		t.Errorf("references = %v, want the project URL", c.References)
	}
	if c.Indicators[0].Indicator != "198.51.100.1" || c.Indicators[0].Type != "IPv4" || c.Indicators[0].Role != "scanning_host" {
		t.Errorf("indicator = %+v", c.Indicators[0])
	}
	if b.currentPulse() != "pulse123" {
		t.Fatalf("pulse id = %q, want pulse123", b.currentPulse())
	}
	logs.waitFor(t, "OTX_PULSE_ID=pulse123")

	// Second batch must append to the same pulse, not create another one.
	b.Report(otxRep("198.51.100.3", "Telnet"))
	b.Report(otxRep("198.51.100.4", "Telnet"))

	reqs = srv.requests()
	if len(reqs) != 2 {
		t.Fatalf("got %d requests, want 2", len(reqs))
	}
	if reqs[1].method != http.MethodPatch || reqs[1].path != "/api/v1/pulses/pulse123" {
		t.Errorf("second request = %s %s", reqs[1].method, reqs[1].path)
	}
	add := reqs[1].edit(t).Indicators.Add
	if len(add) != 2 || add[0].Indicator != "198.51.100.3" {
		t.Errorf("patch indicators = %+v", add)
	}
	if strings.Contains(string(reqs[1].raw), `"name"`) {
		t.Error("patch body must contain only indicators")
	}
	if strings.Contains(string(reqs[1].raw), "references") {
		t.Error("references belong to pulse creation only, not to the indicator patch")
	}
}

func TestOTX_ConfiguredPulseIDIsPatchedImmediately(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.pulseID = "abc123" })

	b.Report(otxRep("198.51.100.1", "SSH"))
	b.Report(otxRep("198.51.100.2", "SSH"))

	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPatch || reqs[0].path != "/api/v1/pulses/abc123" {
		t.Fatalf("requests = %+v", reqs)
	}
}

func TestOTX_NoCredentialsOnTheWire(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL)
	rep := Report{IP: "198.51.100.1", Protocol: "SSH", Creds: []Credential{{Time: time.Now(), Username: "root", Password: "hunter2"}}}
	b.Report(rep)
	rep.IP = "198.51.100.2"
	b.Report(rep)

	body := string(srv.requests()[0].raw)
	if strings.Contains(body, "root") || strings.Contains(body, "hunter2") || strings.Contains(body, "otx-secret") {
		t.Errorf("body leaks sensitive data: %s", body)
	}
}

func TestOTX_CreateWithoutIDInResponse(t *testing.T) {
	logs := captureLogs(t)
	srv := newOTXServer(t)
	srv.reply = `not json`
	b := newOTXForTest(srv.URL)

	b.Report(otxRep("198.51.100.1", "SSH"))
	b.Report(otxRep("198.51.100.2", "SSH"))

	if b.currentPulse() != "" {
		t.Error("no pulse id should be remembered")
	}
	if len(b.queued()) != 0 {
		t.Error("entries were accepted by the API and must not be requeued")
	}
	logs.waitFor(t, "no id")
}

func TestOTX_SubmitInvalidBaseURL(t *testing.T) {
	b := newOTXForTest("http://bad host")
	if retry, err := b.submit([]otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4"}}); err == nil || retry {
		t.Errorf("got retry=%v err=%v, want permanent error", retry, err)
	}
}

// ── status handling / retries ────────────────────────────────────────────────

func TestOTX_FlushStatusHandling(t *testing.T) {
	cases := []struct {
		status      int
		wantRequeue bool
	}{
		{200, false}, {201, false},
		{400, false}, {401, false}, {403, false}, {404, false},
		{429, true}, {500, true}, {502, true}, {503, true},
	}
	for _, tc := range cases {
		t.Run(http.StatusText(tc.status), func(t *testing.T) {
			captureLogs(t)
			srv := newOTXServer(t)
			srv.setStatus(tc.status)
			b := newOTXForTest(srv.URL)
			b.batch = []otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4"}}
			b.flush()

			if got := len(b.queued()) == 1; got != tc.wantRequeue {
				t.Errorf("requeued = %v, want %v", got, tc.wantRequeue)
			}
		})
	}
}

func TestOTX_FailedCreateDoesNotRememberPulse(t *testing.T) {
	captureLogs(t)
	srv := newOTXServer(t)
	srv.setStatus(500)
	b := newOTXForTest(srv.URL)
	b.batch = []otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4"}}
	b.flush()
	if b.currentPulse() != "" {
		t.Error("pulse id stored for a failed create")
	}

	srv.setStatus(200)
	b.flush()
	reqs := srv.requests()
	if len(reqs) != 2 || reqs[1].method != http.MethodPost {
		t.Errorf("retry should create the pulse again: %+v", reqs)
	}
	if len(b.queued()) != 0 {
		t.Error("queue should be drained after the retry succeeded")
	}
}

func TestOTX_FlushEmptyQueueSendsNothing(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL)
	b.flush()
	if len(srv.requests()) != 0 {
		t.Error("empty queue must not hit the API")
	}
}

func TestOTX_NetworkErrorRequeues(t *testing.T) {
	captureLogs(t)
	srv := newOTXServer(t)
	url := srv.URL
	srv.Close()
	b := newOTXForTest(url)
	b.batch = []otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4"}}
	b.flush()
	if len(b.queued()) != 1 {
		t.Error("entries lost on network error")
	}
}

func TestOTX_RequeuedEntriesStayInFront(t *testing.T) {
	captureLogs(t)
	var b *otxBackend
	srv := newOTXServer(t)
	srv.setStatus(503)
	srv.onRequest = func() { // a new IP arrives while the failing request is in flight
		b.mu.Lock()
		b.batch = append(b.batch, otxIndicator{Indicator: "198.51.100.3"})
		b.mu.Unlock()
	}
	b = newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 1000 })
	b.batch = []otxIndicator{{Indicator: "198.51.100.1"}, {Indicator: "198.51.100.2"}}
	b.flush()

	got := b.queued()
	if len(got) != 3 || got[0].Indicator != "198.51.100.1" || got[1].Indicator != "198.51.100.2" || got[2].Indicator != "198.51.100.3" {
		t.Errorf("order = %+v, failed entries must stay in front", got)
	}
}

func TestOTX_QueueCapDropsOldest(t *testing.T) {
	captureLogs(t)
	srv := newOTXServer(t)
	srv.setStatus(503)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 2 })
	for i := 0; i < 10; i++ {
		b.batch = append(b.batch, otxIndicator{Indicator: "10.0.0." + itoa(i)})
	}
	b.flush()

	q := b.queued()
	if len(q) != 2*otxMaxQueueFactor {
		t.Fatalf("queue length %d, want %d", len(q), 2*otxMaxQueueFactor)
	}
	if q[0].Indicator != "10.0.0.2" || q[len(q)-1].Indicator != "10.0.0.9" {
		t.Errorf("wrong entries dropped: first=%s last=%s", q[0].Indicator, q[len(q)-1].Indicator)
	}
}

func TestOTX_NeverFollowsRedirects(t *testing.T) {
	useEnv(t, "OTX_ENABLED", "true", "OTX_API_KEY", "k")
	captureLogs(t)

	var mu sync.Mutex
	hits := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
	}))
	defer target.Close()
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	be, _ := newOTXFromEnv()
	b := be.(*otxBackend)
	t.Cleanup(b.stop)
	b.baseURL = redirector.URL
	b.batch = []otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4"}}
	b.flush()

	mu.Lock()
	defer mu.Unlock()
	if hits != 0 {
		t.Fatal("the redirect was followed: the API key would be sent to another host")
	}
	if len(b.queued()) != 0 {
		t.Error("a redirect response is a permanent failure and must not be retried forever")
	}
}

func TestOTX_ConcurrentFlushCreatesOnePulse(t *testing.T) {
	captureLogs(t)
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 1000 })

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			b.Report(otxRep("198.51.100."+itoa(i+1), "SSH"))
			b.flush()
		}(i)
	}
	wg.Wait()

	creates, total := 0, 0
	for _, r := range srv.requests() {
		if r.method == http.MethodPost {
			creates++
			total += len(r.create(t).Indicators)
		} else {
			total += len(r.edit(t).Indicators.Add)
		}
	}
	if creates != 1 {
		t.Errorf("%d pulses created, want exactly 1", creates)
	}
	if total != 20 || len(b.queued()) != 0 {
		t.Errorf("sent %d indicators (queued %d), want 20 sent and none queued", total, len(b.queued()))
	}
}

func itoa(i int) string {
	b, _ := json.Marshal(i)
	return string(b)
}

func TestOTX_FlushLoopSendsPartialBatches(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) {
		b.batchSize = 100
		b.flushEvery = 10 * time.Millisecond
		b.done = make(chan struct{})
		b.loopDone = make(chan struct{})
	})
	go b.flushLoop()
	t.Cleanup(b.stop)

	b.Report(otxRep("198.51.100.1", "SSH"))

	deadline := time.Now().Add(2 * time.Second)
	for len(srv.requests()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if len(srv.requests()) != 1 {
		t.Fatal("flush loop did not send the partial batch")
	}
}

func TestOTX_StopEndsFlushLoopAndIsIdempotent(t *testing.T) {
	useEnv(t, "OTX_ENABLED", "true", "OTX_API_KEY", "k")
	be, _ := newOTXFromEnv()
	b := be.(*otxBackend)

	finished := make(chan struct{})
	go func() { b.stop(); b.stop(); close(finished) }()
	select {
	case <-finished:
	case <-time.After(2 * time.Second):
		t.Fatal("stop() did not return: flushLoop is still running")
	}
}

// ── environment ──────────────────────────────────────────────────────────────

func TestNewOTXFromEnv_DisabledByDefault(t *testing.T) {
	useEnv(t)
	b, fields := newOTXFromEnv()
	if b != nil || fields != nil {
		t.Fatalf("expected (nil, nil), got (%v, %v)", b, fields)
	}
}

func TestNewOTXFromEnv_Defaults(t *testing.T) {
	useEnv(t, "OTX_ENABLED", "true", "OTX_API_KEY", "TOPSECRET")
	be, fields := newOTXFromEnv()
	b := be.(*otxBackend)
	t.Cleanup(b.stop)

	if b.apiKey != "TOPSECRET" || b.baseURL != otxDefaultBaseURL {
		t.Error("api key / base URL wrong")
	}
	if b.batchSize != 25 || b.flushEvery != time.Hour {
		t.Errorf("batch defaults = %d / %v", b.batchSize, b.flushEvery)
	}
	if !b.public || b.tlp != "white" || b.pulseID != "" ||
		b.role != "bruteforce" || b.pulseName != otxDefaultPulseName {
		t.Errorf("defaults = %+v", b)
	}
	if strings.Join(b.tags, ",") != "honeypot,ssh,telnet,brute-force,bruteforce" {
		t.Errorf("tags = %v", b.tags)
	}
	if b.httpClient.Timeout == 0 || b.httpClient.CheckRedirect == nil {
		t.Error("http client must have a timeout and block redirects")
	}

	abuseFields, ok := asFields(fields)
	if !ok {
		t.Fatalf("fields[abuse] = %T, want map[string]any", fields)
	}

	otxFields, ok := asFields(abuseFields["otx"])
	if !ok {
		t.Fatalf("fields[abuse][otx] = %T, want map[string]any", abuseFields["otx"])
	}

	// ENABLED and TLP are always shown, the rest has its default value.
	if len(otxFields) != 2 || otxFields["OTX_ENABLED"] != true || otxFields["OTX_TLP"] != "white" {
		t.Errorf("fields[abuse][otx] = %v", otxFields)
	}

	for k, v := range otxFields {
		if v == "TOPSECRET" {
			t.Errorf("field %s leaks the API key", k)
		}
	}
}

func TestNewOTXFromEnv_Overrides(t *testing.T) {
	useEnv(t,
		"OTX_ENABLED", "true",
		"OTX_API_KEY", "k",
		"OTX_PULSE_ID", "p1",
		"OTX_PULSE_NAME", "mine",
		"OTX_PUBLIC", "false",
		"OTX_TLP", "AMBER",
		"OTX_TAGS", " a, b ,,a",
		"OTX_INDICATOR_ROLE", "scanning_host",
		"OTX_BATCH_SIZE", "5",
		"OTX_BATCH_INTERVAL", "30s",
	)

	be, fields := newOTXFromEnv()
	b := be.(*otxBackend)
	t.Cleanup(b.stop)

	if b.pulseID != "p1" ||
		b.pulseName != "mine" ||
		b.public ||
		b.tlp != "amber" ||
		b.role != "scanning_host" {
		t.Errorf("overrides not applied: %+v", b)
	}

	if strings.Join(b.tags, ",") != "a,b" {
		t.Errorf("tags = %v, want trimmed and de-duplicated", b.tags)
	}

	if b.batchSize != 5 || b.flushEvery != 30*time.Second {
		t.Errorf("batch = %d / %v", b.batchSize, b.flushEvery)
	}

	abuseFields, ok := asFields(fields)
	if !ok {
		t.Fatalf("fields[abuse] = %T, want map[string]any", fields)
	}

	otxFields, ok := asFields(abuseFields["otx"])
	if !ok {
		t.Fatalf("fields[abuse][otx] = %T, want map[string]any", abuseFields["otx"])
	}

	if otxFields["OTX_PULSE_ID"] != "p1" ||
		otxFields["OTX_BATCH_SIZE"] != 5 ||
		otxFields["OTX_BATCH_INTERVAL"] != "30s" {
		t.Errorf("fields[abuse][otx] = %v", otxFields)
	}

	for k, v := range otxFields {
		if v == "k" {
			t.Errorf("field %s leaks the API key", k)
		}
	}
}

func TestNewOTXFromEnv_InvalidConfigIsFatal(t *testing.T) {
	base := []string{"OTX_ENABLED", "true", "OTX_API_KEY", "k"}
	cases := []struct {
		name string
		kv   []string
		want string
	}{
		{"missing key", []string{"OTX_ENABLED", "true"}, "OTX_API_KEY"},
		{"batch size text", []string{"OTX_BATCH_SIZE", "abc"}, "OTX_BATCH_SIZE"},
		{"batch size zero", []string{"OTX_BATCH_SIZE", "0"}, "OTX_BATCH_SIZE"},
		{"batch size negative", []string{"OTX_BATCH_SIZE", "-1"}, "OTX_BATCH_SIZE"},
		{"interval text", []string{"OTX_BATCH_INTERVAL", "often"}, "OTX_BATCH_INTERVAL"},
		{"interval zero", []string{"OTX_BATCH_INTERVAL", "0s"}, "OTX_BATCH_INTERVAL"},
		{"unknown tlp", []string{"OTX_TLP", "purple"}, "OTX_TLP"},
		{"public amber", []string{"OTX_TLP", "amber"}, "OTX_TLP"},
		{"public red", []string{"OTX_TLP", "red"}, "OTX_TLP"},
		{"name too short", []string{"OTX_PULSE_NAME", "mine"}, "OTX_PULSE_NAME"},
		{"name too long", []string{"OTX_PULSE_NAME", strings.Repeat("n", otxMaxNameLen+1)}, "OTX_PULSE_NAME"},
		{"name too short in characters", []string{"OTX_PULSE_NAME", "üüüü"}, "OTX_PULSE_NAME"}, // 8 bytes, 4 characters
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			kv := append([]string{}, base...)
			if tc.name == "missing key" {
				kv = tc.kv
			} else {
				kv = append(kv, tc.kv...)
			}
			useEnv(t, kv...)
			msg := expectFatal(t, func() { newOTXFromEnv() })
			if !strings.Contains(msg, tc.want) {
				t.Errorf("message %q does not name %s", msg, tc.want)
			}
		})
	}
}

func TestOTX_RegisteredAndSharedCoreFlow(t *testing.T) {
	useEnv(t, "OTX_ENABLED", "true", "OTX_API_KEY", "k", "OTX_BATCH_SIZE", "1")
	logs := captureLogs(t)

	found := false
	for _, f := range abuseBackendFactories {
		if b, _ := f(); b != nil {
			if ob, ok := b.(*otxBackend); ok {
				found = true
				ob.stop()
			}
		}
	}
	if !found {
		t.Fatal("newOTXFromEnv is not registered in abuseBackendFactories")
	}

	srv := newOTXServer(t)
	ob := newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 1 })
	m := NewManager([]Backend{ob}, 2, time.Minute, time.Hour, time.Hour)
	t.Cleanup(m.Stop)

	m.RecordFailure("198.51.100.9", "SSH", "root", "pw")
	if !m.RecordFailure("198.51.100.9", "SSH", "root", "pw2") {
		t.Fatal("threshold not reached")
	}

	deadline := time.Now().Add(2 * time.Second)
	for len(srv.requests()) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests", len(reqs))
	}
	// The report goroutine logs after the response; wait so it cannot outlive the test's logger restore.
	logs.waitFor(t, "OTX: indicators submitted")
	c := reqs[0].create(t)
	if len(c.Indicators) != 1 || c.Indicators[0].Indicator != "198.51.100.9" {
		t.Errorf("indicators = %+v", c.Indicators)
	}
	if strings.Contains(string(reqs[0].raw), "root") {
		t.Error("username leaked")
	}
}
func TestOTX_CreateBodyCarriesProjectReference(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL)
	b.Report(otxRep("198.51.100.1", "SSH"))
	b.Report(otxRep("198.51.100.2", "SSH"))

	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost {
		t.Fatalf("requests = %+v", reqs)
	}
	// Raw JSON check: OTX expects "references" as a list of strings.
	if !strings.Contains(string(reqs[0].raw), `"references":["https://github.com/GAS85/ssh-auth-logger"]`) {
		t.Errorf("create body lacks the reference: %s", reqs[0].raw)
	}
}

func TestOTX_ReferenceNotSentWhenAppendingToExistingPulse(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.pulseID = "abc123" })
	b.Report(otxRep("198.51.100.1", "SSH"))
	b.Report(otxRep("198.51.100.2", "SSH"))

	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPatch {
		t.Fatalf("requests = %+v", reqs)
	}
	if strings.Contains(string(reqs[0].raw), "references") {
		t.Errorf("an existing pulse must not be touched beyond its indicators: %s", reqs[0].raw)
	}
}

// ── credentials (OTX_REPORT_*) ───────────────────────────────────────────────

func TestOTX_Sanitize(t *testing.T) {
	hash := sha1Hex("hunter2")[:8]
	cases := []struct {
		name                      string
		clearUser, clearPW, hashd bool
		inUser, inPW              string
		wantUser, wantPW          string
	}{
		{"everything off", false, false, false, "root", "hunter2", "", ""},
		{"clear username only", true, false, false, "root", "hunter2", "root", ""},
		{"clear password only", false, true, false, "root", "hunter2", "", "hunter2"},
		{"hashed password", false, false, true, "root", "hunter2", "", hash},
		{"hashed wins over clear flag", false, true, true, "root", "hunter2", "", hash},
		{"all on (hashed still wins)", true, true, true, "root", "hunter2", "root", hash},
		{"empty password is not hashed", true, false, true, "root", "", "root", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newOTXForTest("", func(b *otxBackend) {
				b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword = tc.clearUser, tc.clearPW, tc.hashd
			})
			u, p := b.Policy().Apply(tc.inUser, tc.inPW)
			if u != tc.wantUser || p != tc.wantPW {
				t.Errorf("Sanitize(%q,%q) = (%q,%q), want (%q,%q)", tc.inUser, tc.inPW, u, p, tc.wantUser, tc.wantPW)
			}
		})
	}
}

func TestOTX_DescriptionCarriesOnlyEnabledCredentials(t *testing.T) {
	cases := []struct {
		name                      string
		clearUser, clearPW, hashd bool
		want                      string
		mustNotHave               []string
	}{
		{"nothing enabled", false, false, false, "", []string{"root", "secret"}},
		{"usernames", true, false, false, `usernames=["root" "admin"]`, []string{"secret", "passwords"}},
		{"clear passwords", false, true, false, `passwords=["secret" "other"]`, []string{"root", "usernames"}},
		{"hashed passwords", false, false, true, `passwords sha1 prefix=["secret" "other"]`, []string{"root", "passwords=["}},
		{"usernames and passwords", true, true, false, `usernames=["root" "admin"]; passwords=["secret" "other"]`, nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newOTXForTest("", func(b *otxBackend) {
				b.batchSize = 10
				b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword = tc.clearUser, tc.clearPW, tc.hashd
			})
			// duplicates and empty values are skipped
			b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: creds("root", "secret", "admin", "other", "root", "secret", "", "")})

			q := b.queued()
			if len(q) != 1 {
				t.Fatalf("queued %d, want 1", len(q))
			}
			if q[0].Description != tc.want {
				t.Errorf("description = %q, want %q", q[0].Description, tc.want)
			}
			for _, n := range tc.mustNotHave {
				if strings.Contains(q[0].Description, n) {
					t.Errorf("description %q must not contain %q", q[0].Description, n)
				}
			}
		})
	}
}

func TestOTX_DescriptionGoesOnTheWire(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.reportClearUsername = true })
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: creds("root", "x")})
	b.Report(otxRep("198.51.100.2", "SSH"))

	got := srv.requests()[0].create(t).Indicators
	if len(got) != 2 || got[0].Description != `usernames=["root"]` || got[1].Description != "" {
		t.Errorf("indicators = %+v", got)
	}
	// The credential lists are internal: only the description is sent.
	if raw := string(srv.requests()[0].raw); strings.Contains(raw, `"usernames":`) || strings.Contains(raw, `"passwords":`) {
		t.Errorf("internal fields must not be serialised: %s", raw)
	}
}

// The same IP can be reported twice before the batch is sent: it stays queued once, with the credentials of both reports.
func TestOTX_DuplicateIPMergesCredentials(t *testing.T) {
	b := newOTXForTest("", func(b *otxBackend) {
		b.batchSize = 10
		b.reportClearUsername = true
		b.reportHashedPassword = true
	})
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: creds("root", "aaaaaaaa")})
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: creds("root", "bbbbbbbb", "admin", "aaaaaaaa")})

	q := b.queued()
	if len(q) != 1 {
		t.Fatalf("queued %d, want 1", len(q))
	}
	if want := `usernames=["root" "admin"]; passwords sha1 prefix=["aaaaaaaa" "bbbbbbbb"]`; q[0].Description != want {
		t.Errorf("description = %q, want %q", q[0].Description, want)
	}
}

// ── length limits ────────────────────────────────────────────────────────────

func TestOTX_TitleAndDescriptionAreLimited(t *testing.T) {
	check := func(t *testing.T, what, s string) {
		t.Helper()
		if len(s) > otxMaxCommentLen {
			t.Errorf("%s is %d bytes, limit %d", what, len(s), otxMaxCommentLen)
		}
		if !utf8.ValidString(s) {
			t.Errorf("%s is not valid UTF-8 after truncation", what)
		}
	}

	t.Run("built by Report", func(t *testing.T) {
		b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10; b.reportClearUsername = true })
		var cs []Credential
		for i := 0; i < 300; i++ {
			cs = append(cs, Credential{Username: strings.Repeat("ü", 5) + strings.Repeat("€", i%7) + string(rune(0x4e00+i))})
		}
		b.Report(Report{IP: "198.51.100.1", Protocol: strings.Repeat("P", 5000), Creds: cs})

		q := b.queued()
		check(t, "title", q[0].Title)
		check(t, "description", q[0].Description)
		if q[0].Description == "" {
			t.Error("a long description must be cut, not dropped")
		}
	})

	t.Run("checked again right before sending", func(t *testing.T) {
		srv := newOTXServer(t)
		b := newOTXForTest(srv.URL)
		// Entries that did not come through Report, e.g. restored from elsewhere.
		b.batch = []otxIndicator{{
			Indicator: "198.51.100.1", Type: "IPv4",
			Title:       strings.Repeat("€", 2000),
			Description: strings.Repeat("ü", 2000),
		}}
		b.flush()

		reqs := srv.requests()
		if len(reqs) != 1 {
			t.Fatalf("requests = %d", len(reqs))
		}
		ind := reqs[0].create(t).Indicators[0]
		check(t, "sent title", ind.Title)
		check(t, "sent description", ind.Description)
	})

	t.Run("the queue is not changed by sending", func(t *testing.T) {
		captureLogs(t)
		srv := newOTXServer(t)
		srv.setStatus(503)
		b := newOTXForTest(srv.URL)
		long := strings.Repeat("a", 3000)
		b.batch = []otxIndicator{{Indicator: "198.51.100.1", Type: "IPv4", Title: long}}
		b.flush()
		if q := b.queued(); len(q) != 1 || q[0].Title != long {
			t.Error("a failed submit must requeue the entries as they were")
		}
	})
}

// ── pulse description ────────────────────────────────────────────────────────

func TestOTX_PulseDescriptionOnlyClaimsNoCredentialsWhenTrue(t *testing.T) {
	cases := []struct {
		name                      string
		clearUser, clearPW, hashd bool
		wantNo                    bool
		want                      []string
	}{
		{"nothing shared", false, false, false, true, nil},
		{"usernames", true, false, false, false, []string{"usernames"}},
		{"hashed passwords", false, false, true, false, []string{"SHA-1"}},
		{"clear passwords", false, true, false, false, []string{"clear text"}},
		{"usernames and hashed passwords", true, false, true, false, []string{"usernames", "SHA-1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := newOTXServer(t)
			b := newOTXForTest(srv.URL, func(b *otxBackend) {
				b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword = tc.clearUser, tc.clearPW, tc.hashd
			})
			b.Report(otxRep("198.51.100.1", "SSH"))
			b.Report(otxRep("198.51.100.2", "SSH"))

			d := srv.requests()[0].create(t).Description
			if got := strings.Contains(d, "No credentials are shared"); got != tc.wantNo {
				t.Errorf("description %q: claims no credentials = %v, want %v", d, got, tc.wantNo)
			}
			for _, w := range tc.want {
				if !strings.Contains(d, w) {
					t.Errorf("description %q lacks %q", d, w)
				}
			}
		})
	}
}

// ── environment: credentials and TLP ─────────────────────────────────────────

func TestNewOTXFromEnv_CredentialSettingsAndTLP(t *testing.T) {
	cases := []struct {
		name      string
		kv        []string
		wantTLP   string
		wantFatal string // part of the fatal message; empty if the configuration is valid
		wantUser  bool
		wantClear bool
		wantHash  bool
	}{
		{"nothing shared: white by default", nil, "white", "", false, false, false},
		{"usernames: green by default", []string{"OTX_REPORT_CLEAR_USERNAME", "true"}, "green", "", true, false, false},
		{"hashed passwords: green by default", []string{"OTX_REPORT_HASHED_PASSWORD", "true"}, "green", "", false, false, true},
		{"usernames with explicit green", []string{"OTX_REPORT_CLEAR_USERNAME", "true", "OTX_TLP", "green"}, "green", "", true, false, false},
		{"usernames with amber (private)", []string{"OTX_REPORT_CLEAR_USERNAME", "true", "OTX_TLP", "amber", "OTX_PUBLIC", "false"}, "amber", "", true, false, false},
		{"clear passwords: red by default", []string{"OTX_REPORT_CLEAR_PASSWORD", "true", "OTX_PUBLIC", "false"}, "red", "", false, true, false},
		{"hashed beats clear password", []string{"OTX_REPORT_CLEAR_PASSWORD", "true", "OTX_REPORT_HASHED_PASSWORD", "true"}, "green", "", false, false, true},

		{"usernames with white", []string{"OTX_REPORT_CLEAR_USERNAME", "true", "OTX_TLP", "white"}, "", "OTX_TLP", false, false, false},
		{"hashed passwords with white", []string{"OTX_REPORT_HASHED_PASSWORD", "true", "OTX_TLP", "white"}, "", "OTX_TLP", false, false, false},
		{"clear passwords with green", []string{"OTX_REPORT_CLEAR_PASSWORD", "true", "OTX_TLP", "green"}, "", "OTX_TLP", false, false, false},
		{"clear passwords with white", []string{"OTX_REPORT_CLEAR_PASSWORD", "true", "OTX_TLP", "white"}, "", "OTX_TLP", false, false, false},
		{"clear passwords with amber", []string{"OTX_REPORT_CLEAR_PASSWORD", "true", "OTX_TLP", "amber", "OTX_PUBLIC", "false"}, "", "OTX_TLP", false, false, false},
		{"clear passwords need a private pulse", []string{"OTX_REPORT_CLEAR_PASSWORD", "true"}, "", "OTX_PUBLIC", false, false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useEnv(t, append([]string{"OTX_ENABLED", "true", "OTX_API_KEY", "k"}, tc.kv...)...)

			if tc.wantFatal != "" {
				msg := expectFatal(t, func() { newOTXFromEnv() })
				if !strings.Contains(msg, tc.wantFatal) {
					t.Errorf("message %q does not mention %s", msg, tc.wantFatal)
				}
				return
			}

			be, fields := newOTXFromEnv()
			b := be.(*otxBackend)
			t.Cleanup(b.stop)

			if b.tlp != tc.wantTLP {
				t.Errorf("tlp = %q, want %q", b.tlp, tc.wantTLP)
			}
			if b.reportClearUsername != tc.wantUser || b.reportClearPassword != tc.wantClear || b.reportHashedPassword != tc.wantHash {
				t.Errorf("flags = user:%v clear:%v hashed:%v, want %v/%v/%v",
					b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword, tc.wantUser, tc.wantClear, tc.wantHash)
			}

			otxFields, ok := asFields(fields["otx"])
			if !ok {
				t.Fatalf("fields[otx] = %T", fields["otx"])
			}
			if otxFields["OTX_TLP"] != tc.wantTLP {
				t.Errorf("OTX_TLP must always be shown with its effective value: %v", otxFields)
			}
			// The report flags default to false: shown only when effectively enabled.
			for k, want := range map[string]bool{
				"OTX_REPORT_CLEAR_USERNAME":  tc.wantUser,
				"OTX_REPORT_CLEAR_PASSWORD":  tc.wantClear,
				"OTX_REPORT_HASHED_PASSWORD": tc.wantHash,
			} {
				v, shown := otxFields[k]
				if shown != want || (shown && v != true) {
					t.Errorf("%s: shown=%v value=%v, want shown=%v: %v", k, shown, v, want, otxFields)
				}
			}
		})
	}
}

// ── flush on shutdown ────────────────────────────────────────────────────────

var _ Flusher = (*otxBackend)(nil)

func TestOTX_FlushSendsPartialBatch(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 100 })

	b.Report(otxRep("198.51.100.1", "SSH"))
	if len(srv.requests()) != 0 {
		t.Fatal("batch is far from full, nothing may be sent yet")
	}

	b.Flush()

	reqs := srv.requests()
	if len(reqs) != 1 || reqs[0].method != http.MethodPost {
		t.Fatalf("requests = %+v, want one pulse create", reqs)
	}
	if got := reqs[0].create(t).Indicators; len(got) != 1 || got[0].Indicator != "198.51.100.1" {
		t.Errorf("indicators = %+v", got)
	}
	if len(b.queued()) != 0 {
		t.Error("queue should be empty after Flush")
	}
}

func TestOTX_FlushWithEmptyQueueSendsNothing(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL)
	b.Flush()
	if len(srv.requests()) != 0 {
		t.Error("empty queue must not hit the API")
	}
}

// The whole chain used on SIGTERM: a report that was just triggered by the Manager must still be in the request.
func TestOTX_ManagerFlushSendsReportTriggeredJustBefore(t *testing.T) {
	srv := newOTXServer(t)
	ob := newOTXForTest(srv.URL, func(b *otxBackend) { b.batchSize = 100 })
	m := NewManager([]Backend{ob}, 1, time.Minute, time.Hour, time.Hour)
	t.Cleanup(m.Stop)

	if !m.RecordFailure("198.51.100.9", "SSH", "root", "pw") {
		t.Fatal("report not triggered")
	}
	m.Flush(2 * time.Second)

	reqs := srv.requests()
	if len(reqs) != 1 {
		t.Fatalf("got %d requests, want 1", len(reqs))
	}
	if got := reqs[0].create(t).Indicators; len(got) != 1 || got[0].Indicator != "198.51.100.9" {
		t.Errorf("indicators = %+v", got)
	}
}

// ── public keys ──────────────────────────────────────────────────────────────

var _ PublicKeyReporter = (*otxBackend)(nil)

func keyCreds(keys ...string) []Credential {
	var out []Credential
	for _, k := range keys {
		out = append(out, Credential{Time: time.Now(), PublicKey: k})
	}
	return out
}

// Public key fingerprints are shared whenever passwords are (hashed or in clear text), and only then.
func TestOTX_ReportsPublicKeysOnlyWithPasswords(t *testing.T) {
	cases := []struct {
		name                      string
		clearUser, clearPW, hashd bool
		want                      bool
	}{
		{"nothing enabled", false, false, false, false},
		{"usernames only", true, false, false, false},
		{"clear passwords", false, true, false, true},
		{"hashed passwords", false, false, true, true},
		{"hashed and clear flag", false, true, true, true},
		{"everything", true, true, true, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newOTXForTest("", func(b *otxBackend) {
				b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword = tc.clearUser, tc.clearPW, tc.hashd
			})
			if got := b.ReportsPublicKeys(); got != tc.want {
				t.Errorf("ReportsPublicKeys() = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestOTX_DescriptionCarriesPublicKeys(t *testing.T) {
	cases := []struct {
		name                      string
		clearUser, clearPW, hashd bool
		want                      string
	}{
		{"nothing enabled", false, false, false, ""},
		{"usernames only", true, false, false, `usernames=["root"]`},
		{"clear passwords", false, true, false, `passwords=["secret"]; public key fingerprints=["SHA256:aaa" "SHA256:bbb"]`},
		{"hashed passwords", false, false, true, `passwords sha1 prefix=["secret"]; public key fingerprints=["SHA256:aaa" "SHA256:bbb"]`},
		{"all", true, true, false, `usernames=["root"]; passwords=["secret"]; public key fingerprints=["SHA256:aaa" "SHA256:bbb"]`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := newOTXForTest("", func(b *otxBackend) {
				b.batchSize = 10
				b.reportClearUsername, b.reportClearPassword, b.reportHashedPassword = tc.clearUser, tc.clearPW, tc.hashd
			})
			// duplicates are skipped
			rep := Report{IP: "198.51.100.1", Protocol: "SSH", Creds: creds("root", "secret")}
			rep.Creds = append(rep.Creds, keyCreds("SHA256:aaa", "SHA256:bbb", "SHA256:aaa", "")...)
			b.Report(rep)

			q := b.queued()
			if len(q) != 1 {
				t.Fatalf("queued %d, want 1", len(q))
			}
			if q[0].Description != tc.want {
				t.Errorf("description = %q, want %q", q[0].Description, tc.want)
			}
			if !tc.clearPW && !tc.hashd && strings.Contains(q[0].Description, "SHA256:") {
				t.Error("public keys must not be shared without password reporting")
			}
		})
	}
}

// A client that only offers keys (no password) is still reported with its fingerprints.
func TestOTX_PublicKeysWithoutPassword(t *testing.T) {
	b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10; b.reportHashedPassword = true })
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: keyCreds("SHA256:aaa")})

	if got, want := b.queued()[0].Description, `public key fingerprints=["SHA256:aaa"]`; got != want {
		t.Errorf("description = %q, want %q", got, want)
	}
}

func TestOTX_DuplicateIPMergesPublicKeys(t *testing.T) {
	b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10; b.reportHashedPassword = true })
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: keyCreds("SHA256:aaa")})
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: keyCreds("SHA256:bbb", "SHA256:aaa")})

	q := b.queued()
	if len(q) != 1 {
		t.Fatalf("queued %d, want 1", len(q))
	}
	if want := `public key fingerprints=["SHA256:aaa" "SHA256:bbb"]`; q[0].Description != want {
		t.Errorf("description = %q, want %q", q[0].Description, want)
	}
}

func TestOTX_PublicKeysGoOnTheWire(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.reportHashedPassword = true })
	b.Report(Report{IP: "198.51.100.1", Protocol: "SSH", Creds: keyCreds("SHA256:aaa")})
	b.Report(otxRep("198.51.100.2", "SSH"))

	got := srv.requests()[0].create(t).Indicators
	if len(got) != 2 || got[0].Description != `public key fingerprints=["SHA256:aaa"]` || got[1].Description != "" {
		t.Errorf("indicators = %+v", got)
	}
	if raw := string(srv.requests()[0].raw); strings.Contains(raw, `"publicKeys"`) || strings.Contains(raw, `"publickeys"`) {
		t.Errorf("internal fields must not be serialised: %s", raw)
	}
}

// Keys are the last part of the description, so a long description loses keys first and stays valid UTF-8.
func TestOTX_PublicKeysAreCutFirstWhenDescriptionIsTooLong(t *testing.T) {
	b := newOTXForTest("", func(b *otxBackend) { b.batchSize = 10; b.reportClearPassword = true })
	rep := Report{IP: "198.51.100.1", Protocol: "SSH"}
	for i := 0; i < 40; i++ {
		rep.Creds = append(rep.Creds, Credential{Password: strings.Repeat("ü", 20) + itoa(i)})
		rep.Creds = append(rep.Creds, Credential{PublicKey: "SHA256:" + strings.Repeat("k", 43) + itoa(i)})
	}
	b.Report(rep)

	d := b.queued()[0].Description
	if len(d) > otxMaxCommentLen || !utf8.ValidString(d) {
		t.Errorf("description is %d bytes, valid=%v", len(d), utf8.ValidString(d))
	}
	if !strings.HasPrefix(d, "passwords=[") {
		t.Errorf("passwords must come first: %.40q", d)
	}
}

func TestOTX_PulseDescriptionMentionsPublicKeysOnlyWhenShared(t *testing.T) {
	for _, tc := range []struct {
		name string
		mod  func(*otxBackend)
		want bool
	}{
		{"nothing shared", func(*otxBackend) {}, false},
		{"usernames only", func(b *otxBackend) { b.reportClearUsername = true }, false},
		{"hashed passwords", func(b *otxBackend) { b.reportHashedPassword = true }, true},
		{"clear passwords", func(b *otxBackend) { b.reportClearPassword = true }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := newOTXForTest("", tc.mod).pulseDescription()
			if got := strings.Contains(d, "public keys"); got != tc.want {
				t.Errorf("description %q: mentions public keys = %v, want %v", d, got, tc.want)
			}
		})
	}
}

func TestOTX_PulseDescriptionStatesBatchIntervalAndRepeatedIPs(t *testing.T) {
	cases := []struct {
		name string
		mod  func(*otxBackend)
		want string
	}{
		{"configured string is used as written", func(b *otxBackend) { b.flushEveryStr = "90m" }, "about every 90m, or sooner"},
		{"falls back to the parsed duration", func(b *otxBackend) { b.flushEvery = 30 * time.Minute }, "about every 30m0s, or sooner"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := newOTXForTest("", tc.mod).pulseDescription()
			if !strings.Contains(d, tc.want) {
				t.Errorf("description %q lacks %q", d, tc.want)
			}
			if strings.Contains(d, "updated every") || strings.Contains(d, "appear multiple") {
				t.Errorf("description still has the old wording: %q", d)
			}
			if !strings.Contains(d, "added again in a later update.") {
				t.Errorf("description %q does not explain repeated IPs", d)
			}
		})
	}
}

// The configured interval must reach the description when the backend is built from the environment.
func TestNewOTXFromEnv_IntervalIsInPulseDescription(t *testing.T) {
	useEnv(t, "OTX_ENABLED", "true", "OTX_API_KEY", "k", "OTX_BATCH_INTERVAL", "45m")
	b, _ := newOTXFromEnv()
	ob := b.(*otxBackend)
	t.Cleanup(ob.stop)
	if d := ob.pulseDescription(); !strings.Contains(d, "about every 45m, or sooner") {
		t.Errorf("description %q lacks the configured interval", d)
	}
}

// OTX counts characters, not bytes, and the limits are inclusive.
func TestNewOTXFromEnv_PulseNameLimits(t *testing.T) {
	for _, tc := range []struct {
		name, value string
		pulseID     string
		fatal       bool
	}{
		{"minimum", "12345", "", false},
		{"maximum", strings.Repeat("n", otxMaxNameLen), "", false},
		{"multibyte minimum", "üüüüü", "", false}, // 10 bytes, 5 characters
		{"multibyte maximum", strings.Repeat("ü", otxMaxNameLen), "", false},
		{"one too short", "1234", "", true},
		{"one too long", strings.Repeat("n", otxMaxNameLen+1), "", true},
		{"multibyte too long", strings.Repeat("ü", otxMaxNameLen+1), "", true},
		// With an existing pulse the name is never sent.
		{"short name ignored with pulse id", "ab", "42", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			kv := []string{"OTX_ENABLED", "true", "OTX_API_KEY", "k", "OTX_PULSE_NAME", tc.value}
			if tc.pulseID != "" {
				kv = append(kv, "OTX_PULSE_ID", tc.pulseID)
			}
			useEnv(t, kv...)
			if tc.fatal {
				msg := expectFatal(t, func() { newOTXFromEnv() })
				if !strings.Contains(msg, "OTX_PULSE_NAME") || !strings.Contains(msg, "5-200") {
					t.Errorf("message %q should name OTX_PULSE_NAME and the 5-200 limit", msg)
				}
				return
			}
			b, _ := newOTXFromEnv()
			if b == nil {
				t.Fatal("backend not created")
			}
			t.Cleanup(b.(*otxBackend).stop)
		})
	}
}
