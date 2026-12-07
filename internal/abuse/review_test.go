package abuse

import (
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"
)

// ── CredentialPolicy ─────────────────────────────────────────────────────────

func TestCredentialPolicy_Apply(t *testing.T) {
	hash := sha1Hex("hunter2")[:8]
	cases := []struct {
		name             string
		p                CredentialPolicy
		wantUser, wantPW string
	}{
		{"nothing", CredentialPolicy{}, "", ""},
		{"clear username", CredentialPolicy{ClearUsername: true}, "root", ""},
		{"clear password", CredentialPolicy{ClearPassword: true}, "", "hunter2"},
		{"hashed password", CredentialPolicy{HashedPassword: true}, "", hash},
		{"hashed wins over clear", CredentialPolicy{ClearPassword: true, HashedPassword: true}, "", hash},
		{"all clear", CredentialPolicy{ClearUsername: true, ClearPassword: true}, "root", "hunter2"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, p := tc.p.Apply("root", "hunter2")
			if u != tc.wantUser || p != tc.wantPW {
				t.Errorf("Apply = (%q,%q), want (%q,%q)", u, p, tc.wantUser, tc.wantPW)
			}
		})
	}

	// An empty password is never hashed.
	if _, p := (CredentialPolicy{HashedPassword: true}).Apply("u", ""); p != "" {
		t.Errorf("empty password must stay empty, got %q", p)
	}
}

func TestBackends_PolicyFollowsSettings(t *testing.T) {
	want := CredentialPolicy{ClearUsername: true, HashedPassword: true}
	backends := map[string]Backend{
		"abuseipdb":   &abuseIPDBBackend{reportClearUsername: true, reportHashedPassword: true},
		"blocklistde": &blocklistDeBackend{reportClearUsername: true, reportHashedPassword: true},
		"dshield":     &dshieldBackend{reportClearUsername: true, reportHashedPassword: true},
		"otx":         &otxBackend{reportClearUsername: true, reportHashedPassword: true},
	}
	for name, b := range backends {
		if got := b.Policy(); got != want {
			t.Errorf("%s: Policy = %+v, want %+v", name, got, want)
		}
	}
	if got := (&spamhausBackend{}).Policy(); got != (CredentialPolicy{}) {
		t.Errorf("spamhaus must keep nothing, got %+v", got)
	}
}

// ── Empty passwords and key attempts ─────────────────────────────────────────

func TestRecord_EmptyPasswordIsADistinctFact(t *testing.T) {
	f := newFake("A")
	f.policy = CredentialPolicy{} // withholds everything
	m := stoppable(t, newTestManager(3, f))
	ip := "192.0.2.201"

	m.RecordFailure(ip, "SSH", "root", "")
	m.RecordFailure(ip, "SSH", "root", "secret")
	m.RecordKeyFailure(ip, "SSH", "root", "ssh-ed25519", "SHA256:abc")

	r := f.next(t)
	var empty, key int
	for _, c := range r.Creds {
		if c.EmptyPassword {
			empty++
		}
		if c.KeyAttempt {
			key++
			if c.EmptyPassword {
				t.Errorf("a key attempt is not an empty password: %+v", c)
			}
		}
	}
	if empty != 1 || key != 1 || len(r.Creds) != 3 {
		t.Errorf("creds = %+v, want one empty-password, one key and one other attempt", r.Creds)
	}
}

func TestAbuseIPDB_ReportsEmptyPassword(t *testing.T) {
	rec := newRecorder(200, `{}`)
	b := newAbuseIPDBForTest(rec, func(b *abuseIPDBBackend) { b.reportClearPassword = true })

	b.Report(Report{IP: "203.0.113.1", Protocol: "SSH", Creds: []Credential{
		{Time: time.Now(), Password: "", EmptyPassword: true},
		{Time: time.Now(), Password: "toor"},
		{Time: time.Now(), KeyAttempt: true, PublicKey: "ssh-ed25519 SHA256:x"},
	}})

	c := rec.only(t).form.Get("comment")
	if !strings.Contains(c, emptyPasswordLabel) || !strings.Contains(c, "toor") {
		t.Errorf("comment = %q, want <empty> and toor", c)
	}
}

func TestAbuseIPDB_NoEmptyPasswordWhenPasswordsAreWithheld(t *testing.T) {
	rec := newRecorder(200, `{}`)
	b := newAbuseIPDBForTest(rec)

	b.Report(Report{IP: "203.0.113.2", Protocol: "SSH", Creds: []Credential{{Time: time.Now(), EmptyPassword: true}}})

	if c := rec.only(t).form.Get("comment"); strings.Contains(c, "password") {
		t.Errorf("comment must not mention passwords: %q", c)
	}
}

func TestBlocklistDe_ReportsEmptyPassword(t *testing.T) {
	b := &blocklistDeBackend{reportClearPassword: true, reportClearUsername: true}
	logs := b.buildLogs(Report{IP: "203.0.113.3", Protocol: "SSH", Creds: []Credential{
		{Time: time.Now(), Username: "root", EmptyPassword: true},
		{Time: time.Now(), Username: "root", KeyAttempt: true},
	}})
	lines := strings.Split(strings.TrimSpace(logs), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `password="<empty>"`) || strings.Contains(lines[1], "password") {
		t.Errorf("logs:\n%s", logs)
	}
}

func TestOTX_ReportsEmptyPassword(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.reportClearPassword = true; b.tlp = "red"; b.public = false })

	b.Report(Report{IP: "203.0.113.4", Protocol: "SSH", Creds: []Credential{
		{Time: time.Now(), EmptyPassword: true}, {Time: time.Now(), Password: "x"},
	}})
	q := b.queued()
	if len(q) != 1 || !strings.Contains(q[0].Description, emptyPasswordLabel) {
		t.Errorf("queued = %+v", q)
	}
}

// ── DShield ──────────────────────────────────────────────────────────────────

func TestDShield_SkipsPublicKeyAttempts(t *testing.T) {
	srv := newDShieldServer(t)
	b := newDShieldForTest(srv.URL, func(b *dshieldBackend) { b.batchSize = 10 })

	b.Report(Report{IP: "203.0.113.5", Protocol: "SSH", Creds: []Credential{
		{Time: time.Now(), Username: "root", KeyAttempt: true},
		{Time: time.Now(), Username: "root", Password: "", EmptyPassword: true},
	}})

	if q := b.queued(); len(q) != 1 {
		t.Fatalf("queued %d entries, want 1 (the key attempt has no password)", len(q))
	}
}

func TestDShield_FlushSendsQueuedEntries(t *testing.T) {
	srv := newDShieldServer(t)
	b := newDShieldForTest(srv.URL, func(b *dshieldBackend) { b.batchSize = 10 })

	b.Report(Report{IP: "203.0.113.6", Creds: []Credential{{Time: time.Now(), Username: "a", Password: "b"}}})
	if len(srv.requests()) != 0 {
		t.Fatal("batch is not full, nothing should be sent yet")
	}

	var f Flusher = b // must satisfy the interface the Manager uses on shutdown
	f.Flush()

	if len(srv.requests()) != 1 || len(b.queued()) != 0 {
		t.Errorf("after Flush: %d requests, %d queued", len(srv.requests()), len(b.queued()))
	}
}

func TestManager_FlushReachesDShield(t *testing.T) {
	srv := newDShieldServer(t)
	b := newDShieldForTest(srv.URL, func(b *dshieldBackend) { b.batchSize = 100 })
	m := stoppable(t, newTestManager(2, b))

	m.RecordFailure("192.0.2.210", "SSH", "root", "a")
	m.RecordFailure("192.0.2.210", "SSH", "root", "b")
	m.Flush(2 * time.Second)

	reqs := srv.requests()
	if len(reqs) != 1 || len(reqs[0].payload.Logs) != 2 {
		t.Fatalf("requests = %d, want one with both entries", len(reqs))
	}
}

// ── Cooldown counting ────────────────────────────────────────────────────────

func TestCooldown_NoExtraReportWhileInCooldown(t *testing.T) {
	f := newFake("A")
	m := stoppable(t, newTestManager(2, f))
	ip := "192.0.2.220"

	m.RecordFailure(ip, "SSH", "u1", "p")
	m.RecordFailure(ip, "SSH", "u2", "p")
	f.next(t)

	for i := 0; i < 20; i++ {
		if m.RecordFailure(ip, "SSH", "x", "p") {
			t.Fatal("no report may be sent during the cooldown")
		}
	}
	f.expectNone(t)
}

// ── IP state cap ─────────────────────────────────────────────────────────────

func TestManager_TrackedIPsAreBounded(t *testing.T) {
	f := newFake("A")
	m := stoppable(t, newTestManager(10, f))
	m.maxIPs = 50

	for i := 0; i < 200; i++ {
		m.RecordFailure("198.51.100."+itoa(i%250), "SSH", "u", "p"+itoa(i))
		m.RecordFailure("203.0.113."+itoa(i%250), "SSH", "u", "p"+itoa(i))
	}

	m.mu.Lock()
	n := len(m.ips)
	m.mu.Unlock()
	if n > 50 {
		t.Errorf("tracked %d IPs, limit 50", n)
	}
}

func TestManager_EvictedIPWithEnoughAttemptsIsReported(t *testing.T) {
	f := newFake("A")
	m := stoppable(t, newTestManager(10, f))
	m.maxIPs = 10

	// The oldest IP made 3 attempts (>= minimum) without reaching the threshold.
	for i := 0; i < 3; i++ {
		m.RecordFailure("192.0.2.230", "SSH", "root", "p"+itoa(i))
	}
	time.Sleep(2 * time.Millisecond)
	for i := 1; i <= 15; i++ {
		m.RecordFailure("192.0.2."+itoa(230+i), "SSH", "u", "p")
	}

	r := f.next(t)
	if r.IP != "192.0.2.230" || len(r.Creds) != 3 {
		t.Errorf("report = %s with %d creds, want the evicted IP with 3", r.IP, len(r.Creds))
	}
}

// ── Bounded dispatch ─────────────────────────────────────────────────────────

type slowBackend struct {
	*fakeBackend
	release chan struct{}
	mu      sync.Mutex
	running int
	maxSeen int
}

func (s *slowBackend) Report(r Report) {
	s.mu.Lock()
	s.running++
	if s.running > s.maxSeen {
		s.maxSeen = s.running
	}
	s.mu.Unlock()
	<-s.release
	s.mu.Lock()
	s.running--
	s.mu.Unlock()
}

func TestDispatch_ConcurrencyAndQueueAreBounded(t *testing.T) {
	captureLogs(t)
	s := &slowBackend{fakeBackend: newFake("S"), release: make(chan struct{})}
	m := stoppable(t, newTestManager(1, s))

	total := maxQueuedReports + 50
	for i := 0; i < total; i++ {
		m.RecordFailure("10.0."+itoa(i/250)+"."+itoa(i%250+1), "SSH", "u", "p")
	}

	time.Sleep(50 * time.Millisecond)
	s.mu.Lock()
	seen := s.maxSeen
	s.mu.Unlock()
	if seen > maxConcurrentReports {
		t.Errorf("%d concurrent reports, limit %d", seen, maxConcurrentReports)
	}

	st := m.Stats()
	if st.ReportsDropped != 50 || st.ReportsSent != maxQueuedReports {
		t.Errorf("stats = %+v, want %d sent and 50 dropped", st, maxQueuedReports)
	}
	close(s.release)
	m.Flush(5 * time.Second)
}

// ── AbuseIPDB 429 on reports ─────────────────────────────────────────────────

func TestAbuseIPDB_RateLimitedReportPausesFurtherReports(t *testing.T) {
	captureLogs(t)
	rec := newRecorder(http.StatusTooManyRequests, `{"errors":[{"detail":"daily limit"}]}`)
	b := newAbuseIPDBForTest(rec)

	b.Report(Report{IP: "203.0.113.10", Protocol: "SSH", Creds: creds("a", "b")})
	b.Report(Report{IP: "203.0.113.11", Protocol: "SSH", Creds: creds("a", "b")})

	rec.mu.Lock()
	n := len(rec.reqs)
	rec.mu.Unlock()
	if n != 1 {
		t.Errorf("%d requests, want 1: the second report must wait for the pause", n)
	}
	if !b.isPaused() {
		t.Error("backend should be paused after 429")
	}
}

// ── OTX pulse rotation ───────────────────────────────────────────────────────

func TestOTX_StartsNewPulseWhenFull(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.maxIndicators = 3; b.batchSize = 2 })

	for i := 1; i <= 5; i++ { // 5 IPs: batches of 2, 2, 1
		b.Report(otxRep("203.0.113."+itoa(i), "SSH"))
	}
	b.Flush()

	var kinds []string
	for _, r := range srv.requests() {
		kinds = append(kinds, r.method)
	}
	// create (2 indicators), then 2 more would make 4 > 3: a new pulse; then 1 fits.
	if strings.Join(kinds, ",") != "POST,POST,PATCH" {
		t.Fatalf("requests = %v, want POST,POST,PATCH", kinds)
	}
	first, second := srv.requests()[0].create(t), srv.requests()[1].create(t)
	if !strings.Contains(second.Name, "(part 2)") {
		t.Errorf("second pulse name = %q", second.Name)
	}
	if len(first.References) != 1 {
		t.Errorf("first pulse references = %v, want only the project URL", first.References)
	}
	wantRef := srv.URL + "/pulse/pulse123"
	if len(second.References) != 2 || second.References[1] != wantRef {
		t.Errorf("second pulse references = %v, want link %s to the previous pulse", second.References, wantRef)
	}
}

func TestOTX_FullPulseRejectionRotatesAndRetries(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.pulseID = "old"; b.batchSize = 1 })

	srv.mu.Lock()
	srv.status, srv.reply = 400, `{"detail":"Pulse cannot have more than 15000 indicators"}`
	srv.mu.Unlock()

	b.Report(otxRep("203.0.113.20", "SSH")) // batchSize 1: flushes, gets rejected
	if q := b.queued(); len(q) != 1 {
		t.Fatalf("rejected batch must be queued again, got %d", len(q))
	}
	if b.currentPulse() != "" {
		t.Fatal("full pulse must be forgotten")
	}

	srv.mu.Lock()
	srv.status, srv.reply = 200, `{"id":"new1"}`
	srv.mu.Unlock()
	b.Flush()

	reqs := srv.requests()
	last := reqs[len(reqs)-1]
	if last.method != "POST" || b.currentPulse() != "new1" {
		t.Errorf("last request %s, pulse %q: want POST creating new1", last.method, b.currentPulse())
	}
	if refs := last.create(t).References; len(refs) != 2 || !strings.HasSuffix(refs[1], "/pulse/old") {
		t.Errorf("references = %v, want a link to the full pulse \"old\"", refs)
	}
}

func TestOTX_UnrelatedBadRequestIsNotRetried(t *testing.T) {
	srv := newOTXServer(t)
	b := newOTXForTest(srv.URL, func(b *otxBackend) { b.pulseID = "p"; b.batchSize = 1 })
	srv.mu.Lock()
	srv.status, srv.reply = 400, `{"detail":"invalid role"}`
	srv.mu.Unlock()

	b.Report(otxRep("203.0.113.21", "SSH"))
	if len(b.queued()) != 0 || b.currentPulse() != "p" {
		t.Errorf("a bad batch must be dropped and the pulse kept (queued %d, pulse %q)", len(b.queued()), b.currentPulse())
	}
}

func TestHashedPasswordMode_EmptyPasswordIsReportedAsItsSHA1(t *testing.T) {
	const want = "da39a3ee" // first 8 hex digits of SHA-1("")
	if got := sha1Hex("")[:8]; got != want {
		t.Fatalf("sha1 prefix of empty string = %s", got)
	}
	cred := []Credential{{Time: time.Now(), EmptyPassword: true}}

	// AbuseIPDB
	rec := newRecorder(200, `{}`)
	newAbuseIPDBForTest(rec, func(b *abuseIPDBBackend) { b.reportHashedPassword = true }).
		Report(Report{IP: "203.0.113.30", Protocol: "SSH", Creds: cred})
	if c := rec.only(t).form.Get("comment"); !strings.Contains(c, want) || strings.Contains(c, emptyPasswordLabel) {
		t.Errorf("AbuseIPDB comment = %q", c)
	}

	// blocklist.de
	b := &blocklistDeBackend{reportHashedPassword: true}
	if logs := b.buildLogs(Report{IP: "203.0.113.31", Protocol: "SSH", Creds: cred}); !strings.Contains(logs, "password_sha1_prefix=\""+want+"\"") {
		t.Errorf("blocklist.de logs = %q", logs)
	}

	// OTX
	srv := newOTXServer(t)
	o := newOTXForTest(srv.URL, func(o *otxBackend) { o.reportHashedPassword = true; o.tlp = "green" })
	o.Report(Report{IP: "203.0.113.32", Protocol: "SSH", Creds: cred})
	if q := o.queued(); len(q) != 1 || !strings.Contains(q[0].Description, want) {
		t.Errorf("OTX queued = %+v", q)
	}

	// Clear mode keeps the readable label.
	if got := (CredentialPolicy{ClearPassword: true}).emptyPasswordText(); got != emptyPasswordLabel {
		t.Errorf("clear mode text = %q", got)
	}
}
