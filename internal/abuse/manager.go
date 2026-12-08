package abuse

import (
	"crypto/sha1"
	"encoding/hex"
	"net"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/GAS85/ssh-auth-logger/internal/startup"
	"github.com/sirupsen/logrus"
)

// ---------------------------------------------------------------------------
// Abuse reporting core
//
// The core is backend-agnostic: it counts failed authentication attempts per
// source IP, applies the shared ABUSE_* thresholds / cooldown / cleanup, and
// once an IP crosses the threshold hands a report to every enabled backend.
//
// To add another reporting service:
//  1. create a new file with a type implementing Backend,
//  2. add a constructor `func newXxxFromEnv() (Backend, logrus.Fields)`
//     that returns (nil, nil) when the service is disabled,
//  3. append that constructor to abuseBackendFactories below.
// ---------------------------------------------------------------------------

// Shared settings (ABUSE_*), identical for every backend.
var (
	abuseAttempts        int           // ABUSE_REPORT_ATTEMPTS: failures per IP before a report is sent
	abuseReportInterval  time.Duration // ABUSE_REPORT_INTERVAL: cooldown per IP after a report
	abuseCleanupInterval time.Duration // ABUSE_CLEANUP_INTERVAL: how often stale IP state is purged
	abuseStateExpiry     time.Duration // ABUSE_STATE_EXPIRY: IP state not seen for this long is dropped
)

// abuseMinimumAttempts is how many failed attempts an IP must have made, without ever having been reported, to be reported when its state expires (ABUSE_STATE_EXPIRY). This catches scanners that stop before ABUSE_REPORT_ATTEMPTS is reached, but not a one-off mistake such as a mistyped address. If ABUSE_REPORT_ATTEMPTS is lower, that lower value is used.
const abuseMinimumAttempts = 2

// maxCredsPerWindow bounds how many distinct credential pairs are remembered per IP and backend between two reports, so a noisy attacker cannot grow memory without limit.
const maxCredsPerWindow = 100

// defaultMaxTrackedIPs bounds the number of IPs whose state is kept at once. A scan from a huge botnet would otherwise grow the map until the next cleanup. When the limit is reached the least recently seen tenth is dropped (reporting those that qualify first).
const defaultMaxTrackedIPs = 100000

// Reports are handed to backends by a bounded set of goroutines: at most maxConcurrentReports Backend.Report calls per backend run at the same time, and at most maxQueuedReports wait. Beyond that reports are dropped (and counted), so a flood cannot exhaust memory or hammer a rate-limited API.
const (
	maxConcurrentReports = 4
	maxQueuedReports     = 1000
)

// Dependencies injected by the caller through Setup. The package cannot import package main, so these replace main's logger, getEnvWithDefault, appName and version.
var (
	logger    = logrus.NewEntry(logrus.StandardLogger())
	getenv    = func(name, def string) string { return def }
	userAgent = "ssh-auth-logger"
)

// Options are the dependencies Setup needs from the application.
type Options struct {
	Logger    *logrus.Entry                 // application logger (keeps its common fields)
	Getenv    func(name, def string) string // returns env var value or def if unset
	UserAgent string                        // e.g. "ssh-auth-logger/1.2.3"
}

// abuseBackendFactories lists every supported reporting service.
// Each factory returns (nil, nil) if its service is disabled.
var abuseBackendFactories = []func() (Backend, logrus.Fields){
	newAbuseIPDBFromEnv,
	newDShieldFromEnv,
	newOTXFromEnv,
	newBlocklistDeFromEnv,
	newSpamhausFromEnv,
}

// Credential is one observed login attempt, already filtered by the backend's privacy settings.
type Credential struct {
	Time     time.Time
	Username string
	Password string
	// PublicKey is "<type> <SHA256 fingerprint>" of the public key offered in the attempt, empty for password attempts. Only set for backends that implement PublicKeyReporter.
	PublicKey string
	// KeyAttempt is true if the attempt was a public-key authentication. Such an attempt has no password at all, which is different from an empty password. Set for every backend, whether it receives the key or not.
	KeyAttempt bool
	// EmptyPassword is true if the attacker really tried an empty password (a password attempt whose password was ""). It is a fact about the attempt, not a secret, so it is set even when the backend withholds passwords (Password is "" then).
	EmptyPassword bool
}

// emptyPasswordLabel stands for an empty password in text reports.
const emptyPasswordLabel = "<empty>"

// CredentialPolicy says what a backend may keep and transmit of the credentials it sees. It is the single implementation of the privacy rules; backends only describe their settings through Backend.Policy.
type CredentialPolicy struct {
	ClearUsername  bool // usernames are kept as they are
	ClearPassword  bool // passwords are kept as they are
	HashedPassword bool // passwords are replaced by the first 8 hex digits of their SHA-1 (takes precedence over ClearPassword)
}

// Apply returns the username and password the policy allows to keep. Hashed passwords are cut to the first 8 symbols, as a full SHA-1 is easy to revert (kind of k-anonymity model). An empty password stays empty.
func (p CredentialPolicy) Apply(username, password string) (string, string) {
	if !p.ClearUsername {
		username = ""
	}

	switch {
	case password == "":
	case p.HashedPassword:
		password = sha1Hex(password)[:8]
	case p.ClearPassword:
	default:
		password = ""
	}

	return username, password
}

// SharesPasswords reports whether passwords (clear or hashed) are transmitted at all.
func (p CredentialPolicy) SharesPasswords() bool { return p.ClearPassword || p.HashedPassword }

// emptyPasswordText is how a real empty password appears in text reports: the same truncated SHA-1 as any other password if passwords are hashed (so it can be matched, da39a3ee), emptyPasswordLabel if they are sent in clear.
func (p CredentialPolicy) emptyPasswordText() string {
	if p.HashedPassword {
		// Calculate it
		// return sha1Hex("")[:8]
		// Just return empty password sha1 prefix
		return "da39a3ee"
	}
	return emptyPasswordLabel
}

// passwords collects the distinct passwords of a report for text-based backends. A real empty password is listed through emptyPasswordText. Nothing is returned if the policy withholds passwords.
func (p CredentialPolicy) passwords(creds []Credential) []string {
	if !p.SharesPasswords() {
		return nil
	}
	var out []string
	for _, c := range creds {
		switch {
		case c.Password != "":
			out = appendUnique(out, c.Password)
		case c.EmptyPassword:
			out = appendUnique(out, p.emptyPasswordText())
		}
	}
	return out
}

// Report is what a backend receives once an IP has reached the threshold.
type Report struct {
	IP       string
	Protocol string // "SSH" or "Telnet"
	Creds    []Credential
}

// Backend is implemented by every reporting service.
type Backend interface {
	// Name is used in log messages.
	Name() string

	// Policy says which credentials this backend is allowed to keep and transmit. The Manager applies it to every failed attempt, so nothing a backend does not want is ever retained in memory.
	Policy() CredentialPolicy

	// Report delivers one report. The core calls it in its own goroutine, so it may block on network I/O without affecting authentication handling.
	Report(rep Report)
}

// Flusher is optionally implemented by a Backend that collects reports and sends them later in batches. Manager.Flush calls it on shutdown, so what was collected is not lost with the process.
type Flusher interface {
	// Flush sends everything collected so far. It may block on network I/O.
	Flush()
}

// CooldownExempt is optionally implemented by a Backend that must not be held back by the per-IP cooldown (ABUSE_REPORT_INTERVAL). That cooldown protects services with a per-IP rate limit (AbuseIPDB accepts one report per IP every 15 minutes). A backend that collects log lines and sends them in batches (DShield) has no such limit, so it gets every window of ABUSE_REPORT_ATTEMPTS attempts, regardless of when the IP was last reported to other backends.
type CooldownExempt interface {
	IgnoresIPCooldown() bool
}

// PublicKeyReporter is optionally implemented by a Backend that may publish the fingerprints of the public keys offered by attackers. Public keys are not secret, so unlike passwords they need no sanitizing; a backend that does not implement this (or returns false) never receives them.
type PublicKeyReporter interface {
	ReportsPublicKeys() bool
}

// Reputation is what a reputation service knows about an IP.
type Reputation struct {
	CountryCode          string // ISO 3166 alpha-2 code, empty if unknown
	AbuseConfidenceScore int    // 0-100
	TotalReports         int
}

// ReputationChecker is optionally implemented by a Backend that can look up the reputation of an IP. The Manager only uses it if ReputationCheckEnabled returns true.
type ReputationChecker interface {
	// ReputationCheckEnabled reports whether lookups were switched on in the configuration.
	ReputationCheckEnabled() bool

	// LookupReputation queries the service. It may block on network I/O: the Manager always calls it in its own goroutine.
	LookupReputation(ip string) (Reputation, error)
}

// reputationRetryAfter is how long a failed lookup is remembered, so a broken or rate-limited API is not hit again for every new connection. It never exceeds the state expiry.
const reputationRetryAfter = 5 * time.Minute

// reputationEntry is one cached lookup result (or failure) for an IP.
type reputationEntry struct {
	pending bool // lookup in flight, nothing to show yet
	ok      bool // lookup succeeded, rep is valid
	rep     Reputation
	expires time.Time
}

// abuseIPState contains reporting state for one source IP.
type abuseIPState struct {
	// attempts and lastReported belong to the cooldown track: the backends that are subject to ABUSE_REPORT_INTERVAL. Attempts during the cooldown are counted, but only trigger a report once the cooldown is over.
	attempts     int
	lastReported time.Time
	// exemptAttempts is the counter of the exempt track (see CooldownExempt). It is never paused by a cooldown.
	exemptAttempts int
	protocol       string // protocol of the latest counted attempt, used if the report is sent on expiry
	lastSeen       time.Time
	// creds[i] holds the credentials collected for backends[i].
	creds [][]Credential
}

// Manager tracks authentication failures per source IP and reports abusive IPs to all enabled backends once the configured threshold has been reached.
type Manager struct {
	mu sync.Mutex

	backends []Backend
	// exempt[i] is true if backends[i] ignores the per-IP cooldown (CooldownExempt). hasExempt / hasCooled tell whether either track has any backend at all.
	exempt    []bool
	hasExempt bool
	hasCooled bool

	attemptsLimit int
	// minAttempts is the number of attempts that is enough for a report when the IP's state expires: abuseMinimumAttempts, but never more than attemptsLimit.
	minAttempts  int
	reportEvery  time.Duration
	cleanupEvery time.Duration
	stateExpiry  time.Duration

	ips map[string]*abuseIPState
	// maxIPs is the most IPs tracked at once (see defaultMaxTrackedIPs).
	maxIPs int

	// IP reputation lookups. checker is nil if no backend offers (or enables) them. repMu is separate from mu so lookups never contend with failure counting; never take mu while holding repMu.
	checker ReputationChecker
	repMu   sync.Mutex
	rep     map[string]*reputationEntry

	// Report statistics. reportsTriggered counts threshold events (one per IP report); sent counts the dispatches to each backend (same index as backends). A dispatch is the hand-over to the backend, not a confirmed delivery: Backend.Report has no result.
	reportsTriggered atomic.Uint64
	sent             []atomic.Uint64
	// dropped counts reports a backend never received because its queue was full (same index as backends). waiting is the number of reports queued or running per backend; slots limits how many of them run at once.
	dropped []atomic.Uint64
	waiting []atomic.Int64
	slots   []chan struct{}

	// inflight counts Backend.Report calls that have been started but have not returned yet; Flush waits for them.
	inflight atomic.Int64

	done     chan struct{} // closed by Stop
	loopDone chan struct{} // closed when cleanupLoop has exited (nil if no loop was started)
	stopOnce sync.Once
}

// NewManager creates a Manager reporting to the given backends. Most callers should use Setup, which builds the backends from the environment. NewManager is exported so tests can inject their own Backend.
func NewManager(
	backends []Backend,
	attemptsLimit int,
	reportEvery time.Duration,
	cleanupEvery time.Duration,
	stateExpiry time.Duration,
) *Manager {
	m := &Manager{
		backends:      backends,
		exempt:        make([]bool, len(backends)),
		attemptsLimit: attemptsLimit,
		reportEvery:   reportEvery,
		cleanupEvery:  cleanupEvery,
		stateExpiry:   stateExpiry,
		ips:           make(map[string]*abuseIPState),
		maxIPs:        defaultMaxTrackedIPs,
		rep:           make(map[string]*reputationEntry),
		sent:          make([]atomic.Uint64, len(backends)),
		dropped:       make([]atomic.Uint64, len(backends)),
		waiting:       make([]atomic.Int64, len(backends)),
		slots:         make([]chan struct{}, len(backends)),
		done:          make(chan struct{}),
	}

	// Never expect more attempts for an expiry report than a regular report needs.
	m.minAttempts = abuseMinimumAttempts
	if attemptsLimit < m.minAttempts {
		m.minAttempts = attemptsLimit
	}

	for i := range backends {
		m.slots[i] = make(chan struct{}, maxConcurrentReports)
	}

	for i, b := range backends {
		if ce, ok := b.(CooldownExempt); ok && ce.IgnoresIPCooldown() {
			m.exempt[i] = true
			m.hasExempt = true
		} else {
			m.hasCooled = true
		}
	}

	for _, b := range backends {
		if rc, ok := b.(ReputationChecker); ok && rc.ReputationCheckEnabled() {
			m.checker = rc
			break
		}
	}

	if len(backends) > 0 {
		m.loopDone = make(chan struct{})
		go m.cleanupLoop()
	}

	return m
}

// Stats is a snapshot of the reporting counters since the Manager was created.
type Stats struct {
	// ReportsTriggered is the number of times the attempt threshold was reached, i.e. how many IP reports were started.
	ReportsTriggered uint64
	// ReportsSent is the total number of reports handed to backends (one per triggered report and enabled backend).
	ReportsSent uint64
	// SentByBackend is the same per backend name.
	SentByBackend map[string]uint64
	// ReportsDropped is the number of reports dropped because a backend could not keep up (queue full).
	ReportsDropped uint64
}

// Stats returns the current reporting counters. It is safe for concurrent use and on a nil Manager. Reports are counted when dispatched; a backend may still fail or hold them in a batch that is not flushed.
func (m *Manager) Stats() Stats {
	st := Stats{SentByBackend: map[string]uint64{}}
	if m == nil {
		return st
	}
	st.ReportsTriggered = m.reportsTriggered.Load()
	for i, b := range m.backends {
		n := m.sent[i].Load()
		st.ReportsSent += n
		st.SentByBackend[b.Name()] += n
		st.ReportsDropped += m.dropped[i].Load()
	}
	return st
}

// Stop ends the background cleanup goroutine and waits for it to exit.
// The Manager normally lives for the whole process, so calling Stop is optional; it exists for graceful shutdown and for tests. RecordFailure keeps working afterwards.
func (m *Manager) Stop() {
	if m == nil {
		return
	}
	m.stopOnce.Do(func() {
		close(m.done)
		if m.loopDone != nil {
			<-m.loopDone
		}
	})
}

// RecordFailure records a failed authentication attempt.
// Once the configured number of attempts has been reached, the IP is reported asynchronously to every enabled backend.
// Attempts with an empty username and an empty password do not count towards the threshold.
// Returns true if this call caused a report to be scheduled.
func (m *Manager) RecordFailure(ip, protocol, username, password string) bool {
	return m.record(ip, protocol, username, password, "")
}

// RecordKeyFailure records a failed public-key authentication attempt. keyType is e.g. "ssh-ed25519", fingerprint the SHA256 fingerprint. It counts towards the same threshold as password attempts; backends implementing PublicKeyReporter get the key in their report.
func (m *Manager) RecordKeyFailure(ip, protocol, username, keyType, fingerprint string) bool {
	return m.record(ip, protocol, username, "", strings.TrimSpace(keyType+" "+fingerprint))
}

// record is the implementation of RecordFailure and RecordKeyFailure; publicKey is empty for password attempts.
func (m *Manager) record(ip, protocol, username, password, publicKey string) bool {
	// A nil Manager (Setup never called) is a harmless no-op.
	if m == nil || len(m.backends) == 0 {
		return false
	}

	if net.ParseIP(ip) == nil {
		logger.WithField("ip", ip).Warn("Abuse: invalid IP address")
		return false
	}

	now := time.Now()

	m.mu.Lock()

	// What is evicted to make room is reported after the lock is released.
	var evicted []pendingReport
	unlock := func() {
		m.mu.Unlock()
		m.sendPending(logger, "tracking limit reached, state of", evicted)
	}

	state, exists := m.ips[ip]
	if !exists {
		if len(m.ips) >= m.maxIPs {
			evicted = m.evictOldest(now)
		}
		state = &abuseIPState{creds: make([][]Credential, len(m.backends))}
		m.ips[ip] = state
	}

	state.lastSeen = now

	// Each backend decides what it is willing to retain (clear / hashed / nothing).
	for i, b := range m.backends {
		u, p := b.Policy().Apply(username, password)
		c := Credential{
			Time: now, Username: u, Password: p,
			KeyAttempt:    publicKey != "",
			EmptyPassword: publicKey == "" && password == "",
		}
		if kr, ok := b.(PublicKeyReporter); ok && kr.ReportsPublicKeys() {
			c.PublicKey = publicKey
		}
		state.creds[i] = addCredential(state.creds[i], c)
	}

	// An attempt with an empty username, an empty password and no public key (judged on the raw input, before any backend sanitizing) is still remembered above, but it does not count towards the report threshold and can never trigger a report on its own.
	if username == "" && password == "" && publicKey == "" {
		unlock()
		return false
	}

	// Two tracks share the credential windows but count independently:
	//  - exempt backends (CooldownExempt) report every attemptsLimit attempts, no cooldown;
	//  - all others count only outside the per-IP cooldown, so an IP is reported to them at most once per ABUSE_REPORT_INTERVAL.
	fire := make([]bool, len(m.backends))
	fired := false

	if m.hasExempt {
		state.exemptAttempts++
		state.protocol = protocol
		if state.exemptAttempts >= m.attemptsLimit {
			state.exemptAttempts = 0
			m.markTrack(fire, true)
			fired = true
		}
	}

	if m.hasCooled {
		// Attempts are counted during the cooldown too, so an IP that keeps going is reported again as soon as the cooldown ends, instead of starting from zero.
		state.attempts++
		state.protocol = protocol
		if !state.lastReported.IsZero() && now.Sub(state.lastReported) < m.reportEvery {
			logger.WithField("ip", ip).Debug("IP has already been reported and is in cooldown period")
		} else if state.attempts >= m.attemptsLimit {
			// Mark the IP as reported BEFORE starting the goroutines.
			// If several authentication attempts arrive concurrently, only one of them should schedule a report.
			state.lastReported = now
			state.attempts = 0
			m.markTrack(fire, false)
			fired = true
		}
	}

	if !fired {
		unlock()
		return false
	}

	// Copy data before releasing the mutex, then reset the window of every backend that is reported now.
	snapshots := make([][]Credential, len(m.backends))
	for i := range m.backends {
		if fire[i] {
			snapshots[i] = append([]Credential(nil), state.creds[i]...)
			state.creds[i] = nil
		}
	}

	unlock()

	logger.WithFields(logrus.Fields{
		"ip":       ip,
		"protocol": protocol,
		"attempts": m.attemptsLimit,
		"backends": m.backendNames(fire),
	}).Infof("Abuse: report threshold reached for %s. Report IP.", ip)

	m.dispatch(ip, protocol, snapshots, fire)

	return true
}

// evictOldest drops the least recently seen tenth of the tracked IPs and returns the reports for those that had made enough attempts. The caller must hold mu and send the result with sendPending after releasing it.
func (m *Manager) evictOldest(now time.Time) []pendingReport {
	n := len(m.ips) / 10
	if n < 1 {
		n = 1
	}

	type seen struct {
		ip string
		at time.Time
	}
	all := make([]seen, 0, len(m.ips))
	for ip, s := range m.ips {
		all = append(all, seen{ip, s.lastSeen})
	}
	sort.Slice(all, func(i, j int) bool { return all[i].at.Before(all[j].at) })

	victims := make(map[*abuseIPState]bool, n)
	for _, v := range all[:n] {
		victims[m.ips[v.ip]] = true
	}

	pending := m.takeUnreported(now, func(s *abuseIPState) bool { return victims[s] })
	for _, v := range all[:n] {
		delete(m.ips, v.ip)
	}

	logger.WithFields(logrus.Fields{"removed": n, "remaining": len(m.ips)}).Warn("Abuse: too many IPs tracked, least recently seen dropped")
	return pending
}

// markTrack sets mask[i] for every backend of the exempt track (exempt true) or of the cooldown track (exempt false).
func (m *Manager) markTrack(mask []bool, exempt bool) {
	for i := range m.backends {
		if m.exempt[i] == exempt {
			mask[i] = true
		}
	}
}

// backendNames joins the names of the backends selected by mask.
func (m *Manager) backendNames(mask []bool) string {
	var names []string
	for i, b := range m.backends {
		if mask[i] {
			names = append(names, b.Name())
		}
	}
	return strings.Join(names, ",")
}

// dispatch hands one report to every backend selected by mask, each in its own goroutine. creds[i] belongs to backends[i]. The caller must not hold mu.
func (m *Manager) dispatch(ip, protocol string, creds [][]Credential, mask []bool) {
	m.reportsTriggered.Add(1)
	for i, b := range m.backends {
		if !mask[i] {
			continue
		}
		if m.waiting[i].Add(1) > maxQueuedReports {
			m.waiting[i].Add(-1)
			m.dropped[i].Add(1)
			logger.WithFields(logrus.Fields{"backend": b.Name(), "ip": ip}).Warn("Abuse: backend is not keeping up, report dropped")
			continue
		}
		m.sent[i].Add(1)
		m.inflight.Add(1)
		go func(i int, b Backend, rep Report) {
			defer m.inflight.Add(-1)
			defer m.waiting[i].Add(-1)
			m.slots[i] <- struct{}{}
			defer func() { <-m.slots[i] }()
			b.Report(rep)
		}(i, b, Report{IP: ip, Protocol: protocol, Creds: creds[i]})
	}
}

// pendingReport is a report for an IP that did not reach the threshold but made enough attempts. mask selects the backends it is for.
type pendingReport struct {
	ip, protocol string
	attempts     int
	creds        [][]Credential
	mask         []bool
}

// takeUnreported returns the reports for IPs that have collected at least minAttempts attempts since their last report (or ever) without reaching the threshold, and that are accepted by include. The counters and credential windows of what is returned are reset, so the same data is never sent twice.
//
// Exempt backends (CooldownExempt) are served whenever their own counter is high enough. The others only if the IP's cooldown has elapsed, because a service with a per-IP rate limit would reject the report. The caller must hold mu, and sends the result with sendPending after releasing it.
func (m *Manager) takeUnreported(now time.Time, include func(*abuseIPState) bool) []pendingReport {
	var out []pendingReport
	for ip, state := range m.ips {
		if !include(state) {
			continue
		}

		if m.hasExempt && state.exemptAttempts >= m.minAttempts {
			out = append(out, m.takeTrack(state, ip, state.exemptAttempts, true))
			state.exemptAttempts = 0
		}

		cooledDown := state.lastReported.IsZero() || now.Sub(state.lastReported) >= m.reportEvery
		if m.hasCooled && state.attempts >= m.minAttempts && cooledDown {
			out = append(out, m.takeTrack(state, ip, state.attempts, false))
			state.attempts = 0
			state.lastReported = now
		}
	}
	return out
}

// takeTrack moves the credential windows of one track out of state.
func (m *Manager) takeTrack(state *abuseIPState, ip string, attempts int, exempt bool) pendingReport {
	r := pendingReport{
		ip: ip, protocol: state.protocol, attempts: attempts,
		creds: make([][]Credential, len(m.backends)),
		mask:  make([]bool, len(m.backends)),
	}
	m.markTrack(r.mask, exempt)
	for i := range m.backends {
		if r.mask[i] {
			r.creds[i] = state.creds[i]
			state.creds[i] = nil
		}
	}
	return r
}

// sendPending logs and dispatches reports from takeUnreported. why completes the log message. The caller must not hold mu.
func (m *Manager) sendPending(log *logrus.Entry, why string, list []pendingReport) {
	for _, r := range list {
		log.WithFields(logrus.Fields{
			"ip":       r.ip,
			"protocol": r.protocol,
			"attempts": r.attempts,
			"minimum":  m.minAttempts,
			"backends": m.backendNames(r.mask),
		}).Infof("Abuse: %s %s with enough attempts but no report yet. Report IP.", why, r.ip)

		m.dispatch(r.ip, r.protocol, r.creds, r.mask)
	}
}

// Flush hands everything that backends have collected but not sent yet to their service (see Flusher). Call it on shutdown, e.g. after SIGTERM, before the process exits.
//
// Reports that were just triggered are given time to reach their backend first. Flush returns once all backends are done, or after timeout (so a slow service cannot block the shutdown); whatever is not sent by then is lost.
func (m *Manager) Flush(timeout time.Duration) {
	if m == nil {
		return
	}

	deadline := time.Now().Add(timeout)

	// Read the package-level logger once, here. After a timeout the goroutines below can outlive this call, and must not touch the variable, which Setup (and tests) may replace.
	log := logger

	// IPs that have made enough attempts but have not reached the threshold yet would otherwise be lost with the process: report them now, like cleanup does for expired IPs. This has to happen before the backends are flushed, so the reports are part of the batch.
	m.mu.Lock()
	pending := m.takeUnreported(time.Now(), func(*abuseIPState) bool { return true })
	m.mu.Unlock()
	m.sendPending(log, "shutting down,", pending)

	// Backend.Report calls that are still running may add to a queue.
	for m.inflight.Load() > 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}

	var wg sync.WaitGroup
	for _, b := range m.backends {
		f, ok := b.(Flusher)
		if !ok {
			continue
		}
		wg.Add(1)
		go func(name string, f Flusher) {
			defer wg.Done()
			log.WithField("backend", name).Debug("Abuse: flushing collected reports")
			f.Flush()
		}(b.Name(), f)
	}

	done := make(chan struct{})
	go func() {
		wg.Wait()
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(time.Until(deadline)):
		log.WithField("timeout", timeout.String()).Warn("Abuse: flush on shutdown timed out, unsent reports are lost")
	}
}

// ReputationFields returns the cached IP reputation as log fields (countryCode, abuseConfidenceScore, totalReports), or nil if there is nothing to show.
//
// It never blocks on the network. The first time an IP is seen (and again after its cache entry has expired) a lookup is started in the background and nil is returned; once the lookup has finished, every call returns the cached data until it expires after ABUSE_STATE_EXPIRY. A failed lookup is remembered for a few minutes so it is not repeated for every connection.
func (m *Manager) ReputationFields(ip string) logrus.Fields {
	if m == nil || m.checker == nil || net.ParseIP(ip) == nil {
		return nil
	}

	now := time.Now()

	m.repMu.Lock()
	e, exists := m.rep[ip]
	if exists && (e.pending || now.Before(e.expires)) {
		rep, ok := e.rep, e.ok
		m.repMu.Unlock()
		if !ok {
			return nil
		}
		return reputationLogFields(rep)
	}

	// Unknown or expired: claim the lookup before releasing the lock, so concurrent connections from the same IP start only one request.
	m.rep[ip] = &reputationEntry{pending: true}
	m.repMu.Unlock()

	go m.lookupReputation(ip)

	return nil
}

// lookupReputation performs one lookup and stores the outcome.
func (m *Manager) lookupReputation(ip string) {
	rep, err := m.checker.LookupReputation(ip)

	entry := &reputationEntry{}
	if err != nil {
		// The backend has already logged the details.
		retry := reputationRetryAfter
		if m.stateExpiry < retry {
			retry = m.stateExpiry
		}
		entry.expires = time.Now().Add(retry)
	} else {
		entry.ok = true
		entry.rep = rep
		entry.expires = time.Now().Add(m.stateExpiry)
	}

	m.repMu.Lock()
	m.rep[ip] = entry
	m.repMu.Unlock()
}

// reputationLogFields converts a Reputation to log fields.
func reputationLogFields(r Reputation) logrus.Fields {
	country := r.CountryCode
	if country == "" {
		country = "N/A"
	}
	return logrus.Fields{
		"countryCode":          country,
		"abuseConfidenceScore": r.AbuseConfidenceScore,
		"totalReports":         r.TotalReports,
	}
}

// cleanupReputation drops expired reputation entries (in-flight lookups are kept).
func (m *Manager) cleanupReputation(now time.Time) {
	m.repMu.Lock()
	defer m.repMu.Unlock()

	removed := 0
	for ip, e := range m.rep {
		if !e.pending && !now.Before(e.expires) {
			delete(m.rep, ip)
			removed++
		}
	}

	if removed > 0 {
		logger.WithFields(logrus.Fields{
			"removed":   removed,
			"remaining": len(m.rep),
		}).Debug("Abuse: expired IP reputation entries purged")
	}
}

// addCredential appends c unless the same username/password pair is already present or the per-window cap has been reached.
func addCredential(list []Credential, c Credential) []Credential {
	for _, existing := range list {
		if existing.Username == c.Username && existing.Password == c.Password && existing.PublicKey == c.PublicKey &&
			existing.KeyAttempt == c.KeyAttempt && existing.EmptyPassword == c.EmptyPassword {
			return list
		}
	}
	if len(list) >= maxCredsPerWindow {
		return list
	}
	return append(list, c)
}

// cleanupLoop periodically purges state of IPs that went quiet.
func (m *Manager) cleanupLoop() {
	defer close(m.loopDone)

	ticker := time.NewTicker(m.cleanupEvery)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			m.cleanup()
			m.cleanupReputation(time.Now())
		case <-m.done:
			return
		}
	}
}

// cleanup removes IPs that have not been seen for the configured state-expiry period. An expiring IP that was never reported but made at least minAttempts attempts is reported first, with what was collected, so slow or short scans are not lost.
func (m *Manager) cleanup() {
	now := time.Now()
	expired := func(s *abuseIPState) bool { return now.Sub(s.lastSeen) > m.stateExpiry }

	m.mu.Lock()

	pending := m.takeUnreported(now, expired)

	removed := 0
	for ip, state := range m.ips {
		if expired(state) {
			delete(m.ips, ip)
			removed++
		}
	}

	remaining := len(m.ips)
	m.mu.Unlock()

	// The state is gone, so nothing else references the credential slices.
	m.sendPending(logger, "state of", pending)

	if removed > 0 {
		logger.WithFields(logrus.Fields{
			"removed":   removed,
			"remaining": remaining,
		}).Debug("Abuse state cleanup completed")
	}
}

// Setup reads the shared ABUSE_* settings, builds every enabled backend and returns the Manager the SSH and Telnet handlers report to.
// It also returns the fields to show in the startup log (empty if nothing is enabled).
func Setup(opts Options) (*Manager, logrus.Fields) {
	if opts.Logger != nil {
		logger = opts.Logger
	}
	if opts.Getenv != nil {
		getenv = opts.Getenv
	}
	if opts.UserAgent != "" {
		userAgent = opts.UserAgent
	}

	var err error

	abuseAttemptsStr := getenv("ABUSE_REPORT_ATTEMPTS", "10")
	abuseAttempts, err = strconv.Atoi(abuseAttemptsStr)
	if err != nil || abuseAttempts <= 0 {
		logrus.Fatal("Invalid ABUSE_REPORT_ATTEMPTS environment variable")
	}

	// AbuseIPDB allows one report per IP every 15 minutes: https://www.abuseipdb.com/api.html
	abuseReportIntervalStr := getenv("ABUSE_REPORT_INTERVAL", "15m")
	abuseReportInterval, err = time.ParseDuration(abuseReportIntervalStr)
	if err != nil || abuseReportInterval <= 0 {
		logrus.Fatal("Invalid ABUSE_REPORT_INTERVAL environment variable")
	}

	abuseCleanupIntervalStr := getenv("ABUSE_CLEANUP_INTERVAL", "30m")
	abuseCleanupInterval, err = time.ParseDuration(abuseCleanupIntervalStr)
	if err != nil || abuseCleanupInterval <= 0 {
		logrus.Fatal("Invalid ABUSE_CLEANUP_INTERVAL environment variable")
	}

	abuseStateExpiryStr := getenv("ABUSE_STATE_EXPIRY", "2h")
	abuseStateExpiry, err = time.ParseDuration(abuseStateExpiryStr)
	if err != nil || abuseStateExpiry <= 0 {
		logrus.Fatal("Invalid ABUSE_STATE_EXPIRY environment variable")
	}

	var backends []Backend
	fields := logrus.Fields{}

	abuseFields := logrus.Fields{}
	// Only displayed when different from defaults
	startup.AddIfNotDefault(abuseFields, "ABUSE_REPORT_ATTEMPTS", abuseAttempts, 10)
	startup.AddIfNotDefault(abuseFields, "ABUSE_REPORT_INTERVAL", abuseReportIntervalStr, "15m")
	startup.AddIfNotDefault(abuseFields, "ABUSE_CLEANUP_INTERVAL", abuseCleanupIntervalStr, "30m")
	startup.AddIfNotDefault(abuseFields, "ABUSE_STATE_EXPIRY", abuseStateExpiryStr, "2h")

	for _, factory := range abuseBackendFactories {
		b, f := factory()
		if b == nil {
			continue
		}

		backends = append(backends, b)

		for k, v := range f {
			abuseFields[k] = v
		}
	}

	manager := NewManager(
		backends,
		abuseAttempts,
		abuseReportInterval,
		abuseCleanupInterval,
		abuseStateExpiry,
	)

	if len(backends) > 0 {
		fields["abuse"] = abuseFields
	}

	return manager, fields
}

// envBool reads a boolean environment variable ("1", "true" or "yes" means true).
func envBool(name, def string) bool {
	v := getenv(name, def)
	return v == "1" || v == "true" || v == "yes"
}

// truncateUTF8 truncates s to at most maxBytes bytes without splitting a multi-byte rune in half.
func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	b := s[:maxBytes]
	for len(b) > 0 && !utf8.ValidString(b) {
		b = b[:len(b)-1]
	}
	return b
}

// sha1Hex returns the hex-encoded SHA-1 digest of s.
// SHA-1 is used here only to avoid publishing cleartext credentials to a public database, not as a secure password hash
func sha1Hex(s string) string {
	sum := sha1.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

func appendUnique(values []string, value string) []string {
	for _, existing := range values {
		if existing == value {
			return values
		}
	}

	return append(values, value)
}
