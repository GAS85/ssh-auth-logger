package main

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/GAS85/ssh-auth-logger/internal/common"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// ── hostKeyCache.store: the "another connection was faster" branch ────────────

type fakeSigner struct{ ssh.Signer }

func TestHostKeyCacheStore_FirstSignerIsStored(t *testing.T) {
	c := newCleanupTestCache(time.Hour, nil)
	s := &fakeSigner{}

	if got := c.store("k:ed25519", s); got != s {
		t.Error("store must return the signer it was given when the key is new")
	}
	assertCacheKeys(t, c, "k:ed25519")
}

// Two connections generate the same key at the same time (the generation runs without the cache lock). The one that stores first wins, the other must use the stored signer and refresh its lastUsed.
func TestHostKeyCacheStore_ExistingSignerWins(t *testing.T) {
	c := newCleanupTestCache(time.Hour, nil)
	first, second := &fakeSigner{}, &fakeSigner{}

	c.store("k:rsa", first)
	backdate(c, "k:rsa", 30*time.Minute)

	if got := c.store("k:rsa", second); got != first {
		t.Error("the signer that was stored first must win")
	}
	if age := time.Since(c.keys["k:rsa"].lastUsed); age > time.Minute {
		t.Errorf("lastUsed must be refreshed, it is %v old", age)
	}
	if len(c.keys) != 1 {
		t.Errorf("cache has %d entries, want 1", len(c.keys))
	}
}

// All concurrent callers for one new key end up with the same signer. Run with -race.
func TestGetHostKeySigner_ConcurrentCallersShareOneSigner(t *testing.T) {
	useCache(t, newCleanupTestCache(time.Hour, nil))

	const n = 16
	signers := make([]ssh.Signer, n)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			s, err := getHostKeySigner("shared-host", "ed25519")
			if err != nil {
				t.Error(err)
				return
			}
			signers[i] = s
		}(i)
	}
	close(start)
	wg.Wait()

	for i := 1; i < n; i++ {
		if signers[i] != signers[0] {
			t.Fatalf("caller %d got a different signer than caller 0", i)
		}
	}
}

// ── makeSSHConfig: version, auth tries and algorithms come from the profile ────

func TestMakeSSHConfig_UsesProfileAndAuthTries(t *testing.T) {
	old := maxAuthTries
	maxAuthTries = 3
	defer func() { maxAuthTries = old }()

	for _, p := range serverProfiles {
		t.Run(p.Name, func(t *testing.T) {
			t.Setenv("FORCE_SSH_PROFILE", p.Name)
			server, client := tcpPair(t)
			defer client.Close()

			cfg, err := makeSSHConfig(server)
			if err != nil {
				t.Fatal(err)
			}

			if cfg.ServerVersion != p.ServerVersion {
				t.Errorf("ServerVersion = %q, want %q", cfg.ServerVersion, p.ServerVersion)
			}
			if !equalStrings(cfg.KeyExchanges, p.Kex) || !equalStrings(cfg.Ciphers, p.Ciphers) || !equalStrings(cfg.MACs, p.Macs) {
				t.Errorf("algorithm lists differ from the profile:\n kex %v\n ciphers %v\n macs %v", cfg.KeyExchanges, cfg.Ciphers, cfg.MACs)
			}
		})
	}

	// MaxAuthTries is SSHD_MAX_AUTH_TRIES plus 0..4, so the limit is not a constant that identifies the honeypot.
	seen := map[int]bool{}
	for i := 0; i < 200; i++ {
		server, client := tcpPair(t)
		cfg, err := makeSSHConfig(server)
		client.Close()
		if err != nil {
			t.Fatal(err)
		}
		if cfg.MaxAuthTries < maxAuthTries || cfg.MaxAuthTries > maxAuthTries+4 {
			t.Fatalf("MaxAuthTries = %d, want %d..%d", cfg.MaxAuthTries, maxAuthTries, maxAuthTries+4)
		}
		seen[cfg.MaxAuthTries] = true
		if len(seen) > 1 {
			return
		}
	}
	t.Error("MaxAuthTries never varied in 200 configurations")
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// ── LOG_FILTER ───────────────────────────────────────────────────────────────

// useLogFilterState restores the global formatter and allowed fields after a test.
func useLogFilterState(t *testing.T) *bytes.Buffer {
	t.Helper()
	std := logrus.StandardLogger()
	oldFormatter, oldOut, oldAllowed, oldLevel := std.Formatter, std.Out, allowedLogFields, std.GetLevel()
	buf := &bytes.Buffer{}
	std.SetOutput(buf)
	std.SetLevel(logrus.InfoLevel)
	t.Cleanup(func() {
		std.SetFormatter(oldFormatter)
		std.SetOutput(oldOut)
		std.SetLevel(oldLevel)
		allowedLogFields = oldAllowed
	})
	return buf
}

func TestApplyLogFilter_EmptyKeepsEverything(t *testing.T) {
	buf := useLogFilterState(t)
	std := logrus.StandardLogger()
	std.SetFormatter(&logrus.JSONFormatter{})
	before := std.Formatter

	applyLogFilter("")

	if std.Formatter != before {
		t.Error("an empty LOG_FILTER must not replace the formatter")
	}
	logrus.WithFields(logrus.Fields{"keepme": 1, "dropme": 2}).Info("all-fields")
	if out := buf.String(); !strings.Contains(out, "keepme") || !strings.Contains(out, "dropme") {
		t.Errorf("all fields must be logged: %s", out)
	}
}

func TestApplyLogFilter_OnlyListedFieldsAreLogged(t *testing.T) {
	buf := useLogFilterState(t)

	applyLogFilter("keepme, other")

	if !allowedLogFields["keepme"] || !allowedLogFields["other"] {
		t.Errorf("allowedLogFields = %v", allowedLogFields)
	}
	if _, ok := logrus.StandardLogger().Formatter.(*common.FilteredJSONFormatter); !ok {
		t.Fatalf("formatter = %T, want *common.FilteredJSONFormatter", logrus.StandardLogger().Formatter)
	}

	logrus.WithFields(logrus.Fields{"keepme": 1, "dropme": 2}).Info("filtered")
	out := buf.String()
	if !strings.Contains(out, "keepme") || strings.Contains(out, "dropme") {
		t.Errorf("only keepme may appear: %s", out)
	}
	if strings.Contains(out, "no usable field names") {
		t.Errorf("no warning expected for a usable filter: %s", out)
	}
}

func TestApplyLogFilter_NoUsableNamesWarns(t *testing.T) {
	buf := useLogFilterState(t)

	applyLogFilter(", ,")

	if len(allowedLogFields) != 0 {
		t.Errorf("allowedLogFields = %v, want none", allowedLogFields)
	}
	if !strings.Contains(buf.String(), "LOG_FILTER has no usable field names") {
		t.Errorf("expected a warning, got: %s", buf.String())
	}

	buf.Reset()
	logrus.WithField("dropme", 2).Info("nothing-structured")
	if out := buf.String(); strings.Contains(out, "dropme") {
		t.Errorf("no structured field may be logged: %s", out)
	}
}

// ── startStatsEndpoint ───────────────────────────────────────────────────────

func TestStartStatsEndpoint_DisabledWithoutBind(t *testing.T) {
	addr, err := startStatsEndpoint("")
	if addr != nil || err != nil {
		t.Errorf("got (%v, %v), want (nil, nil)", addr, err)
	}
}

func TestStartStatsEndpoint_ListensAndLogsAddress(t *testing.T) {
	std := logrus.StandardLogger()
	oldLevel, oldOut := std.GetLevel(), std.Out
	std.SetLevel(logrus.DebugLevel)
	std.SetOutput(io.Discard)
	hook := &logHook{}
	std.AddHook(hook)
	t.Cleanup(func() { std.ReplaceHooks(logrus.LevelHooks{}); std.SetLevel(oldLevel); std.SetOutput(oldOut) })

	addr, err := startStatsEndpoint("127.0.0.1:0")
	if err != nil || addr == nil {
		t.Fatalf("got (%v, %v)", addr, err)
	}

	conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("the endpoint must accept connections: %v", err)
	}
	conn.Close()

	var logged bool
	for _, e := range hook.Entries {
		if e.Message == "Statistics endpoint listening on /stats" && e.Data["address"] == addr.String() {
			logged = true
		}
	}
	if !logged {
		t.Error("the listening address must be logged at debug level")
	}
}

func TestStartStatsEndpoint_InvalidBindIsAnError(t *testing.T) {
	if _, err := startStatsEndpoint("256.256.256.256:1"); err == nil {
		t.Error("expected an error for an invalid address")
	}
}

// ── acceptLoop ───────────────────────────────────────────────────────────────

// scriptedListener returns the scripted results of Accept one after another.
type scriptedListener struct {
	mu      sync.Mutex
	results []acceptResult
	calls   int
}

type acceptResult struct {
	conn net.Conn
	err  error
}

func (l *scriptedListener) Accept() (net.Conn, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.calls++
	r := l.results[0]
	if len(l.results) > 1 {
		l.results = l.results[1:]
	}
	return r.conn, r.err
}
func (l *scriptedListener) Close() error   { return nil }
func (l *scriptedListener) Addr() net.Addr { return &net.TCPAddr{} }

func TestAcceptLoop_RetriesAfterErrorsAndStopsWhenClosed(t *testing.T) {
	std := logrus.StandardLogger()
	oldOut := std.Out
	std.SetOutput(io.Discard)
	hook := &logHook{}
	std.AddHook(hook)
	t.Cleanup(func() { std.ReplaceHooks(logrus.LevelHooks{}); std.SetOutput(oldOut) })

	server, client := net.Pipe()
	defer client.Close()
	defer server.Close()

	l := &scriptedListener{results: []acceptResult{
		{err: errors.New("too many open files")}, // e.g. EMFILE: logged, then retried
		{conn: server},                           // handed to the handler
		{err: net.ErrClosed},                     // listener closed: the loop ends
	}}

	var handled atomic.Int32
	done := make(chan struct{})
	go func() {
		acceptLoop("Test", l, func(c net.Conn) {
			if c != server {
				t.Error("handler got another connection")
			}
			handled.Add(1)
		})
		close(done)
	}()

	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("acceptLoop did not stop after the listener was closed")
	}

	if handled.Load() != 1 {
		t.Errorf("handler called %d times, want 1", handled.Load())
	}
	if l.calls != 3 {
		t.Errorf("Accept called %d times, want 3", l.calls)
	}
	var warned bool
	for _, e := range hook.Entries {
		if e.Level == logrus.WarnLevel && e.Message == "Test listener accept failed" {
			warned = true
		}
	}
	if !warned {
		t.Error("a failed Accept must be logged as a warning")
	}
}

// ── run: the whole start-up and shutdown sequence ────────────────────────────

// freeAddr returns a localhost address that is free right now.
func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// useBinds sets the listen addresses for one test.
func useBinds(t *testing.T, ssh, telnet, stats string) {
	t.Helper()
	oldSSH, oldTelnet, oldStats := sshd_bind, telnetBind, statsBind
	sshd_bind, telnetBind, statsBind = ssh, telnet, stats
	t.Cleanup(func() { sshd_bind, telnetBind, statsBind = oldSSH, oldTelnet, oldStats })
}

// captureStartupOutput redirects the destination of the shutdown statistics for one test.
func captureStartupOutput(t *testing.T) *syncBuffer {
	t.Helper()
	old := logDest
	buf := &syncBuffer{}
	logDest = &common.LogOutputs{Startup: buf}
	t.Cleanup(func() { logDest = old })
	return buf
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func dialEventually(t *testing.T, addr string) net.Conn {
	t.Helper()
	var last error
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			return c
		}
		last = err
	}
	t.Fatalf("cannot connect to %s: %v", addr, last)
	return nil
}

func TestRun_ServesUntilSignalThenLogsStatsAndExits(t *testing.T) {
	sshAddr, telnetAddr, statsAddr := freeAddr(t), freeAddr(t), freeAddr(t)
	useBinds(t, sshAddr, telnetAddr, statsAddr)
	out := captureStartupOutput(t)
	s := freshStats(t)

	sigs := make(chan os.Signal, 1)
	var exitCode atomic.Int32
	exitCode.Store(-1)
	result := make(chan error, 1)
	go func() { result <- run(sigs, func(c int) { exitCode.Store(int32(c)) }) }()

	// Telnet and SSH accept connections; the statistics endpoint listens.
	tc := dialEventually(t, telnetAddr)
	sc := dialEventually(t, sshAddr)
	dialEventually(t, statsAddr).Close()

	waitFor(t, "the telnet connection to be counted", func() bool { return s.TelnetConnections.Load() == 1 })

	// The handlers still use the global counters: let them finish before the test restores them.
	tc.Close()
	sc.Close()
	waitFor(t, "the connection handlers to finish", func() bool { return s.OpenTelnet.Load() == 0 && s.OpenSSH.Load() == 0 })

	sigs <- syscall.SIGTERM

	select {
	case err := <-result:
		if err != nil {
			t.Fatalf("run returned %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("run did not return after the signal")
	}

	if got := exitCode.Load(); got != 0 {
		t.Errorf("exit code = %d, want 0", got)
	}
	line := out.String()
	for _, want := range []string{"Shutting down, run statistics", `"signal":"terminated"`, `"telnetConnections":1`} {
		if !strings.Contains(line, want) {
			t.Errorf("shutdown line lacks %s:\n%s", want, line)
		}
	}

	// The listeners are closed when run returns.
	waitFor(t, "the SSH port to be closed", func() bool {
		c, err := net.DialTimeout("tcp", sshAddr, 200*time.Millisecond)
		if err == nil {
			c.Close()
			return false
		}
		return true
	})
}

func TestRun_FailsWhenAPortIsTaken(t *testing.T) {
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	busy := taken.Addr().String()

	cases := []struct {
		name            string
		ssh, telnet, st string
		want            string
	}{
		{"statistics endpoint", freeAddr(t), freeAddr(t), "256.256.256.256:1", "STATS_BIND"},
		{"ssh", busy, freeAddr(t), "", "cannot listen for SSH on " + busy},
		{"telnet", freeAddr(t), busy, "", "cannot listen for Telnet on " + busy},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			useBinds(t, tc.ssh, tc.telnet, tc.st)

			err := run(make(chan os.Signal), func(int) { t.Error("exit must not be called when start-up fails") })
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("run returned %v, want an error containing %q", err, tc.want)
			}
		})
	}

	// If Telnet fails, the SSH listener opened before it must not stay open.
	sshAddr := freeAddr(t)
	useBinds(t, sshAddr, busy, "")
	_ = run(make(chan os.Signal), func(int) {})
	if c, err := net.DialTimeout("tcp", sshAddr, 300*time.Millisecond); err == nil {
		c.Close()
		t.Error("the SSH listener was left open after a failed start-up")
	}
}
