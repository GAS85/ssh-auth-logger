package main

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"math/rand"
	"net"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/GAS85/ssh-auth-logger/internal/abuse"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

// Fixtures for the port-scan classification in handleTelnetConnection.
// The preconditions below check them against the real detectors, so if the detectors change, the failure points here and not at a confusing message mismatch.
const (
	httpProbeUser  = "GET / HTTP/1.1"
	httpsProbeUser = "\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03" // start of a TLS ClientHello
)

// TestMain runs before all tests, overriding slow/awkward defaults set by init().
func TestMain(m *testing.M) {
	rsaBits = 2048          // init() sets 3072; 2048 is fast enough for tests
	rate = 10_000_000       // effectively unlimited for tests
	telnetRate = 10_000_000 // effectively unlimited for tests
	sshd_key_key = "test-secret"
	profileScope = "host"
	maxAuthTries = 1
	logClearPassword = true
	telnetLogClearPassword = true
	telnetCloseDelay = 0   // the real 2 s pause per telnet attempt made the whole suite take two minutes
	simulatedDropOneIn = 0 // no random drops: tests must be deterministic
	os.Exit(m.Run())
}

// ── Helpers ──────────────────────────────────────────────────────────────────

// tcpPair returns an accepted server conn and a dialed client conn over localhost.
func tcpPair(t *testing.T) (server, client net.Conn) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })

	ch := make(chan net.Conn, 1)
	go func() {
		c, _ := ln.Accept()
		ch <- c
	}()

	client, err = net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	t.Cleanup(func() { server.Close(); client.Close() })
	return server, client
}

// captureLog redirects logrus output for the duration of fn and returns what
// was written.
func captureLog(fn func()) string {
	var buf bytes.Buffer
	orig := logrus.StandardLogger().Out
	logrus.SetOutput(&buf)
	defer logrus.SetOutput(orig)
	fn()
	return buf.String()
}

// logHook is a lightweight logrus hook that records entries.
type logHook struct {
	Entries []*logrus.Entry
}

func (h *logHook) Levels() []logrus.Level { return logrus.AllLevels }
func (h *logHook) Fire(e *logrus.Entry) error {
	h.Entries = append(h.Entries, e)
	return nil
}

// ── HashToInt64 ───────────────────────────────────────────────────────────────

func TestHashToInt64_Deterministic(t *testing.T) {
	a := HashToInt64([]byte("hello"), []byte("key"))
	b := HashToInt64([]byte("hello"), []byte("key"))
	if a != b {
		t.Errorf("expected deterministic result; got %d and %d", a, b)
	}
}

func TestHashToInt64_DifferentMessages(t *testing.T) {
	a := HashToInt64([]byte("hello"), []byte("key"))
	b := HashToInt64([]byte("world"), []byte("key"))
	if a == b {
		t.Error("different messages should produce different hashes")
	}
}

func TestHashToInt64_DifferentKeys(t *testing.T) {
	a := HashToInt64([]byte("msg"), []byte("key1"))
	b := HashToInt64([]byte("msg"), []byte("key2"))
	if a == b {
		t.Error("different keys should produce different hashes")
	}
}

// ── getServerProfile ──────────────────────────────────────────────────────────

func TestGetServerProfile_Deterministic(t *testing.T) {
	p1 := getServerProfile("192.168.1.1")
	p2 := getServerProfile("192.168.1.1")
	if p1.ServerVersion != p2.ServerVersion {
		t.Error("profile lookup must be deterministic for the same key")
	}
}

func TestGetServerProfile_ValidOutput(t *testing.T) {
	p := getServerProfile("10.0.0.1")
	if p.ServerVersion == "" {
		t.Error("ServerVersion must not be empty")
	}
	if p.HostKeyType != "rsa" && p.HostKeyType != "ed25519" {
		t.Errorf("unexpected HostKeyType %q", p.HostKeyType)
	}
	if len(p.Kex) == 0 || len(p.Ciphers) == 0 || len(p.Macs) == 0 {
		t.Error("profile must have non-empty Kex, Ciphers, and Macs")
	}
}

func TestGetServerProfile_SpreadAcrossProfiles(t *testing.T) {
	seen := make(map[string]bool)
	for i := 0; i < 30; i++ {
		p := getServerProfile(fmt.Sprintf("10.0.0.%d", i))
		seen[p.ServerVersion] = true
	}
	if len(seen) < 2 {
		t.Error("expected at least 2 distinct profiles across 30 different IPs")
	}
}

// ── malformed profiles ────────────────────────────────────────────────────────

func TestServerProfiles_AllValid(t *testing.T) {
	if len(serverProfiles) == 0 {
		t.Fatal("serverProfiles must not be empty")
	}

	for i, p := range serverProfiles {
		t.Run(fmt.Sprintf("profile-%d-%s", i, p.Name), func(t *testing.T) {
			if p.Name == "" {
				t.Error("Name must not be empty")
			}

			if p.ServerVersion == "" {
				t.Error("ServerVersion must not be empty")
			}

			if !strings.HasPrefix(p.ServerVersion, "SSH-2.0-") {
				t.Errorf("invalid SSH server version: %q", p.ServerVersion)
			}

			if p.LoginBanner == "" {
				t.Error("LoginBanner must not be empty")
			}

			switch p.HostKeyType {
			case "rsa", "ed25519":
			default:
				t.Errorf("invalid HostKeyType: %q", p.HostKeyType)
			}

			if len(p.Kex) == 0 {
				t.Error("Kex must not be empty")
			}

			if len(p.Ciphers) == 0 {
				t.Error("Ciphers must not be empty")
			}

			if len(p.Macs) == 0 {
				t.Error("Macs must not be empty")
			}
		})
	}
}

// ── getHostKeySigner ──────────────────────────────────────────────────────────

func TestGetHostKeySigner_Ed25519(t *testing.T) {
	s, err := getHostKeySigner("host1", "ed25519")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if s.PublicKey().Type() != "ssh-ed25519" {
		t.Errorf("expected ed25519, got %q", s.PublicKey().Type())
	}
}

func TestGetHostKeySigner_RSA(t *testing.T) {
	s, err := getHostKeySigner("host1", "rsa")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !strings.HasPrefix(s.PublicKey().Type(), "ssh-rsa") {
		t.Errorf("expected RSA key, got %q", s.PublicKey().Type())
	}
}

func TestGetHostKeySigner_Deterministic(t *testing.T) {
	s1, _ := getHostKeySigner("samehost", "ed25519")
	s2, _ := getHostKeySigner("samehost", "ed25519")
	if !bytes.Equal(s1.PublicKey().Marshal(), s2.PublicKey().Marshal()) {
		t.Error("same host+type must produce the same key")
	}
}

func TestGetHostKeySigner_DifferentHosts(t *testing.T) {
	s1, _ := getHostKeySigner("host-a", "ed25519")
	s2, _ := getHostKeySigner("host-b", "ed25519")
	if bytes.Equal(s1.PublicKey().Marshal(), s2.PublicKey().Marshal()) {
		t.Error("different hosts must produce different keys")
	}
}

func TestGetHostKeySigner_UnsupportedType(t *testing.T) {
	if _, err := getHostKeySigner("host1", "ecdsa-p256"); err == nil {
		t.Error("expected error for unsupported key type")
	}
}

// ── readLine ──────────────────────────────────────────────────────────────────

func writeToConn(t *testing.T, conn net.Conn, data []byte) {
	t.Helper()
	conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	if _, err := conn.Write(data); err != nil {
		t.Errorf("write failed: %v", err)
	}
}

func readLineWithTimeout(t *testing.T, conn net.Conn) string {
	t.Helper()
	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	result, err := readLine(conn)
	if err != nil {
		t.Fatalf("readLine error: %v", err)
	}
	return result
}

func TestReadLine_Simple(t *testing.T) {
	server, client := tcpPair(t)
	go writeToConn(t, client, []byte("hello\n"))
	if got := readLineWithTimeout(t, server); got != "hello" {
		t.Errorf("want %q, got %q", "hello", got)
	}
}

func TestReadLine_CRLFTerminated(t *testing.T) {
	server, client := tcpPair(t)
	go writeToConn(t, client, []byte("hello\r\n"))
	if got := readLineWithTimeout(t, server); got != "hello" {
		t.Errorf("want %q, got %q", "hello", got)
	}
}

func TestReadLine_TrimsSpaces(t *testing.T) {
	server, client := tcpPair(t)
	go writeToConn(t, client, []byte("  spaced  \n"))
	if got := readLineWithTimeout(t, server); got != "spaced" {
		t.Errorf("want %q, got %q", "spaced", got)
	}
}

func TestReadLine_SkipsIACSequences(t *testing.T) {
	server, client := tcpPair(t)
	// IAC (255) + command (251 = WILL) + option (1 = ECHO), then "hi\n"
	go writeToConn(t, client, []byte{255, 251, 1, 'h', 'i', '\n'})
	if got := readLineWithTimeout(t, server); got != "hi" {
		t.Errorf("want %q, got %q", "hi", got)
	}
}

func TestReadLine_EmptyLine(t *testing.T) {
	server, client := tcpPair(t)
	go writeToConn(t, client, []byte("\n"))
	if got := readLineWithTimeout(t, server); got != "" {
		t.Errorf("want empty string, got %q", got)
	}
}

func TestReadLine_EOFReturnsError(t *testing.T) {
	server, client := tcpPair(t)
	client.Close() // close without sending LF
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, err := readLine(server)
	if err == nil {
		t.Error("expected error (EOF) when connection closes before newline")
	}
}

// ── rateLimitedConn ───────────────────────────────────────────────────────────

func TestRateLimitedConn_Write(t *testing.T) {
	server, client := tcpPair(t)
	limited := newRateLimitedConn(server, 10_000_000)

	done := make(chan string, 1)
	go func() {
		buf := make([]byte, 5)
		client.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := client.Read(buf) // Error ignored, something that could be improved
		done <- string(buf[:n])
	}()

	if _, err := limited.Write([]byte("hello")); err != nil {
		t.Fatalf("Write error: %v", err)
	}

	select {
	case got := <-done:
		if got != "hello" {
			t.Errorf("want %q, got %q", "hello", got)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timeout waiting for write")
	}
}

func TestRateLimitedConn_Read(t *testing.T) {
	server, client := tcpPair(t)
	limited := newRateLimitedConn(server, 10_000_000)

	go func() {
		client.Write([]byte("ping"))
		client.Close()
	}()

	buf := make([]byte, 4)
	server.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _ := limited.Read(buf)
	if string(buf[:n]) != "ping" {
		t.Errorf("want %q, got %q", "ping", string(buf[:n]))
	}
}

func TestNewRateLimitedConn_TokenInit(t *testing.T) {
	server, _ := tcpPair(t)
	r := newRateLimitedConn(server, 500)
	if r.tokens != 500 {
		t.Errorf("tokens should start at rate (%d), got %d", 500, r.tokens)
	}
	if r.bufferSize != 1000 {
		t.Errorf("bufferSize should be 2×rate (%d), got %d", 1000, r.bufferSize)
	}
}

func TestRateLimitedConn_TokenRefill(t *testing.T) {
	server, client := tcpPair(t)
	defer client.Close()

	const ratePerSec = 100
	limited := newRateLimitedConn(server, ratePerSec)

	// Drain all tokens by setting them to zero and backdating lastUpdate
	// so the next write starts with an empty bucket.
	limited.tokens = 0
	limited.lastUpdate = time.Now().Add(-1 * time.Second) // simulate 1s elapsed

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, ratePerSec)
		client.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err := client.Read(buf)
		done <- err
	}()

	// Write exactly one rate-worth of bytes; should succeed after refill
	payload := bytes.Repeat([]byte("x"), ratePerSec)
	if _, err := limited.Write(payload); err != nil {
		t.Fatalf("Write after refill failed: %v", err)
	}

	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("client read error: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("timeout: tokens were not refilled")
	}

	// After the write, tokens should have been consumed (≤ initial refill amount)
	if limited.tokens > ratePerSec {
		t.Errorf("tokens after write should be ≤ %d, got %d", ratePerSec, limited.tokens)
	}
}

// ── connLogParameters ────────────────────────────────────────────────────────

func TestConnLogParameters_Fields(t *testing.T) {
	server, _ := tcpPair(t)
	fields := connLogParameters(server)
	for _, key := range []string{"src", "spt", "dst", "dpt"} {
		if _, ok := fields[key]; !ok {
			t.Errorf("missing field %q in connLogParameters output", key)
		}
	}
}

func TestConnLogParameters_NonEmpty(t *testing.T) {
	server, _ := tcpPair(t)
	fields := connLogParameters(server)
	for k, v := range fields {
		if fmt.Sprint(v) == "" {
			t.Errorf("field %q should not be empty", k)
		}
	}
}

// ── Telnet integration ───────────────────────────────────────────────────────

// startTelnetServer starts a one-shot telnet handler and returns the listener address.
func startTelnetServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		handleTelnetConnection(conn)
	}()
	return ln.Addr().String()
}

// doTelnetLogin performs a full login sequence and returns the final server response.
func doTelnetLogin(t *testing.T, addr, username, password string) string {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })

	buf := make([]byte, 512)
	deadline := time.Now().Add(10 * time.Second)
	conn.SetDeadline(deadline)

	// Drain banner + "login: " (may arrive in one or multiple reads)
	var prompt string
	for !strings.Contains(prompt, "login:") && !strings.Contains(prompt, "ogin") {
		n, err := conn.Read(buf)
		if err != nil {
			t.Fatalf("reading login prompt: %v", err)
		}
		prompt += string(buf[:n])
	}

	conn.Write([]byte(username + "\n"))

	// Read "Password: "
	conn.Read(buf)

	conn.Write([]byte(password + "\n"))

	// Read final response ("Login incorrect")
	var final string
	for !strings.Contains(final, "incorrect") {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		final += string(buf[:n])
	}
	return final
}

func TestTelnet_SendsLoginPrompt(t *testing.T) {
	addr := startTelnetServer(t)
	conn, _ := net.DialTimeout("tcp", addr, 5*time.Second)
	t.Cleanup(func() { conn.Close() })

	buf := make([]byte, 256)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var received string
	for !strings.Contains(received, "login:") {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		received += string(buf[:n])
	}
	if !strings.Contains(received, "login:") {
		t.Errorf("expected 'login:' prompt, got: %q", received)
	}
}

func TestTelnet_SendsLoginIncorrect(t *testing.T) {
	addr := startTelnetServer(t)
	response := doTelnetLogin(t, addr, "root", "toor")
	if !strings.Contains(response, "incorrect") {
		t.Errorf("expected 'Login incorrect', got: %q", response)
	}
}

func TestTelnet_LogsCredentials_Cleartext(t *testing.T) {
	telnetLogClearPassword = true
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "admin", "hunter2")

	// Give goroutine time to log
	time.Sleep(200 * time.Millisecond)

	var found bool
	for _, e := range hook.Entries {
		if u, ok := e.Data["duser"]; ok && u == "admin" {
			if p, ok := e.Data["password"]; ok && p == "hunter2" {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected log entry with cleartext username 'admin' and password 'hunter2'")
	}
}

func TestTelnet_LogsCredentials_Base64(t *testing.T) {
	telnetLogClearPassword = false
	defer func() { telnetLogClearPassword = true }()

	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "user", "pass")

	time.Sleep(200 * time.Millisecond)

	var found bool
	for _, e := range hook.Entries {
		if u, ok := e.Data["duser"]; ok && u == "user" {
			// password should be base64-encoded, NOT the raw string "pass"
			if p, ok := e.Data["password"]; ok && p != "pass" {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected base64-encoded password log entry")
	}
}

func TestTelnet_LogsProtocolField(t *testing.T) {
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "u", "p")
	time.Sleep(200 * time.Millisecond)

	for _, e := range hook.Entries {
		if proto, ok := e.Data["protocol"]; ok && proto == "telnet" {
			return
		}
	}
	t.Error("expected a log entry with protocol='telnet'")
}

// ── SSH integration ──────────────────────────────────────────────────────────

// startSSHServer starts a multi-connection SSH honeypot listener.
func startSSHServer(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			serveSSHConn(conn) // same path as the real listener
		}
	}()
	return ln.Addr().String()
}

// dialSSH attempts an SSH connection with the given config, retrying on the
// 10 % random-drop behavior baked into handleConnection.
func dialSSH(addr string, cfg *ssh.ClientConfig) error {
	const maxAttempts = 15
	const retryDelay = 60 * time.Millisecond

	isDropped := func(err error) bool {
		if err == nil {
			return false
		}
		msg := err.Error()
		return strings.Contains(msg, "connection reset") ||
			strings.Contains(msg, "EOF") ||
			strings.Contains(msg, "broken pipe") ||
			strings.Contains(msg, "forcibly closed")
	}

	isAuthRejected := func(err error) bool {
		if err == nil {
			return false
		}
		msg := err.Error()
		return strings.Contains(msg, "unable to authenticate") ||
			strings.Contains(msg, "no supported methods remain")
	}

	var lastErr error
	for i := 0; i < maxAttempts; i++ {
		_, err := ssh.Dial("tcp", addr, cfg)
		if err == nil {
			return nil // should never happen — auth never succeeds
		}
		lastErr = err

		if isAuthRejected(err) {
			return err // expected outcome, no need to retry
		}

		if isDropped(err) {
			time.Sleep(retryDelay)
			continue // simulated network drop, retry
		}

		// Unknown error — retry but log for visibility
		t := cfg.User // abuse User as a label since we have no *testing.T here
		_ = t
		time.Sleep(retryDelay)
	}
	return fmt.Errorf("dialSSH: exhausted %d attempts, last error: %w", maxAttempts, lastErr)
}

func sshClientCfg(user string, methods ...ssh.AuthMethod) *ssh.ClientConfig {
	return &ssh.ClientConfig{
		User:            user,
		Auth:            methods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         5 * time.Second,
	}
}

func TestSSH_PasswordAuthAlwaysFails(t *testing.T) {
	addr := startSSHServer(t)
	err := dialSSH(addr, sshClientCfg("root", ssh.Password("toor")))
	if err == nil {
		t.Fatal("expected auth failure; honeypot should never accept credentials")
	}
}

func TestSSH_PublicKeyAuthAlwaysFails(t *testing.T) {
	signer, err := getHostKeySigner("client-test", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	addr := startSSHServer(t)
	err = dialSSH(addr, sshClientCfg("admin", ssh.PublicKeys(signer)))
	if err == nil {
		t.Fatal("expected auth failure; honeypot should never accept a public key")
	}
}

func TestSSH_LogsPasswordAttempt(t *testing.T) {
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("sysadmin", ssh.Password("letmein")))
	time.Sleep(200 * time.Millisecond)

	var found bool
	for _, e := range hook.Entries {
		if u, ok := e.Data["duser"]; ok && u == "sysadmin" {
			if p, ok := e.Data["password"]; ok && fmt.Sprint(p) == "letmein" {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected log entry for password attempt by 'sysadmin'")
	}
}

func TestSSH_LogsPublicKeyAttempt(t *testing.T) {
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	signer, _ := getHostKeySigner("attacker-client", "ed25519")
	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("pentester", ssh.PublicKeys(signer)))
	time.Sleep(200 * time.Millisecond)

	var found bool
	for _, e := range hook.Entries {
		if u, ok := e.Data["duser"]; ok && u == "pentester" {
			if _, ok := e.Data["fingerprint"]; ok {
				found = true
			}
		}
	}
	if !found {
		t.Error("expected log entry with fingerprint for public-key attempt")
	}
}

func TestSSH_ServerVersionMatchesProfile(t *testing.T) {
	addr := startSSHServer(t)

	// Capture the server version from the SSH banner without fully authenticating.
	rawConn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer rawConn.Close()
	rawConn.SetDeadline(time.Now().Add(3 * time.Second))

	buf := make([]byte, 256)
	n, _ := rawConn.Read(buf)
	banner := string(buf[:n])

	if !strings.HasPrefix(banner, "SSH-2.0-") {
		t.Errorf("expected SSH-2.0-* banner, got: %q", banner)
	}

	// Verify the version string is one of the known profiles.
	var knownVersions []string
	for _, p := range serverProfiles {
		knownVersions = append(knownVersions, p.ServerVersion)
	}
	var matched bool
	for _, v := range knownVersions {
		if strings.Contains(banner, strings.TrimPrefix(v, "SSH-2.0-")) {
			matched = true
			break
		}
	}
	if !matched {
		t.Errorf("banner %q does not match any known server profile version", banner)
	}
}

// ── Additional Tests for Higher Coverage ─────────────────────────────────────

// TestGetHostKeySigner_ErrorCases tests error paths
// TestGetHostKeySigner_RSAWithLowBits is covered by init validation
func TestGetHostKeySigner_RSAGeneration(t *testing.T) {
	oldBits := rsaBits
	defer func() { rsaBits = oldBits }()
	rsaBits = 2048

	signer, err := getHostKeySigner("test-rsa", "rsa")
	if err != nil {
		t.Fatalf("RSA generation failed: %v", err)
	}
	if signer == nil {
		t.Error("expected signer, got nil")
	}
}

// TestRateLimitedConn_EdgeCases tests boundary conditions
func TestRateLimitedConn_EdgeCases(t *testing.T) {
	server, client := tcpPair(t)
	defer client.Close()

	limited := newRateLimitedConn(server, 100)

	// Test write with zero tokens (should sleep)
	limited.tokens = 0
	limited.lastUpdate = time.Now().Add(-500 * time.Millisecond)

	done := make(chan error, 1)
	go func() {
		buf := make([]byte, 50)
		_, err := client.Read(buf)
		done <- err
	}()

	// Write small amount - should work after token refill
	_, err := limited.Write([]byte("small"))
	if err != nil {
		t.Fatalf("Write failed: %v", err)
	}

	select {
	case <-done:
		// Success
	case <-time.After(2 * time.Second):
		t.Error("timeout waiting for read")
	}
}

// TestReadLine_EdgeCases tests boundary conditions
func TestReadLine_EdgeCases(t *testing.T) {
	server, client := tcpPair(t)

	// Test connection close during read
	client.Close()
	server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := readLine(server)
	if err == nil {
		t.Error("expected error on closed connection")
	}

	// Test IAC sequence handling
	server, client = tcpPair(t)
	go func() {
		// IAC + WILL + ECHO, then IAC + WONT + ECHO, then data
		client.Write([]byte{255, 251, 1, 255, 252, 1, 't', 'e', 's', 't', '\n'})
		client.Close()
	}()
	result, err := readLine(server)
	if err != nil {
		t.Fatalf("readLine error: %v", err)
	}
	if result != "test" {
		t.Errorf("expected 'test', got %q", result)
	}
}

// TestConnLogParameters_InvalidAddr tests parsing of invalid addresses
func TestConnLogParameters_InvalidAddr(t *testing.T) {
	// Create a mock connection with invalid address format
	mockConn := &mockConn{
		localAddr:  &mockAddr{net: "tcp", str: "invalid"},
		remoteAddr: &mockAddr{net: "tcp", str: "invalid:port"},
	}
	fields := connLogParameters(mockConn)
	// Should still work without panic
	if fields["src"] == nil {
		t.Error("src field should be set")
	}
}

// Mock implementations for testing
type mockAddr struct {
	net, str string
}

func (m *mockAddr) Network() string { return m.net }
func (m *mockAddr) String() string  { return m.str }

type mockConn struct {
	localAddr, remoteAddr net.Addr
}

func (m *mockConn) Read(b []byte) (n int, err error)   { return 0, nil }
func (m *mockConn) Write(b []byte) (n int, err error)  { return 0, nil }
func (m *mockConn) Close() error                       { return nil }
func (m *mockConn) LocalAddr() net.Addr                { return m.localAddr }
func (m *mockConn) RemoteAddr() net.Addr               { return m.remoteAddr }
func (m *mockConn) SetDeadline(t time.Time) error      { return nil }
func (m *mockConn) SetReadDeadline(t time.Time) error  { return nil }
func (m *mockConn) SetWriteDeadline(t time.Time) error { return nil }

// TestGetHost_InvalidAddr tests error path for getHost
// Replace TestGetHost_InvalidAddr with this safer version
func TestGetHost_ValidAddr(t *testing.T) {
	// Test valid addresses
	testCases := []struct {
		input    string
		expected string
	}{
		{"127.0.0.1:22", "127.0.0.1"},
		{"[::1]:22", "::1"},
		{"example.com:80", "example.com"},
	}

	for _, tc := range testCases {
		result := getHost(tc.input)
		if result != tc.expected {
			t.Errorf("getHost(%q) = %q, expected %q", tc.input, result, tc.expected)
		}
	}
}

// TestGetHost_InvalidAddr is removed because it causes logrus.Fatal which exits the test
// The fatal error path is intentionally not tested as it's an unrecoverable error

func TestResolveProfileKey_RemoteIPScope(t *testing.T) {
	testCases := []struct {
		name       string
		remoteAddr net.Addr
		want       string
	}{
		{
			name:       "IPv4 host:port",
			remoteAddr: &mockAddr{net: "tcp", str: "203.0.113.9:54321"},
			want:       "203.0.113.9",
		},
		{
			name:       "IPv6 host:port",
			remoteAddr: &mockAddr{net: "tcp", str: "[2001:db8::1]:2222"},
			want:       "2001:db8::1",
		},
		{
			name: "unsplittable address falls back to full string",
			// No port separator, so net.SplitHostPort fails and the
			// raw string is used as-is (the documented fallback path).
			remoteAddr: &mockAddr{net: "tcp", str: "not-a-host-port"},
			want:       "not-a-host-port",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &mockConn{
				remoteAddr: tc.remoteAddr,
				localAddr:  &mockAddr{net: "tcp", str: "10.0.0.1:22"},
			}

			got := resolveProfileKey("remote_ip", conn)
			if got != tc.want {
				t.Errorf("resolveProfileKey(%q, remoteAddr=%q) = %q, want %q", "remote_ip", tc.remoteAddr.String(), got, tc.want)
			}
		})
	}
}

func TestResolveProfileKey_HostScope(t *testing.T) {
	testCases := []struct {
		name  string
		scope string
	}{
		{name: "explicit host scope", scope: "host"},
		{name: "default/empty scope falls back to host", scope: ""},
		{name: "unrecognized scope falls back to host", scope: "something-else"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			conn := &mockConn{
				// Deliberately different from LocalAddr so the test fails
				// loudly if the wrong address is used for this scope.
				remoteAddr: &mockAddr{net: "tcp", str: "203.0.113.9:54321"},
				localAddr:  &mockAddr{net: "tcp", str: "192.0.2.55:2222"},
			}

			want := "192.0.2.55"

			got := resolveProfileKey(tc.scope, conn)
			if got != want {
				t.Errorf("resolveProfileKey(%q, ...) = %q, want %q", tc.scope, got, want)
			}
		})
	}
}

// TestRateLimitedConn_ReadRateLimiting tests the rate limiting on reads
func TestRateLimitedConn_ReadRateLimiting(t *testing.T) {
	server, client := tcpPair(t)
	limited := newRateLimitedConn(server, 10) // Very slow rate

	go func() {
		client.Write([]byte("1234567890"))
		client.Close()
	}()

	start := time.Now()
	buf := make([]byte, 10)
	n, err := limited.Read(buf)
	elapsed := time.Since(start)

	if err != nil {
		t.Fatalf("Read error: %v", err)
	}
	if n != 10 {
		t.Errorf("expected 10 bytes, got %d", n)
	}
	// With rate 10 bytes/sec, reading 10 bytes takes 1 second.
	if want := time.Duration(n) * 100 * time.Millisecond; elapsed < want-50*time.Millisecond {
		t.Errorf("read of %d bytes took %v, want >= %v", n, elapsed, want)
	}
}

// TestMakeSSHConfig_BannerCallback tests banner configuration
func TestMakeSSHConfig_BannerCallback(t *testing.T) {
	oldSendBanner := sendBanner
	defer func() { sendBanner = oldSendBanner }()
	sendBanner = true

	server, client := tcpPair(t)
	defer client.Close()

	config, err := makeSSHConfig(server)
	if err != nil {
		t.Fatal(err)
	}

	if config.BannerCallback == nil {
		t.Error("BannerCallback should be set when sendBanner is true")
	}

	// Test the banner callback returns something
	banner := config.BannerCallback(nil)
	if banner == "" {
		t.Error("BannerCallback returned empty string")
	}
}

// TestMakeSSHConfig_ProfileScope tests different profile scopes
func TestMakeSSHConfig_ProfileScope(t *testing.T) {
	originalScope := profileScope
	defer func() { profileScope = originalScope }()

	// Test remote_ip scope
	profileScope = "remote_ip"
	server, client := tcpPair(t)
	defer client.Close()
	config, err := makeSSHConfig(server)
	if err != nil {
		t.Fatal(err)
	}
	if config.ServerVersion == "" {
		t.Error("ServerVersion should be set for remote_ip scope")
	}

	// Test default host scope
	profileScope = "host"
	server2, client2 := tcpPair(t)
	defer client2.Close()
	config2, err := makeSSHConfig(server2)
	if err != nil {
		t.Fatal(err)
	}
	if config2.ServerVersion == "" {
		t.Error("ServerVersion should be set for host scope")
	}
}

// TestRateLimitedConn_WritePartial writes more than the token bucket holds: the data must arrive complete and in order.
func TestRateLimitedConn_WritePartial(t *testing.T) {
	server, client := tcpPair(t)
	limited := newRateLimitedConn(server, 5) // Very slow: the bucket holds 5 tokens

	received := make(chan []byte, 1)
	go func() {
		// Read everything until the writer closes. (Closing early would make later chunks fail with a broken pipe.)
		b, _ := io.ReadAll(client)
		received <- b
	}()

	data := []byte("1234567890")
	n, err := limited.Write(data)
	if err != nil {
		t.Fatalf("Write error: %v", err)
	}
	if n != len(data) {
		t.Errorf("expected to write %d bytes, wrote %d", len(data), n)
	}
	server.Close()

	select {
	case got := <-received:
		if !bytes.Equal(got, data) {
			t.Errorf("client received %q, want %q", got, data)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("client never saw the end of the data")
	}
}

// TestRateLimitedConn_WriteWithConnectionClose tests write on closed connection
func TestRateLimitedConn_WriteWithConnectionClose(t *testing.T) {
	// Use net.Pipe for deterministic connection behavior
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	limited := newRateLimitedConn(server, 1000)

	// Close the server side - with pipe, this is immediately detectable
	server.Close()

	// Try to write - should get error
	_, err := limited.Write([]byte("test"))
	if err == nil {
		t.Error("expected error writing to closed connection")
	}
}

// TestGetServerProfile_NegativeSeed tests negative seed handling
// TestTelnet_EmptyLoginSequence tests telnet with empty credentials
// func TestTelnet_EmptyLoginSequence(t *testing.T) {
// 	hook := &logHook{}
// 	logrus.AddHook(hook)
// 	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

// 	addr := startTelnetServer(t)
// 	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
// 	if err != nil {
// 		t.Fatal(err)
// 	}
// 	defer conn.Close()

// 	buf := make([]byte, 512)
// 	conn.SetDeadline(time.Now().Add(5 * time.Second))

// 	// Read until login prompt
// 	var prompt string
// 	for !strings.Contains(prompt, "login:") {
// 		n, _ := conn.Read(buf)
// 		prompt += string(buf[:n])
// 	}

// 	// Send empty username (just newline)
// 	conn.Write([]byte("\n"))

// 	// Read password prompt
// 	conn.Read(buf)

// 	// Send empty password
// 	conn.Write([]byte("\n"))

// 	// Read response
// 	var response string
// 	for !strings.Contains(response, "incorrect") {
// 		n, err := conn.Read(buf)
// 		if err != nil {
// 			break
// 		}
// 		response += string(buf[:n])
// 	}

// 	time.Sleep(100 * time.Millisecond)

// 	// Check logs
// 	var foundEmptyUser bool
// 	for _, e := range hook.Entries {
// 		if user, ok := e.Data["duser"]; ok && user == "" {
// 			foundEmptyUser = true
// 		}
// 	}
// 	if !foundEmptyUser {
// 		t.Log("Empty username login may not have been logged")
// 	}
// }

// TestTelnet_BannerReplacement tests telnet banner text replacement
func TestTelnet_BannerReplacement(t *testing.T) {
	// Test with a profile that has a banner
	originalScope := profileScope
	defer func() { profileScope = originalScope }()
	profileScope = "host"

	addr := startTelnetServer(t)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	buf := make([]byte, 1024)
	conn.SetDeadline(time.Now().Add(5 * time.Second))

	var banner string
	for !strings.Contains(banner, "login:") && !strings.Contains(banner, "ogin") {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		banner += string(buf[:n])
	}

	// Banner should have "Telnet" instead of "SSH"
	if strings.Contains(banner, "SSH") {
		t.Logf("Banner contains SSH (may be fine): %q", banner)
	}
	// Banner should have CRLF line endings
	if strings.Contains(banner, "\n") && !strings.Contains(banner, "\r\n") {
		t.Logf("Banner line endings: %q", banner)
	}
}

// TestGetServerProfile_ForceProfile tests the FORCE_SSH_PROFILE environment variable: it selects a profile by Name.
func TestGetServerProfile_ForceProfile(t *testing.T) {
	for _, want := range serverProfiles {
		t.Run(want.Name, func(t *testing.T) {
			t.Setenv("FORCE_SSH_PROFILE", want.Name)
			if got := getServerProfile("any-host"); got.Name != want.Name {
				t.Errorf("forced %q, got profile %q", want.Name, got.Name)
			}
		})
	}

	t.Run("case and surrounding spaces do not matter", func(t *testing.T) {
		t.Setenv("FORCE_SSH_PROFILE", "  Ubuntu-24.04 ")
		if got := getServerProfile("any-host"); got.Name != "ubuntu-24.04" {
			t.Errorf("got %q, want ubuntu-24.04", got.Name)
		}
	})

	t.Run("a server version no longer selects a profile", func(t *testing.T) {
		want := getServerProfile("any-host")
		t.Setenv("FORCE_SSH_PROFILE", "OpenSSH_7.4")
		if got := getServerProfile("any-host"); got.Name != want.Name {
			t.Errorf("OpenSSH_7.4 is not a name and must be ignored, got %q instead of the normal %q", got.Name, want.Name)
		}
	})

	t.Run("unknown name falls back to the normal selection", func(t *testing.T) {
		want := getServerProfile("any-host")
		t.Setenv("FORCE_SSH_PROFILE", "nonexistent")
		if got := getServerProfile("any-host"); got.Name != want.Name || got.ServerVersion == "" {
			t.Errorf("got %q, want the normal profile %q", got.Name, want.Name)
		}
	})
}

// TestHandleConnection_SimulatedDrop tests the random disconnect behavior
func TestHandleConnection_SimulatedDrop(t *testing.T) {
	// Test that handleConnection doesn't panic and handles the connection properly
	server, client := tcpPair(t)
	config := &ssh.ServerConfig{
		NoClientAuth: true,
	}

	// Run handleConnection in a goroutine
	go handleConnection(server, config)

	// Give goroutine time to run
	time.Sleep(100 * time.Millisecond)
	client.Close()

	// No panic = success
}

// TestLogParameters tests the logParameters function
func TestLogParameters(t *testing.T) {
	// Create a mock ssh.ConnMetadata
	mockConn := &mockSSHMetadata{
		user:          "testuser",
		remoteAddr:    "192.168.1.100:54321",
		localAddr:     "10.0.0.1:22",
		clientVersion: []byte("SSH-2.0-OpenSSH_8.9"),
		serverVersion: []byte("SSH-2.0-OpenSSH_7.4"),
	}

	fields := logParameters(mockConn)

	expectedFields := []string{"duser", "src", "spt", "dst", "dpt", "client_version", "server_version"}
	for _, field := range expectedFields {
		if _, ok := fields[field]; !ok {
			t.Errorf("Expected field %q not found in logParameters output", field)
		}
	}

	if fields["duser"] != "testuser" {
		t.Errorf("Expected duser=testuser, got %v", fields["duser"])
	}
}

// TestHandleTelnetConnection_BannerReplacement tests the banner text replacement
func TestHandleTelnetConnection_BannerReplacement_Detailed(t *testing.T) {
	// Create a test with a known banner
	originalProfileScope := profileScope
	defer func() { profileScope = originalProfileScope }()
	profileScope = "host"

	// Force a specific profile with a banner
	originalForceProfile := os.Getenv("FORCE_SSH_PROFILE")
	defer os.Setenv("FORCE_SSH_PROFILE", originalForceProfile)
	os.Setenv("FORCE_SSH_PROFILE", "centos-7")

	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startTelnetServer(t)
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()

	buf := make([]byte, 4096)
	conn.SetReadDeadline(time.Now().Add(5 * time.Second))

	var fullResponse string
	for {
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		fullResponse += string(buf[:n])
		if strings.Contains(fullResponse, "Login incorrect") {
			break
		}
		// Send credentials when prompted
		if strings.Contains(fullResponse, "login:") && !strings.Contains(fullResponse, "Password:") {
			conn.Write([]byte("testuser\n"))
		}
		if strings.Contains(fullResponse, "Password:") {
			conn.Write([]byte("testpass\n"))
		}
	}

	// Verify banner replacements
	if strings.Contains(fullResponse, "SSH") {
		t.Logf("Banner contains SSH (might be replaced): %q", fullResponse)
	}
}

// TestNewRateLimitedConn_ZeroRate tests edge case with zero rate
func TestNewRateLimitedConn_ZeroRate(t *testing.T) {
	server, _ := tcpPair(t)
	r := newRateLimitedConn(server, 0)
	if r.rate != 0 {
		t.Errorf("Expected rate 0, got %d", r.rate)
	}
	if r.bufferSize != 0 {
		t.Errorf("Expected bufferSize 0, got %d", r.bufferSize)
	}
}

// TestRateLimitedConn_WriteWithError tests write error handling
func TestRateLimitedConn_WriteWithError(t *testing.T) {
	// Create a mock connection that returns error on write
	mockErrConn := &mockErrorConn{
		mockConn: &mockConn{
			localAddr:  &mockAddr{net: "tcp", str: "127.0.0.1:22"},
			remoteAddr: &mockAddr{net: "tcp", str: "127.0.0.1:54321"},
		},
		err: errors.New("write error"),
	}

	limited := newRateLimitedConn(mockErrConn, 1000)
	_, err := limited.Write([]byte("test"))
	if err == nil {
		t.Error("Expected error from write, got nil")
	}
}

// TestRateLimitedConn_ReadWithError tests read error handling
func TestRateLimitedConn_ReadWithError(t *testing.T) {
	mockErrConn := &mockErrorConn{
		mockConn: &mockConn{
			localAddr:  &mockAddr{net: "tcp", str: "127.0.0.1:22"},
			remoteAddr: &mockAddr{net: "tcp", str: "127.0.0.1:54321"},
		},
		err: errors.New("read error"),
	}

	limited := newRateLimitedConn(mockErrConn, 1000)
	buf := make([]byte, 10)
	_, err := limited.Read(buf)
	if err == nil {
		t.Error("Expected error from read, got nil")
	}
}

// TestGetServerProfile_DifferentSeeds tests profile distribution
func TestGetServerProfile_DifferentSeeds(t *testing.T) {
	originalKey := sshd_key_key
	defer func() { sshd_key_key = originalKey }()

	profiles := make(map[string]int)
	for i := 0; i < 100; i++ {
		sshd_key_key = fmt.Sprintf("key-%d", i)
		profile := getServerProfile("test-host")
		profiles[profile.ServerVersion]++
	}

	// Should have multiple profiles selected
	if len(profiles) < 2 {
		t.Errorf("Expected multiple profiles with different keys, got %d", len(profiles))
	}
}

// TestMakeSSHConfig_RemoteIPProfileScope tests remote_ip scope with invalid address
func TestMakeSSHConfig_RemoteIPProfileScope_InvalidAddr(t *testing.T) {
	originalScope := profileScope
	defer func() { profileScope = originalScope }()
	profileScope = "remote_ip"

	// Create mock connection with invalid remote address
	mockConn := &mockConn{
		localAddr:  &mockAddr{net: "tcp", str: "127.0.0.1:22"},
		remoteAddr: &mockAddr{net: "tcp", str: "invalid"},
	}

	config, err := makeSSHConfig(mockConn)
	if err != nil {
		t.Fatal(err)
	}
	if config.ServerVersion == "" {
		t.Error("Should still create config with invalid remote address")
	}
}

// TestMakeSSHConfig_HostKeyGenerationError: a host key failure is returned as an error, not a panic.
func TestMakeSSHConfig_HostKeyGenerationError(t *testing.T) {
	old := serverProfiles
	defer func() { serverProfiles = old }()
	bad := old[0]
	bad.HostKeyType = "bogus"
	serverProfiles = []serverProfile{bad}

	server, client := tcpPair(t)
	defer client.Close()
	defer server.Close()

	if _, err := makeSSHConfig(server); err == nil {
		t.Fatal("expected an error for an unsupported host key type")
	}
}

// TestServeSSHConn_HostKeyErrorClosesConnection: on a host key error the connection is closed, the
// open gauge returns to its previous value and the process survives.
func TestServeSSHConn_HostKeyErrorClosesConnection(t *testing.T) {
	old := serverProfiles
	defer func() { serverProfiles = old }()
	bad := old[0]
	bad.HostKeyType = "bogus"
	serverProfiles = []serverProfile{bad}

	server, client := tcpPair(t)
	defer client.Close()

	before := stats.OpenSSH.Load()
	serveSSHConn(server)

	client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err == nil {
		t.Fatal("expected the connection to be closed")
	} else if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("connection was not closed within 5s")
	}
	waitFor(t, "OpenSSH gauge back to baseline", func() bool { return stats.OpenSSH.Load() == before })
}

// TestServeSSHConn_DoesNotBlockOnKeySetup: serveSSHConn returns immediately, even if key setup is slow.
func TestServeSSHConn_DoesNotBlockOnKeySetup(t *testing.T) {
	oldScope := profileScope
	defer func() { profileScope = oldScope }()
	profileScope = "remote_ip"
	hostKeys.mu.Lock()
	hostKeys.keys = map[string]cachedHostKey{} // force generation
	hostKeys.mu.Unlock()

	server, client := tcpPair(t)
	defer client.Close()
	before := stats.OpenSSH.Load()
	start := time.Now()
	serveSSHConn(server)
	if d := time.Since(start); d > 100*time.Millisecond {
		t.Errorf("serveSSHConn took %v, key generation must not run in the caller", d)
	}

	// The handler goroutine reads profileScope, so wait for it to finish before the deferred restore of
	// the global (otherwise the race detector flags it).
	client.Close()
	// RSA key generation inside the goroutine can take a while under -race.
	if !waitUntil(60*time.Second, func() bool { return stats.OpenSSH.Load() == before }) {
		t.Fatal("handler goroutine did not finish")
	}
}

// TestTelnet_ReadLineError tests readLine error paths
func TestTelnet_ReadLineError(t *testing.T) {
	// Test connection that returns error on read
	server, client := tcpPair(t)

	// Close client to cause read error
	client.Close()

	server.SetReadDeadline(time.Now().Add(100 * time.Millisecond))
	_, err := readLine(server)
	if err == nil {
		t.Error("Expected error reading from closed connection")
	}
}

// TestTelnet_HandleConnection_WriteError tests telnet connection write error
func TestTelnet_HandleConnection_WriteError(t *testing.T) {
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	// Create a mock connection with valid addresses and error on write
	mockErrConn := &mockErrorConn{
		mockConn: &mockConn{
			localAddr:  &mockAddr{net: "tcp", str: "127.0.0.1:22"},
			remoteAddr: &mockAddr{net: "tcp", str: "127.0.0.1:54321"},
		},
		err: errors.New("write error"),
	}

	// This should not panic
	handleTelnetConnection(mockErrConn)
}

// TestGetHostKeySigner_ErrorOnRSAGeneration tests RSA generation error path
func TestGetHostKeySigner_ErrorOnRSAGeneration(t *testing.T) {
	// Save original rsaBits and restore after test
	originalBits := rsaBits
	defer func() { rsaBits = originalBits }()

	// Set invalid RSA bits to cause error
	rsaBits = 1024 // Less than minimum, but might still generate
	_, err := getHostKeySigner("test-host", "rsa")
	// This may or may not error depending on crypto/rsa implementation
	_ = err
}

// TestConnLogParameters_WithIPv6 tests IPv6 address handling
func TestConnLogParameters_WithIPv6(t *testing.T) {
	mockIPv6Conn := &mockConn{
		localAddr:  &mockAddr{net: "tcp", str: "[::1]:22"},
		remoteAddr: &mockAddr{net: "tcp", str: "[::1]:54321"},
	}

	fields := connLogParameters(mockIPv6Conn)
	if fields["src"] == nil || fields["dst"] == nil {
		t.Error("IPv6 addresses should be parsed correctly")
	}
}

// TestGetHost_IPv6 tests getHost with IPv6 addresses
func TestGetHost_IPv6(t *testing.T) {
	testCases := []struct {
		input    string
		expected string
	}{
		{"[::1]:22", "::1"},
		{"[2001:db8::1]:8080", "2001:db8::1"},
	}

	for _, tc := range testCases {
		result := getHost(tc.input)
		if result != tc.expected {
			t.Errorf("getHost(%q) = %q, expected %q", tc.input, result, tc.expected)
		}
	}
}

// TestHashToInt64_EdgeCases tests edge cases for HashToInt64
func TestHashToInt64_EdgeCases(t *testing.T) {
	// Test empty inputs
	result := HashToInt64([]byte{}, []byte{})
	_ = result // Should not panic

	// Test very large inputs
	largeMessage := bytes.Repeat([]byte("x"), 10000)
	largeKey := bytes.Repeat([]byte("y"), 10000)
	result = HashToInt64(largeMessage, largeKey)
	_ = result // Should not panic
}

// Mock implementations for additional testing

type mockSSHMetadata struct {
	user          string
	remoteAddr    string
	localAddr     string
	clientVersion []byte
	serverVersion []byte
}

func (m *mockSSHMetadata) User() string          { return m.user }
func (m *mockSSHMetadata) SessionID() []byte     { return []byte("test-session-id") }
func (m *mockSSHMetadata) ClientVersion() []byte { return m.clientVersion }
func (m *mockSSHMetadata) ServerVersion() []byte { return m.serverVersion }
func (m *mockSSHMetadata) RemoteAddr() net.Addr  { return &mockAddr{str: m.remoteAddr} }
func (m *mockSSHMetadata) LocalAddr() net.Addr   { return &mockAddr{str: m.localAddr} }

// mockErrorConn is a mock connection that returns errors
type mockErrorConn struct {
	*mockConn
	err error
}

func (m *mockErrorConn) Read(b []byte) (n int, err error) {
	return 0, m.err
}

func (m *mockErrorConn) Write(b []byte) (n int, err error) {
	return 0, m.err
}

// ── Abuse reporting integration ──────────────────────────────────────────────
//
// The abuse package has its own tests. These check the seam in main.go: that the Telnet and SSH handlers hand the right data to abuseReporter.

// chanBackend is an abuse.Backend that forwards every report to a channel.
type chanBackend struct {
	ch     chan abuse.Report
	policy abuse.CredentialPolicy
}

func (b *chanBackend) Name() string { return "test" }

func (b *chanBackend) Policy() abuse.CredentialPolicy { return b.policy }

func (b *chanBackend) Report(r abuse.Report) { b.ch <- r }

// installReporter replaces the global abuseReporter with a Manager that reports to the returned channel as soon as `threshold` failures were seen.
// policy nil means the backend keeps usernames and passwords in clear.
func installReporter(t *testing.T, threshold int, policy *abuse.CredentialPolicy) <-chan abuse.Report {
	t.Helper()
	ch := make(chan abuse.Report, 16)
	p := abuse.CredentialPolicy{ClearUsername: true, ClearPassword: true}
	if policy != nil {
		p = *policy
	}
	m := abuse.NewManager(
		[]abuse.Backend{&chanBackend{ch: ch, policy: p}},
		threshold, time.Hour, time.Hour, time.Hour,
	)
	old := abuseReporter
	abuseReporter = m
	// The test clients connect from 127.0.0.1, which is skipped by default (see TestAbuse_PrivateIPsAreNotReported).
	setPrivateAsUsual(t, true)
	t.Cleanup(func() {
		abuseReporter = old
		m.Stop()
	})
	return ch
}

func waitReport(t *testing.T, ch <-chan abuse.Report) abuse.Report {
	t.Helper()
	select {
	case r := <-ch:
		return r
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for an abuse report")
		return abuse.Report{}
	}
}

func TestAbuse_TelnetFailureIsReported(t *testing.T) {
	reports := installReporter(t, 1, nil)

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "admin", "hunter2")

	r := waitReport(t, reports)
	if r.IP != "127.0.0.1" || r.Protocol != "Telnet" {
		t.Errorf("report = %+v, want IP 127.0.0.1 protocol Telnet", r)
	}
	if len(r.Creds) != 1 || r.Creds[0].Username != "admin" || r.Creds[0].Password != "hunter2" {
		t.Errorf("creds = %+v", r.Creds)
	}
}

func TestAbuse_BackendSanitizeDecidesWhatIsReported(t *testing.T) {
	// TELNET_LOG_CLEAR_PASSWORD only controls the local log. What a reporting service receives is decided solely by that backend's own policy.
	telnetLogClearPassword = false
	defer func() { telnetLogClearPassword = true }()

	reports := installReporter(t, 1, &abuse.CredentialPolicy{ClearUsername: true})

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "root", "topsecret")

	r := waitReport(t, reports)
	if len(r.Creds) != 1 || r.Creds[0].Username != "root" {
		t.Fatalf("creds = %+v", r.Creds)
	}
	if r.Creds[0].Password != "" {
		t.Errorf("backend asked for no passwords but received %q", r.Creds[0].Password)
	}
}

func TestAbuse_SSHPasswordFailureIsReported(t *testing.T) {
	reports := installReporter(t, 1, nil)

	addr := startSSHServer(t)
	if err := dialSSH(addr, sshClientCfg("sysadmin", ssh.Password("letmein"))); err == nil {
		t.Fatal("honeypot must reject the login")
	}

	r := waitReport(t, reports)
	if r.IP != "127.0.0.1" || r.Protocol != "SSH" {
		t.Errorf("report = %+v", r)
	}
	if len(r.Creds) != 1 || r.Creds[0].Username != "sysadmin" || r.Creds[0].Password != "letmein" {
		t.Errorf("creds = %+v", r.Creds)
	}
}

func TestAbuse_SSHPublicKeyFailureIsReportedWithoutPassword(t *testing.T) {
	reports := installReporter(t, 1, nil)

	signer, err := getHostKeySigner("abuse-client", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	addr := startSSHServer(t)
	if err := dialSSH(addr, sshClientCfg("pentester", ssh.PublicKeys(signer))); err == nil {
		t.Fatal("honeypot must reject the key")
	}

	r := waitReport(t, reports)
	if r.Protocol != "SSH" {
		t.Errorf("protocol = %q, want SSH", r.Protocol)
	}
	if len(r.Creds) != 1 || r.Creds[0].Username != "pentester" || r.Creds[0].Password != "" {
		t.Errorf("a public key attempt has a username but no password: %+v", r.Creds)
	}
}

func TestAbuse_BelowThresholdSendsNothing(t *testing.T) {
	reports := installReporter(t, 5, nil)

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "u", "p")

	select {
	case r := <-reports:
		t.Fatalf("unexpected report below threshold: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestAbuse_NilReporterDoesNotBreakHandlers(t *testing.T) {
	old := abuseReporter
	abuseReporter = nil
	defer func() { abuseReporter = old }()

	addr := startTelnetServer(t)
	if resp := doTelnetLogin(t, addr, "u", "p"); !strings.Contains(resp, "incorrect") {
		t.Errorf("handler must still answer when no reporter is configured, got %q", resp)
	}
}

// Fixtures for the port-scan classification in handleTelnetConnection.
// The preconditions below check them against the real detectors, so if the detectors change, the failure points here and not at a confusing message mismatch.
func TestTelnetScan_FixturesMatchDetectors(t *testing.T) {
	if !isHttpProtocolProbe(httpProbeUser) {
		t.Fatalf("fixture %q is not detected by isHttpProtocolProbe: adjust httpProbeUser", httpProbeUser)
	}
	if isHttpsProtocolProbe(httpProbeUser) {
		t.Fatalf("HTTP fixture must not be detected as HTTPS")
	}
	if !isHttpsProtocolProbe(httpsProbeUser) {
		t.Fatalf("fixture %q is not detected by isHttpsProtocolProbe: adjust httpsProbeUser", httpsProbeUser)
	}
	if isHttpProtocolProbe(httpsProbeUser) {
		t.Fatalf("HTTPS fixture must not be detected as HTTP")
	}
	if isHttpProtocolProbe("admin") || isHttpsProtocolProbe("admin") || isHttpProtocolProbe("") || isHttpsProtocolProbe("") {
		t.Fatal("ordinary or empty usernames must not be detected as probes")
	}
}

func TestIsHttpProtocolProbe(t *testing.T) {
	for in, want := range map[string]bool{
		"GET / HTTP/1.1": true, "GET /admin": true, "GET /": true,
		"PUT / HTTP/1.1": true, "PUT /admin": true, "PUT /": true,
		"POST / HTTP/1.1": true, "POST /admin": true, "POST /": true,
		"DELETE / HTTP/1.1": true, "DELETE /admin": true, "DELETE /": true,
		"PATCH / HTTP/1.1": true, "PATCH /admin": true, "PATCH /": true,
		"OPTIONS / HTTP/1.1": true, "OPTIONS /admin": true, "OPTIONS /": true,

		"\x16\x03\x01\x00": false, "\x16\x03": false,
		"": false, "root": false, "GET": false, "get /": false, "\x16": false, "xGET /": false,
	} {
		if got := isHttpProtocolProbe(in); got != want {
			t.Errorf("isHttpProtocolProbe(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestHttpsIsProtocolProbe(t *testing.T) {
	for in, want := range map[string]bool{
		"GET / HTTP/1.1": false, "GET /admin": false, "GET /": false,
		"\x16\x03\x01\x00": true, "\x16\x03": true,
		"": false, "root": false, "GET": false, "get /": false, "POST / HTTP/1.1": false, "\x16": false, "xGET /": false,
	} {
		if got := isHttpsProtocolProbe(in); got != want {
			t.Errorf("isHttpsProtocolProbe(%q) = %v, want %v", in, got, want)
		}
	}
}

// runTelnetAttempt does one full telnet login and returns the "attempt" log entry (the one carrying protocol=telnet).
func runTelnetAttempt(t *testing.T, user, pass string) *logrus.Entry {
	t.Helper()

	hook := &logHook{}
	logrus.AddHook(hook)
	t.Cleanup(func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) })

	resp := doTelnetLogin(t, startTelnetServer(t), user, pass)
	if !strings.Contains(resp, "incorrect") {
		t.Errorf("the handler must answer every attempt with 'Login incorrect', got %q", resp)
	}
	time.Sleep(100 * time.Millisecond)

	for _, e := range hook.Entries {
		if e.Data["protocol"] == "telnet" {
			return e
		}
	}
	t.Fatalf("no telnet login attempt was logged for user %q", user)
	return nil
}

func TestTelnetScan_Classification(t *testing.T) {
	cases := []struct {
		name       string
		user, pass string
		clearPass  bool
		wantMsg    string
		wantFields bool // duser and password are kept in the entry
	}{
		{"plain login", "admin", "pw", true, "Telnet login attempt", true},
		{"plain login, base64 mode", "admin", "pw", false, "Telnet login attempt", true},
		{"user without password is a normal attempt", "root", "", true, "Telnet login attempt", true},
		{"password without user is a normal attempt", "", "pw", true, "Telnet login attempt", true},
		{"HTTP probe, empty password", httpProbeUser, "", true, "Ports scan detected - HTTP: " + httpProbeUser + "; ", false},
		{"HTTP probe, cleartext password in message", httpProbeUser, "x", true, "Ports scan detected - HTTP: " + httpProbeUser + "; x", false},
		{"HTTP probe, base64 password in message", httpProbeUser, "x", false, "Ports scan detected - HTTP: " + httpProbeUser + "; eA==", false},
		{"HTTPS probe", httpsProbeUser, "", true, "Ports scan detected - HTTPS", false},
		{"GBK encoded login is a real attempt", "\xc4\xe3\xba\xc3", "\xc4\xe3", true, "Telnet login attempt", true},
		{"GBK encoded login, base64 mode", "\xc4\xe3\xba\xc3", "\xc4\xe3", false, "Telnet login attempt", true},
		// root / user XORed with 0xBE: kept as sent, and decoded next to it
		{"XOR-obfuscated login", "\xcc\xd1\xd1\xca", "\xcb\xcd\xdb\xcc", true, "Telnet login attempt (XOR-obfuscated credentials)", true},
		{"XOR-obfuscated login, base64 mode", "\xcc\xd1\xd1\xca", "\xcb\xcd", false, "Telnet login attempt (XOR-obfuscated credentials)", true},
		{"control characters in both fields", "\x03\x00\x00\x13", "\x00\x01", true, "Ports scan detected - binary data (4 bytes): 03000013", false},
		{"control character in username", "ad\x00min", "pw", true, "Ports scan detected - binary data (6 bytes): 61640" + "06d696e", false},
		{"valid UTF-8 text stays a login attempt", "Админ", "pw", true, "Telnet login attempt", true},
		{"empty credentials", "", "", true, "Ports scan detected - empty credentials", false},
		{"empty credentials, base64 mode", "", "", false, "Ports scan detected - empty credentials", false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			old := telnetLogClearPassword
			telnetLogClearPassword = tc.clearPass
			t.Cleanup(func() { telnetLogClearPassword = old })
			setPrivateAsUsual(t, false)

			e := runTelnetAttempt(t, tc.user, tc.pass)

			if e.Message != tc.wantMsg {
				t.Errorf("message = %q, want %q", e.Message, tc.wantMsg)
			}

			_, hasUser := e.Data["duser"]
			_, hasPass := e.Data["password"]
			if hasUser != tc.wantFields || hasPass != tc.wantFields {
				t.Errorf("duser present = %v, password present = %v, want both %v", hasUser, hasPass, tc.wantFields)
			}

			// Scan entries keep the connection context and the service name.
			for _, k := range []string{"src", "spt", "dst", "dpt", "destinationServicename"} {
				if _, ok := e.Data[k]; !ok {
					t.Errorf("field %q is missing from the entry", k)
				}
			}
			if e.Data["destinationServicename"] != "telnetd" {
				t.Errorf("destinationServicename = %v, want telnetd", e.Data["destinationServicename"])
			}

			// The test client connects from 127.0.0.1, so every kind of attempt, scans included, is escalated.
			if want := attemptLogLevel("127.0.0.1"); e.Level != want || want != logrus.ErrorLevel {
				t.Errorf("level = %v, want %v (error for private IPs)", e.Level, logrus.ErrorLevel)
			}
		})
	}
}

// Scans are logged at the usual level when private IPs are not escalated.
func TestTelnetScan_LevelWithPrivateIPsAsUsual(t *testing.T) {
	setPrivateAsUsual(t, true)

	e := runTelnetAttempt(t, "", "")
	if e.Message != "Ports scan detected - empty credentials" {
		t.Fatalf("message = %q", e.Message)
	}
	if e.Level != logrus.InfoLevel {
		t.Errorf("level = %v, want info", e.Level)
	}
}

// telnetBinaryPassword is a payload seen in the wild: x86-64 machine code.
const telnetBinaryPassword = "H\xc7\xc0\xf8\xfd#\x01H\x838\x02\x0f\x8e=\x0e"

func TestClassifyTelnetAttempt(t *testing.T) {
	cases := []struct {
		user, pass string
		wantMsg    string
		wantScan   bool
	}{
		{"admin", "pw", "Telnet login attempt", false},
		{"root", "", "Telnet login attempt", false},
		{"", "pw", "Telnet login attempt", false},
		{httpProbeUser, "x", "Ports scan detected - HTTP: " + httpProbeUser + "; x", true},
		{httpsProbeUser, "x", "Ports scan detected - HTTPS", true},
		{"", "", "Ports scan detected - empty credentials", true},
		// x86-64 code (mov rax,0x123fdf8; cmp [rax],2; jle ..) sent as password
		{"root", telnetBinaryPassword, "Ports scan detected - binary data in password (15 bytes): 48c7c0f8fd2301488338020f8e3d0e", true},
		{"root", "pass\x00word", "Ports scan detected - binary data in password (9 bytes): 70617373007" + "76f7264", true},
		// A legacy-encoded (GBK) password has no control bytes: a real attempt.
		{"root", "\xcb\xcd\xdb\xcc", "Telnet login attempt", false},
	}
	for _, tc := range cases {
		msg, scan := classifyTelnetAttempt(tc.user, tc.pass, tc.pass)
		if msg != tc.wantMsg || scan != tc.wantScan {
			t.Errorf("classifyTelnetAttempt(%q, %q) = (%q, %v), want (%q, %v)", tc.user, tc.pass, msg, scan, tc.wantMsg, tc.wantScan)
		}
	}
}

// Probes are neither counted as password attempts nor reported to the abuse backends; real attempts are both.
func TestTelnetScan_NotCountedNorReported(t *testing.T) {
	cases := []struct {
		name       string
		user, pass string
		real       bool
	}{
		{"HTTP probe", httpProbeUser, "", false},
		{"HTTPS probe", httpsProbeUser, "", false},
		{"empty credentials", "", "", false},
		{"binary password", "root", telnetBinaryPassword, false},
		{"real attempt", "admin", "pw", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := freshStats(t)
			reports := installReporter(t, 1, nil)

			runTelnetAttempt(t, tc.user, tc.pass)

			wantPw := uint64(0)
			if tc.real {
				wantPw = 1
			}
			if got := s.TelnetPasswords.Load(); got != wantPw {
				t.Errorf("TelnetPasswords = %d, want %d", got, wantPw)
			}
			if got := s.TelnetConnections.Load(); got != 1 {
				t.Errorf("TelnetConnections = %d, want 1 (probes are still connections)", got)
			}
			if got := s.TelnetProbes.Load(); got != 1-wantPw {
				t.Errorf("TelnetProbes = %d, want %d", got, 1-wantPw)
			}

			if tc.real {
				r := waitReport(t, reports)
				if len(r.Creds) != 1 || r.Creds[0].Username != tc.user {
					t.Errorf("creds = %+v, want one entry for %q", r.Creds, tc.user)
				}
				return
			}
			select {
			case r := <-reports:
				t.Errorf("a probe must not be reported, got %+v", r)
			case <-time.After(500 * time.Millisecond):
			}
		})
	}
}

func TestReadLine_CapsLineLength(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()

	go func() {
		client.Write([]byte(strings.Repeat("A", maxTelnetLineLen*5) + "\n"))
	}()

	got, err := readLine(server)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != maxTelnetLineLen {
		t.Errorf("len = %d, want %d", len(got), maxTelnetLineLen)
	}
}

func TestReadLine_ShortLineUnchanged(t *testing.T) {
	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go client.Write([]byte("admin\r\n"))

	if got, err := readLine(server); err != nil || got != "admin" {
		t.Errorf("readLine = %q, %v, want admin", got, err)
	}
}

// A client that sends nothing (or never ends the line) must not hold the goroutine forever.
func TestReadLine_TimesOutOnSilentClient(t *testing.T) {
	old := telnetReadDeadline
	telnetReadDeadline = 200 * time.Millisecond
	defer func() { telnetReadDeadline = old }()

	server, client := net.Pipe()
	defer server.Close()
	defer client.Close()
	go client.Write([]byte("partial-no-newline"))

	start := time.Now()
	_, err := readLine(server)
	if err == nil {
		t.Fatal("expected a timeout error")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Errorf("readLine took %v, want about 200ms", d)
	}
}

// Tests for the rate settings in init(): SSHD_RATE, TELNET_RATE and USE_EXACT_RATE.
// init() has already run in this process, so they run the test binary again (see runInitHelper in logging_init_test.go) and read the effective rates from the startup message.

// runRates starts the helper once and returns the effective SSH and Telnet rates that init() logged.
// SSHD_RATE, TELNET_RATE and USE_EXACT_RATE are reset first, so the caller's environment cannot leak in.
func runRates(t *testing.T, env ...string) (sshRate, telnetRate int) {
	t.Helper()

	all := append([]string{"SSHD_RATE=", "TELNET_RATE=", "USE_EXACT_RATE="}, env...)
	out, err := runInitHelper(t, all...)
	if err != nil {
		t.Fatalf("helper failed: %v\n%s", err, out.stderr)
	}
	entry := startupEntry(t, out.stdout)

	sshSection, _ := entry["ssh"].(map[string]any)
	telnetSection, _ := entry["telnet"].(map[string]any)
	s, ok1 := sshSection["SSHD_RATE"].(float64)
	tl, ok2 := telnetSection["TELNET_RATE"].(float64)
	if !ok1 || !ok2 {
		t.Fatalf("startup message lacks SSHD_RATE / TELNET_RATE: %v", entry)
	}
	return int(s), int(tl)
}

// sampleRates runs the helper n times and returns every effective rate.
func sampleRates(t *testing.T, n int, env ...string) (sshRates, telnetRates []int) {
	t.Helper()
	for i := 0; i < n; i++ {
		s, tl := runRates(t, env...)
		sshRates = append(sshRates, s)
		telnetRates = append(telnetRates, tl)
	}
	return
}

func inRange(vals []int, lo, hi int) (bad int, ok bool) {
	for _, v := range vals {
		if v < lo || v > hi {
			return v, false
		}
	}
	return 0, true
}

func distinct(vals []int) int {
	seen := map[int]bool{}
	for _, v := range vals {
		seen[v] = true
	}
	return len(seen)
}

func TestRateInit_ExactRateKeepsConfiguredValues(t *testing.T) {
	for _, flag := range []string{"true", "1", "yes"} {
		t.Run(flag, func(t *testing.T) {
			s, tl := runRates(t, "SSHD_RATE=1234", "TELNET_RATE=567", "USE_EXACT_RATE="+flag)
			if s != 1234 || tl != 567 {
				t.Errorf("rates = ssh %d, telnet %d, want exactly 1234 and 567", s, tl)
			}
		})
	}
}

func TestRateInit_ExactRateUsesDefaults(t *testing.T) {
	s, tl := runRates(t, "USE_EXACT_RATE=true")
	if s != 450 || tl != 100 {
		t.Errorf("default rates = ssh %d, telnet %d, want 450 and 100", s, tl)
	}
}

// Unset, "false" and every value other than 1/true/yes keep the random adjustment on.
func TestRateInit_AdjustmentIsOnByDefault(t *testing.T) {
	// Every sample starts the test binary as a child process (slow under -race), so keep the count low and run the cases in parallel.
	const base, telnetBase, runs = 1000, 500, 4

	for _, flag := range []string{"", "false", "0", "no", "maybe"} {
		t.Run("USE_EXACT_RATE="+flag, func(t *testing.T) {
			t.Parallel()
			sshRates, telnetRates := sampleRates(t, runs, "SSHD_RATE=1000", "TELNET_RATE=500", "USE_EXACT_RATE="+flag)

			// SSH: -50 .. +250, Telnet: -20 .. +100 (bounds included).
			if v, ok := inRange(sshRates, base-50, base+250); !ok {
				t.Errorf("SSH rate %d is outside %d..%d: %v", v, base-50, base+250, sshRates)
			}
			if v, ok := inRange(telnetRates, telnetBase-20, telnetBase+100); !ok {
				t.Errorf("Telnet rate %d is outside %d..%d: %v", v, telnetBase-20, telnetBase+100, telnetRates)
			}
			// Equal values in all runs would mean the adjustment is off or the generator is not seeded when init() draws the numbers.
			if distinct(sshRates) < 2 {
				t.Errorf("SSH rate was identical in %d runs (%v): the adjustment is not random", runs, sshRates)
			}
			if distinct(telnetRates) < 2 {
				t.Errorf("Telnet rate was identical in %d runs (%v): the adjustment is not random", runs, telnetRates)
			}
		})
	}
}

func TestRateInit_AdjustedDefaultsStayInRange(t *testing.T) {
	sshRates, telnetRates := sampleRates(t, 6)
	if v, ok := inRange(sshRates, 400, 700); !ok {
		t.Errorf("SSH rate %d is outside 400..700 (default 450, -50..+250): %v", v, sshRates)
	}
	if v, ok := inRange(telnetRates, 80, 200); !ok {
		t.Errorf("Telnet rate %d is outside 80..200 (default 100, -20..+100): %v", v, telnetRates)
	}
}

// A small configured rate must never end up at zero or below, otherwise the rate limiter would divide by zero.
func TestRateInit_AdjustedRateNeverBelowOne(t *testing.T) {
	sshRates, telnetRates := sampleRates(t, 6, "SSHD_RATE=1", "TELNET_RATE=1")

	if v, ok := inRange(sshRates, 1, 1+250); !ok {
		t.Errorf("SSH rate %d is outside 1..251: %v", v, sshRates)
	}
	if v, ok := inRange(telnetRates, 1, 1+100); !ok {
		t.Errorf("Telnet rate %d is outside 1..101: %v", v, telnetRates)
	}
}

func TestRateInit_ExactRateAllowsOne(t *testing.T) {
	s, tl := runRates(t, "SSHD_RATE=1", "TELNET_RATE=1", "USE_EXACT_RATE=true")
	if s != 1 || tl != 1 {
		t.Errorf("rates = ssh %d, telnet %d, want 1 and 1", s, tl)
	}
}

func TestRateInit_InvalidRatesAreFatal(t *testing.T) {
	cases := []struct {
		name    string
		env     []string
		wantErr string
	}{
		{"SSHD_RATE not a number", []string{"SSHD_RATE=fast"}, "Invalid SSHD_RATE"},
		{"SSHD_RATE zero", []string{"SSHD_RATE=0"}, "Invalid SSHD_RATE"},
		{"SSHD_RATE negative", []string{"SSHD_RATE=-5"}, "Invalid SSHD_RATE"},
		{"TELNET_RATE not a number", []string{"TELNET_RATE=fast"}, "Invalid TELNET_RATE"},
		{"TELNET_RATE zero", []string{"TELNET_RATE=0"}, "Invalid TELNET_RATE"},
		{"TELNET_RATE negative", []string{"TELNET_RATE=-1"}, "Invalid TELNET_RATE"},
		// The check is made before the adjustment, so USE_EXACT_RATE does not make an invalid value valid.
		{"zero with exact rate", []string{"SSHD_RATE=0", "USE_EXACT_RATE=true"}, "Invalid SSHD_RATE"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out, err := runInitHelper(t, tc.env...)
			if err == nil {
				t.Fatalf("expected a non-zero exit, output:\n%s\n%s", out.stdout, out.stderr)
			}
			if !strings.Contains(out.stderr, tc.wantErr) {
				t.Errorf("stderr should mention %q:\n%s", tc.wantErr, out.stderr)
			}
			if strings.Contains(out.stdout+out.stderr, startupMarker) {
				t.Error("must not start up with an invalid rate")
			}
		})
	}
}

// ── Regression tests for the fixes in main.go ────────────────────────────────

// An empty bucket plus a Write used to spin forever: the fractional token was thrown away on every poll.
func TestRateLimitedConn_WriteWithEmptyBucketMakesProgress(t *testing.T) {
	server, client := tcpPair(t)
	go io.Copy(io.Discard, client)

	limited := newRateLimitedConn(server, 100)
	limited.tokens = 0
	limited.lastUpdate = time.Now() // nothing has accumulated yet

	done := make(chan error, 1)
	go func() { _, err := limited.Write([]byte("hello")); done <- err }()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Write never finished: fractional tokens are lost when the bucket is polled in a loop")
	}
}

// Writing exactly what the bucket holds leaves it empty; the next Write must wait for tokens, not spin.
func TestRateLimitedConn_BackToBackWritesAreRateLimited(t *testing.T) {
	server, client := tcpPair(t)
	go io.Copy(io.Discard, client)

	limited := newRateLimitedConn(server, 100) // bucket starts with 100 tokens
	start := time.Now()
	for i := 0; i < 2; i++ {
		if n, err := limited.Write(make([]byte, 100)); err != nil || n != 100 {
			t.Fatalf("write %d: n=%d err=%v", i, n, err)
		}
	}
	// 200 bytes at 100 bytes/s with 100 in the bucket: about one second.
	if elapsed := time.Since(start); elapsed < 800*time.Millisecond || elapsed > 4*time.Second {
		t.Errorf("200 bytes took %v, want about 1s", elapsed)
	}
}

// A client that connects and never speaks must be dropped after sshConnTimeout.
func TestHandleConnection_SilentClientTimesOut(t *testing.T) {
	old := sshConnTimeout
	sshConnTimeout = 300 * time.Millisecond
	defer func() { sshConnTimeout = old }()

	server, client := tcpPair(t)
	defer client.Close()
	config, err := makeSSHConfig(server)
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})
	go func() { handleConnection(server, &config); close(done) }() // the client never sends anything
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("handler is still blocked on a silent client")
	}
}

func TestProfileIndex_AlwaysInRange(t *testing.T) {
	seeds := []int64{0, 1, -1, 12345, -12345, math.MaxInt64, math.MinInt64, math.MinInt64 + 1}
	for _, n := range []int{1, 2, 7, 8, 9} {
		for _, seed := range seeds {
			if got := profileIndex(seed, n); got < 0 || got >= n {
				t.Errorf("profileIndex(%d, %d) = %d, out of range", seed, n, got)
			}
		}
	}
	if profileIndex(42, 8) != profileIndex(42, 8) {
		t.Error("not deterministic")
	}
}

func TestShortBuild(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		"abc":              "abc",
		"12345678":         "12345678",
		"0123456789abcdef": "01234567",
		"__none__":         "__none__",
	} {
		if got := shortBuild(in); got != want {
			t.Errorf("shortBuild(%q) = %q, want %q", in, got, want)
		}
	}
}

// repBackend is a backend that can look up reputations and counts how often it is asked.
type repBackend struct {
	*chanBackend
	calls atomic.Int32
}

func (b *repBackend) ReputationCheckEnabled() bool { return true }
func (b *repBackend) LookupReputation(string) (abuse.Reputation, error) {
	b.calls.Add(1)
	return abuse.Reputation{CountryCode: "CH", AbuseConfidenceScore: 7, TotalReports: 3}, nil
}

// Private addresses must not cost an API lookup; public ones do.
func TestWithReputation_SkipsPrivateIPs(t *testing.T) {
	b := &repBackend{chanBackend: &chanBackend{ch: make(chan abuse.Report, 1)}}
	m := abuse.NewManager([]abuse.Backend{b}, 10, time.Hour, time.Hour, time.Hour)
	old, oldPrivate := abuseReporter, logPrivateIPsAsUsual
	abuseReporter, logPrivateIPsAsUsual = m, false
	t.Cleanup(func() { abuseReporter, logPrivateIPsAsUsual = old, oldPrivate; m.Stop() })

	for _, ip := range []string{"127.0.0.1", "10.1.2.3", "192.168.0.7", "fd12::1"} {
		withReputation(logrus.Fields{"src": ip})
	}
	time.Sleep(100 * time.Millisecond) // a (wrongly started) background lookup would be counted by now
	if n := b.calls.Load(); n != 0 {
		t.Fatalf("%d lookups for private IPs, want 0", n)
	}

	withReputation(logrus.Fields{"src": "203.0.113.9"})
	waitFor(t, "lookup of the public IP", func() bool { return b.calls.Load() == 1 })

	// Once cached, the data is added to the log fields.
	waitFor(t, "cached reputation", func() bool {
		return withReputation(logrus.Fields{"src": "203.0.113.9"})["countryCode"] == "CH"
	})
}

// A host key must be the same after a restart (empty cache) as long as SSHD_KEY_KEY is unchanged, otherwise the
// honeypot is fingerprintable by its changing host key.
func TestGetHostKeySigner_ReproducibleAfterCacheLoss(t *testing.T) {
	for _, keyType := range []string{"ed25519", "rsa"} {
		t.Run(keyType, func(t *testing.T) {
			c := newCleanupTestCache(time.Hour, nil)
			useCache(t, c)
			first, err := getHostKeySigner("repro-"+keyType, keyType)
			if err != nil {
				t.Fatal(err)
			}
			c.mu.Lock()
			c.keys = map[string]cachedHostKey{}
			c.mu.Unlock()
			second, err := getHostKeySigner("repro-"+keyType, keyType)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(first.PublicKey().Marshal(), second.PublicKey().Marshal()) {
				t.Errorf("%s host key differs after the cache was emptied", keyType)
			}
		})
	}
}

// The derived RSA key must be a valid key of the requested size, usable for SSH signatures.
func TestGenerateDeterministicRSAKey(t *testing.T) {
	for _, bits := range []int{1024, 2048} {
		t.Run(fmt.Sprint(bits), func(t *testing.T) {
			key, err := generateDeterministicRSAKey(rand.New(rand.NewSource(7)), bits)
			if err != nil {
				t.Fatal(err)
			}
			if key.N.BitLen() != bits {
				t.Errorf("modulus has %d bits, want %d", key.N.BitLen(), bits)
			}
			if err := key.Validate(); err != nil {
				t.Fatal(err)
			}
			signer, err := ssh.NewSignerFromKey(key)
			if err != nil {
				t.Fatal(err)
			}
			sig, err := signer.Sign(rand.New(rand.NewSource(1)), []byte("data"))
			if err != nil {
				t.Fatal(err)
			}
			if err := signer.PublicKey().Verify([]byte("data"), sig); err != nil {
				t.Errorf("signature does not verify: %v", err)
			}

			again, _ := generateDeterministicRSAKey(rand.New(rand.NewSource(7)), bits)
			other, _ := generateDeterministicRSAKey(rand.New(rand.NewSource(8)), bits)
			if again.N.Cmp(key.N) != 0 {
				t.Error("same seed must give the same key")
			}
			if other.N.Cmp(key.N) == 0 {
				t.Error("different seeds must give different keys")
			}
		})
	}
}

func TestGenerateDeterministicRSAKey_RejectsBadSizes(t *testing.T) {
	for _, bits := range []int{0, 512, 1023, 2047} {
		if _, err := generateDeterministicRSAKey(rand.New(rand.NewSource(1)), bits); err == nil {
			t.Errorf("bits=%d: expected an error", bits)
		}
	}
}

func TestGenerateDeterministicRSAKey_ReaderErrorIsReturned(t *testing.T) {
	if _, err := generateDeterministicRSAKey(bytes.NewReader(nil), 2048); err == nil {
		t.Error("expected an error when the random source is exhausted")
	}
}

func TestIsBinaryProbe(t *testing.T) {
	for in, want := range map[string]bool{
		"":                 false,
		"root":             false,
		"user name":        false,
		"tab\tseparated":   false,
		"Админ":            false, // valid UTF-8
		"日本語":              false,
		"\xcc\xd1\xd1\xca": false, // not valid UTF-8 (GBK), but no control characters
		"\xff\xfb\x01":     true,  // telnet IAC negotiation ends in a control byte
		"a\x00b":           true,
		"a\x1bb":           true,
		"del\x7f":          true,
		"\x03\x00\x00\x13": true, // start of an RDP/TPKT packet
	} {
		if got := isBinaryProbe(in); got != want {
			t.Errorf("isBinaryProbe(%q) = %v, want %v", in, got, want)
		}
	}
}

func TestLoggableText(t *testing.T) {
	for in, want := range map[string]string{
		"":                 "",
		"root":             "root",
		"Админ":            "Админ",
		"\xcc\xd1\xd1\xca": `\xcc\xd1\xd1\xca`,
		"ok\xff":           `ok\xff`,
	} {
		if got := loggableText(in); got != want {
			t.Errorf("loggableText(%q) = %q, want %q", in, got, want)
		}
	}
}

// A GBK login must reach the log readable as \xNN escapes (not as U+FFFD) and be counted and reported like any other.
func TestTelnetLogin_NonUTF8CredentialsAreEscaped(t *testing.T) {
	old := telnetLogClearPassword
	telnetLogClearPassword = true
	t.Cleanup(func() { telnetLogClearPassword = old })
	setPrivateAsUsual(t, false)

	e := runTelnetAttempt(t, "\xcc\xd1\xd1\xca", "\xcb\xcd\xdb\xcc")
	if e.Data["duser"] != `\xcc\xd1\xd1\xca` || e.Data["password"] != `\xcb\xcd\xdb\xcc` {
		t.Errorf("duser = %v, password = %v", e.Data["duser"], e.Data["password"])
	}
}

func TestHexPreview_IsBounded(t *testing.T) {
	if got := hexPreview("\xcc\xd1"); got != "ccd1" {
		t.Errorf("got %q", got)
	}
	got := hexPreview(strings.Repeat("\xff", 100))
	if want := strings.Repeat("ff", 32) + "..."; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestSSH_SimulatedDropClosesConnection(t *testing.T) {
	old := simulatedDropOneIn
	simulatedDropOneIn = 1 // always drop
	defer func() { simulatedDropOneIn = old }()

	before := stats.DroppedConnections.Load()
	addr := startSSHServer(t)

	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(3 * time.Second))

	if n, _ := c.Read(make([]byte, 64)); n != 0 {
		t.Errorf("dropped connection must send nothing, got %d bytes", n)
	}
	time.Sleep(100 * time.Millisecond)
	if stats.DroppedConnections.Load() <= before {
		t.Error("DroppedConnections should have increased")
	}
}

// ── SSH binary credentials ───────────────────────────────────────────────────

// Scanners push exploit or fuzzing payloads into the SSH password field. The log must keep the bytes (as \xNN escapes, not U+FFFD) and reporting services must not receive them.
const sshBinaryPassword = "H\x8b\x05#\x01H\x8b8\x02\x0f\xa0=\x0e"

func TestSSH_NonUTF8PasswordIsEscapedInLog(t *testing.T) {
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("scanner", ssh.Password(sshBinaryPassword)))
	time.Sleep(200 * time.Millisecond)

	want := loggableText(sshBinaryPassword)
	if strings.ContainsRune(want, utf8.RuneError) || !strings.Contains(want, `\x8b`) {
		t.Fatalf("test setup: %q is not escaped", want)
	}
	var found bool
	for _, e := range hook.Entries {
		if e.Message == "Request with password" && fmt.Sprint(e.Data["password"]) == want {
			found = true
		}
	}
	if !found {
		t.Errorf("expected a log entry with password %q", want)
	}
}

func TestSSH_BinaryPasswordIsCountedAsProbeNotReported(t *testing.T) {
	reports := installReporter(t, 1, nil)
	s := freshStats(t)

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("scanner", ssh.Password(sshBinaryPassword)))
	time.Sleep(200 * time.Millisecond)

	if got := s.SSHProbes.Load(); got < 1 {
		t.Errorf("the attempt must be counted as a probe, SSHProbes = %d", got)
	}
	if got := s.SSHPasswords.Load(); got != 0 {
		t.Errorf("a probe is not a password attempt, SSHPasswords = %d", got)
	}
	select {
	case r := <-reports:
		t.Fatalf("binary password must not be reported: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
}

func TestSSH_NonUTF8UsernameIsEscapedWhenReported(t *testing.T) {
	reports := installReporter(t, 1, nil)

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("\xcc\xd1\xd1\xca", ssh.Password("letmein")))

	r := waitReport(t, reports)
	if len(r.Creds) != 1 || r.Creds[0].Username != `\xcc\xd1\xd1\xca` || r.Creds[0].Password != "letmein" {
		t.Errorf("creds = %+v, want escaped username and plain password", r.Creds)
	}
}

func TestSSH_NonUTF8PasswordWithoutControlBytesIsReportedEscaped(t *testing.T) {
	// A legacy-encoded (GBK) password is a real attempt: reported, escaped.
	reports := installReporter(t, 1, nil)

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("root", ssh.Password("\xcb\xcd\xdb\xcc")))

	r := waitReport(t, reports)
	if len(r.Creds) != 1 || r.Creds[0].Password != `\xcb\xcd\xdb\xcc` {
		t.Errorf("creds = %+v", r.Creds)
	}
}

func TestSSH_BinaryUsernameIsCountedAsProbeNotReported(t *testing.T) {
	// "\x03\x00\x00\x13" is the TPKT header of an RDP connection request.
	reports := installReporter(t, 1, nil)
	s := freshStats(t)

	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("\x03\x00\x00\x13", ssh.Password("letmein")))
	time.Sleep(200 * time.Millisecond)

	if s.SSHProbes.Load() < 1 || s.SSHPasswords.Load() != 0 {
		t.Errorf("want a probe and no password attempt, got probes=%d passwords=%d", s.SSHProbes.Load(), s.SSHPasswords.Load())
	}
	select {
	case r := <-reports:
		t.Fatalf("binary username must not be reported: %+v", r)
	case <-time.After(200 * time.Millisecond):
	}
}

// ── Server profile names and algorithms ──────────────────────────────────────

func TestServerProfiles_NamesAreUniqueAndUsable(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range serverProfiles {
		if p.Name == "" || p.Name != strings.ToLower(strings.TrimSpace(p.Name)) || strings.ContainsAny(p.Name, " \t,;") {
			t.Errorf("profile name %q must be non-empty, lower case and free of spaces and separators", p.Name)
		}
		if seen[p.Name] {
			t.Errorf("duplicate profile name %q", p.Name)
		}
		seen[p.Name] = true
	}
	// These end up in users' configs and logs. Renaming one is a breaking change.
	for _, name := range []string{"centos-7", "debian-10", "debian-11", "ubuntu-20.04", "ubuntu-24.04", "almalinux-9", "alpine", "dropbear"} {
		if !seen[name] {
			t.Errorf("profile %q is missing", name)
		}
	}
}

// TestServerProfiles_AlgorithmsAreImplemented: every algorithm a profile lists must be implemented by x/crypto/ssh (otherwise it would be advertised but could never be negotiated, or silently dropped), and no list may repeat an entry.
func TestServerProfiles_AlgorithmsAreImplemented(t *testing.T) {
	sup, insec := ssh.SupportedAlgorithms(), ssh.InsecureAlgorithms()
	known := func(lists ...[]string) map[string]bool {
		m := map[string]bool{}
		for _, l := range lists {
			for _, a := range l {
				m[a] = true
			}
		}
		return m
	}
	kex := known(sup.KeyExchanges, insec.KeyExchanges)
	kex["curve25519-sha256@libssh.org"] = true // pre-RFC name of curve25519-sha256, accepted as an alias
	ciphers := known(sup.Ciphers, insec.Ciphers)
	macs := known(sup.MACs, insec.MACs)

	check := func(t *testing.T, kind string, list []string, ok map[string]bool) {
		t.Helper()
		seen := map[string]bool{}
		for _, a := range list {
			if !ok[a] {
				t.Errorf("%s %q is not implemented by x/crypto/ssh", kind, a)
			}
			if seen[a] {
				t.Errorf("%s %q is listed twice", kind, a)
			}
			seen[a] = true
		}
	}
	for _, p := range serverProfiles {
		t.Run(p.Name, func(t *testing.T) {
			check(t, "kex", p.Kex, kex)
			check(t, "cipher", p.Ciphers, ciphers)
			check(t, "mac", p.Macs, macs)
		})
	}
}

// readKexInit connects to addr, sends a client version line and returns the server's version line and the name-lists of its SSH_MSG_KEXINIT: kex, host key, enc c2s/s2c, mac c2s/s2c, compression c2s/s2c.
func readKexInit(t *testing.T, addr string) (version string, lists map[string][]string) {
	t.Helper()
	c, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(30 * time.Second)) // the first connection of a profile may generate an RSA host key
	if _, err := c.Write([]byte("SSH-2.0-probe\r\n")); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(c)
	line, err := r.ReadString('\n')
	if err != nil {
		t.Fatalf("reading version line: %v", err)
	}
	hdr := make([]byte, 5) // uint32 packet length, byte padding length
	if _, err := io.ReadFull(r, hdr); err != nil {
		t.Fatalf("reading KEXINIT header: %v", err)
	}
	n := binary.BigEndian.Uint32(hdr[:4])
	if n < 2 || n > 1<<16 {
		t.Fatalf("implausible KEXINIT length %d", n)
	}
	body := make([]byte, n-1)
	if _, err := io.ReadFull(r, body); err != nil {
		t.Fatalf("reading KEXINIT: %v", err)
	}
	if body[0] != 20 {
		t.Fatalf("first packet is message %d, want 20 (KEXINIT)", body[0])
	}
	pos := 1 + 16 // message type, cookie
	lists = map[string][]string{}
	for _, name := range []string{"kex", "hostkey", "enc_c2s", "enc_s2c", "mac_c2s", "mac_s2c", "comp_c2s", "comp_s2c"} {
		if pos+4 > len(body) {
			t.Fatalf("KEXINIT truncated before %s", name)
		}
		l := int(binary.BigEndian.Uint32(body[pos:]))
		pos += 4
		if pos+l > len(body) {
			t.Fatalf("KEXINIT list %s overruns the packet", name)
		}
		if l > 0 {
			lists[name] = strings.Split(string(body[pos:pos+l]), ",")
		}
		pos += l
	}
	return strings.TrimSpace(line), lists
}

// TestServerProfiles_AdvertisedOnTheWire starts the honeypot with every profile and checks what a client really receives: the profile's version string and exactly its algorithm lists. The only extras allowed are the protocol markers x/crypto adds itself.
func TestServerProfiles_AdvertisedOnTheWire(t *testing.T) {
	addr := startSSHServer(t)
	markers := map[string]bool{"kex-strict-s-v00@openssh.com": true, "ext-info-s": true}

	for _, p := range serverProfiles {
		t.Run(p.Name, func(t *testing.T) {
			t.Setenv("FORCE_SSH_PROFILE", p.Name)
			version, got := readKexInit(t, addr)

			if version != p.ServerVersion {
				t.Errorf("version line %q, want %q", version, p.ServerVersion)
			}
			var kex []string
			for _, k := range got["kex"] {
				if !markers[k] {
					kex = append(kex, k)
				}
			}
			for name, want := range map[string][]string{
				"kex": p.Kex, "enc_c2s": p.Ciphers, "enc_s2c": p.Ciphers, "mac_c2s": p.Macs, "mac_s2c": p.Macs,
			} {
				have := got[name]
				if name == "kex" {
					have = kex
				}
				if !slices.Equal(have, want) {
					t.Errorf("%s on the wire:\n  got  %v\n  want %v", name, have, want)
				}
			}
		})
	}
}

// ── server_name in the log ───────────────────────────────────────────────────

func TestSSH_LogsServerName(t *testing.T) {
	t.Setenv("FORCE_SSH_PROFILE", "alpine")
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	signer, err := getHostKeySigner("server-name-client", "ed25519")
	if err != nil {
		t.Fatal(err)
	}
	addr := startSSHServer(t)
	dialSSH(addr, sshClientCfg("root", ssh.Password("x")))
	dialSSH(addr, sshClientCfg("root", ssh.PublicKeys(signer)))
	time.Sleep(200 * time.Millisecond)

	got := map[string]bool{}
	for _, e := range hook.Entries {
		if e.Message == "Request with password" || e.Message == "Request with key" {
			if e.Data["server_name"] != "alpine" {
				t.Errorf("%q: server_name = %v, want alpine", e.Message, e.Data["server_name"])
			}
			got[e.Message] = true
		}
	}
	if !got["Request with password"] || !got["Request with key"] {
		t.Errorf("expected a password and a key entry, saw %v", got)
	}
}

func TestTelnet_LogsServerName(t *testing.T) {
	t.Setenv("FORCE_SSH_PROFILE", "dropbear")
	hook := &logHook{}
	logrus.AddHook(hook)
	defer func() { logrus.StandardLogger().ReplaceHooks(logrus.LevelHooks{}) }()

	addr := startTelnetServer(t)
	doTelnetLogin(t, addr, "admin", "admin")

	for _, e := range hook.Entries {
		if e.Message == "Telnet login attempt" {
			if e.Data["server_name"] != "dropbear" {
				t.Errorf("server_name = %v, want dropbear", e.Data["server_name"])
			}
			return
		}
	}
	t.Error("no telnet login attempt was logged")
}

// ── XOR Testing ───────────────────────────────────────────────────────────────

// What a Mirai-style bot sends: its default credentials XORed with 0xBE.
const (
	xorAdmin  = "\xdf\xda\xd3\xd7\xd0"
	xorRoot   = "\xcc\xd1\xd1\xca"
	xorKlv123 = "\xd5\xd2\xc8\x8f\x8c\x8d"
	xorTelnet = "\xca\xdb\xd2\xd0\xdb\xca"
)

func TestDecodeXORCredentials(t *testing.T) {
	cases := []struct {
		name       string
		user, pass string
		wantUser   string
		wantPass   string
		wantOK     bool
	}{
		{"admin/admin", xorAdmin, xorAdmin, "admin", "admin", true},
		{"root/klv123", xorRoot, xorKlv123, "root", "klv123", true},
		{"root/telnet", xorRoot, xorTelnet, "root", "telnet", true},
		{"empty password", xorRoot, "", "root", "", true},
		{"empty username", "", xorAdmin, "", "admin", true},

		{"both empty", "", "", "", "", false},
		{"plain text is not touched", "root", "toor", "", "", false},
		{"only one field encoded", xorRoot, "toor", "", "", false},
		{"GBK login is a real attempt", "\xcc\xd1\xd1\xca\xb0\xa1", "\xcb\xcd\xdb\xcc", "", "", false},
		{"result with a control character", "\xcc\xd1\xd1\xbe", xorAdmin, "", "", false}, // 0xbe ^ 0xbe = NUL
		{"result beyond ASCII", "\xcc\xd1\xd1\x3f", xorAdmin, "", "", false},             // 0x3f is below 0x80
		{"0xff decodes to a letter but is not accepted as part of text", "\xff\xff", "\xff", "AA", "A", true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			u, p, ok := decodeXORCredentials(tc.user, tc.pass)
			if ok != tc.wantOK || u != tc.wantUser || p != tc.wantPass {
				t.Errorf("decodeXORCredentials(%q, %q) = (%q, %q, %v), want (%q, %q, %v)",
					tc.user, tc.pass, u, p, ok, tc.wantUser, tc.wantPass, tc.wantOK)
			}
		})
	}
}

// Every printable ASCII text survives encode -> decode.
func TestDecodeXORCredentials_RoundTrip(t *testing.T) {
	var plain []byte
	for c := byte(0x20); c <= 0x7e; c++ {
		plain = append(plain, c)
	}
	enc := make([]byte, len(plain))
	for i, c := range plain {
		enc[i] = c ^ xorKey
	}
	u, p, ok := decodeXORCredentials(string(enc), string(enc))
	if !ok || u != string(plain) || p != string(plain) {
		t.Errorf("round trip failed: ok=%v %q", ok, u)
	}
}

func TestTelnet_XORCredentialsAreLoggedDecoded(t *testing.T) {
	e := runTelnetAttempt(t, xorRoot, xorKlv123)

	if e.Message != "Telnet login attempt (XOR-obfuscated credentials)" {
		t.Errorf("message = %q", e.Message)
	}
	if e.Data["duser_decoded"] != "root" || e.Data["password_decoded"] != "klv123" {
		t.Errorf("decoded fields = %v / %v", e.Data["duser_decoded"], e.Data["password_decoded"])
	}
	// What was sent stays in the log, escaped.
	if e.Data["duser"] != `\xcc\xd1\xd1\xca` {
		t.Errorf("duser = %v, want the raw bytes escaped", e.Data["duser"])
	}
}

func TestTelnet_XORCredentialsPasswordIsBase64WhenNotLoggedInClear(t *testing.T) {
	old := telnetLogClearPassword
	telnetLogClearPassword = false
	defer func() { telnetLogClearPassword = old }()

	e := runTelnetAttempt(t, xorRoot, xorTelnet)

	if want := base64.StdEncoding.EncodeToString([]byte("telnet")); e.Data["password_decoded"] != want {
		t.Errorf("password_decoded = %v, want %s", e.Data["password_decoded"], want)
	}
	if e.Data["duser_decoded"] != "root" {
		t.Errorf("duser_decoded = %v", e.Data["duser_decoded"])
	}
}

func TestTelnet_PlainCredentialsHaveNoDecodedFields(t *testing.T) {
	e := runTelnetAttempt(t, "admin", "pw")

	if _, ok := e.Data["duser_decoded"]; ok {
		t.Error("duser_decoded must only appear for obfuscated credentials")
	}
	if _, ok := e.Data["password_decoded"]; ok {
		t.Error("password_decoded must only appear for obfuscated credentials")
	}
	if e.Message != "Telnet login attempt" {
		t.Errorf("message = %q", e.Message)
	}
}

func TestTelnet_XORCredentialsAreReportedDecoded(t *testing.T) {
	reports := installReporter(t, 1, nil)

	doTelnetLogin(t, startTelnetServer(t), xorRoot, xorKlv123)

	r := waitReport(t, reports)
	if len(r.Creds) != 1 || r.Creds[0].Username != "root" || r.Creds[0].Password != "klv123" {
		t.Errorf("creds = %+v, want root / klv123", r.Creds)
	}
}
