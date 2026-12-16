package main

import (
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/GAS85/ssh-auth-logger/internal/abuse"
	"github.com/GAS85/ssh-auth-logger/internal/common"
	"github.com/GAS85/ssh-auth-logger/internal/startup"
	"github.com/sirupsen/logrus"
	"golang.org/x/crypto/ssh"
)

const (
	appName = "ssh-auth-logger"

	// Will be replaced within build
	appVersion = "dev"
	appBuild   = "__none__"
	appLicense = "MIT"
	appSource  = "https://github.com/GAS85/ssh-auth-logger"

	// shutdownFlushTimeout bounds how long SIGTERM/SIGINT waits for batching abuse backends to send their queue. It stays below the 10s that Docker and systemd give a container or service before killing it.
	shutdownFlushTimeout = 8 * time.Second

	// acceptRetryDelay is the pause after a failed Accept, so a persistent error (EMFILE) does not spin the CPU.
	acceptRetryDelay = 100 * time.Millisecond

	// Limits for reading a telnet line from an untrusted client.
	// A client can stream bytes with no newline and grow result without limit, and idle connections hold a goroutine forever.
	maxTelnetLineLen = 1024
)

var (
	telnetBind             string
	telnetLogClearPassword bool
	telnetRate             int

	sshd_bind        string
	sshd_key_key     string
	rate             int
	maxAuthTries     int
	rsaBits          int    // only used if hostKeyType == "rsa"
	profileScope     string // "host" or "remote_ip"
	useExactRate     bool
	sendBanner       bool
	logClearPassword bool

	// logPrivateIPsAsUsual (LOG_PRIVATE_IPS_AS_USUAL) switches off the escalated log levels for private source IPs.
	logPrivateIPsAsUsual bool

	logger                  = common.NewLogger(appName)
	allowedLogFields        map[string]bool
	errAuthenticationFailed = errors.New(":)")

	hostKeyCacheTTL     time.Duration
	hostKeyCacheCleanup time.Duration

	// readLine now stops after telnetReadDeadline seconds in total.
	// Variable so tests can shorten it
	telnetReadDeadline = 30 * time.Second

	// simulatedDropOneIn makes handleConnection drop roughly one in N connections right after accept, to look like a flaky real host. 0 disables it. Variable so tests are deterministic.
	simulatedDropOneIn = 10
)

// rateLimitedConn is a wrapper around net.Conn that limits the bandwidth.
type rateLimitedConn struct {
	net.Conn
	rate       int // bytes per second
	bufferSize int // buffer size for token bucket algorithm
	tokens     int // current tokens
	lastUpdate time.Time
}

// Currently state is not shared between connections multiple attackers can "reset” delays by opening new connections
type authState struct {
	attempts int
}

// hostKeyCache caches generated SSH host keys.
// Keys are stable for the lifetime of the process.
type cachedHostKey struct {
	signer   ssh.Signer
	lastUsed time.Time
}

type hostKeyCache struct {
	mu   sync.RWMutex
	keys map[string]cachedHostKey

	ttl          time.Duration
	cleanupEvery time.Duration
}

// Create profile to match banner and Server Version
type serverProfile struct {
	Name          string // stable identifier, e.g. "ubuntu-24.04": FORCE_SSH_PROFILE value and server_name in the log
	ServerVersion string
	LoginBanner   string
	HostKeyType   string // "rsa" or "ed25519"
	Kex           []string
	Ciphers       []string
	Macs          []string
}

var hostKeys *hostKeyCache

// abuseReporter is the single entry point used by the SSH and Telnet handlers.
var abuseReporter *abuse.Manager

// logDest holds the log writers chosen with LOG_TO; the shutdown statistics go to logDest.Startup (console, plus the file if one is used).
var logDest *common.LogOutputs

// statsBind and statsToken configure the optional REST statistics endpoint.
var statsBind, statsToken string

// stats is updated by the SSH and Telnet handlers and logged on shutdown.
var stats = common.NewStats()

// TTL-aware cache for a host key
func newHostKeyCache(ttl, cleanupEvery time.Duration) *hostKeyCache {
	c := &hostKeyCache{
		keys:         make(map[string]cachedHostKey),
		ttl:          ttl,
		cleanupEvery: cleanupEvery,
	}

	go c.cleanupLoop()

	return c
}

// Host key Cache cleanup
func (c *hostKeyCache) cleanupLoop() {
	ticker := time.NewTicker(c.cleanupEvery)
	defer ticker.Stop()

	for range ticker.C {
		c.cleanup()
	}
}

func (c *hostKeyCache) cleanup() {
	now := time.Now()

	c.mu.Lock()
	defer c.mu.Unlock()

	removed := 0

	for key, cached := range c.keys {
		if now.Sub(cached.lastUsed) > c.ttl {
			delete(c.keys, key)
			removed++
		}
	}

	if removed > 0 {
		logger.WithFields(logrus.Fields{
			"removed":   removed,
			"remaining": len(c.keys),
		}).Debug("SSH host key cache cleanup completed")
	}
}

// resolveProfileKey determines the server-profile lookup key for a connection. With scope "remote_ip", profiles are keyed by the client's IP (so the same attacker always sees the same fake host); any other scope (the default, "host") keys by the local listener address instead, so falls back to the full remote address string if it can't be split into host:port.
func resolveProfileKey(scope string, conn net.Conn) string {
	if scope == "remote_ip" {
		host, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err != nil {
			host = conn.RemoteAddr().String()
		}
		return host
	}
	return getHost(conn.LocalAddr().String())
}

// withReputation adds the cached IP reputation (countryCode, abuseConfidenceScore, totalReports) of the source IP to fields. It never blocks: on first sight of an IP, or if the data is not available, nothing is added.
func withReputation(fields logrus.Fields) logrus.Fields {
	// Private addresses are never looked up: it would only cost API quota.
	if src, ok := fields["src"].(string); ok && reportableIP(src) {
		for k, v := range abuseReporter.ReputationFields(src) {
			fields[k] = v
		}
	}
	return fields
}

// connLogLevel is the level for connection events from src. Connections from private, loopback or link-local addresses should not reach an internet-facing honeypot, so they are logged as warnings, unless LOG_PRIVATE_IPS_AS_USUAL is set.
func connLogLevel(src string) logrus.Level {
	if !logPrivateIPsAsUsual && common.IsPrivateIP(src) {
		return logrus.WarnLevel
	}
	return logrus.InfoLevel
}

// attemptLogLevel is the same for login attempts: errors for private source IPs, info otherwise.
func attemptLogLevel(src string) logrus.Level {
	if !logPrivateIPsAsUsual && common.IsPrivateIP(src) {
		return logrus.ErrorLevel
	}
	return logrus.InfoLevel
}

// reportableIP reports whether failures from ip may be counted towards abuse reports. Private, loopback and link-local sources are never sent to reporting services, unless LOG_PRIVATE_IPS_AS_USUAL is set.
func reportableIP(ip string) bool {
	return logPrivateIPsAsUsual || !common.IsPrivateIP(ip)
}

// Telnet handler
// telnetCloseDelay is how long a telnet connection is kept open after the login attempt, so that a client sees the same slow "wrong password" behavior as with a real login. Variable so tests do not have to wait for it.
var telnetCloseDelay = 2 * time.Second

func handleTelnetConnection(conn net.Conn) {
	defer conn.Close()

	stats.OpenTelnet.Add(1)
	defer stats.OpenTelnet.Add(-1)

	stats.TelnetConnections.Add(1)
	connFields := connLogParameters(conn)
	src, _ := connFields["src"].(string)
	logger.WithFields(withReputation(connFields)).
		WithField("destinationServicename", "telnetd").
		Log(connLogLevel(src), "Telnet connection")

	limitedConn := newRateLimitedConn(conn, telnetRate)

	// Determine profile key (same logic as SSH)
	profileKey := resolveProfileKey(profileScope, conn)

	profile := getServerProfile(profileKey)

	// Start from SSH login banner
	banner := profile.LoginBanner

	// Replace protocol-specific words for Telnet realism
	banner = strings.ReplaceAll(banner, "SSH", "Telnet")
	banner = strings.ReplaceAll(banner, "ssh", "telnet")

	// Convert LF to CRLF for telnet
	banner = strings.ReplaceAll(banner, "\n", "\r\n")

	if banner != "" {
		limitedConn.Write([]byte(banner))
	}

	limitedConn.Write([]byte("login: "))

	username, _ := readLine(limitedConn)

	limitedConn.Write([]byte("Password: "))
	password, _ := readLine(limitedConn)

	// This will show the password in cleartext if telnetLogClearPassword is true, otherwise it will log the base64 encoded if telnetLogClearPassword is false
	var loggedPassword any
	if telnetLogClearPassword {
		loggedPassword = loggableText(password)
	} else {
		loggedPassword = base64.StdEncoding.EncodeToString([]byte(password))
	}

	fields := connLogParameters(conn)
	fields["duser"] = loggableText(username)
	fields["password"] = loggedPassword
	fields["protocol"] = "telnet"
	fields["server_name"] = profile.Name

	// Port-scan probes (HTTP/HTTPS requests, empty credentials) are not password attempts: they are
	// neither counted in the statistics nor reported to the abuse backends. Remove trash from the logs.
	message, isScan := classifyTelnetAttempt(username, password, loggedPassword.(string))
	reportUser, reportPass := loggableText(username), loggableText(password)
	if isScan {
		stats.TelnetProbes.Add(1)
		delete(fields, "duser")
		delete(fields, "password")
	} else {
		stats.TelnetPasswords.Add(1)
		// Some bots send their built-in credential list XOR-obfuscated: log what it means next to what was sent.
		if decUser, decPass, ok := decodeXORCredentials(username, password); ok {
			fields["duser_decoded"] = decUser
			if telnetLogClearPassword {
				fields["password_decoded"] = decPass
			} else {
				fields["password_decoded"] = base64.StdEncoding.EncodeToString([]byte(decPass))
			}
			message = "Telnet login attempt (XOR-obfuscated credentials)"
			reportUser, reportPass = decUser, decPass
		}
	}
	logger.WithFields(fields).
		WithField("destinationServicename", "telnetd").
		Log(attemptLogLevel(src), message)

	// Abuse reporting (real login attempts only), with the decoded credentials if there are any: a report full of \xNN escapes is useless.
	if !isScan {
		ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())
		if err == nil && reportableIP(ip) {
			abuseReporter.RecordFailure(ip, "Telnet", reportUser, reportPass)
		}
	}

	time.Sleep(telnetCloseDelay)
	limitedConn.Write([]byte("\r\nLogin incorrect\r\n"))
}

// xorKey is the byte a Mirai-style telnet bot XORs its credential list with. Seen: "admin" sent as \xdf\xda\xd3\xd7\xd0, "root" as \xcc\xd1\xd1\xca.
const xorKey = 0xBE

// decodeXORCredentials undoes the XOR obfuscation. It is deliberately strict, as a legacy-encoded (GBK) login is a real attempt that must not be rewritten: every byte of every non-empty field has to be >= 0x80 (printable ASCII XOR 0xBE always is) and the result has to be printable ASCII. At least one field must be non-empty.
// Can be tested locally with:
//
//	(printf '\337\332\323\327\320\r\n\337\332\323\327\320\r\n'; sleep 3) | nc localhost 2323
func decodeXORCredentials(username, password string) (decodedUser, decodedPass string, ok bool) {
	if username == "" && password == "" {
		return "", "", false
	}
	var out [2]string
	for i, s := range [2]string{username, password} {
		b := []byte(s)
		for j, c := range b {
			if c < 0x80 {
				return "", "", false
			}
			c ^= xorKey
			if c < 0x20 || c > 0x7e {
				return "", "", false
			}
			b[j] = c
		}
		out[i] = string(b)
	}
	return out[0], out[1], true
}

// classifyTelnetAttempt returns the log message for a telnet login attempt and whether it is a
// port-scan probe rather than a real credential attempt. password is what the client sent, loggedPassword what is written to the log (the same, or base64 of it).
func classifyTelnetAttempt(username, password, loggedPassword string) (message string, scan bool) {
	switch {
	case isHttpProtocolProbe(username):
		return "Ports scan detected - HTTP: " + username + "; " + loggedPassword, true
	case isHttpsProtocolProbe(username):
		return "Ports scan detected - HTTPS", true
	case isBinaryProbe(username):
		return fmt.Sprintf("Ports scan detected - binary data (%d bytes): %s", len(username), hexPreview(username)), true
	case isBinaryProbe(password):
		// Machine code or other binary data in the password field (exploit / fuzzing payloads).
		return fmt.Sprintf("Ports scan detected - binary data in password (%d bytes): %s", len(password), hexPreview(password)), true
	case username == "" && loggedPassword == "":
		return "Ports scan detected - empty credentials", true
	}
	return "Telnet login attempt", false
}

var httpMethods = []string{
	"GET /",
	"POST /",
	"PUT /",
	"DELETE /",
	"PATCH /",
	"HEAD /",
	"OPTIONS /",
}

// isHttpProtocolProbe reports whether username is really the first bytes of another protocol sent to the SSH/Telnet port: an HTTP request line ("GET / HTTP/1.1", the "password" is then the Host header)
func isHttpProtocolProbe(username string) bool {
	for _, method := range httpMethods {
		if strings.HasPrefix(username, method) {
			return true
		}
	}
	return false
}

// ...or the start of a TLS handshake (record header 0x16 0x03).
func isHttpsProtocolProbe(username string) bool {
	return strings.HasPrefix(username, "\x16\x03")
}

// isBinaryProbe reports whether username contains control characters (tab excepted). A person typing a login name never produces those, so it is the start of some other (binary) protocol sent to the telnet port, e.g. telnet option negotiation or a NUL-padded handshake. Bytes >= 0x80 are deliberately not a criterion: a legacy encoding such as GBK is not valid UTF-8 but is a real login attempt, see loggableText.
// Can be tested locally with:
//
//	(printf '\003\000\000\023\r\n\r\n'; sleep 3) | nc localhost 2323
func isBinaryProbe(username string) bool {
	for i := 0; i < len(username); i++ {
		if c := username[i]; c < 0x20 && c != '\t' || c == 0x7f {
			return true
		}
	}
	return false
}

// loggableText returns s unchanged if it is valid UTF-8. Otherwise the bytes are shown as \xNN escapes (for example a GBK encoded name): the JSON log encoder would replace invalid bytes with U+FFFD and lose the data.
// Can be tested locally with:
//
//	(printf '\314\321\321\312\r\n\313\315\333\314\r\n'; sleep 3) | nc localhost 2323
func loggableText(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	q := strconv.QuoteToASCII(s)
	return q[1 : len(q)-1]
}

// hexPreview renders at most the first 32 bytes of s as hex, so binary data is readable and safe to log.
func hexPreview(s string) string {
	const max = 32
	if len(s) > max {
		return hex.EncodeToString([]byte(s[:max])) + "..."
	}
	return hex.EncodeToString([]byte(s))
}

// readLine reads one line from conn. It gives up after telnetReadDeadline in total and keeps at most
// maxTelnetLineLen bytes; the rest of an overlong line is read and discarded, so memory stays bounded.
func readLine(conn net.Conn) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(telnetReadDeadline))
	buf := make([]byte, 1)
	var result []byte

	for {
		n, err := conn.Read(buf)
		if err != nil || n == 0 {
			return "", err
		}

		b := buf[0]

		// TELNET IAC handling (skip command sequences)
		if b == 255 { // IAC
			// read next two bytes (command + option)
			conn.Read(buf)
			conn.Read(buf)
			continue
		}

		// Ignore CR
		if b == '\r' {
			continue
		}

		// End on LF
		if b == '\n' {
			break
		}

		if len(result) < maxTelnetLineLen {
			result = append(result, b)
		}
	}

	return strings.TrimSpace(string(result)), nil
}

// newRateLimitedConn returns a new rateLimitedConn.
func newRateLimitedConn(conn net.Conn, rate int) *rateLimitedConn {
	return &rateLimitedConn{
		Conn:       conn,
		rate:       rate,
		bufferSize: rate * 2, // Allow for bursts up to twice the rate
		tokens:     rate,
		lastUpdate: time.Now(),
	}
}

// Read implements the Read method of net.Conn.
func (r *rateLimitedConn) Read(p []byte) (n int, err error) {
	n, err = r.Conn.Read(p)
	if err != nil {
		return
	}

	// Limit the read based on the rate.
	r.limit(n)
	return
}

// Write implements the Write method of net.Conn.
func (r *rateLimitedConn) Write(p []byte) (n int, err error) {
	n, err = r.limitWrite(p)
	return
}

func (r *rateLimitedConn) limitWrite(p []byte) (int, error) {
	var totalWritten int
	for len(p) > 0 {
		// Add the tokens earned since the last update. Only the time those whole tokens account for is
		// consumed, the fraction stays: with a coarse poll the fractional part must not be thrown away, or an
		// empty bucket would never refill and this loop would spin forever.
		now := time.Now()
		if add := int(now.Sub(r.lastUpdate).Seconds() * float64(r.rate)); add > 0 {
			r.tokens += add
			if r.tokens >= r.bufferSize {
				r.tokens, r.lastUpdate = r.bufferSize, now
			} else {
				r.lastUpdate = r.lastUpdate.Add(time.Duration(float64(add) / float64(r.rate) * float64(time.Second)))
			}
		}

		// Nothing to spend yet: wait for one token instead of busy-looping.
		if r.tokens <= 0 {
			time.Sleep(time.Second / time.Duration(r.rate))
			continue
		}

		n, err := r.Conn.Write(p[:min(r.tokens, len(p))])
		totalWritten += n
		r.tokens -= n
		if err != nil {
			return totalWritten, err
		}
		p = p[n:]
	}
	return totalWritten, nil
}

func (r *rateLimitedConn) limit(n int) {
	// Simple sleep-based rate limiting for read.
	time.Sleep(time.Duration(n) * time.Second / time.Duration(r.rate))
}

func connLogParameters(conn net.Conn) logrus.Fields {
	src, spt, _ := net.SplitHostPort(conn.RemoteAddr().String())
	dst, dpt, _ := net.SplitHostPort(conn.LocalAddr().String())

	return logrus.Fields{
		"src": src,
		"spt": spt,
		"dst": dst,
		"dpt": dpt,
	}
}

func logParameters(conn ssh.ConnMetadata) logrus.Fields {

	src, spt, _ := net.SplitHostPort(conn.RemoteAddr().String())
	dst, dpt, _ := net.SplitHostPort(conn.LocalAddr().String())

	return logrus.Fields{
		"duser": loggableText(conn.User()), // \xNN escapes for non-UTF-8 names instead of U+FFFD
		//"session_id":          string(conn.SessionID()),
		"src":            src,
		"spt":            spt,
		"dst":            dst,
		"dpt":            dpt,
		"client_version": string(conn.ClientVersion()),
		"server_version": string(conn.ServerVersion()),
	}
}

func HashToInt64(message, key []byte) int64 {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	hash := mac.Sum(nil)
	i := binary.LittleEndian.Uint64(hash[:8])
	return int64(i)
}

func getHost(addr string) string {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		logrus.Fatal(err)
	}
	return host
}

func getHostKeySigner(host, keyType string) (ssh.Signer, error) {
	cacheKey := host + ":" + keyType

	// Fast path: key already cached.
	hostKeys.mu.Lock()
	if cached, ok := hostKeys.keys[cacheKey]; ok {
		cached.lastUsed = time.Now()
		hostKeys.keys[cacheKey] = cached

		hostKeys.mu.Unlock()
		return cached.signer, nil
	}

	hostKeys.mu.Unlock()

	// Key doesn't exist yet. Generate it without holding the cache lock.
	seed := HashToInt64(
		[]byte(cacheKey),
		[]byte(sshd_key_key),
	)

	// Fine for honeypot — no security issue. Do not use for real keys.
	rng := rand.New(rand.NewSource(seed))

	var signer ssh.Signer

	switch keyType {
	case "ed25519":
		// Using rng heir is cheaper as crypto/rand, as honeypot it is ok
		_, priv, err := ed25519.GenerateKey(rng)
		if err != nil {
			return nil, err
		}
		signer, err = ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, err
		}

	case "rsa":
		// rsa.GenerateKey mixes in extra randomness even for a seeded reader, so its keys are not reproducible.
		// A host key that changes after a restart makes the honeypot easy to fingerprint, so derive it ourselves.
		key, err := generateDeterministicRSAKey(rng, rsaBits)
		if err != nil {
			return nil, err
		}
		signer, err = ssh.NewSignerFromKey(key)
		if err != nil {
			return nil, err
		}

	default:
		return nil, errors.New("unsupported host key type")
	}

	return hostKeys.store(cacheKey, signer), nil
}

// store puts a freshly generated signer into the cache and returns the signer to use. Another connection may have generated and stored the same key while this one was doing the expensive key generation: that one wins, so all connections share one signer.
func (c *hostKeyCache) store(cacheKey string, signer ssh.Signer) ssh.Signer {
	c.mu.Lock()
	defer c.mu.Unlock()

	if existing, ok := c.keys[cacheKey]; ok {
		existing.lastUsed = time.Now()
		c.keys[cacheKey] = existing
		return existing.signer
	}

	c.keys[cacheKey] = cachedHostKey{signer: signer, lastUsed: time.Now()}
	return signer
}

// generateDeterministicRSAKey builds an RSA key whose primes are taken from r, so the same stream always gives the same key. Only for a honeypot host key: the randomness is a seeded PRNG, never use it for keys that protect anything.
func generateDeterministicRSAKey(r io.Reader, bits int) (*rsa.PrivateKey, error) {
	if bits < 1024 || bits%2 != 0 {
		return nil, fmt.Errorf("unsupported RSA key size %d", bits)
	}
	e := big.NewInt(65537)

	prime := func() (*big.Int, error) {
		buf := make([]byte, bits/16)
		for {
			if _, err := io.ReadFull(r, buf); err != nil {
				return nil, err
			}
			// Top two bits set: the product of two such primes has exactly `bits` bits. Low bit set: odd.
			buf[0] |= 0xC0
			buf[len(buf)-1] |= 1
			p := new(big.Int).SetBytes(buf)
			if !p.ProbablyPrime(20) {
				continue
			}
			// e must be invertible modulo p-1.
			pm1 := new(big.Int).Sub(p, big.NewInt(1))
			if new(big.Int).GCD(nil, nil, e, pm1).Cmp(big.NewInt(1)) != 0 {
				continue
			}
			return p, nil
		}
	}

	for {
		p, err := prime()
		if err != nil {
			return nil, err
		}
		q, err := prime()
		if err != nil {
			return nil, err
		}
		if p.Cmp(q) == 0 {
			continue
		}
		n := new(big.Int).Mul(p, q)
		if n.BitLen() != bits {
			continue
		}
		phi := new(big.Int).Mul(new(big.Int).Sub(p, big.NewInt(1)), new(big.Int).Sub(q, big.NewInt(1)))
		d := new(big.Int).ModInverse(e, phi)
		if d == nil {
			continue
		}
		key := &rsa.PrivateKey{
			PublicKey: rsa.PublicKey{N: n, E: int(e.Int64())},
			D:         d,
			Primes:    []*big.Int{p, q},
		}
		if err := key.Validate(); err != nil {
			return nil, err
		}
		key.Precompute()
		return key, nil
	}
}

// The algorithm lists below are the OpenSSH defaults (in OpenSSH's own order) reduced to what golang.org/x/crypto/ssh implements, because a client compares the order and content of these lists with the real software (HASSH). Not possible to copy: umac-* MACs, hmac-sha1-etm, diffie-hellman-group18-sha512, sntrup761x25519, zlib@openssh.com. x/crypto also adds kex-strict-s-v00@openssh.com itself. TestServerProfiles_AlgorithmsAreImplemented and TestServerProfiles_AdvertisedOnTheWire keep these lists honest.
// Can be checked with:
//
//	nmap --script ssh2-enum-algos <IP> -p 22
var (
	// Same for every OpenSSH from 7.4 to 9.6.
	opensshCiphers = []string{
		"chacha20-poly1305@openssh.com",
		"aes128-ctr",
		"aes192-ctr",
		"aes256-ctr",
		"aes128-gcm@openssh.com",
		"aes256-gcm@openssh.com",
	}
	opensshMacs = []string{
		// "umac-64-etm@openssh.com", //is not implemented by x/crypto/ssh
		// "umac-128-etm@openssh.com", //is not implemented by x/crypto/ssh
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		// "hmac-sha1-etm@openssh.com", //is not implemented by x/crypto/ssh
		// "umac-64@openssh.com", //is not implemented by x/crypto/ssh
		// "umac-128@openssh.com", //is not implemented by x/crypto/ssh
		"hmac-sha2-256",
		"hmac-sha2-512",
		"hmac-sha1",
	}

	// OpenSSH 8.0 and later no longer offer diffie-hellman-group14-sha1 by default.
	opensshKex = []string{
		"curve25519-sha256",
		"curve25519-sha256@libssh.org",
		"ecdh-sha2-nistp256",
		"ecdh-sha2-nistp384",
		"ecdh-sha2-nistp521",
		"diffie-hellman-group-exchange-sha256",
		"diffie-hellman-group16-sha512",
		// "diffie-hellman-group18-sha512", //is not implemented by x/crypto/ssh
		"diffie-hellman-group14-sha256",
	}
	opensshLegacyKex = append(append([]string{}, opensshKex...), "diffie-hellman-group14-sha1")

	// RHEL crypto-policy lists
	rhelCiphers = []string{
		"aes256-gcm@openssh.com",
		"chacha20-poly1305@openssh.com",
		"aes256-ctr",
		"aes128-gcm@openssh.com",
		"aes128-ctr",
	}
	rhelMacs = []string{
		"hmac-sha2-256-etm@openssh.com",
		// "hmac-sha1-etm@openssh.com", //is not implemented by x/crypto/ssh
		// "umac-128-etm@openssh.com", //is not implemented by x/crypto/ssh
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha1",
		// "umac-128@openssh.com", //is not implemented by x/crypto/ssh
		"hmac-sha2-512",
	}
)

// serverProfiles are the fake hosts. Name is the stable identifier: it is what FORCE_SSH_PROFILE selects and what is logged as server_name. Keep names unique and never rename one: they end up in people's logs and configs.
var serverProfiles = []serverProfile{
	{
		// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_7.4
		Name:          "centos-7",
		ServerVersion: "SSH-2.0-OpenSSH_7.4",
		LoginBanner:   "CentOS Linux 7 (Core)\n\nAll connections are monitored.\n",
		HostKeyType:   "rsa",
		Kex: []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256",
			"ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521",
			"diffie-hellman-group-exchange-sha256",
			"diffie-hellman-group16-sha512",
			// "diffie-hellman-group18-sha512", //is not implemented by x/crypto/ssh
			"diffie-hellman-group-exchange-sha1",
			"diffie-hellman-group14-sha256",
			"diffie-hellman-group14-sha1",
			"diffie-hellman-group1-sha1",
		},
		Ciphers: append(append([]string{}, opensshCiphers...), "aes128-cbc",
			// "aes192-cbc", //is not implemented by x/crypto/ssh
			// "aes256-cbc", //is not implemented by x/crypto/ssh
			// "blowfish-cbc", //is not implemented by x/crypto/ssh
			// "cast128-cbc", //is not implemented by x/crypto/ssh
			"3des-cbc"),
		Macs: opensshMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_7.9p1
	{
		Name:          "debian-10",
		ServerVersion: "SSH-2.0-OpenSSH_7.9p1 Debian-10",
		LoginBanner:   "Debian GNU/Linux 10\n\nAuthorized users only.\n",
		HostKeyType:   "rsa",
		Kex:           opensshLegacyKex,
		Ciphers:       opensshCiphers,
		Macs:          opensshMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_8.2p1
	{
		Name:          "ubuntu-20.04",
		ServerVersion: "SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5",
		LoginBanner:   "Ubuntu 20.04.6 LTS\n\nUnauthorized access prohibited.\n",
		HostKeyType:   "ed25519",
		Kex:           opensshKex,
		Ciphers:       opensshCiphers,
		Macs:          opensshMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_9.6
	{
		Name:          "ubuntu-24.04",
		ServerVersion: "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.14",
		LoginBanner:   "Ubuntu 24.04.1 LTS\n\nUnauthorized access prohibited.\n",
		HostKeyType:   "ed25519",
		Kex:           opensshKex,
		Ciphers:       rhelCiphers,
		Macs:          rhelMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_8.4p1
	{
		Name:          "debian-11",
		ServerVersion: "SSH-2.0-OpenSSH_8.4p1 Debian-5+deb11u3",
		LoginBanner:   "Debian GNU/Linux 11\n\nAuthorized users only.\n",
		HostKeyType:   "ed25519",
		Kex:           opensshKex,
		Ciphers:       opensshCiphers,
		Macs:          opensshMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_8.7
	{
		// RHEL family: the system-wide crypto policy replaces the OpenSSH defaults with a shorter list.
		Name:          "almalinux-9",
		ServerVersion: "SSH-2.0-OpenSSH_8.7",
		LoginBanner:   "AlmaLinux 9.4 (Seafoam Ocelot)\n\nAuthorized users only. All activity may be monitored and reported.\n",
		HostKeyType:   "ed25519",
		Kex: []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp256",
			"ecdh-sha2-nistp384",
			"ecdh-sha2-nistp521",
			"diffie-hellman-group-exchange-sha256",
			"diffie-hellman-group14-sha256",
			"diffie-hellman-group16-sha512",
			// "diffie-hellman-group18-sha512", //is not implemented by x/crypto/ssh
		},
		Ciphers: rhelCiphers,
		Macs:    rhelMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-OpenSSH_9.6
	{
		Name:          "alpine",
		ServerVersion: "SSH-2.0-OpenSSH_9.6",
		LoginBanner:   "Welcome to Alpine 3.19!\n\nUnauthorized access is prohibited.\n",
		HostKeyType:   "ed25519",
		Kex:           opensshKex,
		Ciphers:       rhelCiphers,
		Macs:          rhelMacs,
	},

	// https://www.shodan.io/search?query=port%3A22+SSH-2.0-dropbear_2019.78
	{
		// Dropbear only partly matches: kexguess2@matt.ucc.asn.au cannot be offered.
		Name:          "dropbear",
		ServerVersion: "SSH-2.0-dropbear_2019.78",
		LoginBanner:   "Welcome to Dropbear SSH Server\n\nUnauthorized access is prohibited.\n",
		HostKeyType:   "rsa",
		Kex: []string{
			"curve25519-sha256",
			"curve25519-sha256@libssh.org",
			"ecdh-sha2-nistp521",
			"ecdh-sha2-nistp384",
			"ecdh-sha2-nistp256",
			"diffie-hellman-group14-sha256",
			"diffie-hellman-group14-sha1",
			// "kexguess2@matt.ucc.asn.au", //is not implemented by x/crypto/ssh
		},
		Ciphers: []string{
			"aes128-ctr",
			"aes256-ctr",
			"aes128-cbc",
			// "aes256-cbc", //is not implemented by x/crypto/ssh
			// "3des-ctr", //is not implemented by x/crypto/ssh
			"3des-cbc",
		},
		Macs: []string{
			// "hmac-sha1-96",
			"hmac-sha2-256",
			"hmac-sha1",
		},
	},
}

// profileNames lists the names FORCE_SSH_PROFILE accepts.
func profileNames() []string {
	names := make([]string, len(serverProfiles))
	for i, p := range serverProfiles {
		names[i] = p.Name
	}
	return names
}

var warnUnknownProfileOnce sync.Once

func getServerProfile(host string) serverProfile {
	// Allow forcing a specific profile, by its name (see serverProfiles), for testing
	if forceProfile := os.Getenv("FORCE_SSH_PROFILE"); forceProfile != "" {
		for i, profile := range serverProfiles {
			if strings.EqualFold(profile.Name, strings.TrimSpace(forceProfile)) {
				logrus.WithField("forced_profile", profile.Name).Warn("FORCE_SSH_PROFILE active")
				return serverProfiles[i]
			}
		}
		warnUnknownProfileOnce.Do(func() {
			logrus.WithFields(logrus.Fields{"value": forceProfile, "known": profileNames()}).Warn("FORCE_SSH_PROFILE matches no profile, ignored")
		})
	}
	// Create a deterministic seed from "profile:" plus host, computes an HMAC-SHA256 and interprets its first eight bytes as an int64.
	// Index selects the profile at that position in the slice’s declared order.
	// Selection is deterministic for the same host, key, and list order.
	seed := HashToInt64([]byte("profile:"+host), []byte(sshd_key_key))
	return serverProfiles[profileIndex(seed, len(serverProfiles))]
}

// profileIndex maps a seed to an index in [0, n). It works on the unsigned value, so negative seeds, including math.MinInt64 (which cannot be negated), always give a valid index.
func profileIndex(seed int64, n int) int {
	return int(uint64(seed) % uint64(n))
}

func makeSSHConfig(conn net.Conn) (ssh.ServerConfig, error) {
	state := &authState{}
	// per‑local host profile
	//	profile := getServerProfile(host)
	// per‑IP profile
	//	profile := getServerProfile(conn.RemoteAddr().String())

	var actualHostKeyType string
	// Determine the key for profile lookup
	profileKey := resolveProfileKey(profileScope, conn)

	profile := getServerProfile(profileKey)

	config := ssh.ServerConfig{
		NoClientAuth: false,

		PasswordCallback: func(conn ssh.ConnMetadata, password []byte) (*ssh.Permissions, error) {
			state.attempts++

			base := time.Duration(200*state.attempts) * time.Millisecond
			jitter := time.Duration(rand.Intn(700)) * time.Millisecond
			time.Sleep(base + jitter)

			var loggedPassword any = password
			// This will convert bytes to string if logClearPassword is true, otherwise it will log the byte slice (which will be base64 encoded if LogClearPassword is false)
			if logClearPassword {
				loggedPassword = loggableText(string(password)) // \xNN escapes instead of U+FFFD
			}

			ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())

			// Binary blobs (exploit / fuzzing payloads in the user or password field) are logged, but they are probes, not password attempts: counted separately and never reported.
			probe := isBinaryProbe(conn.User()) || isBinaryProbe(string(password))
			if probe {
				stats.SSHProbes.Add(1)
			} else {
				stats.SSHPasswords.Add(1)
			}
			logger.WithFields(logParameters(conn)).
				WithFields(logrus.Fields{
					"password":        loggedPassword,
					"server_key_type": actualHostKeyType,
					"server_name":     profile.Name,
				}).Log(attemptLogLevel(ip), "Request with password")

			// Abuse reporting. Text is escaped like in the log.
			if err == nil && reportableIP(ip) && !probe {
				abuseReporter.RecordFailure(
					ip,
					"SSH",
					loggableText(conn.User()),
					loggableText(string(password)),
				)
			}

			return nil, errAuthenticationFailed
		},

		PublicKeyCallback: func(conn ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			state.attempts++

			base := time.Duration(200*state.attempts) * time.Millisecond
			jitter := time.Duration(rand.Intn(400)) * time.Millisecond
			time.Sleep(base + jitter)

			ip, _, err := net.SplitHostPort(conn.RemoteAddr().String())

			stats.SSHKeys.Add(1)
			logger.WithFields(logParameters(conn)).
				WithFields(logrus.Fields{
					"keytype":         key.Type(),
					"fingerprint":     ssh.FingerprintSHA256(key),
					"server_key_type": actualHostKeyType,
					"server_name":     profile.Name,
				}).Log(attemptLogLevel(ip), "Request with key")

			// AbuseIPDB reporting.
			// Password attempts and public-key attempts both count toward the same IP threshold
			if err == nil && reportableIP(ip) && !isBinaryProbe(conn.User()) {
				abuseReporter.RecordKeyFailure(
					ip,
					"SSH",
					loggableText(conn.User()),
					key.Type(),
					ssh.FingerprintSHA256(key),
				)
			}

			return nil, errAuthenticationFailed
		},

		ServerVersion: profile.ServerVersion,
		MaxAuthTries:  maxAuthTries + rand.Intn(5),
		Config: ssh.Config{
			KeyExchanges: profile.Kex,
			Ciphers:      profile.Ciphers,
			MACs:         profile.Macs,
		},
	}

	// 🔐 Banner only if enabled
	if sendBanner {
		config.BannerCallback = func(conn ssh.ConnMetadata) string {
			time.Sleep(time.Duration(100+rand.Intn(200)) * time.Millisecond)
			return profile.LoginBanner
		}
	}

	// Generate host keys with OpenSSH-like ordering
	var signers []ssh.Signer

	// Generate primary host key signer
	primarySigner, err := getHostKeySigner(profileKey, profile.HostKeyType)
	if err != nil {
		return ssh.ServerConfig{}, fmt.Errorf("host key for profile %q: %w", profileKey, err)
	}

	primaryType := primarySigner.PublicKey().Type()

	// ED25519 first if available
	if primaryType == "ssh-ed25519" {
		signers = append(signers, primarySigner)

		if rsaSigner, err := getHostKeySigner(profileKey, "rsa"); err == nil {
			signers = append(signers, rsaSigner)
		}
	} else {
		// RSA primary
		signers = append(signers, primarySigner)

		if edSigner, err := getHostKeySigner(profileKey, "ed25519"); err == nil {
			signers = append(signers, edSigner)
		}
	}

	// Add keys to config in correct order
	for _, s := range signers {
		config.AddHostKey(s)
	}

	// capture primary type for logging
	actualHostKeyType = primaryType

	return config, nil
}

// serveSSHConn counts and logs a freshly accepted SSH connection and handles it in the background.
// The open-connection gauge is raised here, before the (possibly slow) host key setup, so it covers the whole time the socket is open, and lowered when the handler returns.
func serveSSHConn(conn net.Conn) {
	stats.SSHConnections.Add(1)
	open := &stats.OpenSSH
	open.Add(1)

	connFields := connLogParameters(conn)
	src, _ := connFields["src"].(string)
	logger.WithFields(withReputation(connFields)).Log(connLogLevel(src), "SSH connection")

	limitedConn := newRateLimitedConn(conn, rate)
	// Host key generation can take seconds (RSA), so it happens in the connection's goroutine and never blocks the accept loop.
	go func() {
		defer open.Add(-1)
		config, err := makeSSHConfig(conn)
		if err != nil {
			logger.WithFields(connFields).WithError(err).Error("Cannot set up SSH host keys, closing connection")
			conn.Close()
			return
		}
		handleConnection(limitedConn, &config)
	}()
}

// sshConnTimeout bounds the whole SSH handshake and authentication phase. Without it a client that connects and then
// stays silent would hold a goroutine, a socket and a host key forever. Variable so tests can shorten it.
var sshConnTimeout = 2 * time.Minute

func handleConnection(conn net.Conn, config *ssh.ServerConfig) {
	// Random early disconnect (~10%)
	if simulatedDropOneIn > 0 && rand.Intn(simulatedDropOneIn) == 0 {
		stats.DroppedConnections.Add(1)
		dropFields := connLogParameters(conn)
		src, _ := dropFields["src"].(string)
		logger.WithFields(dropFields).
			Log(connLogLevel(src), "Connection dropped (simulated network issue)")
		conn.Close()
		return
	}

	// Simulate OpenSSH banner timing
	time.Sleep(time.Duration(20+rand.Intn(120)) * time.Millisecond)

	_ = conn.SetDeadline(time.Now().Add(sshConnTimeout))

	_, _, _, err := ssh.NewServerConn(conn, config)
	if err == nil {
		// This should never happen because auth never succeeds. Do not panic: this runs in a connection goroutine and would take the whole honeypot down.
		logger.WithFields(connLogParameters(conn)).Error("Successful login? why!?")
		conn.Close()
	}
	// err != nil: auth failed, the client left or the deadline passed. Expected behavior.
}

func init() {
	logrus.SetFormatter(&logrus.JSONFormatter{})

	// Read LOG_LEVEL variable to give user control on a log level
	level, err := logrus.ParseLevel(strings.ToLower(os.Getenv("LOG_LEVEL")))
	if err != nil {
		level = logrus.InfoLevel
	}
	logrus.SetLevel(level)

	// Log destination: LOG_TO=console (default), file or both. Until the startup message is out, everything is also written to the console (see logOutputs), so the configuration is always visible there; afterwards only LOG_TO decides.
	logFilePath := startup.GetEnvWithDefault("LOG_FILE_PATH", "/var/log/ssh-auth-logger.log")
	// On the console, info and debug lines go to stdout, warnings and above to stderr; a log file gets both.
	logOut, err := common.SetupLogOutput(startup.GetEnvWithDefault("LOG_TO", common.LogToConsole), logFilePath, os.Stdout, os.Stderr)
	if err != nil {
		logrus.Fatal(err)
	}
	logDest = logOut
	logOut.UseStartup(logrus.StandardLogger())

	telnetBind = startup.GetEnvWithDefault("TELNET_BIND", ":23")

	sshd_bind = startup.GetEnvWithDefault("SSHD_BIND", ":22")

	// Host keys are predictable for anyone running defaults. That makes the honeypot fingerprintable.
	// Generate random seed if nothing provided
	sshd_key_key = startup.GetEnvWithDefault("SSHD_KEY_KEY", fmt.Sprintf("%016x%016x", rand.Uint64(), rand.Uint64()))

	rateStr := startup.GetEnvWithDefault("SSHD_RATE", "450") // default rate is 450 bytes per second very slow...
	rate, err = strconv.Atoi(rateStr)
	if err != nil || rate <= 0 {
		logrus.Fatal("Invalid SSHD_RATE environment variable")
	}

	telnetRateStr := startup.GetEnvWithDefault("TELNET_RATE", "100") // Could be slower than SSH. Default is 100 bytes per second.
	telnetRate, err = strconv.Atoi(telnetRateStr)
	if err != nil || telnetRate <= 0 {
		logrus.Fatal("Invalid TELNET_RATE environment variable")
	}

	// Disable random rate adjustment on start to reduce detection. Per default it is off. We will add some extra to any rate was set.
	useExactRateStr := startup.GetEnvWithDefault("USE_EXACT_RATE", "false")
	useExactRate = useExactRateStr == "1" || strings.EqualFold(useExactRateStr, "true") || strings.EqualFold(useExactRateStr, "yes")

	// Random rate adjustment on start to reduce detection.
	if !useExactRate {
		rate += rand.Intn(301) - 50       // Between -50 and +250 bytes per second.
		telnetRate += rand.Intn(121) - 20 // Between -20 and +100 bytes per second.
		// Ensure rates never become zero or negative after adjustment.
		if rate < 1 {
			rate = 1
		}
		if telnetRate < 1 {
			telnetRate = 1
		}
	}

	maxAuthTriesStr := startup.GetEnvWithDefault("SSHD_MAX_AUTH_TRIES", "6") // default amount of tries is 6.
	maxAuthTries, err = strconv.Atoi(maxAuthTriesStr)
	if err != nil {
		logrus.Fatal("Invalid SSHD_MAX_AUTH_TRIES environment variable")
	}

	rsaBitsStr := startup.GetEnvWithDefault("SSHD_RSA_BITS", "3072")
	rsaBits, err = strconv.Atoi(rsaBitsStr)
	if err != nil || rsaBits < 2048 || rsaBits%2 != 0 {
		logrus.Fatal("Invalid SSHD_RSA_BITS (must be an even number >= 2048)")
	}

	// Please refer to resolveProfileKey description
	profileScope = startup.GetEnvWithDefault("SSHD_PROFILE_SCOPE", "host")

	// Banner sending option
	sendBannerStr := startup.GetEnvWithDefault("SSHD_SEND_BANNER", "false")
	sendBanner = sendBannerStr == "1" || strings.EqualFold(sendBannerStr, "true") || strings.EqualFold(sendBannerStr, "yes")

	logClearPasswordStr := startup.GetEnvWithDefault("SSHD_LOG_CLEAR_PASSWORD", "true")
	logClearPassword = logClearPasswordStr == "1" || strings.EqualFold(logClearPasswordStr, "true") || strings.EqualFold(logClearPasswordStr, "yes")

	telnetLogClearPasswordStr := startup.GetEnvWithDefault("TELNET_LOG_CLEAR_PASSWORD", "true")
	telnetLogClearPassword = telnetLogClearPasswordStr == "1" || strings.EqualFold(telnetLogClearPasswordStr, "true") || strings.EqualFold(telnetLogClearPasswordStr, "yes")

	// Connections from private IPs are logged as warnings and their login attempts as errors, unless this is set.
	logPrivateIPsAsUsualStr := startup.GetEnvWithDefault("LOG_PRIVATE_IPS_AS_USUAL", "false")
	logPrivateIPsAsUsual = logPrivateIPsAsUsualStr == "1" || strings.EqualFold(logPrivateIPsAsUsualStr, "true") || strings.EqualFold(logPrivateIPsAsUsualStr, "yes")

	// Comma-separated list of allowed fields, "" means all, " " means none
	logsEnv := startup.GetEnvWithDefault("LOG_FILTER", "")

	// Configure Host key cache TTL
	hostKeyCacheTTLStr := startup.GetEnvWithDefault("SSHD_HOST_KEY_CACHE_TTL", "24h")
	hostKeyCacheTTL, err = time.ParseDuration(hostKeyCacheTTLStr)
	if err != nil || hostKeyCacheTTL <= 0 {
		logrus.Fatal("Invalid SSHD_HOST_KEY_CACHE_TTL")
	}

	// Configure cache cleanup interval
	hostKeyCacheCleanupStr := startup.GetEnvWithDefault("SSHD_HOST_KEY_CACHE_CLEANUP", "1h")
	hostKeyCacheCleanup, err = time.ParseDuration(hostKeyCacheCleanupStr)
	if err != nil || hostKeyCacheCleanup <= 0 {
		logrus.Fatal("Invalid SSHD_HOST_KEY_CACHE_CLEANUP")
	}

	hostKeys = newHostKeyCache(
		hostKeyCacheTTL,
		hostKeyCacheCleanup,
	)

	// Abuse reporting: shared ABUSE_* settings plus one section per backend (AbuseIPDB, DShield, ...). See internal/abuse.
	var abuseStartupFields logrus.Fields
	abuseReporter, abuseStartupFields = abuse.Setup(abuse.Options{
		Logger:    logger,
		Getenv:    startup.GetEnvWithDefault,
		UserAgent: appName + "/" + appVersion,
	})

	// Optional REST endpoint with live statistics (disabled unless STATS_BIND is set).
	statsBind = startup.GetEnvWithDefault("STATS_BIND", "")
	statsToken = startup.GetEnvWithDefault("STATS_TOKEN", "")

	// Build static ssh part for startup output
	sshFields := logrus.Fields{
		// Always displayed
		"SSHD_BIND":    sshd_bind,
		"SSHD_KEY_KEY": sshd_key_key,
		"SSHD_RATE":    rate,
	}
	// Only displayed when different from defaults
	startup.AddIfNotDefault(sshFields, "SSHD_SEND_BANNER", sendBanner, false)
	startup.AddIfNotDefault(sshFields, "SSHD_MAX_AUTH_TRIES", maxAuthTries, 6)
	startup.AddIfNotDefault(sshFields, "SSHD_RSA_BITS", rsaBits, 3072)
	startup.AddIfNotDefault(sshFields, "SSHD_PROFILE_SCOPE", profileScope, "host")
	startup.AddIfNotDefault(sshFields, "SSHD_LOG_CLEAR_PASSWORD", logClearPassword, true)
	startup.AddIfNotDefault(sshFields, "SSHD_HOST_KEY_CACHE_TTL", hostKeyCacheTTLStr, "24h")
	startup.AddIfNotDefault(sshFields, "SSHD_HOST_KEY_CACHE_CLEANUP", hostKeyCacheCleanupStr, "1h")
	startup.AddIfNotDefault(sshFields, "USE_EXACT_RATE", useExactRate, false)

	// Build static telnet part for startup output
	telnetFields := logrus.Fields{
		"TELNET_BIND": telnetBind,
		"TELNET_RATE": telnetRate,
	}
	// Only displayed when different from defaults
	startup.AddIfNotDefault(telnetFields, "TELNET_LOG_CLEAR_PASSWORD", telnetLogClearPassword, true)

	// Build static Logging part for startup output
	loggingFields := logrus.Fields{
		"LOG_TO": logOut.Mode,
	}
	// Only displayed when different from defaults
	if logOut.Mode != common.LogToConsole {
		// The path only matters when a file is used. Its default is not "", so it cannot go through AddIfNotDefault.
		loggingFields["LOG_FILE_PATH"] = logFilePath
	}
	startup.AddIfNotDefault(loggingFields, "LOG_FILTER", logsEnv, "")
	startup.AddIfNotDefault(loggingFields, "LOG_PRIVATE_IPS_AS_USUAL", logPrivateIPsAsUsual, false)

	// Build static Stats part for startup output
	statsFields := logrus.Fields{
		"STATS_TOKEN": statsToken != "", // never log the token itself
	}
	// Only displayed when different from defaults
	startup.AddIfNotDefault(statsFields, "STATS_BIND", statsBind, "")

	// Show Configuration on Startup
	startupFields := logrus.Fields{
		"app": logrus.Fields{
			"version":     appVersion,
			"build":       shortBuild(appBuild),
			"name":        appName,
			"license":     appLicense,
			"source_code": appSource,
		},
		"ssh":     sshFields,
		"telnet":  telnetFields,
		"stats":   statsFields,
		"logging": loggingFields,
	}
	// Only show abuse reporting configuration when at least one backend is enabled.
	for k, v := range abuseStartupFields {
		startupFields[k] = v
	}
	logrus.WithFields(startupFields).Info("Starting SSH Auth Logger")

	// Startup is done: from here on only the destination chosen with LOG_TO is used.
	logOut.UseRuntime(logrus.StandardLogger())

	// Configure allowed log fields from environment variable
	applyLogFilter(logsEnv)
}

// applyLogFilter restricts the structured log fields to the comma-separated names in filter (LOG_FILTER). An empty filter leaves the logger as it is: everything is logged.
func applyLogFilter(filter string) {
	if filter == "" {
		return
	}
	allowedLogFields = common.ParseAllowedFields(filter)
	if len(allowedLogFields) == 0 {
		logrus.Warn("LOG_FILTER has no usable field names; no structured fields will be logged")
	}
	logrus.SetFormatter(&common.FilteredJSONFormatter{
		Allowed: allowedLogFields,
		Base: &logrus.JSONFormatter{
			TimestampFormat: time.RFC3339Nano,
		},
	})
}

// shortBuild returns the first 8 characters of the build id (a commit hash), or all of it if it is shorter.
func shortBuild(build string) string {
	if len(build) > 8 {
		return build[:8]
	}
	return build
}

// startStatsEndpoint starts the REST statistics endpoint on bind. Nothing is started if bind is empty. It returns the address it listens on.
func startStatsEndpoint(bind string) (net.Addr, error) {
	if bind == "" {
		return nil, nil
	}
	_, addr, err := common.ServeStats(bind, common.StatsHandler(func() common.Snapshot {
		return stats.Snapshot(appName, abuseReporter, time.Now())
	}, statsToken))
	if err != nil {
		return nil, err
	}
	logrus.WithField("address", addr.String()).Debug("Statistics endpoint listening on /stats")
	return addr, nil
}

// acceptLoop accepts connections until the listener is closed.
func acceptLoop(name string, socket net.Listener, handle func(net.Conn)) {
	for {
		conn, err := socket.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			logrus.WithError(err).Warnf("%s listener accept failed", name)
			time.Sleep(acceptRetryDelay) // e.g. out of file descriptors: do not spin and flood the log
			continue
		}
		handle(conn)
	}
}

// run starts the statistics endpoint and the SSH and Telnet listeners, then blocks until a signal arrives on sigs. It logs the run statistics, lets the abuse backends send what they have queued and calls exit(0). An error is returned if a listener cannot be started: the honeypot is useless without its ports. The listeners are closed when run returns.
func run(sigs <-chan os.Signal, exit func(int)) error {
	// REST statistics endpoint
	if _, err := startStatsEndpoint(statsBind); err != nil {
		return fmt.Errorf("cannot start statistics endpoint (STATS_BIND): %w", err)
	}

	sshSocket, err := net.Listen("tcp", sshd_bind)
	if err != nil {
		return fmt.Errorf("cannot listen for SSH on %s: %w", sshd_bind, err)
	}
	defer sshSocket.Close()

	telnetSocket, err := net.Listen("tcp", telnetBind)
	if err != nil {
		return fmt.Errorf("cannot listen for Telnet on %s: %w", telnetBind, err)
	}
	defer telnetSocket.Close()

	go acceptLoop("SSH", sshSocket, serveSSHConn)
	go acceptLoop("Telnet", telnetSocket, func(conn net.Conn) { go handleTelnetConnection(conn) })

	// Block until SIGTERM/SIGINT, then log the run statistics and exit.
	// Before exiting, backends that batch their reports (OTX) send what they have collected, otherwise it would be lost.
	common.HandleShutdown(sigs, logDest.Startup, appName, stats, abuseReporter, func(code int) {
		abuseReporter.Flush(shutdownFlushTimeout)
		exit(code)
	})
	return nil
}

func main() {
	if err := run(common.NotifyShutdown(), os.Exit); err != nil {
		logrus.Fatal(err)
	}
}
