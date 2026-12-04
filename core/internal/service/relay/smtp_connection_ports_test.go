package relay_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/smtp"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	relayapi "billionmail-core/api/relay/v1"
	relayctrl "billionmail-core/internal/controller/relay"
	"billionmail-core/internal/service/mail_service"
	"billionmail-core/internal/service/public"
	"billionmail-core/internal/service/relay"
)

const (
	fixtureUser = "relay-test"
	fixturePass = "fixture-pass"
)

func cacheEnglish() {
	// Skip the DB language lookup so connection failures stay local.
	public.SetCache("language", "en", 3600)
}

// TestStdlibSMTPDialHangsOnImplicitTLS shows the mechanism: net/smtp.Dial has
// no read deadline and blocks in ReadResponse(220) while an implicit TLS
// server waits for a ClientHello.
func TestStdlibSMTPDialHangsOnImplicitTLS(t *testing.T) {
	cacheEnglish()
	cert := newTestCert(t)
	srv, err := startSMTPServer("127.0.0.1:2466", modeImplicit, cert, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer srv.close()

	start := time.Now()
	done := make(chan error, 1)
	go func() {
		client, err := smtp.Dial(srv.addr)
		if client != nil {
			client.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		t.Fatalf("smtp.Dial returned in %s, want a hang; err=%v", time.Since(start), err)
	case <-time.After(3 * time.Second):
		fmt.Printf("CASE stdlib smtp.Dial implicit-tls port=2466 elapsed=%s hung=true\n", time.Since(start).Round(time.Millisecond))
		srv.closeConns()
		select {
		case err := <-done:
			fmt.Printf("CASE stdlib smtp.Dial unblocked_after_close elapsed=%s err=%v\n", time.Since(start).Round(time.Millisecond), err)
		case <-time.After(3 * time.Second):
			t.Fatal("smtp.Dial still blocked after the server connection was closed")
		}
	}
}

func TestOpenListenerErrorDoesNotStopCaller(t *testing.T) {
	cert := newTestCert(t)
	redir := &portRedirect{}
	first := openListener(cert, redir, "2465", modePlain, 0)
	if first.err != nil {
		t.Fatal(first.err)
	}
	defer first.close()
	second := openListener(cert, redir, "2465", modePlain, 0)
	if second.err == nil {
		second.close()
		t.Fatal("second bind of 2465 should fail and return")
	}
	fmt.Printf("BIND logical=2465 via=failed-isolated err=%v\n", second.err)
}

func TestSmtpConnectionPortModes(t *testing.T) {
	cacheEnglish()
	cert := newTestCert(t)
	// Client Port stays "25" / "465" / "587" so those protocol branches run.
	// If this process cannot bind those ports, the listener moves to a high
	// port and the dial hook follows it. One bind failure does not stop the
	// rest of the matrix.
	redir := &portRedirect{}
	mail_service.SetTestDialAddress(redir.hook)
	t.Cleanup(func() { mail_service.SetTestDialAddress(nil) })

	implicit465 := openListener(cert, redir, "465", modeImplicit, 0)
	starttls587 := openListener(cert, redir, "587", modeStartTLS, 0)
	plain25 := openListener(cert, redir, "25", modePlain, 0)
	implicit2465 := openListener(cert, redir, "2465", modeImplicit, 0)
	plain2525 := openListener(cert, redir, "2525", modePlain, 0)
	delayed := openListener(cert, redir, "2530", modePlain, 1500*time.Millisecond)
	silent := openListener(cert, redir, "2448", modeSilent, 0)
	blackhole := openListener(cert, redir, "2449", modeBlackhole, 0)
	defer func() {
		implicit465.close()
		starttls587.close()
		plain25.close()
		implicit2465.close()
		plain2525.close()
		delayed.close()
		silent.close()
		blackhole.close()
	}()

	t.Run("465 implicit tls succeeds", func(t *testing.T) {
		if err := implicit465.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, implicit465.srv, "465", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("port 465 implicit TLS should succeed quickly, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("587 starttls succeeds", func(t *testing.T) {
		if err := starttls587.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, starttls587.srv, "587", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("port 587 STARTTLS should succeed quickly, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("25 plaintext succeeds", func(t *testing.T) {
		if err := plain25.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, plain25.srv, "25", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("port 25 plaintext should succeed quickly, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("2525 plaintext succeeds", func(t *testing.T) {
		if err := plain2525.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, plain2525.srv, "2525", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("plaintext on a non-standard port should still succeed, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("2465 implicit tls", func(t *testing.T) {
		if err := implicit2465.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, implicit2465.srv, "2465", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("port 2465 implicit TLS should succeed within 5s, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
		if elapsed > 5*time.Second {
			t.Fatalf("port 2465 took %s", elapsed)
		}
	})

	t.Run("2465 bad auth", func(t *testing.T) {
		if err := implicit2465.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 5*time.Second, implicit2465.srv, "2465", fixtureUser, "wrong-pass")
		if hung || res == nil || res.Success {
			t.Fatalf("bad auth on 2465 should be a fast error, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
		if !strings.Contains(res.Message, "535") && !strings.Contains(strings.ToLower(res.Message), "auth") {
			t.Fatalf("expected an auth error, got %q", res.Message)
		}
	})

	t.Run("unreachable", func(t *testing.T) {
		res, hung, elapsed := runTest(t, 5*time.Second, nil, "25991", fixtureUser, fixturePass)
		if hung || res == nil || res.Success {
			t.Fatalf("unreachable port should fail fast, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
		if !strings.Contains(strings.ToLower(res.Message), "refused") && !strings.Contains(strings.ToLower(res.Message), "connect") {
			t.Fatalf("expected a dial error, got %q", res.Message)
		}
	})

	t.Run("465 against plaintext is a tls error", func(t *testing.T) {
		implicit465.close()
		plainOn465 := openListener(cert, redir, "465", modePlain, 0)
		if plainOn465.err != nil {
			t.Fatal(plainOn465.err)
		}
		defer plainOn465.close()
		res, hung, elapsed := runTest(t, 5*time.Second, plainOn465.srv, "465", fixtureUser, fixturePass)
		if hung || res == nil || res.Success {
			t.Fatalf("port 465 must stay implicit TLS and fail against plaintext, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
		low := strings.ToLower(res.Message)
		if !strings.Contains(low, "tls") && !strings.Contains(low, "handshake") {
			t.Fatalf("expected a TLS handshake error, got %q", res.Message)
		}
	})

	t.Run("delayed plaintext banner still succeeds", func(t *testing.T) {
		if err := delayed.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 8*time.Second, delayed.srv, "2530", fixtureUser, fixturePass)
		if hung || res == nil || !res.Success {
			t.Fatalf("slow plaintext banner should fall back to plaintext and succeed, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("silent nonstandard port errors", func(t *testing.T) {
		if err := silent.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 15*time.Second, silent.srv, "2448", fixtureUser, fixturePass)
		if hung || res == nil || res.Success {
			t.Fatalf("silent peer should return an error, not hang, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
		if elapsed > 15*time.Second {
			t.Fatalf("silent peer took %s", elapsed)
		}
	})

	t.Run("blackhole nonstandard port errors", func(t *testing.T) {
		if err := blackhole.err; err != nil {
			t.Fatal(err)
		}
		res, hung, elapsed := runTest(t, 15*time.Second, blackhole.srv, "2449", fixtureUser, fixturePass)
		if hung || res == nil || res.Success {
			t.Fatalf("blackhole peer should return an error, not hang, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("587 against implicit tls does not succeed", func(t *testing.T) {
		starttls587.close()
		implicit587 := openListener(cert, redir, "587", modeImplicit, 0)
		if implicit587.err != nil {
			t.Fatal(implicit587.err)
		}
		defer implicit587.close()
		res, hung, elapsed := runTest(t, 15*time.Second, implicit587.srv, "587", fixtureUser, fixturePass)
		if hung || res == nil || res.Success {
			t.Fatalf("port 587 must stay STARTTLS and return an error against implicit TLS, hung=%v elapsed=%s res=%+v", hung, elapsed, res)
		}
	})

	t.Run("controller 2465", func(t *testing.T) {
		start := time.Now()
		type out struct {
			res   *relayapi.TestSmtpConnectionRes
			err   error
			panic any
		}
		ch := make(chan out, 1)
		go func() {
			defer func() {
				if rec := recover(); rec != nil {
					ch <- out{panic: rec}
				}
			}()
			c := &relayctrl.ControllerV1{}
			res, err := c.TestSmtpConnection(context.Background(), &relayapi.TestSmtpConnectionReq{
				RelayHost:    "127.0.0.1",
				RelayPort:    "2465",
				AuthUser:     fixtureUser,
				AuthPassword: fixturePass,
			})
			ch <- out{res: res, err: err}
		}()
		select {
		case got := <-ch:
			elapsed := time.Since(start)
			if got.panic != nil {
				// WriteLog runs only after TestSmtpConnection returns success,
				// and it panics when this process has no database config.
				fmt.Printf("CASE controller port=2465 elapsed=%s hung=false smtp_reached_success_path=true panic=%v\n", elapsed.Round(time.Millisecond), got.panic)
				if !strings.Contains(fmt.Sprint(got.panic), "database") {
					t.Fatalf("unexpected controller panic after %s: %v", elapsed, got.panic)
				}
				if elapsed > 5*time.Second {
					t.Fatalf("controller reached the post-connect log only after %s", elapsed)
				}
				return
			}
			msg := ""
			success := false
			if got.res != nil {
				msg = got.res.Msg
				success = got.res.Success
			}
			fmt.Printf("CASE controller port=2465 elapsed=%s hung=false success=%v err=%v msg=%s\n", elapsed.Round(time.Millisecond), success, got.err, msg)
			if got.err != nil || got.res == nil || !got.res.Success {
				t.Fatalf("controller TestSmtpConnection should succeed, elapsed=%s err=%v res=%+v", elapsed, got.err, got.res)
			}
			if elapsed > 5*time.Second {
				t.Fatalf("controller took %s", elapsed)
			}
		case <-time.After(8 * time.Second):
			fmt.Printf("CASE controller port=2465 elapsed=%s hung=true\n", time.Since(start).Round(time.Millisecond))
			if implicit2465.srv != nil {
				implicit2465.srv.closeConns()
			}
			t.Fatal("controller TestSmtpConnection hung")
		}
	})
}

func runTest(t *testing.T, limit time.Duration, srv *smtpServer, port, user, pass string) (*relay.SmtpConnectionTestResult, bool, time.Duration) {
	t.Helper()
	start := time.Now()
	ch := make(chan *relay.SmtpConnectionTestResult, 1)
	go func() {
		ch <- relay.TestSmtpConnection("127.0.0.1", port, user, pass)
	}()
	var (
		res  *relay.SmtpConnectionTestResult
		hung bool
	)
	select {
	case res = <-ch:
	case <-time.After(limit):
		hung = true
		if srv != nil {
			srv.closeConns()
		}
		select {
		case res = <-ch:
		case <-time.After(5 * time.Second):
		}
	}
	elapsed := time.Since(start)
	msg := ""
	success := false
	var connMs int64
	if res != nil {
		msg = res.Message
		success = res.Success
		connMs = res.ConnectionTime
	}
	fmt.Printf("CASE port=%s elapsed=%s hung=%v success=%v connMs=%d msg=%s\n", port, elapsed.Round(time.Millisecond), hung, success, connMs, msg)
	return res, hung, elapsed
}

const (
	modeImplicit  = "implicit"
	modeStartTLS  = "starttls"
	modePlain     = "plain"
	modeSilent    = "silent"
	modeBlackhole = "blackhole"
)

type smtpServer struct {
	addr    string
	mode    string
	delay   time.Duration
	tlsConf *tls.Config
	ln      net.Listener
	stopped chan struct{}

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	once  sync.Once
}

// listenerResult is one fixture. err is set when it could not be started.
// A failure here is reported by the subtest that needs it, not by the parent.
type listenerResult struct {
	srv *smtpServer
	err error
}

func (r listenerResult) close() {
	if r.srv != nil {
		r.srv.close()
	}
}

// portRedirect maps a protocol port string onto the address that was actually
// bound. The client still passes Port "25", "465", or "587".
type portRedirect struct {
	mu sync.Mutex
	m  map[string]string
}

func (p *portRedirect) hook(_, port string) string {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		return ""
	}
	return p.m[port]
}

func (p *portRedirect) set(port, addr string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.m == nil {
		p.m = map[string]string{}
	}
	p.m[port] = addr
}

func (p *portRedirect) clear(port string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.m, port)
}

func openListener(cert tls.Certificate, redir *portRedirect, logicalPort, mode string, delay time.Duration) listenerResult {
	addr := net.JoinHostPort("127.0.0.1", logicalPort)
	srv, err := startSMTPServer(addr, mode, cert, delay)
	if err == nil {
		redir.clear(logicalPort)
		fmt.Printf("BIND logical=%s dial=%s mode=%s via=direct\n", logicalPort, srv.addr, mode)
		return listenerResult{srv: srv}
	}
	if !(isPrivilegedSMTPPort(logicalPort) && isBindPermission(err)) {
		fmt.Printf("BIND logical=%s mode=%s via=failed err=%v\n", logicalPort, mode, err)
		return listenerResult{err: err}
	}
	fmt.Printf("BIND logical=%s mode=%s via=permission err=%v\n", logicalPort, mode, err)
	srv, err = startSMTPServer("127.0.0.1:0", mode, cert, delay)
	if err != nil {
		fmt.Printf("BIND logical=%s mode=%s via=hook-failed err=%v\n", logicalPort, mode, err)
		return listenerResult{err: err}
	}
	redir.set(logicalPort, srv.addr)
	fmt.Printf("BIND logical=%s dial=%s mode=%s via=hook\n", logicalPort, srv.addr, mode)
	return listenerResult{srv: srv}
}

func isPrivilegedSMTPPort(port string) bool {
	switch port {
	case "25", "465", "587":
		return true
	default:
		return false
	}
}

func isBindPermission(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) {
		return true
	}
	return strings.Contains(strings.ToLower(err.Error()), "permission denied")
}

func startSMTPServer(addr, mode string, cert tls.Certificate, delay time.Duration) (*smtpServer, error) {
	tlsConf := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	}
	var (
		ln  net.Listener
		err error
	)
	if mode == modeImplicit {
		ln, err = tls.Listen("tcp", addr, tlsConf)
	} else {
		ln, err = net.Listen("tcp", addr)
	}
	if err != nil {
		return nil, err
	}
	s := &smtpServer{
		addr:    ln.Addr().String(),
		mode:    mode,
		delay:   delay,
		tlsConf: tlsConf,
		ln:      ln,
		stopped: make(chan struct{}),
		conns:   map[net.Conn]struct{}{},
	}
	go s.acceptLoop()
	return s, nil
}

func (s *smtpServer) acceptLoop() {
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			return
		}
		s.add(conn)
		go s.serve(conn)
	}
}

func (s *smtpServer) add(conn net.Conn) {
	s.mu.Lock()
	s.conns[conn] = struct{}{}
	s.mu.Unlock()
}

func (s *smtpServer) remove(conn net.Conn) {
	s.mu.Lock()
	delete(s.conns, conn)
	s.mu.Unlock()
}

func (s *smtpServer) closeConns() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for conn := range s.conns {
		_ = conn.Close()
	}
}

func (s *smtpServer) close() {
	s.once.Do(func() {
		close(s.stopped)
		_ = s.ln.Close()
		s.closeConns()
	})
}

func (s *smtpServer) serve(conn net.Conn) {
	defer conn.Close()
	defer s.remove(conn)

	if s.mode == modeSilent {
		_, _ = conn.Read(make([]byte, 1))
		return
	}
	if s.mode == modeBlackhole {
		// Accept and never speak, until the test closes the server.
		<-s.stopped
		return
	}
	if s.delay > 0 {
		// Client is blocked waiting for the banner, so a plain sleep is enough.
		time.Sleep(s.delay)
	}
	if err := writeSMTP(conn, "220 local.test ESMTP ready\r\n"); err != nil {
		return
	}

	if s.mode == modeStartTLS {
		line, err := readSMTPLine(conn)
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)
		if strings.HasPrefix(upper, "EHLO") || strings.HasPrefix(upper, "HELO") {
			if err = writeSMTP(conn, "250-local.test\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n"); err != nil {
				return
			}
		}
		line, err = readSMTPLine(conn)
		if err != nil || !strings.HasPrefix(strings.ToUpper(line), "STARTTLS") {
			_ = writeSMTP(conn, "500 expected STARTTLS\r\n")
			return
		}
		if err = writeSMTP(conn, "220 Ready to start TLS\r\n"); err != nil {
			return
		}
		tlsConn := tls.Server(conn, s.tlsConf)
		if err = tlsConn.Handshake(); err != nil {
			return
		}
		conn = tlsConn
		defer tlsConn.Close()
	}

	for {
		line, err := readSMTPLine(conn)
		if err != nil {
			return
		}
		upper := strings.ToUpper(line)
		switch {
		case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
			if err = writeSMTP(conn, "250-local.test\r\n250 AUTH PLAIN\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(upper, "AUTH"):
			if smtpAuthOK(line, fixtureUser, fixturePass) {
				if err = writeSMTP(conn, "235 2.7.0 Authentication successful\r\n"); err != nil {
					return
				}
				continue
			}
			_ = writeSMTP(conn, "535 5.7.8 Authentication failed\r\n")
			return
		case strings.HasPrefix(upper, "QUIT"):
			_ = writeSMTP(conn, "221 Bye\r\n")
			return
		default:
			if err = writeSMTP(conn, "250 OK\r\n"); err != nil {
				return
			}
		}
	}
}

func readSMTPLine(conn net.Conn) (string, error) {
	_ = conn.SetReadDeadline(time.Now().Add(20 * time.Second))
	var buf []byte
	b := []byte{0}
	for len(buf) < 8192 {
		_, err := conn.Read(b)
		if err != nil {
			return "", err
		}
		buf = append(buf, b[0])
		if b[0] == '\n' {
			return strings.TrimRight(string(buf), "\r\n"), nil
		}
	}
	return "", fmt.Errorf("smtp line too long")
}

func writeSMTP(conn net.Conn, s string) error {
	_ = conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := ioWrite(conn, s)
	return err
}

func ioWrite(conn net.Conn, s string) (int, error) {
	return conn.Write([]byte(s))
}

func smtpAuthOK(line, user, pass string) bool {
	parts := strings.SplitN(line, " ", 3)
	if len(parts) < 3 || !strings.EqualFold(parts[0], "AUTH") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[2]))
	if err != nil {
		return false
	}
	fields := bytes.Split(raw, []byte{0})
	return len(fields) == 3 && string(fields[1]) == user && string(fields[2]) == pass
}

func newTestCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "local.test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}
