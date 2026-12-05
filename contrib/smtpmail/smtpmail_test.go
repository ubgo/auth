package smtpmail_test

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ubgo/auth/contrib/smtpmail"
	"github.com/ubgo/auth/plugin/email"
)

// fakeServer is a small SMTP server on loopback that records what it got.
type fakeServer struct {
	ln       net.Listener
	tls      *tls.Config // nil: no TLS at all
	implicit bool        // TLS from the first byte
	starttls bool        // offers STARTTLS

	mu     sync.Mutex
	auth   string // the decoded AUTH PLAIN, "\x00user\x00pass"
	from   string
	rcpt   string
	data   string
	inTLS  bool
	served chan struct{}
}

// certificate makes a CA-less self-signed certificate for 127.0.0.1 and the
// client settings that trust it.
func certificate(t *testing.T) (*tls.Config, *tls.Config) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.example.com"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, IsCA: true,
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	server := &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}}}
	return server, &tls.Config{RootCAs: pool}
}

func newFake(t *testing.T, serverTLS *tls.Config, implicit, starttls bool) *fakeServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeServer{ln: ln, tls: serverTLS, implicit: implicit, starttls: starttls, served: make(chan struct{})}
	t.Cleanup(func() { _ = ln.Close() })
	go f.serveOne()
	return f
}

func (f *fakeServer) port() int { return f.ln.Addr().(*net.TCPAddr).Port }

// serveOne answers one connection.
func (f *fakeServer) serveOne() {
	defer close(f.served)
	conn, err := f.ln.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	if f.implicit {
		tc := tls.Server(conn, f.tls)
		if tc.Handshake() != nil {
			return
		}
		conn = tc
		f.inTLS = true
	}
	r, w := bufio.NewReader(conn), conn
	say := func(s string) { _, _ = w.Write([]byte(s + "\r\n")) }
	say("220 mail.example.com ESMTP")
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		cmd := strings.TrimRight(line, "\r\n")
		verb := strings.ToUpper(strings.SplitN(cmd, " ", 2)[0])
		switch verb {
		case "EHLO", "HELO":
			lines := []string{"250-mail.example.com"}
			if f.starttls && !f.inTLS {
				lines = append(lines, "250-STARTTLS")
			}
			lines = append(lines, "250 AUTH PLAIN")
			for _, l := range lines {
				say(l)
			}
		case "STARTTLS":
			say("220 go ahead")
			tc := tls.Server(conn, f.tls)
			if tc.Handshake() != nil {
				return
			}
			conn, f.inTLS = tc, true
			r, w = bufio.NewReader(conn), conn
		case "AUTH":
			parts := strings.Fields(cmd)
			raw, _ := base64.StdEncoding.DecodeString(parts[len(parts)-1])
			f.mu.Lock()
			f.auth = string(raw)
			f.mu.Unlock()
			say("235 ok")
		case "MAIL":
			f.mu.Lock()
			f.from = cmd
			f.mu.Unlock()
			say("250 ok")
		case "RCPT":
			f.mu.Lock()
			f.rcpt = cmd
			f.mu.Unlock()
			say("250 ok")
		case "DATA":
			say("354 go")
			var b strings.Builder
			for {
				l, err := r.ReadString('\n')
				if err != nil {
					return
				}
				if l == ".\r\n" {
					break
				}
				b.WriteString(l)
			}
			f.mu.Lock()
			f.data = b.String()
			f.mu.Unlock()
			say("250 queued")
		case "QUIT":
			say("221 bye")
			return
		default:
			say("250 ok")
		}
	}
}

func (f *fakeServer) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.served:
	case <-time.After(5 * time.Second):
		t.Fatal("the server never finished")
	}
}

// fakePassword is the made-up password the fake server checks.
var fakePassword = strings.Repeat("p", 12)

var verify = email.Mail{To: "alice@example.com", Subject: "Verify your email address — acme", Text: "Open this link:\nhttps://acme.example.com/verify?token=abc\n"}

// checkMessage decodes what the server got and compares it with verify.
func checkMessage(t *testing.T, f *fakeServer) {
	t.Helper()
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.from != "MAIL FROM:<no-reply@acme.example.com>" || f.rcpt != "RCPT TO:<alice@example.com>" {
		t.Fatalf("envelope %q %q", f.from, f.rcpt)
	}
	msg, err := mail.ReadMessage(strings.NewReader(f.data))
	if err != nil {
		t.Fatal(err)
	}
	subject, err := new(mime.WordDecoder).DecodeHeader(msg.Header.Get("Subject"))
	if err != nil || subject != verify.Subject {
		t.Fatalf("subject %q %v", subject, err)
	}
	if msg.Header.Get("From") != `"Acme" <no-reply@acme.example.com>` || msg.Header.Get("To") != "<alice@example.com>" || !strings.HasSuffix(msg.Header.Get("Message-ID"), "@acme.example.com>") {
		t.Fatalf("headers %v", msg.Header)
	}
	body := new(strings.Builder)
	b, _ := quotedprintableBody(msg)
	body.WriteString(b)
	if body.String() != strings.ReplaceAll(verify.Text, "\n", "\r\n") {
		t.Fatalf("body %q", body.String())
	}
}

func quotedprintableBody(msg *mail.Message) (string, error) {
	var b strings.Builder
	buf := make([]byte, 512)
	r := quotedprintable.NewReader(msg.Body)
	for {
		n, err := r.Read(buf)
		b.Write(buf[:n])
		if err != nil {
			if err.Error() == "EOF" {
				return b.String(), nil
			}
			return b.String(), err
		}
	}
}

func TestSendStartTLSWithAuth(t *testing.T) {
	serverTLS, clientTLS := certificate(t)
	f := newFake(t, serverTLS, false, true)
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: f.port(), Username: "acme", Password: fakePassword,
		From: "Acme <no-reply@acme.example.com>", TLSConfig: clientTLS})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), verify); err != nil {
		t.Fatal(err)
	}
	f.wait(t)
	f.mu.Lock()
	auth, inTLS := f.auth, f.inTLS
	f.mu.Unlock()
	if !inTLS || auth != "\x00acme\x00"+fakePassword {
		t.Fatalf("tls %v auth %q", inTLS, auth)
	}
	checkMessage(t, f)
}

func TestSendImplicitTLS(t *testing.T) {
	serverTLS, clientTLS := certificate(t)
	f := newFake(t, serverTLS, true, false)
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: f.port(), Security: smtpmail.ImplicitTLS,
		From: "Acme <no-reply@acme.example.com>", TLSConfig: clientTLS})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), verify); err != nil {
		t.Fatal(err)
	}
	f.wait(t)
	checkMessage(t, f)
}

func TestSendPlainToALoopbackRelay(t *testing.T) {
	f := newFake(t, nil, false, false)
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: f.port(), Security: smtpmail.None, From: "Acme <no-reply@acme.example.com>"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), verify); err != nil {
		t.Fatal(err)
	}
	f.wait(t)
	checkMessage(t, f)
}

// TestStartTLSIsRequired: a server that offers no STARTTLS gets nothing, the
// password least of all.
func TestStartTLSIsRequired(t *testing.T) {
	f := newFake(t, nil, false, false)
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: f.port(), Username: "acme", Password: fakePassword, From: "no-reply@acme.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), verify); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("sent without STARTTLS: %v", err)
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.auth != "" || f.data != "" {
		t.Fatalf("the server got auth %q data %q", f.auth, f.data)
	}
}

func TestNewRefusals(t *testing.T) {
	cases := map[string]smtpmail.Config{
		"no host":            {From: "a@example.com"},
		"no from":            {Host: "mail.example.com"},
		"bad from":           {Host: "mail.example.com", From: "not an address"},
		"bad security":       {Host: "mail.example.com", From: "a@example.com", Security: "ssl"},
		"plain over network": {Host: "mail.example.com", From: "a@example.com", Security: smtpmail.None},
		"bad port":           {Host: "mail.example.com", From: "a@example.com", Port: 70000},
		"negative timeout":   {Host: "mail.example.com", From: "a@example.com", Timeout: -time.Second},
	}
	for name, cfg := range cases {
		if _, err := smtpmail.New(cfg); !errors.Is(err, smtpmail.ErrConfig) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := smtpmail.New(smtpmail.Config{Host: "localhost", From: "a@example.com", Security: smtpmail.None}); err != nil {
		t.Errorf("plain to localhost: %v", err)
	}
}

// TestHeaderInjection: a value with a line break never reaches the server.
func TestHeaderInjection(t *testing.T) {
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: 1, Security: smtpmail.None, From: "a@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	for _, msg := range []email.Mail{
		{To: "alice@example.com", Subject: "hi\r\nBcc: mallory@example.com"},
		{To: "alice@example.com\r\nBcc: mallory@example.com", Subject: "hi"},
	} {
		if err := m.Send(context.Background(), msg); err == nil || strings.Contains(err.Error(), "dial") {
			t.Errorf("%q / %q: %v", msg.To, msg.Subject, err)
		}
	}
}

// TestSendHonoursTheContext: a server that never answers is left when the
// context ends.
func TestSendHonoursTheContext(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		c, err := ln.Accept()
		if err == nil {
			defer func() { _ = c.Close() }()
			time.Sleep(3 * time.Second) // never greets
		}
	}()
	m, err := smtpmail.New(smtpmail.Config{Host: "127.0.0.1", Port: ln.Addr().(*net.TCPAddr).Port, Security: smtpmail.None,
		From: "a@example.com", Timeout: 200 * time.Millisecond})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if err := m.Send(context.Background(), verify); err == nil || time.Since(start) > 2*time.Second {
		t.Fatalf("send %v after %v", err, time.Since(start))
	}
}
