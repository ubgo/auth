// Package smtpmail is an email.Mailer that sends through any SMTP server:
// the verification, reset, sign-in and invitation mail of the email plugin,
// over STARTTLS (the default, port 587), implicit TLS (port 465) or, to a
// relay on the same machine only, plain SMTP.
//
// It uses the standard library only (net/smtp, crypto/tls, mime). A
// separate module so an app that sends through an API or a queue does not
// carry it.
package smtpmail

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/ubgo/auth/plugin/email"
)

// Security is how the connection to the server is protected.
//
//ds:def id=smtpmail-security-q7n2wk5x owner=@khanakia stability=stable
type Security string

// The ways to protect the connection.
const (
	// StartTLS connects in plain text and upgrades with STARTTLS before
	// anything is sent; a server that does not offer it is refused. The
	// default, usually on port 587.
	StartTLS Security = "starttls"
	// ImplicitTLS speaks TLS from the first byte, usually on port 465.
	ImplicitTLS Security = "tls"
	// None sends in plain text. Allowed only to a server on a loopback
	// address (a relay on the same machine): over a network it would show
	// the password and every mail to anyone on the way.
	None Security = "none"
)

// DefaultTimeout bounds one Send: dial, TLS, the SMTP exchange and the data.
//
//ds:def id=smtpmail-defaulttimeout-4wk8nq2x owner=@khanakia stability=stable
const DefaultTimeout = 30 * time.Second

// Config is where and how to send.
//
//ds:def id=smtpmail-config-8x3nq5wk owner=@khanakia stability=stable
type Config struct {
	// Host is the server's name, also checked against its certificate.
	Host string
	// Port is the server's port; 0 means 587 for StartTLS, 465 for
	// ImplicitTLS and 25 for None.
	Port int
	// Username and Password sign in with AUTH PLAIN, only ever over TLS
	// (or to a loopback relay); empty Username sends without signing in.
	Username string
	Password string
	// From is the sender, an address or "Name <address>".
	From string
	// Security protects the connection; empty means StartTLS.
	Security Security
	// TLSConfig, when set, replaces the TLS settings (its ServerName
	// defaults to Host). For a test server's own certificate authority.
	TLSConfig *tls.Config
	// Timeout bounds one Send; 0 means DefaultTimeout. The context given to
	// Send can end it sooner.
	Timeout time.Duration
	// LocalName is the name given in EHLO; empty means "localhost".
	LocalName string
}

// Errors of New, each naming the setting.
var (
	// ErrConfig wraps every refusal of New.
	ErrConfig = errors.New("smtpmail")
)

// Mailer sends through one SMTP server. Each Send opens its own connection,
// so a Mailer is safe for concurrent use and survives a server restart.
//
//ds:def id=smtpmail-mailer-6n2wq8kx owner=@khanakia stability=stable
type Mailer struct {
	cfg  Config
	from *mail.Address
	addr string
}

// New checks cfg and returns the Mailer. It refuses an empty Host or From,
// a From that is no address, an unknown Security, a negative Port or
// Timeout, and None to a host that is not a loopback address. It does not
// connect: a wrong password shows at the first Send.
//
//ds:def id=smtpmail-new-3q9wn7kx owner=@khanakia stability=stable
func New(cfg Config) (*Mailer, error) {
	if cfg.Security == "" {
		cfg.Security = StartTLS
	}
	if strings.TrimSpace(cfg.Host) == "" {
		return nil, fmt.Errorf("%w: Host is required", ErrConfig)
	}
	from, err := mail.ParseAddress(cfg.From)
	if err != nil {
		return nil, fmt.Errorf("%w: From must be an address or \"Name <address>\": %w", ErrConfig, err)
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return nil, fmt.Errorf("%w: Port %d is out of range", ErrConfig, cfg.Port)
	}
	if cfg.Timeout < 0 {
		return nil, fmt.Errorf("%w: Timeout must not be negative", ErrConfig)
	}
	switch cfg.Security {
	case StartTLS, ImplicitTLS:
	case None:
		if !isLoopback(cfg.Host) {
			return nil, fmt.Errorf("%w: Security None is allowed only to a loopback host, not %q: use StartTLS or ImplicitTLS", ErrConfig, cfg.Host)
		}
	default:
		return nil, fmt.Errorf("%w: Security %q is none of starttls, tls, none", ErrConfig, cfg.Security)
	}
	if cfg.Port == 0 {
		cfg.Port = map[Security]int{StartTLS: 587, ImplicitTLS: 465, None: 25}[cfg.Security]
	}
	if cfg.Timeout == 0 {
		cfg.Timeout = DefaultTimeout
	}
	if cfg.LocalName == "" {
		cfg.LocalName = "localhost"
	}
	return &Mailer{cfg: cfg, from: from, addr: net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))}, nil
}

// isLoopback reports whether host is localhost or a loopback address.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// tlsConfig is the TLS settings for the server.
func (m *Mailer) tlsConfig() *tls.Config {
	c := &tls.Config{MinVersion: tls.VersionTLS12}
	if m.cfg.TLSConfig != nil {
		c = m.cfg.TLSConfig.Clone()
	}
	if c.ServerName == "" {
		c.ServerName = m.cfg.Host
	}
	return c
}

// Send delivers one mail. It implements email.Mailer.
//
//ds:def id=smtpmail-send-7k2nw4qx owner=@khanakia stability=stable
func (m *Mailer) Send(ctx context.Context, msg email.Mail) error {
	to, err := mail.ParseAddress(msg.To)
	if err != nil {
		return fmt.Errorf("smtpmail: the recipient %q is no address: %w", msg.To, err)
	}
	body, err := m.message(to, msg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, m.cfg.Timeout)
	defer cancel()
	conn, err := m.dial(ctx)
	if err != nil {
		return err
	}
	// The deadline holds for the whole exchange, not only the dial.
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c, err := smtp.NewClient(conn, m.cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("smtpmail: %w", err)
	}
	defer func() { _ = c.Close() }()
	if err := m.exchange(c, to.Address, body); err != nil {
		return fmt.Errorf("smtpmail: %w", err)
	}
	return nil
}

// dial opens the connection, in TLS from the start for ImplicitTLS.
func (m *Mailer) dial(ctx context.Context) (net.Conn, error) {
	d := &net.Dialer{}
	if m.cfg.Security == ImplicitTLS {
		conn, err := (&tls.Dialer{NetDialer: d, Config: m.tlsConfig()}).DialContext(ctx, "tcp", m.addr)
		if err != nil {
			return nil, fmt.Errorf("smtpmail: dial %s: %w", m.addr, err)
		}
		return conn, nil
	}
	conn, err := d.DialContext(ctx, "tcp", m.addr)
	if err != nil {
		return nil, fmt.Errorf("smtpmail: dial %s: %w", m.addr, err)
	}
	return conn, nil
}

// errNoStartTLS refuses a server that does not offer STARTTLS.
var errNoStartTLS = errors.New("the server does not offer STARTTLS; refusing to send in plain text (use ImplicitTLS if it speaks TLS on connect)")

// exchange runs the SMTP conversation on an open client.
func (m *Mailer) exchange(c *smtp.Client, to string, body []byte) error {
	if err := c.Hello(m.cfg.LocalName); err != nil {
		return err
	}
	if m.cfg.Security == StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return errNoStartTLS
		}
		if err := c.StartTLS(m.tlsConfig()); err != nil {
			return err
		}
	}
	if m.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(m.from.Address); err != nil {
		return err
	}
	if err := c.Rcpt(to); err != nil {
		return err
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(body); err != nil {
		_ = w.Close()
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// errHeaderLine refuses a header value with a line break, which would let a
// value add headers of its own.
var errHeaderLine = errors.New("smtpmail: a header value holds a line break")

// message is the whole mail: headers and a quoted-printable UTF-8 body.
func (m *Mailer) message(to *mail.Address, msg email.Mail) ([]byte, error) {
	if strings.ContainsAny(msg.Subject, "\r\n") {
		return nil, errHeaderLine
	}
	id, err := messageID(m.from.Address)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	header := func(k, v string) { b.WriteString(k + ": " + v + "\r\n") }
	header("From", m.from.String())
	header("To", to.String())
	header("Subject", mime.QEncoding.Encode("utf-8", msg.Subject))
	header("Date", time.Now().UTC().Format(time.RFC1123Z))
	header("Message-ID", id)
	header("MIME-Version", "1.0")
	header("Content-Type", "text/plain; charset=utf-8")
	header("Content-Transfer-Encoding", "quoted-printable")
	b.WriteString("\r\n")
	qp := quotedprintable.NewWriter(&b)
	text := strings.ReplaceAll(strings.ReplaceAll(msg.Text, "\r\n", "\n"), "\n", "\r\n")
	if _, err := qp.Write([]byte(text)); err != nil {
		return nil, err
	}
	if err := qp.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// messageID is a random Message-ID on the sender's domain.
func messageID(from string) (string, error) {
	var r [16]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", err
	}
	domain := "localhost"
	if i := strings.LastIndexByte(from, '@'); i >= 0 && i+1 < len(from) {
		domain = from[i+1:]
	}
	return "<" + hex.EncodeToString(r[:]) + "@" + domain + ">", nil
}

// The Mailer is the email plugin's.
var _ email.Mailer = (*Mailer)(nil)
