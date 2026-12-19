// Package cloudflare tells authhttp which connections come from Cloudflare,
// so the client address Cloudflare reports in CF-Connecting-IP is believed
// only from Cloudflare and never from a client that connects directly and
// writes the header itself.
//
// Ranges holds Cloudflare's published address ranges. New seeds it with the
// ranges embedded in this package; Refresh and Run fetch the current lists
// (https://www.cloudflare.com/ips-v4 and ips-v6) so a range Cloudflare adds
// later is trusted without a release. Options wires it into authhttp:
//
//	cf := cloudflare.New()
//	go cf.Run(ctx, 24*time.Hour)
//	h := authhttp.Handler(a, cf.Options()...)
//
// Behind a local reverse proxy (client, then Cloudflare, then a proxy on
// 127.0.0.1, then the app) the app's connection comes from the local proxy,
// so name it: cf.Options("127.0.0.1"). The address is then read from the hop
// the local proxy forwarded (see ClientIP).
//
// The package depends on the standard library only.
package cloudflare

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ubgo/auth/authhttp"
)

// HeaderConnectingIP is the header Cloudflare writes the visitor's address
// into, one address, replacing any value the visitor sent.
//
//ds:def id=cloudflare-headerconnectingip-3kx8wq2m owner=@khanakia stability=stable
const HeaderConnectingIP = "CF-Connecting-IP"

// The lists Refresh fetches by default: Cloudflare's published IPv4 and IPv6
// ranges, one CIDR per line.
const (
	//ds:def id=cloudflare-defaultipv4url-6tm2qk9w owner=@khanakia stability=stable
	DefaultIPv4URL = "https://www.cloudflare.com/ips-v4"
	//ds:def id=cloudflare-defaultipv6url-8vn4rx3k owner=@khanakia stability=stable
	DefaultIPv6URL = "https://www.cloudflare.com/ips-v6"
)

// Limits on a fetched list.
const (
	// maxListBytes bounds one fetched list: the real ones are well under a
	// kilobyte, and an answer far larger is not a range list.
	maxListBytes = 64 << 10
	// fetchTimeout bounds one Refresh when the caller's context has no
	// deadline and the default client is used.
	fetchTimeout = 30 * time.Second
	// minRunEvery is the shortest interval Run accepts; a shorter one is
	// raised to it, so a zero or negative value cannot hammer the lists.
	minRunEvery = time.Minute
	// commentPrefix starts a line a list may carry that is not a range.
	commentPrefix = "#"
)

// defaultRanges are Cloudflare's published ranges as fetched from
// DefaultIPv4URL and DefaultIPv6URL on 2026-12-19. New starts from them, so
// an app that never refreshes still trusts Cloudflare; Refresh replaces them
// with the current lists.
//
//ds:def id=cloudflare-defaultranges-5wq9kv2n owner=@khanakia stability=stable
var defaultRanges = []string{
	"173.245.48.0/20",
	"103.21.244.0/22",
	"103.22.200.0/22",
	"103.31.4.0/22",
	"141.101.64.0/18",
	"108.162.192.0/18",
	"190.93.240.0/20",
	"188.114.96.0/20",
	"197.234.240.0/22",
	"198.41.128.0/17",
	"162.158.0.0/15",
	"104.16.0.0/13",
	"104.24.0.0/14",
	"172.64.0.0/13",
	"131.0.72.0/22",
	"2400:cb00::/32",
	"2606:4700::/32",
	"2803:f800::/32",
	"2405:b500::/32",
	"2405:8100::/32",
	"2a06:98c0::/29",
	"2c0f:f248::/32",
}

// DefaultRanges returns a copy of the ranges New starts from.
func DefaultRanges() []string { return slices.Clone(defaultRanges) }

// Errors.
var (
	// ErrBadRange is a range that is not a CIDR or an address, given to Set
	// or found in a fetched list; the set in use is kept.
	ErrBadRange = errors.New("cloudflare: not a CIDR or an IP address")
	// ErrEmptyList is a fetched list (or a Set) with no range: taken as is,
	// it would trust nothing and every visitor would appear as Cloudflare's
	// edge, so the set in use is kept.
	ErrEmptyList = errors.New("cloudflare: the range list is empty")
)

// Ranges is a set of Cloudflare's address ranges, safe for concurrent use:
// requests read it while Refresh replaces it. It implements
// authhttp.ProxySet.
//
//ds:def id=cloudflare-ranges-2nq7xk4v owner=@khanakia stability=stable
type Ranges struct {
	set    atomic.Pointer[[]netip.Prefix]
	client *http.Client
	urls   []string
	logger *slog.Logger
}

var _ authhttp.ProxySet = (*Ranges)(nil)

// Option configures a Ranges; pass options to New.
type Option func(*Ranges)

// WithHTTPClient sets the client Refresh fetches with; nil keeps the
// default (http.DefaultClient, each fetch bounded to 30 seconds when the
// context has no deadline).
//
//ds:def id=cloudflare-withhttpclient-4rk8mw2q owner=@khanakia stability=stable
func WithHTTPClient(c *http.Client) Option {
	return func(r *Ranges) {
		if c != nil {
			r.client = c
		}
	}
}

// WithURLs replaces the lists Refresh fetches (default DefaultIPv4URL and
// DefaultIPv6URL), for a mirror or a test server. Every list must answer;
// the ranges are their union. No URL keeps the default.
//
//ds:def id=cloudflare-withurls-7mx3qn5k owner=@khanakia stability=stable
func WithURLs(urls ...string) Option {
	return func(r *Ranges) {
		if len(urls) > 0 {
			r.urls = slices.Clone(urls)
		}
	}
}

// WithLogger sets where Run reports a failed refresh; nil keeps
// slog.Default().
//
//ds:def id=cloudflare-withlogger-9qd2wx6t owner=@khanakia stability=stable
func WithLogger(l *slog.Logger) Option {
	return func(r *Ranges) {
		if l != nil {
			r.logger = l
		}
	}
}

// New returns a Ranges holding Cloudflare's ranges as embedded in this
// release (defaultRanges). Call Refresh or Run to keep them current.
//
//ds:def id=cloudflare-new-6kv9wq3x owner=@khanakia stability=stable
func New(opts ...Option) *Ranges {
	r := &Ranges{client: http.DefaultClient, urls: []string{DefaultIPv4URL, DefaultIPv6URL}, logger: slog.Default()}
	for _, o := range opts {
		if o != nil {
			o(r)
		}
	}
	set, err := parseRanges(defaultRanges)
	if err != nil {
		panic("cloudflare: the embedded ranges do not parse: " + err.Error())
	}
	r.set.Store(&set)
	return r
}

// Contains reports whether ip lies in one of the ranges.
func (r *Ranges) Contains(ip netip.Addr) bool {
	ip = ip.Unmap().WithZone("")
	for _, p := range *r.set.Load() {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// Ranges returns the ranges in use, as CIDRs.
func (r *Ranges) Ranges() []string {
	set := *r.set.Load()
	out := make([]string, len(set))
	for i, p := range set {
		out[i] = p.String()
	}
	return out
}

// Set replaces the ranges with cidrs (CIDRs or single addresses). A bad
// entry (ErrBadRange) or an empty list (ErrEmptyList) changes nothing.
//
//ds:def id=cloudflare-set-3wn8kq5v owner=@khanakia stability=stable
func (r *Ranges) Set(cidrs []string) error {
	set, err := parseRanges(cidrs)
	if err != nil {
		return err
	}
	r.set.Store(&set)
	return nil
}

// Refresh fetches every list and replaces the ranges with their union. A
// list that fails to load, answers other than 200, holds a line that is not
// a range, or holds no range at all fails the refresh and keeps the ranges in
// use, so a broken answer can never narrow or empty the trusted set.
//
//ds:def id=cloudflare-refresh-8tq4mx2w owner=@khanakia stability=stable
func (r *Ranges) Refresh(ctx context.Context) error {
	if _, ok := ctx.Deadline(); !ok && r.client == http.DefaultClient {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, fetchTimeout)
		defer cancel()
	}
	var all []string
	for _, u := range r.urls {
		lines, err := r.fetch(ctx, u)
		if err != nil {
			return err
		}
		if len(lines) == 0 {
			return fmt.Errorf("%w: %s", ErrEmptyList, u)
		}
		all = append(all, lines...)
	}
	return r.Set(all)
}

// fetch reads one list: one range per non-empty line, comments skipped.
func (r *Ranges) fetch(ctx context.Context, u string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: %s: %w", u, err)
	}
	resp, err := r.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("cloudflare: %s: %w", u, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("cloudflare: %s: status %d", u, resp.StatusCode)
	}
	var lines []string
	sc := bufio.NewScanner(io.LimitReader(resp.Body, maxListBytes))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, commentPrefix) {
			continue
		}
		lines = append(lines, line)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("cloudflare: %s: %w", u, err)
	}
	return lines, nil
}

// Run refreshes the ranges now and then every interval until ctx ends,
// logging each failure (WithLogger) and keeping the ranges in use. An
// interval under a minute is raised to one minute. Run blocks; start it in
// its own goroutine.
//
//ds:def id=cloudflare-run-5kq2wv8m owner=@khanakia stability=stable
func (r *Ranges) Run(ctx context.Context, every time.Duration) {
	every = max(every, minRunEvery)
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		if err := r.Refresh(ctx); err != nil && ctx.Err() == nil {
			r.logger.Warn("cloudflare: refresh the ranges", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// Options returns the authhttp options that believe CF-Connecting-IP only
// from Cloudflare.
//
// With no localProxies the app's connection must come from Cloudflare
// itself: the options are authhttp.TrustedProxySet(r) and
// authhttp.ClientIPHeaders(HeaderConnectingIP), so the header is read when
// the connection is from a Cloudflare address, and from anywhere else the
// connection address is the client.
//
// With localProxies (CIDRs or addresses of reverse proxies between
// Cloudflare and the app, such as "127.0.0.1"), the options are
// authhttp.ClientIPFunc(ClientIP(r, localProxies...)) and
// authhttp.TrustedProxies(localProxies...), so the forwarded host keeps
// working through the local proxy. A localProxies entry that does not parse
// panics, as authhttp.TrustedProxies does: a deployment that trusts the
// wrong network must not start.
//
//ds:def id=cloudflare-options-9vx4kq2n owner=@khanakia stability=stable
func (r *Ranges) Options(localProxies ...string) []authhttp.Option {
	if len(localProxies) == 0 {
		return []authhttp.Option{authhttp.TrustedProxySet(r), authhttp.ClientIPHeaders(HeaderConnectingIP)}
	}
	return []authhttp.Option{authhttp.ClientIPFunc(ClientIP(r, localProxies...)), authhttp.TrustedProxies(localProxies...)}
}

// ClientIP returns a client-address rule for authhttp.ClientIPFunc (or an
// app's own middleware) for the chain visitor, Cloudflare, then zero or more
// local reverse proxies, then the app.
//
// It walks from the connection address leftwards through X-Forwarded-For
// while the hop is one of localProxies (CIDRs or addresses; none means the
// connection's peer is the edge). The first hop that is not a local proxy is
// the edge: the address that connected to the outermost local proxy, which
// that proxy appended itself and a visitor cannot forge. When the edge is a
// Cloudflare address and CF-Connecting-IP holds an address, that address is
// the client; otherwise the edge is. So a visitor who reaches the local proxy
// directly with a made-up CF-Connecting-IP is seen at their own address, and
// an X-Forwarded-For entry a visitor wrote to the left of the real hops is
// never read. When every hop is a local proxy, the leftmost one is returned.
//
// A localProxies entry that does not parse panics at the call, as
// authhttp.TrustedProxies does.
//
//ds:def id=cloudflare-clientip-2xk7wq9m owner=@khanakia stability=stable
func ClientIP(r *Ranges, localProxies ...string) func(*http.Request) string {
	local, err := parseRanges(localProxies)
	if err != nil && !errors.Is(err, ErrEmptyList) {
		panic("cloudflare: ClientIP: " + err.Error())
	}
	isLocal := func(a netip.Addr) bool {
		for _, p := range local {
			if p.Contains(a) {
				return true
			}
		}
		return false
	}
	return func(req *http.Request) string {
		edge, ok := parseAddr(remoteHost(req.RemoteAddr))
		if !ok {
			return ""
		}
		if isLocal(edge) {
			var hops []string
			for _, h := range req.Header.Values(xForwardedFor) {
				hops = append(hops, strings.Split(h, ",")...)
			}
			for i := len(hops) - 1; i >= 0; i-- {
				a, ok := parseAddr(hops[i])
				if !ok {
					// A hop a local proxy did not write: stop at the last
					// address a local proxy vouches for.
					break
				}
				edge = a
				if !isLocal(a) {
					break
				}
			}
		}
		if r != nil && r.Contains(edge) {
			if ip, ok := parseAddr(req.Header.Get(HeaderConnectingIP)); ok {
				return ip.String()
			}
		}
		return edge.String()
	}
}

// xForwardedFor is the list header a reverse proxy appends the address it
// was connected from to, nearest proxy last.
const xForwardedFor = "X-Forwarded-For"

// parseAddr reads one address, trimmed, without an IPv4-in-IPv6 mapping or
// a zone.
func parseAddr(s string) (netip.Addr, bool) {
	a, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return netip.Addr{}, false
	}
	return a.Unmap().WithZone(""), true
}

// remoteHost is the address part of a RemoteAddr ("192.0.2.1:1234",
// "[2001:db8::1]:1234"), or the value itself when it has no port.
func remoteHost(addr string) string {
	if ap, err := netip.ParseAddrPort(addr); err == nil {
		return ap.Addr().String()
	}
	return addr
}

// parseRanges reads CIDRs or single addresses into prefixes, masked and
// without IPv4-in-IPv6 mapping. An empty list is ErrEmptyList.
func parseRanges(in []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := parseRange(strings.TrimSpace(s))
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, ErrEmptyList
	}
	return out, nil
}

// parseRange reads one CIDR or address.
func parseRange(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, fmt.Errorf("%w: %q", ErrBadRange, s)
		}
		if a := p.Addr(); a.Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(a.Unmap(), p.Bits()-96)
		}
		return p.Masked(), nil
	}
	a, ok := parseAddr(s)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("%w: %q", ErrBadRange, s)
	}
	return netip.PrefixFrom(a, a.BitLen()), nil
}
