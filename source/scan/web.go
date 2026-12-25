package scan

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

const (
	maxRequests = 150
	userAgent   = "Outpost/1.5 (authorized security check; +https://github.com/Bosanac515/outpost)"
	// marker is a name that can never exist (RFC 2606), so a site that trusts it sends nobody anywhere.
	marker = "outpost-check.invalid"
)

var (
	errScope  = errors.New("that address is outside the approved site")
	errBudget = errors.New("the request limit for one check was reached")
	errSlow   = errors.New("the site asked for less traffic or answered too slowly")
)

// patience is how long one answer may take before it counts as a stall.
const patience = 9 * time.Second

const maxStalls = 4

// network holds the parts tests replace. Only live() is reachable from outside the package.
type network struct {
	dial     func(ctx context.Context, look *lookup, host, port string) (net.Conn, error)
	interval time.Duration
	services http.RoundTripper // nil means the real internet
}

func live() network { return network{dial: dialPublic, interval: 500 * time.Millisecond} }

// web is the only way the scanner talks to the site being checked.
type web struct {
	ctx      context.Context
	host     string
	interval time.Duration
	client   *http.Client
	dial     func(ctx context.Context, host, port string) (net.Conn, error)
	log      func(string)
	used     int
	last     time.Time
	slowed   bool
	stalls   int
}

type reply struct {
	URL    *url.URL
	Status int
	Header http.Header
	Body   []byte
}

func newWeb(ctx context.Context, host string, n network, log func(string)) *web {
	w := &web{ctx: ctx, host: host, interval: n.interval, log: log}
	look := newLookup(ctx, n)
	w.dial = func(ctx context.Context, h, port string) (net.Conn, error) { return n.dial(ctx, look, h, port) }
	w.client = &http.Client{
		Timeout:       12 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: &http.Transport{
			Proxy: nil,
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				h, port, err := net.SplitHostPort(addr)
				if err != nil {
					return nil, err
				}
				return w.dial(ctx, h, port)
			},
			// The certificate check judges certificates. Everything read here is treated as
			// hostile either way, and a bad certificate shouldn't hide the other problems.
			TLSClientConfig:        &tls.Config{InsecureSkipVerify: true, MinVersion: tls.VersionTLS10},
			ForceAttemptHTTP2:      true,
			MaxResponseHeaderBytes: 64 << 10,
			TLSHandshakeTimeout:    8 * time.Second,
			ResponseHeaderTimeout:  10 * time.Second,
			MaxIdleConnsPerHost:    1,
		},
	}
	return w
}

func (w *web) inScope(host string) bool {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	return host == w.host || strings.HasSuffix(host, "."+w.host)
}

// spend counts one request against the limit and keeps the pace to two a second.
func (w *web) spend(what string) error {
	if w.slowed {
		return errSlow
	}
	if w.used >= maxRequests {
		return errBudget
	}
	if wait := w.interval - time.Since(w.last); wait > 0 {
		select {
		case <-time.After(wait):
		case <-w.ctx.Done():
			return w.ctx.Err()
		}
	}
	w.used++
	w.last = time.Now()
	w.log(clean(what, 140))
	return nil
}

func (w *web) get(raw string) (*reply, error) { return w.do("GET", raw, nil, 2<<20) }

func (w *web) do(method, raw string, head map[string]string, max int64) (*reply, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if (u.Scheme != "https" && u.Scheme != "http") || !w.inScope(u.Hostname()) || (u.Port() != "" && u.Port() != "80" && u.Port() != "443") {
		return nil, errScope
	}
	if method != "GET" && method != "OPTIONS" {
		return nil, fmt.Errorf("Outpost never sends %s", method)
	}
	u.User, u.Fragment = nil, ""
	shown := u.Path
	if u.Hostname() != w.host || u.Scheme != "https" {
		shown = u.Scheme + "://" + u.Host + u.Path
	}
	if err := w.spend(method + " " + shown); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(w.ctx, method, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	for k, v := range head {
		req.Header.Set(k, v)
	}
	defer func(start time.Time) {
		if time.Since(start) > patience {
			if w.stalls++; w.stalls == maxStalls {
				w.slowed = true // it's struggling, or stalling us on purpose
			}
		}
	}(time.Now())
	res, err := w.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	// The limit is on unpacked bytes, so a compressed bomb stops here too.
	body, err := io.ReadAll(io.LimitReader(res.Body, max))
	if err != nil && len(body) == 0 {
		return nil, err
	}
	if res.StatusCode == http.StatusTooManyRequests {
		w.slowed = true
	}
	return &reply{u, res.StatusCode, res.Header, body}, nil
}

// dialPublic connects to the address it just checked, so a site can't swap in an
// address on your own network between the check and the connection.
func dialPublic(ctx context.Context, look *lookup, host, port string) (net.Conn, error) {
	if port != "80" && port != "443" {
		return nil, errScope
	}
	ips, err := look.addresses(host)
	if err != nil {
		return nil, err
	}
	d := net.Dialer{Timeout: 8 * time.Second}
	err = fmt.Errorf("%s has no public address", host)
	for _, ip := range ips {
		if !public(ip) {
			return nil, fmt.Errorf("%s points at a private address, so Outpost won't connect", host)
		}
	}
	for _, ip := range ips {
		var c net.Conn
		if c, err = d.DialContext(ctx, "tcp", net.JoinHostPort(ip.String(), port)); err == nil {
			return c, nil
		}
	}
	return nil, err
}

var reserved = func() (out []netip.Prefix) {
	for _, p := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24",
		"203.0.113.0/24", "240.0.0.0/4", "64:ff9b::/96", "64:ff9b:1::/48", "100::/64", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20", "fec0::/10",
	} {
		out = append(out, netip.MustParsePrefix(p))
	}
	return out
}()

// public reports whether an address belongs to the open internet.
func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsValid() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, p := range reserved {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}
