package scan

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// lookup asks public directories about a domain: DNS over HTTPS, registries, certificate
// logs and advisory lists. None of this touches the site itself.
type lookup struct {
	ctx    context.Context
	client *http.Client
	mu     sync.Mutex
	seen   map[string]*dnsReply
	danger map[string]bool // what the malware filter said about each name
}

const (
	typeA, typeNS, typeCNAME, typeSOA, typeMX, typeTXT, typeAAAA, typeDS, typeCAA = 1, 2, 5, 6, 15, 16, 28, 43, 257

	nxdomain, servfail = 3, 2
)

type dnsReply struct {
	Status int
	AD     bool
	Answer []dnsRecord
	// Authority carries the SOA that names the zone when a name has no record of its own.
	Authority []dnsRecord
}

type dnsRecord struct {
	Name string
	Type int
	Data string
}

func newLookup(ctx context.Context, n network) *lookup {
	t := n.services
	if t == nil {
		t = &http.Transport{Proxy: http.ProxyFromEnvironment, ForceAttemptHTTP2: true, TLSHandshakeTimeout: 8 * time.Second, MaxResponseHeaderBytes: 64 << 10}
	}
	return &lookup{ctx: ctx, client: &http.Client{Timeout: 25 * time.Second, Transport: t, CheckRedirect: func(r *http.Request, via []*http.Request) error {
		if r.URL.Scheme != "https" || len(via) > 4 {
			return errors.New("refusing that redirect")
		}
		return nil
	}}, seen: map[string]*dnsReply{}, danger: map[string]bool{}}
}

// fetch reads from a fixed public service. HTTPS only, certificates verified, size bounded.
func (l *lookup) fetch(raw, accept string, max int64) ([]byte, int, error) {
	req, err := http.NewRequestWithContext(l.ctx, "GET", raw, nil)
	if err != nil {
		return nil, 0, err
	}
	if req.URL.Scheme != "https" {
		return nil, 0, errors.New("refusing a lookup that isn't encrypted")
	}
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", userAgent)
	res, err := l.client.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, max))
	return b, res.StatusCode, err
}

func (l *lookup) getJSON(raw string, max int64, into any) error {
	b, code, err := l.fetch(raw, "application/json", max)
	if err != nil {
		return err
	}
	if code != 200 {
		return fmt.Errorf("answered %d", code)
	}
	return json.Unmarshal(b, into)
}

var errKey = errors.New("didn't accept your key")

// keyed asks a service that needs the person's own key. Redirects are refused, so the key
// can only go to the address written in the code.
func (l *lookup) keyed(method, raw string, head map[string]string, body string, into any) error {
	req, err := http.NewRequestWithContext(l.ctx, method, raw, strings.NewReader(body))
	if err != nil {
		return errors.New("that address isn't valid") // the real error would repeat the address, and Shodan's holds the key
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	if method == "POST" && !strings.HasPrefix(body, "{") {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	for k, v := range head {
		req.Header.Set(k, v)
	}
	c := *l.client
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	res, err := c.Do(req)
	if err != nil {
		return errors.New("didn't answer")
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case 200:
		return json.NewDecoder(io.LimitReader(res.Body, 8<<20)).Decode(into)
	case 404:
		return errNone
	case 401, 403:
		return errKey
	case 429, 204:
		return errors.New("your lookup limit was reached. Try again later")
	}
	return fmt.Errorf("answered %d", res.StatusCode)
}

type registration struct {
	Events []struct {
		EventAction string
		EventDate   time.Time
	}
	Status []string
}

func (r *registration) event(name string) (at time.Time) {
	for _, e := range r.Events {
		if e.EventAction == name {
			at = e.EventDate
		}
	}
	return at
}

// rdap reads a domain's public registry entry.
func (l *lookup) rdap(zone string) (*registration, error) {
	tld := zone[strings.LastIndex(zone, ".")+1:]
	var boot struct{ Services [][][]string }
	if err := l.getJSON("https://data.iana.org/rdap/dns.json", 4<<20, &boot); err != nil {
		return nil, errors.New("the registry directory didn't answer")
	}
	base := ""
	for _, sv := range boot.Services {
		if len(sv) == 2 && slices.Contains(sv[0], tld) {
			for _, u := range sv[1] {
				if strings.HasPrefix(u, "https://") {
					base = strings.TrimSuffix(u, "/")
				}
			}
		}
	}
	if base == "" {
		return nil, errors.New("the ." + tld + " registry doesn't publish dates in a standard way")
	}
	var d registration
	if err := l.getJSON(base+"/domain/"+zone, 1<<20, &d); err != nil {
		return nil, errors.New("the ." + tld + " registry didn't give a date")
	}
	return &d, nil
}

func (l *lookup) dns(name string, typ int) (*dnsReply, error) { return l.query(name, typ, false) }

func (l *lookup) query(name string, typ int, unchecked bool) (*dnsReply, error) {
	name = strings.ToLower(strings.TrimSuffix(name, "."))
	key := fmt.Sprint(name, " ", typ, " ", unchecked)
	l.mu.Lock()
	r := l.seen[key]
	l.mu.Unlock()
	if r != nil {
		return r, nil
	}
	q := url.Values{"name": {name}, "type": {fmt.Sprint(typ)}}
	if unchecked {
		q.Set("cd", "1")
	}
	var err error
	for _, base := range []string{"https://cloudflare-dns.com/dns-query?", "https://dns.google/resolve?"} {
		var b []byte
		var code int
		if b, code, err = l.fetch(base+q.Encode(), "application/dns-json", 256<<10); err != nil {
			continue
		}
		if code != 200 {
			err = fmt.Errorf("DNS lookup answered %d", code)
			continue
		}
		r = &dnsReply{}
		if err = json.Unmarshal(b, r); err != nil {
			continue
		}
		l.mu.Lock()
		l.seen[key] = r
		l.mu.Unlock()
		return r, nil
	}
	return nil, err
}

// many looks up names side by side; missing answers come back nil.
func (l *lookup) many(names []string, typ int) []*dnsReply {
	out := make([]*dnsReply, len(names))
	gate := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, n := range names {
		wg.Add(1)
		gate <- struct{}{}
		go func() {
			defer func() { <-gate; wg.Done() }()
			if r, err := l.dns(n, typ); err == nil {
				out[i] = r
			}
		}()
	}
	wg.Wait()
	return out
}

func (r *dnsReply) values(typ int) (out []string) {
	if r == nil {
		return nil
	}
	for _, a := range r.Answer {
		if a.Type == typ {
			out = append(out, a.Data)
		}
	}
	return out
}

var quoted = regexp.MustCompile(`"((?:[^"\\]|\\.)*)"`)

// txt returns text records whole. Cloudflare sends long records as several quoted pieces, Google as one.
func (l *lookup) txt(name string) ([]string, error) {
	r, err := l.dns(name, typeTXT)
	if err != nil {
		return nil, err
	}
	if r.Status == servfail {
		return nil, errors.New("the domain's DNS didn't answer")
	}
	var out []string
	for _, v := range r.values(typeTXT) {
		if strings.HasPrefix(v, `"`) {
			var b strings.Builder
			for _, m := range quoted.FindAllStringSubmatch(v, -1) {
				b.WriteString(strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(m[1]))
			}
			v = b.String()
		}
		out = append(out, v)
	}
	return out, nil
}

func (l *lookup) addresses(host string) ([]netip.Addr, error) {
	var out []netip.Addr
	var err error
	for _, t := range []int{typeA, typeAAAA} {
		var r *dnsReply
		if r, err = l.dns(host, t); err != nil {
			continue
		}
		for _, v := range r.values(t) {
			if ip, e := netip.ParseAddr(v); e == nil {
				out = append(out, ip)
			}
		}
	}
	if len(out) == 0 {
		if err == nil {
			err = fmt.Errorf("%s has no address", host)
		}
		return nil, err
	}
	return out, nil
}

// zone finds the registered domain a host belongs to, such as example.com for shop.example.com.
func (l *lookup) zone(host string) (string, error) {
	for name := host; strings.Contains(name, "."); _, name, _ = strings.Cut(name, ".") {
		r, err := l.dns(name, typeSOA)
		if err != nil {
			return "", err
		}
		if r.Status == nxdomain && name == host {
			return "", errors.New("that domain doesn't exist")
		}
		for _, a := range append(r.Answer, r.Authority...) {
			z := strings.ToLower(strings.TrimSuffix(a.Name, "."))
			if a.Type == typeSOA && strings.Contains(z, ".") && (host == z || strings.HasSuffix(host, "."+z)) {
				return z, nil
			}
		}
	}
	return "", errors.New("its DNS didn't answer")
}

// ProofRecord is where the approval text record goes, and ProofPath where the file goes.
func ProofRecord(host string) string { return "_outpost." + host }

const ProofPath = "/.well-known/outpost.txt"

// Proven confirms that whoever controls the site published this token. It uses strict
// certificate checking, unlike the scan itself.
func Proven(ctx context.Context, method, host, token string) error {
	return proven(ctx, method, host, token, live())
}

func proven(ctx context.Context, method, host, token string, n network) error {
	want := "outpost-verify=" + token
	l := newLookup(ctx, n)
	if method == "dns" {
		recs, err := l.txt(ProofRecord(host))
		if err != nil {
			return err
		}
		for _, r := range recs {
			if strings.TrimSpace(r) == want {
				return nil
			}
		}
		return fmt.Errorf("the record isn't at %s yet. New DNS records can take a few minutes", ProofRecord(host))
	}
	w := newWeb(ctx, host, n, func(string) {})
	w.client.Transport.(*http.Transport).TLSClientConfig.InsecureSkipVerify = false
	r, err := w.do("GET", "https://"+host+ProofPath, nil, 1024)
	if err != nil {
		return fmt.Errorf("couldn't read %s: %w", ProofPath, err)
	}
	if r.Status == 200 && strings.TrimSpace(string(r.Body)) == want {
		return nil
	}
	return fmt.Errorf("%s doesn't hold the right text yet", ProofPath)
}
