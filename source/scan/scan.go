// Package scan looks at a website from the outside, the way any visitor could.
// It reads and never writes: only GET and OPTIONS requests, no forms, no sign-ins,
// and nothing it finds is ever tried out.
package scan

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

type State string

const (
	Holding State = "holding"
	Weak    State = "weak"
	Gap     State = "gap"
	Unused  State = "unused"
	Unknown State = "unknown"
)

// Result is the outcome of one check. Proof never holds a secret or page content.
type Result struct {
	ID    string   `json:"id"`
	Wall  string   `json:"wall"`
	Name  string   `json:"name"`
	State State    `json:"state"`
	Title string   `json:"title"`
	Why   string   `json:"why"`
	Proof string   `json:"proof,omitempty"`
	Where string   `json:"where,omitempty"`
	Fix   []string `json:"fix,omitempty"`
	Plain string   `json:"plain,omitempty"` // one sentence for a client who isn't technical
	Rank  int      `json:"rank"`
}

type Report struct {
	Host        string    `json:"host"`
	Started     time.Time `json:"started"`
	Finished    time.Time `json:"finished"`
	Requests    int       `json:"requests"`
	Results     []Result  `json:"results"`
	CertEnds    time.Time `json:"certEnds"`
	DomainEnds  time.Time `json:"domainEnds"`
	ScriptHosts []string  `json:"scriptHosts"`
	Live        []string  `json:"live,omitempty"`   // subdomains that show a page of their own, which this check doesn't cover
	SentTo      string    `json:"sentTo,omitempty"` // the other site that the home page sends visitors to
}

// Event reports live progress: either a line of activity or a finished check.
type Event struct {
	Text   string  `json:"text,omitempty"`
	Result *Result `json:"result,omitempty"`
}

type Options struct {
	Host       string
	Names      []string // subdomains the owner listed
	Advisories []byte   // retire.js database, JSON
	On         func(Event)
}

type scanner struct {
	host, zone string // approved host, and the registered domain it sits in
	web        *web
	look       *lookup
	on         func(Event)
	names      []string
	advisories []byte

	pages    []*page
	chain    []string // redirects followed from the home page
	loop     bool
	scripts  []script
	blocked  string // why pages can't be read, if they can't
	platform struct{ cloudflare, github bool }
	rep      *Report
}

type page struct {
	*reply
	tags   []tag
	inline []string
}

type script struct {
	src  string
	body string // empty when the script lives on another site
}

var errElsewhere = errors.New("the site redirects to another site")

// Run checks one site. The caller must have confirmed the owner's approval first.
func Run(ctx context.Context, o Options) (*Report, error) { return run(ctx, o, live()) }

func run(ctx context.Context, o Options, n network) (*Report, error) {
	host, err := CleanHost(o.Host)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()
	if o.On == nil {
		o.On = func(Event) {}
	}
	s := &scanner{host: host, on: o.On, names: o.Names, advisories: o.Advisories, rep: &Report{Host: host, Started: time.Now()}}
	s.look = newLookup(ctx, n)
	s.web = newWeb(ctx, host, n, func(t string) { s.on(Event{Text: t}) })
	if s.zone, err = s.look.zone(host); err != nil {
		return nil, fmt.Errorf("couldn't look up %s: %w", host, err)
	}
	s.crawl()
	for _, c := range Checks {
		r := s.try(c)
		r.ID, r.Wall, r.Name, r.Rank = c.ID, c.Wall, c.Name, cmp.Or(r.Rank, c.Rank)
		r.Proof, r.Title, r.Why = clean(r.Proof, 400), clean(r.Title, 160), clean(r.Why, 500)
		if ctx.Err() != nil {
			return nil, fmt.Errorf("the check was stopped: %w", ctx.Err())
		}
		s.rep.Results = append(s.rep.Results, r)
		s.on(Event{Result: &r})
	}
	s.rep.Requests, s.rep.Finished = s.web.used, time.Now()
	return s.rep, nil
}

// try keeps one broken check from ending the whole run.
func (s *scanner) try(c Check) (r Result) {
	defer func() {
		if e := recover(); e != nil {
			r = unknown("Outpost hit an error in this check. The other checks are not affected.")
		}
	}()
	r = c.run(s)
	if r.State == Holding && r.Title == "" {
		r.Title = c.Good
	}
	if r.Title == "" {
		r.Title = map[State]string{Unused: c.Name + ": not needed here", Unknown: "Couldn't check " + c.Name}[r.State]
	}
	return r
}

func holding(proof string) Result { return Result{State: Holding, Proof: proof} }
func unused(why string) Result    { return Result{State: Unused, Why: why} }
func unknown(why string) Result   { return Result{State: Unknown, Why: why} }

var hostRE = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])$`)

// CleanHost turns what a person typed into a bare public host name, or refuses it.
func CleanHost(in string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(in))
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil {
			return "", errors.New("that isn't a website address")
		}
		h = u.Hostname()
	}
	h, _, _ = strings.Cut(h, "/")
	h = strings.TrimPrefix(strings.TrimSuffix(h, "."), "www.")
	if len(h) > 253 || !hostRE.MatchString(h) {
		return "", errors.New("enter a website address like example.com")
	}
	for _, bad := range []string{"localhost", "local", "internal", "lan", "home", "corp", "test", "invalid", "example", "onion", "arpa"} {
		if strings.HasSuffix(h, "."+bad) {
			return "", errors.New("that address isn't on the public internet")
		}
	}
	return h, nil
}

// NamesIn picks the subdomains of a host out of any text: a page, a typed list or a DNS export.
func NamesIn(host, text string) (names []string) {
	for _, n := range strings.FieldsFunc(strings.ToLower(text), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' && r != '.' && r != '_'
	}) {
		n = strings.Trim(n, ".")
		if strings.HasSuffix(n, "."+host) && len(n) <= 253 && hostRE.MatchString(n) && !slices.Contains(names, n) && len(names) < 200 {
			names = append(names, n)
		}
	}
	return names
}

// crawl reads the home page, up to five pages it links to, and the site's own scripts.
func (s *scanner) crawl() {
	home, err := s.follow("https://" + s.host + "/")
	if errors.Is(err, errElsewhere) {
		to, _ := url.Parse(s.chain[len(s.chain)-1])
		s.rep.SentTo, _ = CleanHost(to.Hostname())
		s.blocked = "The home page sends visitors to " + to.Hostname() + ", which isn't part of this approval. Add that site instead."
		return
	}
	if err != nil && !s.loop {
		if home, err = s.follow("http://" + s.host + "/"); err != nil {
			s.platform.cloudflare = s.platform.cloudflare || s.onCloudflareDNS() // nothing answered, so the name servers are the best clue
			s.blocked = "The site didn't answer, so there was no page to read."
			return
		}
	}
	if home == nil {
		s.blocked = "The home page redirects in a loop, so there was no page to read."
		return
	}
	if home.Header.Get("Cf-Mitigated") == "challenge" || home.Status == 401 || home.Status == 403 || home.Status == 429 || home.Status >= 500 {
		s.blocked = fmt.Sprintf("The site answered %d and wouldn't show its pages to Outpost. Its firewall may need to allow the Outpost user agent.", home.Status)
		return
	}
	s.pages = append(s.pages, readPage(home))
	seen := map[string]bool{home.URL.Path: true, "": true}
	for _, t := range s.pages[0].tags {
		if len(s.pages) == 6 {
			break
		}
		if t.name != "a" {
			continue
		}
		u, err := home.URL.Parse(t.attr["href"])
		if err != nil || u.Hostname() != home.URL.Hostname() || u.RawQuery != "" || seen[u.Path] || !safePath(u.Path) || !pagePath(u.Path) {
			continue
		}
		seen[u.Path] = true
		u.Fragment = ""
		if r, err := s.web.get(u.String()); err == nil && r.Status == 200 && strings.Contains(r.Header.Get("Content-Type"), "html") {
			s.pages = append(s.pages, readPage(r))
		}
	}
	type ref struct {
		at    *url.URL
		depth int
	}
	var queue []ref
	got := map[string]bool{}
	add := func(u *url.URL, depth int) {
		if u.Fragment = ""; strings.HasPrefix(u.Scheme, "http") && !got[u.String()] && len(queue) < 200 {
			got[u.String()] = true
			queue = append(queue, ref{u, depth})
		}
	}
	for _, p := range s.pages {
		for _, t := range p.tags {
			raw, rel := t.attr["src"], strings.ToLower(t.attr["rel"])
			early := t.name == "link" && (rel == "modulepreload" || rel == "preload" && t.attr["as"] == "script")
			if early {
				raw = t.attr["href"]
			} else if t.name != "script" {
				continue
			}
			if u, err := p.URL.Parse(raw); err == nil && raw != "" && (!early || s.web.inScope(u.Hostname())) {
				add(u, 0)
			}
		}
	}
	for n, read := 0, 0; n < len(queue); n++ {
		u, sc := queue[n].at, script{src: queue[n].at.String()}
		if s.web.inScope(u.Hostname()) {
			if read < 20 {
				read++
				if r, err := s.web.do("GET", u.String(), nil, 2<<20); err == nil && r.Status == 200 {
					sc.body = string(r.Body)
				}
			}
			if queue[n].depth < 2 {
				for _, c := range chunks(u, sc.body) {
					add(c, queue[n].depth+1)
				}
			}
		} else if h := u.Hostname(); !slices.Contains(s.rep.ScriptHosts, h) {
			s.rep.ScriptHosts = append(s.rep.ScriptHosts, h)
		}
		if sc.body != "" || queue[n].depth == 0 {
			s.scripts = append(s.scripts, sc)
		}
	}
	slices.Sort(s.rep.ScriptHosts)
}

var chunkRE = regexp.MustCompile("[\"'`]((?:/|\\.{1,2}/)?[\\w.@~/-]{1,200}\\.m?js)[\"'`]")

// chunks finds the further scripts that a script loads from the same site, the way Vite, Next
// and webpack write them. Following these was OopsKey's idea.
func chunks(from *url.URL, body string) (out []*url.URL) {
	for _, m := range chunkRE.FindAllStringSubmatch(body, 200) {
		raw := m[1]
		if first, _, ok := strings.Cut(raw, "/"); !ok {
			continue // a bare name like "node.js" is only a word
		} else if first != "" && first != "." && first != ".." {
			i := strings.Index(from.Path, "/"+first+"/") // "assets/a.js" starts where this script's own assets folder is
			if i < 0 {
				continue
			}
			raw = from.Path[:i+1] + raw
		}
		if u, err := from.Parse(raw); err == nil && u.Host == from.Host && safePath(u.Path) {
			out = append(out, u)
		}
	}
	return out
}

// follow walks redirects itself so it can see each hop and refuse to leave the approved site.
func (s *scanner) follow(raw string) (*reply, error) {
	s.chain, s.loop = []string{raw}, false
	for {
		r, err := s.web.get(raw)
		if err != nil {
			return nil, err
		}
		// A redirect shows what the site runs on just as well as a page does.
		s.platform.cloudflare = s.platform.cloudflare || r.Header.Get("Cf-Ray") != "" || strings.EqualFold(r.Header.Get("Server"), "cloudflare")
		s.platform.github = s.platform.github || r.Header.Get("X-Github-Request-Id") != "" || r.Header.Get("Server") == "GitHub.com"
		next := r.location()
		if next == nil {
			return r, nil
		}
		if !s.web.inScope(next.Hostname()) {
			s.chain = append(s.chain, next.Scheme+"://"+next.Host)
			return nil, errElsewhere
		}
		raw = next.String()
		if slices.Contains(s.chain, raw) || len(s.chain) > 10 {
			s.loop = true
			return nil, errors.New("redirect loop")
		}
		s.chain = append(s.chain, raw)
	}
}

func (r *reply) location() *url.URL {
	if r.Status < 300 || r.Status > 399 || r.Header.Get("Location") == "" {
		return nil
	}
	u, err := r.URL.Parse(r.Header.Get("Location"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return nil
	}
	return u
}

var riskyPath = regexp.MustCompile(`(?i)log-?out|sign-?out|log-?off|delete|remove|unsubscribe|cancel|destroy|reset|revoke|disable|add-to|checkout|confirm|approve|vote|run|cron|^/cdn-cgi/`)

// safePath skips links whose names suggest that merely opening them could change something,
// and Cloudflare's own pages.
func safePath(p string) bool { return !riskyPath.MatchString(p) }

func pagePath(p string) bool {
	i := strings.LastIndex(p, "/")
	last := p[i+1:]
	return !strings.Contains(last, ".") || strings.HasSuffix(last, ".html") || strings.HasSuffix(last, ".htm") || strings.HasSuffix(last, ".php")
}

func (s *scanner) header(k string) string {
	if len(s.pages) == 0 {
		return ""
	}
	return strings.Join(s.pages[0].Header.Values(k), ", ")
}

// clean makes text from the outside world safe to show: no control characters, bounded length.
func clean(t string, max int) string {
	t = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 || (r >= 0x202A && r <= 0x202E) || (r >= 0x2066 && r <= 0x2069) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(t, "?"))
	if rs := []rune(t); len(rs) > max {
		t = string(rs[:max]) + "…"
	}
	return strings.TrimSpace(t)
}

// sentence turns an error into something to show.
func sentence(err error) string {
	t := err.Error()
	return strings.ToUpper(t[:1]) + t[1:] + "."
}

func plural(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func headerNames(h http.Header) string { return strings.Join(slices.Sorted(keys(h)), " ") }

func keys(h http.Header) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range h {
			if !yield(k) {
				return
			}
		}
	}
}
