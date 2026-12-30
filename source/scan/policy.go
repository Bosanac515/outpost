package scan

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"html"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// rules is one Content-Security-Policy, by directive.
type rules map[string]string

// policies returns every policy the home page sets. Browsers enforce all of them at once, so
// something is only allowed when each one allows it. A header can hold several, split by commas.
func (s *scanner) policies() (header, all []rules) {
	read := func(raw string) (out []rules) {
		for _, one := range strings.Split(raw, ",") {
			d := rules{}
			for _, p := range strings.Split(one, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(p), " ")
				if k = strings.ToLower(k); k != "" && d[k] == "" {
					d[k] = " " + strings.ToLower(v) + " "
				}
			}
			if len(d) > 0 {
				out = append(out, d)
			}
		}
		return out
	}
	header = read(s.header("Content-Security-Policy"))
	all = slices.Clone(header)
	for _, t := range s.pages[0].tags {
		if t.name == "meta" && strings.EqualFold(t.attr["http-equiv"], "Content-Security-Policy") {
			all = append(all, read(t.attr["content"])...)
		}
	}
	return header, all
}

// scripts is the rule that decides which scripts run, if this policy has one.
func (d rules) scripts() (string, bool) {
	if v, ok := d["script-src"]; ok {
		return v, true
	}
	v, ok := d["default-src"]
	return v, ok
}

// policyGaps lists the openings that every policy leaves. One that a second policy closes isn't an opening.
func policyGaps(all []rules) (bad []string) {
	every := func(open func(d rules, src string, limited bool) bool) bool {
		return !slices.ContainsFunc(all, func(d rules) bool { src, ok := d.scripts(); return !open(d, src, ok) })
	}
	has := func(src string, any ...string) bool {
		return slices.ContainsFunc(any, func(w string) bool { return strings.Contains(src, w) })
	}
	if every(func(_ rules, _ string, limited bool) bool { return !limited }) {
		bad = append(bad, "no script-src or default-src")
	} else {
		if every(func(_ rules, src string, limited bool) bool {
			return !limited || has(src, " 'unsafe-inline' ") && !has(src, "'nonce-", "'sha256-", "'sha384-", "'sha512-")
		}) {
			bad = append(bad, "'unsafe-inline' lets injected code run")
		}
		if every(func(_ rules, src string, limited bool) bool { return !limited || has(src, " 'unsafe-eval' ") }) {
			bad = append(bad, "'unsafe-eval' lets text run as code")
		}
		if every(func(_ rules, src string, limited bool) bool {
			return !limited || has(src, " * ", " https: ", " http: ", " data: ") && !has(src, "'strict-dynamic'")
		}) {
			bad = append(bad, "scripts may come from almost anywhere")
		}
	}
	if every(func(d rules, _ string, _ bool) bool { return d["base-uri"] == "" }) {
		bad = append(bad, "no base-uri")
	}
	if every(func(d rules, _ string, _ bool) bool { return d["object-src"] == "" && !has(d["default-src"], "'none'") }) {
		bad = append(bad, "no object-src")
	}
	return bad
}

// What well-known services load or contact once they're running, which the page itself doesn't
// show. Frames are here when they send visitors on to another name.
var alsoNeeds = map[string]string{
	"style-src fonts.googleapis.com":           "font-src https://fonts.gstatic.com",
	"script-src www.googletagmanager.com":      "img-src https://www.googletagmanager.com https://*.google-analytics.com; connect-src https://www.googletagmanager.com https://*.google-analytics.com https://*.analytics.google.com",
	"script-src static.cloudflareinsights.com": "connect-src https://cloudflareinsights.com",
	"script-src connect.facebook.net":          "connect-src https://www.facebook.com; img-src https://www.facebook.com; frame-src https://www.facebook.com",
	"script-src js.stripe.com":                 "script-src https://*.js.stripe.com; connect-src https://api.stripe.com; frame-src https://js.stripe.com https://*.js.stripe.com https://hooks.stripe.com",
	"script-src challenges.cloudflare.com":     "frame-src https://challenges.cloudflare.com",
	"script-src js.hcaptcha.com":               "script-src https://hcaptcha.com https://*.hcaptcha.com; frame-src https://hcaptcha.com https://*.hcaptcha.com; style-src https://hcaptcha.com https://*.hcaptcha.com; connect-src https://hcaptcha.com https://*.hcaptcha.com",
	"script-src www.google.com":                "script-src https://www.gstatic.com; frame-src https://www.google.com",
	"script-src maps.googleapis.com":           "script-src https://maps.gstatic.com; style-src https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src https://*.googleapis.com https://*.gstatic.com data:; connect-src https://*.googleapis.com",
	"script-src widgets.givebutter.com":        "frame-src https://givebutter.com https://*.givebutter.com; connect-src https://givebutter.com https://*.givebutter.com",
	"frame-src maps.google.com":                "frame-src https://www.google.com",
	"frame-src google.com":                     "frame-src https://www.google.com",
	"frame-src youtube.com":                    "frame-src https://www.youtube.com",
	"frame-src facebook.com":                   "frame-src https://www.facebook.com",
}

var (
	bitsRE    = regexp.MustCompile(`(?is)<!--.*?-->|<script\b((?:[^>"']|"[^"]*"|'[^']*')*)>(.*?)</script\s*>|<style\b(?:[^>"']|"[^"]*"|'[^']*')*>(.*?)</style\s*>`)
	anyTag    = regexp.MustCompile(`(?s)<([a-zA-Z][a-zA-Z0-9-]*)((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	runsRE    = regexp.MustCompile(`(?i)^(?:|module|importmap|speculationrules|(?:text|application)/(?:x-)?(?:java|ecma)script)$`)
	fontRE    = regexp.MustCompile(`(?is)@font-face\s*\{[^}]*\}`)
	cssURL    = regexp.MustCompile(`(?i)url\(\s*["']?([^"')\s]+)`)
	importRE  = regexp.MustCompile(`(?i)@import\s+(?:url\(\s*)?["']?([^"')\s;]+)[^;]*;?`)
	literalRE = regexp.MustCompile("[\"'`]((?:https|wss)://[a-zA-Z0-9.-]+(?::\\d+)?[^\"'`\\s<>\\\\]{0,300})")
	callsRE   = regexp.MustCompile(`\bfetch\s*\(|XMLHttpRequest|\baxios\b|\$\.(?:ajax|get|post|getJSON)\b|\bEventSource\b|\bsendBeacon\b`)
	callRE    = regexp.MustCompile(`(?i)(?:(?:\bfetch|\baxios(?:\.\w+)?|\$\.(?:ajax|get|post|getJSON)|\.sendBeacon|EventSource)\s*\(|\.open\s*\(\s*["'][a-z]+["']\s*,)\s*$`)
	setsRE    = regexp.MustCompile(`(?i)(?:\.src\s*=|["']src["']\s*,|\bsrc\s*:)\s*$`)
	goesRE    = regexp.MustCompile(`(?i)(?:\bopen\s*\(|\blocation(?:\.href)?\s*=|\.assign\s*\(|\bhref\s*[:=]|["']href["']\s*,)\s*$`) // a link, not a request
	embedRE   = regexp.MustCompile(`(?i)\.m?js(?:$|\?)|/js(?:$|[/?])`)
	pictureRE = regexp.MustCompile(`(?i)\.(?:png|jpe?g|gif|webp|avif|svg|ico)(?:$|\?)`)
)

// Addresses that code mentions without ever contacting.
var onlyNames = strings.Fields("www.w3.org schema.org react.dev reactjs.org fb.me github.com developer.mozilla.org example.com")

const maxHashes = 40

// draftPolicy builds a policy that allows everything the pages were seen to use. changing counts
// inline scripts that differ on every visit, which no fixed policy can allow.
func (s *scanner) draftPolicy() (policy string, changing int) {
	use := map[string][]string{}
	add := func(rule string, sources ...string) {
		for _, x := range sources {
			if !slices.Contains(use[rule], x) {
				use[rule] = append(use[rule], x)
			}
		}
	}
	self := s.pages[0].URL
	allow := func(rule string, base *url.URL, raw string) {
		u, err := base.Parse(strings.TrimSpace(raw))
		if err != nil || strings.TrimSpace(raw) == "" {
			return
		}
		switch h := strings.ToLower(u.Hostname()); {
		case u.Scheme == "data" || u.Scheme == "blob":
			add(rule, u.Scheme+":")
		case h == self.Hostname():
		case (u.Scheme == "https" || u.Scheme == "http" || u.Scheme == "wss") && hostRE.MatchString(h): // it comes from the page, so only plain names go in advice
			scheme := "https://"
			if u.Scheme == "wss" {
				scheme = "wss://"
			}
			if u.Port() != "" {
				h += ":" + u.Port()
			}
			add(rule, scheme+h)
		}
	}
	styles := false // inline styles are nearly everywhere, and can't run code
	css := func(base *url.URL, text string) {
		text = importRE.ReplaceAllStringFunc(text, func(m string) string {
			allow("style-src", base, importRE.FindStringSubmatch(m)[1])
			return ""
		})
		for _, f := range fontRE.FindAllString(text, 200) {
			for _, m := range cssURL.FindAllStringSubmatch(f, 20) {
				allow("font-src", base, m[1])
			}
		}
		for _, m := range cssURL.FindAllStringSubmatch(fontRE.ReplaceAllString(text, ""), 500) {
			allow("img-src", base, m[1])
		}
	}
	links := map[string]bool{}
	var handlers []string
	var sheets []*url.URL
	markup := func(base *url.URL, text string, page bool) {
		for _, m := range anyTag.FindAllStringSubmatch(text, 20000) {
			name, at := strings.ToLower(m[1]), map[string]string{}
			for _, a := range attrRE.FindAllStringSubmatch(m[2], -1) {
				if k := strings.ToLower(a[1]); at[k] == "" {
					at[k] = html.UnescapeString(a[2] + a[3] + a[4])
				}
			}
			if at["style"] != "" {
				styles = true
				css(base, at["style"])
			}
			for k, v := range at {
				if page && strings.HasPrefix(k, "on") && strings.TrimSpace(v) != "" && !slices.Contains(handlers, v) {
					handlers = append(handlers, v)
				}
			}
			src := cmp.Or(at["src"], at["data-src"], at["data-lazy-src"])
			switch name {
			case "a":
				if u, err := base.Parse(at["href"]); err == nil {
					links[strings.ToLower(u.Hostname())] = true
				}
			case "script":
				allow("script-src", base, src)
			case "iframe", "frame":
				allow("frame-src", base, src)
			case "embed", "object":
				add("object-src", "'self'")
				allow("object-src", base, cmp.Or(src, at["data"]))
			case "form", "button", "input":
				allow("form-action", base, cmp.Or(at["action"], at["formaction"]))
				if name == "input" {
					allow("img-src", base, src)
				}
			case "video", "audio", "track":
				allow("media-src", base, src)
				allow("img-src", base, at["poster"])
			case "img", "source":
				if name == "img" {
					allow("img-src", base, src)
				} else {
					allow("media-src", base, src)
				}
				for _, one := range strings.Split(cmp.Or(at["srcset"], at["data-srcset"]), ", ") {
					first, _, _ := strings.Cut(strings.TrimSpace(one), " ")
					allow("img-src", base, first)
				}
			case "link":
				rel := strings.ToLower(at["rel"])
				switch {
				case strings.Contains(rel, "stylesheet"):
					allow("style-src", base, at["href"])
					if u, err := base.Parse(at["href"]); err == nil && page && s.web.inScope(u.Hostname()) && !slices.ContainsFunc(sheets, func(x *url.URL) bool { return x.Path == u.Path }) {
						sheets = append(sheets, u)
					}
				case strings.Contains(rel, "icon"):
					allow("img-src", base, at["href"])
				case strings.Contains(rel, "manifest"):
					allow("manifest-src", base, at["href"])
				case rel == "modulepreload":
					allow("script-src", base, at["href"])
				case strings.Contains(rel, "preload"):
					if rule := map[string]string{"script": "script-src", "style": "style-src", "font": "font-src", "image": "img-src"}[strings.ToLower(at["as"])]; rule != "" {
						allow(rule, base, at["href"])
					}
				}
			}
		}
	}

	// The home page is read once more, because a script that differs between two visits can't be allowed by its fingerprint.
	var again []string
	if r, err := s.web.get(self.String()); err == nil && r.Status == s.pages[0].Status {
		_, again, _ = split(string(r.Body))
	}
	var hashes, code []string
	for i, p := range s.pages {
		rest, inline, sheet := split(string(p.Body))
		markup(p.URL, rest, true)
		for _, text := range sheet {
			styles = true
			css(p.URL, text)
		}
		for _, text := range inline {
			code = append(code, text)
			if strings.Contains(text, "__CF$cv$params") || i == 0 && again != nil && !slices.Contains(again, text) {
				if i == 0 {
					changing++
				}
				continue
			}
			if h := fingerprint(text); !slices.Contains(hashes, h) {
				hashes = append(hashes, h)
			}
		}
	}
	for _, u := range sheets[:min(4, len(sheets))] {
		if r, err := s.web.do("GET", u.String(), nil, 1<<20); err == nil && r.Status == 200 {
			css(u, string(r.Body))
		}
	}
	for _, sc := range s.scripts {
		if sc.body != "" {
			code = append(code, sc.body)
		} else if u, err := url.Parse(sc.src); err == nil && !s.web.inScope(u.Hostname()) {
			allow("script-src", self, sc.src)
			styles = true // outside scripts usually bring their own
		}
	}
	var maybe []*url.URL
	sends := false
	for _, text := range code {
		text = strings.NewReplacer(`\/`, "/", `\"`, `"`, `\'`, "'").Replace(text)
		markup(self, text, false)
		styles = styles || strings.Contains(text, "<style") || strings.Contains(text, `createElement("style")`) || strings.Contains(text, "createElement('style')")
		calls := callsRE.MatchString(text)
		sends = sends || calls && strings.Contains(text, "FormData") // a form that's sent without leaving the page
		for _, m := range literalRE.FindAllStringSubmatchIndex(text, 400) {
			raw, before := text[m[2]:m[3]], text[max(0, m[0]-60):m[0]]
			u, err := url.Parse(raw)
			if err != nil {
				continue
			}
			h := strings.ToLower(u.Hostname())
			switch {
			case setsRE.MatchString(before) && embedRE.MatchString(raw):
				allow("script-src", self, raw)
			case setsRE.MatchString(before) && pictureRE.MatchString(raw):
				allow("img-src", self, raw)
			case setsRE.MatchString(before):
				allow("frame-src", self, raw)
			case u.Scheme == "wss" || callRE.MatchString(before):
				allow("connect-src", self, raw)
			case calls && !goesRE.MatchString(before) && !links[h] && !pictureRE.MatchString(raw) && !slices.Contains(onlyNames, h):
				maybe = append(maybe, u) // the address is kept in a name and used further on
			}
		}
	}
	for _, u := range maybe { // a frame or a form that a script fills in isn't a request
		if x := "https://" + strings.ToLower(u.Host); !slices.Contains(use["frame-src"], x) && !slices.Contains(use["form-action"], x) {
			allow("connect-src", self, u.String())
		}
	}
	if sends {
		add("connect-src", use["form-action"]...)
	}
	for _, rule := range slices.Collect(maps.Keys(use)) {
		for _, x := range slices.Clone(use[rule]) {
			for _, more := range strings.Split(alsoNeeds[rule+" "+strings.TrimPrefix(x, "https://")], "; ") {
				if f := strings.Fields(more); len(f) > 1 {
					add(f[0], f[1:]...)
				}
			}
		}
	}

	// On a hacked site, some of this is the attacker's. Known dangerous names never go in the draft.
	for _, rule := range []string{"script-src", "frame-src", "connect-src", "form-action"} {
		use[rule] = slices.DeleteFunc(use[rule], func(x string) bool {
			_, h, ok := strings.Cut(x, "://")
			if !ok || strings.HasPrefix(h, "*") {
				return false
			}
			bad, err := s.look.blocked(h)
			return err == nil && bad
		})
	}
	slices.Sort(hashes)
	slices.Sort(handlers)
	quoted := hashes[:min(maxHashes, len(hashes))]
	if len(handlers) > 0 { // code in attributes such as onclick
		quoted = append(quoted, "'unsafe-hashes'")
		for _, h := range handlers[:min(maxHashes, len(handlers))] {
			quoted = append(quoted, fingerprint(h))
		}
	}
	if styles {
		add("style-src", "'unsafe-inline'")
	}
	out := []string{"default-src 'self'"}
	for _, rule := range strings.Fields("script-src style-src font-src img-src media-src connect-src frame-src form-action manifest-src") {
		from := use[rule]
		slices.Sort(from)
		if rule == "script-src" {
			from = append(slices.Clone(quoted), from...)
		}
		if len(from) > 0 || rule == "script-src" || rule == "form-action" {
			out = append(out, strings.TrimSpace(rule+" 'self' "+strings.Join(from, " ")))
		}
	}
	object := "'none'"
	if l := use["object-src"]; len(l) > 0 {
		object = strings.Join(l, " ")
	}
	return strings.Join(append(out, "object-src "+object, "base-uri 'self'", "frame-ancestors 'self'"), "; "), changing
}

// split parts a page into its markup, the inline scripts that run, and its style blocks. Scripts
// come back exactly as a browser sees them, because their fingerprints depend on every character.
func split(page string) (rest string, scripts, sheets []string) {
	page = strings.ReplaceAll(strings.ReplaceAll(page, "\r\n", "\n"), "\r", "\n")
	rest = bitsRE.ReplaceAllStringFunc(page, func(m string) string {
		f := bitsRE.FindStringSubmatch(m)
		if f[3] != "" {
			sheets = append(sheets, f[3])
		}
		if f[2] == "" && f[1] == "" {
			return ""
		}
		at := map[string]string{}
		for _, a := range attrRE.FindAllStringSubmatch(f[1], -1) {
			at[strings.ToLower(a[1])] = strings.TrimSpace(a[2] + a[3] + a[4])
		}
		if f[2] != "" && at["src"] == "" && runsRE.MatchString(at["type"]) {
			scripts = append(scripts, f[2])
		}
		return "<script " + f[1] + ">"
	})
	return rest, scripts, sheets
}

func fingerprint(code string) string {
	sum := sha256.Sum256([]byte(code))
	return "'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'"
}
