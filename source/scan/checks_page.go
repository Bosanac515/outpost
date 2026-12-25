package scan

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Browser rules

func (s *scanner) headers() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	want := []struct{ name, value string }{
		{"Referrer-Policy", "strict-origin-when-cross-origin"},
		{"Permissions-Policy", "camera=(), microphone=(), geolocation=()"},
	}
	var missing, fix []string
	for _, h := range want {
		if s.header(h.name) == "" && !(h.name == "Referrer-Policy" && s.meta("name", "referrer") != "") {
			missing = append(missing, h.name+s.ignored(h.name))
			fix = append(fix, "Add "+h.name+": "+h.value)
		}
	}
	if len(missing) == 0 {
		return holding("Referrer-Policy and Permissions-Policy are both set.")
	}
	return Result{State: Weak, Title: plural(len(missing), "privacy header is missing", "privacy headers are missing"), Why: "The browser isn't told to limit what it shares with other sites, or which device features the page may use.", Proof: "Missing: " + strings.Join(missing, ", ") + ".", Where: s.place("header"), Fix: append([]string{s.headerStep()}, fix...), Plain: "Browsers aren't told to limit what they share about your visitors."}
}

// meta returns the content of a meta tag on the home page.
func (s *scanner) meta(attr, name string) (v string) {
	for _, t := range s.pages[0].tags {
		if t.name == "meta" && strings.EqualFold(t.attr[attr], name) {
			v = t.attr["content"]
		}
	}
	return v
}

// ignored explains a rule that was written into the page, where it has no effect.
func (s *scanner) ignored(header string) string {
	if s.meta("http-equiv", header) == "" {
		return ""
	}
	return " (it's in a meta tag, which browsers ignore, so it has to be a real header)"
}

// policy returns the site's Content-Security-Policy as directives, from the header or a meta tag.
func (s *scanner) policy() (raw string, d map[string]string) {
	raw = s.header("Content-Security-Policy")
	if raw == "" {
		raw = s.meta("http-equiv", "Content-Security-Policy")
	}
	d = map[string]string{}
	for _, p := range strings.Split(raw, ";") {
		if k, v, _ := strings.Cut(strings.TrimSpace(p), " "); k != "" {
			d[strings.ToLower(k)] = " " + strings.ToLower(v) + " "
		}
	}
	return raw, d
}

func (s *scanner) csp() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	raw, d := s.policy()
	if raw == "" {
		proof := "No Content-Security-Policy on the home page."
		if s.header("Content-Security-Policy-Report-Only") != "" {
			proof = "The policy is set to report only, so nothing is blocked yet."
		}
		return Result{State: Weak, Title: "Nothing limits which scripts can run", Why: "If someone slips code into a page, the browser runs it with full access to that page.", Proof: proof, Where: s.place("header"),
			Fix: []string{s.headerStep(), "Start with this report-only draft built from the scripts Outpost saw: Content-Security-Policy-Report-Only: " + s.draftPolicy(), "After a week with nothing broken, rename it to Content-Security-Policy."}, Plain: "If someone slipped bad code into your site, browsers would run it."}
	}
	var bad []string
	src, ok := d["script-src"]
	if !ok {
		src, ok = d["default-src"]
	}
	switch {
	case !ok:
		bad = append(bad, "no script-src or default-src")
	default:
		if strings.Contains(src, " 'unsafe-inline' ") && !strings.Contains(src, "'nonce-") && !strings.Contains(src, "'sha256-") && !strings.Contains(src, "'sha384-") && !strings.Contains(src, "'sha512-") {
			bad = append(bad, "'unsafe-inline' lets injected code run")
		}
		if strings.Contains(src, " 'unsafe-eval' ") {
			bad = append(bad, "'unsafe-eval' lets text run as code")
		}
		if strings.Contains(src, " * ") || strings.Contains(src, " https: ") || strings.Contains(src, " http: ") || strings.Contains(src, " data: ") {
			bad = append(bad, "scripts may come from almost anywhere")
		}
	}
	if _, ok := d["base-uri"]; !ok {
		bad = append(bad, "no base-uri")
	}
	if d["object-src"] == "" && !strings.Contains(d["default-src"], "'none'") {
		bad = append(bad, "no object-src")
	}
	if len(bad) == 0 {
		return holding("A policy is set with no obvious way around it.")
	}
	return Result{State: Weak, Title: "The script policy has gaps", Why: "The policy exists, but these openings let injected code run anyway.", Proof: "Found: " + strings.Join(bad, "; ") + ".", Where: s.place("header"),
		Fix: []string{"Move inline scripts into files, or allow each one with a nonce or hash, then remove 'unsafe-inline'.", "Add base-uri 'self' and object-src 'none'."}, Plain: "Your site's rule about which code can run has openings."}
}

func (s *scanner) draftPolicy() string {
	src := "'self'"
	for _, h := range s.rep.ScriptHosts {
		if hostRE.MatchString(h) { // the host comes from the page, so only plain names go in advice
			src += " https://" + h
		}
	}
	return "default-src 'self'; script-src " + src + "; object-src 'none'; base-uri 'self'; frame-ancestors 'self'"
}

var maxAgeRE = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d{1,12})`)

func (s *scanner) hsts() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	if s.pages[0].URL.Scheme != "https" {
		return unused("The site has no HTTPS yet, so this comes after that's fixed.")
	}
	h := s.header("Strict-Transport-Security")
	fix := []string{"Add Strict-Transport-Security: max-age=31536000; includeSubDomains"}
	if s.platform.cloudflare {
		fix = []string{"In Cloudflare, open SSL/TLS, then Edge Certificates, and turn on HSTS with a 12-month max-age."}
	}
	fix = append(fix, "Before including subdomains, confirm that every one of them works over HTTPS.")
	age := 0
	if m := maxAgeRE.FindStringSubmatch(h); m != nil {
		age, _ = strconv.Atoi(m[1])
	}
	if age == 0 {
		return Result{State: Weak, Title: "Browsers may still try an insecure connection", Why: "Without HSTS, a visitor's first request can be intercepted before the site moves them to HTTPS.", Proof: "No Strict-Transport-Security header.", Where: s.place("header"), Fix: fix, Plain: "A visitor's first connection could be intercepted."}
	}
	if age < 15552000 {
		return Result{State: Weak, Title: "The HTTPS-only rule expires too quickly", Why: "Browsers forget it after " + plural(age/86400, "day", "days") + ", which reopens the gap for returning visitors.", Proof: clean(h, 120), Where: s.place("header"), Fix: fix, Plain: "Browsers forget to insist on a secure connection."}
	}
	return holding(h)
}

func (s *scanner) nosniff() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	if strings.EqualFold(strings.TrimSpace(s.header("X-Content-Type-Options")), "nosniff") {
		return holding("X-Content-Type-Options: nosniff")
	}
	return Result{State: Weak, Title: "Browsers may guess file types", Why: "An uploaded file that looks harmless could be run as a script.", Proof: "No X-Content-Type-Options header.", Where: s.place("header"), Fix: []string{s.headerStep(), "Add X-Content-Type-Options: nosniff"}, Plain: "Browsers could be tricked into running a disguised file."}
}

var sessionName = regexp.MustCompile(`(?i)sess|sid$|auth|token|login|jwt|remember|wordpress_logged`)

func (s *scanner) cookies() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var bad, names []string
	for _, p := range s.pages {
		for _, c := range (&http.Response{Header: p.Header}).Cookies() {
			if slices.Contains(names, c.Name) {
				continue
			}
			names = append(names, c.Name)
			var miss []string
			if !c.Secure {
				miss = append(miss, "Secure")
			}
			if !c.HttpOnly && sessionName.MatchString(c.Name) {
				miss = append(miss, "HttpOnly")
			}
			if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
				miss = append(miss, "SameSite")
			}
			if len(miss) > 0 {
				bad = append(bad, clean(c.Name, 40)+" lacks "+strings.Join(miss, " and "))
			}
		}
	}
	if len(names) == 0 {
		return unused("The site didn't set any cookies on the pages Outpost read.")
	}
	if len(bad) == 0 {
		return holding(plural(len(names), "cookie", "cookies") + " set, all with the right flags.")
	}
	return Result{State: Weak, Title: plural(len(bad), "cookie is", "cookies are") + " missing protection", Why: "These flags stop cookies from being read by injected code, sent over insecure links, or used by other sites.", Proof: some(bad, 4) + ".", Where: "Website code", Fix: []string{"Where each cookie is set, add Secure and SameSite=Lax.", "Add HttpOnly to any cookie that keeps someone signed in."}, Plain: "Some of your site's cookies aren't fully protected."}
}

// Trust

func (s *scanner) cors() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	home := s.pages[0].URL.String()
	open := false
	for _, origin := range []string{"https://" + marker, "null"} {
		r, err := s.web.do("GET", home, map[string]string{"Origin": origin}, 1024)
		if err != nil {
			return unknown("Outpost couldn't finish this test.")
		}
		allow, creds := r.Header.Get("Access-Control-Allow-Origin"), strings.EqualFold(r.Header.Get("Access-Control-Allow-Credentials"), "true")
		open = open || allow == "*"
		if allow != origin {
			continue
		}
		fix := []string{"Allow only the exact sites that need access, from a fixed list.", "Never copy the visitor's Origin header into the answer."}
		if creds {
			return Result{State: Gap, Title: "Any website can read a signed-in visitor's data", Why: "The site approves whichever site asks, and lets it use the visitor's sign-in.", Proof: "Origin: " + origin + " was accepted with credentials.", Where: "Website code", Fix: fix, Plain: "Another website could read your visitors' private information."}
		}
		return Result{State: Weak, Title: "The site approves whichever site asks", Why: "It copies the asking site's name into its approval. That exposes anything not meant to be public.", Proof: "Origin: " + origin + " was accepted without credentials.", Where: "Website code", Fix: fix, Plain: "Other websites get more access to yours than they need."}
	}
	if open {
		return holding("Public pages are open to all sites (*), without sign-in details. That's normal for a public website.")
	}
	return holding("An unknown site was not approved.")
}

func (s *scanner) framing() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	_, d := s.policy()
	fa := strings.TrimSpace(d["frame-ancestors"])
	if s.header("Content-Security-Policy") == "" {
		fa = "" // browsers ignore frame-ancestors in a meta tag
	}
	xfo := strings.ToUpper(s.header("X-Frame-Options"))
	if (fa != "" && fa != "*" && !strings.Contains(" "+fa+" ", " https: ")) || strings.HasPrefix(xfo, "DENY") || strings.HasPrefix(xfo, "SAMEORIGIN") {
		return holding("Framing is limited.")
	}
	return Result{State: Weak, Title: "Other sites can show this one inside a frame", Why: "A fake page could lay a real button under something harmless and steal the click.", Proof: "No frame-ancestors rule and no X-Frame-Options header" + s.ignored("X-Frame-Options") + ".", Where: s.place("header"), Fix: []string{s.headerStep(), "Add Content-Security-Policy: frame-ancestors 'self'. If a script policy already exists, add it to that one."}, Plain: "A fake page could trick people into clicking buttons on your site."}
}

var redirectParam = regexp.MustCompile(`(?i)^(url|uri|next|redirect(_?(to|uri|url))?|return(_?(to|url))?|dest(ination)?|continue|goto|target|out|link)$`)

func (s *scanner) openRedirect() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	tried := map[string]bool{}
	for _, p := range s.pages {
		for _, t := range p.tags {
			raw := t.attr["href"]
			if t.name != "a" || !strings.Contains(raw, "?") || len(tried) == 5 {
				continue
			}
			u, err := p.URL.Parse(raw)
			if err != nil || !s.web.inScope(u.Hostname()) || !safePath(u.Path) {
				continue
			}
			for k := range u.Query() {
				if !redirectParam.MatchString(k) || tried[u.Path+k] {
					continue
				}
				tried[u.Path+k] = true
				u.RawQuery = url.Values{k: {"https://" + marker + "/"}}.Encode()
				r, err := s.web.get(u.String())
				if err != nil {
					continue
				}
				if to := r.location(); to != nil && to.Hostname() == marker {
					return Result{State: Gap, Title: "A link here can send visitors to any site", Why: "Scammers use links like this because they start with a name people trust.", Proof: u.Path + " redirects to whatever " + clean(k, 30) + " says.", Where: "Website code", Fix: []string{"Only allow redirects to paths on this site, or to a fixed list.", "If the page isn't used any more, remove it."}, Plain: "A link on your site can be bent to send people to a scam."}
				}
			}
		}
	}
	if len(tried) == 0 {
		return holding("No redirect links were found on the pages Outpost read.")
	}
	return holding(plural(len(tried), "redirect link", "redirect links") + " tested with a made-up address. None followed it.")
}

func (s *scanner) hostHeader() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	u := *s.pages[0].URL
	// A one-time query keeps any poisoned copy away from real visitors.
	u.RawQuery = "outpost=" + nonce()
	r, err := s.web.do("GET", u.String(), map[string]string{"X-Forwarded-Host": marker, "Cache-Control": "no-store"}, 2<<20)
	if err != nil {
		return unknown("Outpost couldn't finish this test.")
	}
	at := ""
	if strings.Contains(r.Header.Get("Location"), marker) {
		at = "in a redirect"
	} else if strings.Contains(string(r.Body), marker) {
		at = "in links on the page"
	}
	if at == "" {
		return holding("A made-up address was ignored.")
	}
	return Result{State: Gap, Title: "The site repeats a forged address", Why: "Someone could plant their own address in cached pages or password-reset emails.", Proof: "X-Forwarded-Host: " + marker + " came back " + at + ".", Where: "Web server", Fix: []string{"Set the site's real address in its settings and build links from that.", "Have the web server ignore X-Forwarded-Host unless your own proxy sets it."}, Plain: "Your site can be tricked into showing someone else's address."}
}

var jwtRE = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*`)

type jwt struct {
	alg, role string
	expires   bool
}

func readJWT(raw string) (t jwt, ok bool) {
	parts := strings.Split(raw, ".")
	var head struct{ Alg string }
	var body map[string]any
	for i, into := range []any{&head, &body} {
		b, err := base64.RawURLEncoding.DecodeString(parts[i])
		if err != nil || json.Unmarshal(b, into) != nil {
			return t, false
		}
	}
	_, t.expires = body["exp"]
	t.role, _ = body["role"].(string)
	t.alg = strings.ToLower(head.Alg)
	if parts[2] == "" {
		t.alg = "none"
	}
	return t, true
}

func (s *scanner) tokens() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	n := 0
	var noEnd bool
	for _, src := range s.sources() {
		for _, raw := range jwtRE.FindAllString(src.text, 20) {
			t, ok := readJWT(raw)
			if !ok {
				continue
			}
			n++
			if t.alg == "none" {
				return Result{State: Gap, Title: "A login token isn't signed", Why: "Anyone can edit an unsigned token to become another user.", Proof: "Unsigned token in " + src.name + ". Outpost didn't save it.", Where: "Website code", Fix: []string{"Sign tokens with ES256 or RS256, and reject any token whose alg is none.", "Sign everyone out so old tokens stop working."}, Plain: "Someone could forge a sign-in to your site."}
			}
			noEnd = noEnd || !t.expires
		}
	}
	if n == 0 {
		return unused("No login tokens were visible on the pages Outpost read.")
	}
	if noEnd {
		return Result{State: Weak, Title: "A login token never expires", Why: "If it's ever copied, it works forever.", Proof: "A visible token has no end date. Outpost didn't save it.", Where: "Website code", Fix: []string{"Give every token an exp value, an hour or less for sign-ins."}, Plain: "A sign-in pass on your site never runs out."}
	}
	return holding(plural(n, "visible token is", "visible tokens are") + " signed and will expire.")
}

type source struct{ name, text string }

// sources lists all code and cookies a visitor can read.
func (s *scanner) sources() (out []source) {
	for _, p := range s.pages {
		out = append(out, source{"cookies from " + p.URL.Path, strings.Join(p.Header.Values("Set-Cookie"), "\n")})
		out = append(out, source{p.URL.Path, string(p.Body)})
	}
	for _, sc := range s.scripts {
		if sc.body != "" {
			u, _ := url.Parse(sc.src)
			out = append(out, source{u.Path, sc.body})
		}
	}
	return out
}

func (s *scanner) methods() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	r, err := s.web.do("OPTIONS", s.pages[0].URL.String(), nil, 1024)
	if err != nil {
		return unknown("Outpost couldn't finish this test.")
	}
	var bad []string
	for _, m := range strings.FieldsFunc(strings.ToUpper(r.Header.Get("Allow")), func(c rune) bool { return c == ',' || c == ' ' }) {
		if slices.Contains([]string{"PUT", "DELETE", "TRACE", "CONNECT", "PATCH", "PROPFIND", "MKCOL", "MOVE", "COPY"}, m) {
			bad = append(bad, m)
		}
	}
	if len(bad) == 0 {
		return holding(fmt.Sprintf("Asked which request types are allowed (answered %d). Nothing risky was listed.", r.Status))
	}
	return Result{State: Weak, Title: "The server offers request types a website doesn't need", Why: "Types like PUT and DELETE can change files if anything else is set up wrong.", Proof: "Allow: " + strings.Join(bad, ", ") + ". Outpost didn't try them.", Where: "Web server", Fix: []string{"Limit the web server to GET, HEAD and POST."}, Plain: "Your web server accepts more kinds of requests than it needs."}
}

// Scripts that their makers update in place. Locking them to one version would break them.
var liveScripts = []string{"googletagmanager.com", "google-analytics.com", "js.stripe.com", "widgets.givebutter.com", "givebutter.com", "maps.googleapis.com", "www.google.com", "www.gstatic.com", "challenges.cloudflare.com", "static.cloudflareinsights.com", "connect.facebook.net", "www.paypal.com", "www.paypalobjects.com", "assets.calendly.com", "js.hcaptcha.com", "js.hs-scripts.com", "platform.twitter.com", "cdn.tailwindcss.com"}

func (s *scanner) thirdParty() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var open, live []string
	total := 0
	seen := map[string]bool{}
	for _, p := range s.pages {
		for _, t := range p.tags {
			if t.name != "script" || t.attr["src"] == "" {
				continue
			}
			u, err := p.URL.Parse(t.attr["src"])
			if err != nil || !strings.HasPrefix(u.Scheme, "http") || s.web.inScope(u.Hostname()) || seen[u.Host+u.Path] {
				continue
			}
			seen[u.Host+u.Path] = true
			total++
			h := u.Hostname()
			if t.attr["integrity"] != "" {
				continue
			}
			if slices.ContainsFunc(liveScripts, func(l string) bool { return h == l || strings.HasSuffix(h, "."+l) }) {
				if !slices.Contains(live, h) {
					live = append(live, h)
				}
				continue
			}
			open = append(open, h+u.Path)
		}
	}
	note := ""
	if len(live) > 0 {
		note = " These update themselves and can't be locked, so keep only the ones you use: " + strings.Join(live, ", ") + "."
	}
	if len(open) == 0 {
		if total == 0 {
			return holding("The site loads no scripts from other sites.")
		}
		return holding("Every script that can be locked to a version is." + note)
	}
	return Result{State: Weak, Title: plural(len(open), "outside script loads", "outside scripts load") + " without a check", Why: "If that supplier is hacked, the changed script runs here straight away.", Proof: some(open, 3) + "." + note, Where: "Website code", Fix: []string{"Point each script at an exact version, not latest.", "Add its integrity value, which most script hosts show beside the link. Or host a copy yourself."}, Plain: "Your site trusts outside code without checking it."}
}
