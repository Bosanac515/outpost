package scan

import (
	"bytes"
	"context"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// Indicator is something in a text that may point to an attack, such as an address or a file's fingerprint.
type Indicator struct {
	Kind  string `json:"kind"`
	Value string `json:"value"`
	Note  string `json:"note,omitempty"`
	Local bool   `json:"local,omitempty"` // private to a network, so it's never sent anywhere
}

// Pattern is a kind of indicator someone added themselves.
type Pattern struct {
	Name string
	RE   *regexp.Regexp
}

// ReadPatterns reads lines like "Ticket = INC-\d+".
func ReadPatterns(text string) (out []Pattern, err error) {
	for i, line := range strings.Split(text, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		name, expr, ok := strings.Cut(line, "=")
		name, expr = strings.TrimSpace(name), strings.TrimSpace(expr)
		if !ok || name == "" || expr == "" || len(name) > 40 || len(expr) > 300 || len(out) == 50 {
			return nil, fmt.Errorf("line %d should look like: Ticket = INC-[0-9]+", i+1)
		}
		re, err := regexp.Compile(expr)
		if err != nil || re.MatchString("") {
			return nil, fmt.Errorf("the pattern on line %d doesn't work", i+1)
		}
		out = append(out, Pattern{name, re})
	}
	return out, nil
}

//go:embed tlds.txt
var tldText string

var tlds = func() map[string]bool {
	m := map[string]bool{}
	for _, t := range strings.Fields(tldText) {
		m[t] = true
	}
	return m
}()

// Endings that are far more often a file name than a website.
var fileEndings = strings.Fields("zip mov py sh pl rs md so ps cc ai app bat cab cfg")

var (
	defangRE  = regexp.MustCompile(`(?i)\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?`)
	defangAt  = regexp.MustCompile(`(?i)\s?[\[({]\s?(?:@|at)\s?[\])}]\s?`)
	defangCol = regexp.MustCompile(`[\[({](:|:?//)[\])}]`)
	hxxpRE    = regexp.MustCompile(`(?i)\bh(?:xx|\*\*|tt)p(s?)(?::|\[:\])`)

	urlRE    = regexp.MustCompile("(?i)\\bhttps?://[^\\s<>\"'`{}|\\\\^]+")
	emailRE  = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9._%+-]{0,63}@(?:[a-z0-9-]{1,63}\.){1,8}[a-z]{2,24}\b`)
	ip4RE    = regexp.MustCompile(`(?:^|[^0-9.])((?:\d{1,3}\.){3}\d{1,3})(?:[^0-9.]|\.(?:\D|$)|$)`)
	ip6RE    = regexp.MustCompile(`(?i)(?:[0-9a-f]{0,4}:){2,7}[0-9a-f]{0,4}`)
	nameRE   = regexp.MustCompile(`(?i)\b(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.){1,8}[a-z][a-z0-9-]{0,22}[a-z0-9]\b`)
	hashRE   = regexp.MustCompile(`(?i)\b(?:[0-9a-f]{64}|[0-9a-f]{40}|[0-9a-f]{32})\b`)
	cveRE    = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,7}\b`)
	btcRE    = regexp.MustCompile(`\b(?:bc1[ac-hj-np-z02-9]{11,71}|[13][1-9A-HJ-NP-Za-km-z]{25,34})\b`)
	ethRE    = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	hashKind = map[int]string{32: "md5", 40: "sha1", 64: "sha256"}
)

const maxIndicators = 500

// refang undoes safe spellings, like hxxp://bad[.]example. It also writes names with foreign or
// look-alike letters the way DNS does, so that a fake "paypal.com" isn't read as another site.
func refang(text string) string {
	text = defangAt.ReplaceAllString(defangRE.ReplaceAllString(defangCol.ReplaceAllString(text, "$1"), "."), "@")
	text = hxxpRE.ReplaceAllString(text, "http$1:")
	return foreignRE.ReplaceAllStringFunc(text, func(m string) string {
		at := foreignRE.FindStringSubmatchIndex(m)
		l := strings.Split(m[at[2]:at[3]], ".")
		for i := range l {
			l[i] = punycode(l[i])
		}
		return m[:at[2]] + strings.Join(l, ".") + m[at[3]:]
	})
}

// foreignRE matches a whole address, so that only its name is changed and never its path.
var foreignRE = regexp.MustCompile(`(?i)(?:https?://)?(?:[^\s/@]{1,200}@)?([\p{L}\p{N}_-]+(?:\.[\p{L}\p{N}_-]+)+)(?:[/?#:][^\s<>"']*)?`)

// punycode writes one part of a name in plain letters, as RFC 3492 describes.
func punycode(label string) string {
	const base, low, high, skew, damp = 36, 1, 26, 38, 700
	var out []byte
	in := []rune(strings.ToLower(label))
	for _, r := range in {
		if r < 128 {
			out = append(out, byte(r))
		}
	}
	plain := len(out)
	if plain == len(in) || len(in) > 63 {
		return label
	}
	if plain > 0 {
		out = append(out, '-')
	}
	n, delta, bias := rune(128), 0, 72
	for done := plain; done < len(in); {
		next := rune(0x10FFFF)
		for _, r := range in {
			if r >= n && r < next {
				next = r
			}
		}
		delta += int(next-n) * (done + 1)
		n = next
		for _, r := range in {
			if r < n {
				delta++
			}
			if r != n {
				continue
			}
			q := delta
			for k := base; ; k += base {
				t := min(max(k-bias, low), high)
				if q < t {
					break
				}
				out = append(out, "abcdefghijklmnopqrstuvwxyz0123456789"[t+(q-t)%(base-t)])
				q = (q - t) / (base - t)
			}
			out = append(out, "abcdefghijklmnopqrstuvwxyz0123456789"[q])
			if done == plain {
				delta /= damp
			} else {
				delta /= 2
			}
			delta += delta / (done + 1)
			bias = 0
			for ; delta > (base-low)*high/2; bias += base {
				delta /= base - low
			}
			bias += (base - low + 1) * delta / (delta + skew)
			delta = 0
			done++
		}
		delta++
		n++
	}
	return "xn--" + string(out)
}

// FindIndicators picks indicators out of any text, including ones written safely, like hxxp://bad[.]example.
// Nothing is sent anywhere.
func FindIndicators(text string, own []Pattern, ignore []string) []Indicator {
	var out []Indicator
	seen := map[string]bool{}
	add := func(kind, value, note string, local bool) {
		value = clean(value, 2000)
		if k := kind + " " + value; !seen[k] && len(out) < maxIndicators && !slices.ContainsFunc(ignore, func(i string) bool {
			return strings.EqualFold(i, value) || strings.HasSuffix(strings.ToLower(value), "."+strings.ToLower(i))
		}) {
			seen[k] = true
			out = append(out, Indicator{kind, value, note, local})
		}
	}
	for _, p := range own {
		for _, m := range p.RE.FindAllString(text, maxIndicators) {
			add(p.Name, m, "", true) // your own patterns stay on this PC
		}
	}
	text = refang(text)
	addHost := func(h string) {
		if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
			addIP(add, ip)
		} else if note, local, ok := domain(h, true); ok {
			add("domain", strings.ToLower(h), note, local)
		}
	}
	// take removes what it finds, so a hash inside a link isn't listed twice.
	take := func(re *regexp.Regexp, f func(string)) {
		text = re.ReplaceAllStringFunc(text, func(m string) string { f(m); return " " })
	}
	take(urlRE, func(m string) {
		m = strings.TrimRight(m, ".,;:!?*_")
		for _, pair := range []string{"()", "[]"} { // closing brackets usually belong to the sentence
			if strings.HasSuffix(m, pair[1:]) && strings.Count(m, pair[:1]) < strings.Count(m, pair[1:]) {
				m = m[:len(m)-1]
			}
		}
		u, err := url.Parse(m)
		if err != nil || u.Hostname() == "" {
			return
		}
		_, local, ok := domain(u.Hostname(), true)
		if ip, err := netip.ParseAddr(u.Hostname()); err == nil {
			local, ok = !public(ip), true
		}
		if ok {
			add("url", m, oddURL(u), local)
			addHost(u.Hostname())
		}
	})
	take(emailRE, func(m string) {
		if note, local, ok := domain(m[strings.Index(m, "@")+1:], true); ok {
			add("email", strings.ToLower(m), note, local)
		}
	})
	take(cveRE, func(m string) { add("cve", strings.ToUpper(m), "", false) })
	take(ethRE, func(m string) { add("eth", m, "", false) })
	take(hashRE, func(m string) { add(hashKind[len(m)], strings.ToLower(m), "", false) })
	take(btcRE, func(m string) {
		if strings.HasPrefix(m, "bc1") || base58(m) {
			add("btc", m, "", false)
		}
	})
	for _, m := range ip4RE.FindAllStringSubmatch(text, -1) {
		if ip, err := netip.ParseAddr(m[1]); err == nil {
			addIP(add, ip)
		}
	}
	for _, m := range ip6RE.FindAllString(text, -1) {
		if ip, err := netip.ParseAddr(m); err == nil && len(m) > 4 {
			addIP(add, ip)
		}
	}
	for _, m := range nameRE.FindAllString(text, -1) {
		if note, local, ok := domain(m, false); ok {
			add("domain", strings.ToLower(m), note, local)
		}
	}
	return out
}

func addIP(add func(kind, value, note string, local bool), ip netip.Addr) {
	if ip = ip.Unmap(); public(ip) {
		add("ip", ip.String(), "", false)
	} else {
		add("ip", ip.String(), "Private or reserved address", true)
	}
}

// domain decides whether a dotted name is a website or a file name. sure means it came from a link.
func domain(h string, sure bool) (note string, local, ok bool) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	end := h[strings.LastIndex(h, ".")+1:]
	if slices.Contains([]string{"local", "internal", "lan", "corp", "home", "localdomain", "intranet"}, end) || sure && !strings.Contains(h, ".") {
		return "Internal name", true, h != ""
	}
	if !tlds[end] && !(sure && strings.HasPrefix(end, "xn--")) || len(h) > 253 || !sure && strings.Count(h, ".") == 1 && slices.Contains(fileEndings, end) {
		return "", false, false
	}
	if b, _ := posing(h); b != "" {
		note = "Has the name of " + b + " on someone else's site"
	}
	if strings.Contains(h, "xn--") {
		note = "Uses look-alike or foreign letters"
	}
	return note, false, true
}

// posing finds a well-known name on a site that isn't that company's. sure means it also reads like bait.
func posing(h string) (brand string, sure bool) {
	l := strings.Split(h, ".")
	end := 2
	if len(l) > 2 && len(l[len(l)-1]) == 2 && slices.Contains(strings.Fields("co com org net gov ac edu ne or"), l[len(l)-2]) {
		end = 3 // as in paypal.co.uk
	}
	own, before := l[max(0, len(l)-end)], l[:max(0, len(l)-end)]
	for _, b := range brands {
		if own != b && (slices.Contains(before, b) || strings.Contains(own, b) && bait.MatchString(own)) {
			return b, bait.MatchString(h) || strings.Contains(h, b+".com.")
		}
	}
	return "", false
}

// ownView is what Outpost can tell by reading an address, so a clear trick never shows up as fine.
func ownView(i Indicator) []Finding {
	if i.Note == "" || !slices.Contains([]string{"url", "domain", "email"}, i.Kind) {
		return nil
	}
	h := strings.ToLower(hostOf(i))
	u, err := url.Parse(i.Value)
	if _, sure := posing(h); sure || strings.Contains(h, "xn--") || i.Kind == "url" && err == nil && u.User != nil {
		return []Finding{{"Outpost", "odd", i.Note}}
	}
	return nil
}

var bait = regexp.MustCompile(`(?i)log-?in|sign-?in|secure|verify|account|support|update|billing|wallet|unlock|recover`)

var brands = strings.Fields("paypal microsoft office365 outlook google gmail apple icloud amazon netflix facebook instagram whatsapp chase wellsfargo bankofamerica citibank docusign dropbox adobe linkedin coinbase binance usps fedex dhl irs steam")

// oddURL lists what looks wrong about an address without contacting it.
func oddURL(u *url.URL) string {
	var odd []string
	h := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(h); err == nil {
		odd = append(odd, "a bare IP address")
	}
	if u.User != nil {
		odd = append(odd, "a name before the @ that hides the real site")
	}
	if strings.Contains(h, "xn--") {
		odd = append(odd, "look-alike letters")
	}
	if p := u.Port(); p != "" && p != "80" && p != "443" {
		odd = append(odd, "an unusual port")
	}
	if u.Scheme == "http" {
		odd = append(odd, "no encryption")
	}
	if b, _ := posing(h); b != "" {
		odd = append(odd, "the name of "+b+" on someone else's site")
	}
	if len(odd) == 0 {
		return ""
	}
	return "Has " + strings.Join(odd, ", ")
}

// base58 checks the built-in checksum of a Bitcoin address, so random text doesn't count.
func base58(a string) bool {
	n := new(big.Int)
	for _, c := range a {
		n.Add(n.Mul(n, big.NewInt(58)), big.NewInt(int64(strings.IndexRune("123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz", c))))
	}
	if n.BitLen() > 200 {
		return false
	}
	b := n.FillBytes(make([]byte, 25))
	one := sha256.Sum256(b[:21])
	two := sha256.Sum256(one[:])
	return bytes.Equal(two[:4], b[21:])
}

// Finding is what one source says about an indicator.
type Finding struct {
	Source string `json:"source"`
	State  string `json:"state"` // bad, odd, clean, info, none or error
	Text   string `json:"text"`
}

// Source is one place Outpost can ask.
type Source struct {
	Name  string `json:"name"`
	Kinds string `json:"kinds"`
	Key   string `json:"key"`  // which saved key it uses, if any
	Bare  bool   `json:"bare"` // it also works without the key
	About string `json:"about"`
	Terms string `json:"terms"`
	ask   func(l *lookup, key string, i Indicator) (state, text string, err error)
}

var errNone = errors.New("nothing known")

var Sources = []Source{
	{"VirusTotal", "ip domain url email md5 sha1 sha256", "VirusTotal", false, "What about 70 security engines say", "Free keys aren't allowed for business work, and stop at 4 lookups a minute.", askVirusTotal},
	{"AbuseIPDB", "ip", "AbuseIPDB", false, "Reports of attacks from an address", "Free keys allow 1,000 lookups a day.", askAbuseIPDB},
	{"URLhaus", "ip domain url email md5 sha256", "abuse.ch", false, "Sites that spread malware", "Free under fair use. Business use may need a paid plan.", askURLhaus},
	{"ThreatFox", "ip domain url email md5 sha256", "abuse.ch", false, "Addresses and files tied to malware", "Same key and terms as URLhaus.", askThreatFox},
	{"MalwareBazaar", "md5 sha1 sha256", "abuse.ch", false, "Known malware files", "Same key and terms as URLhaus.", askBazaar},
	{"Cloudflare malware filter", "domain url email", "", false, "Names Cloudflare blocks as dangerous", "Free, no key.", askFilter},
	{"Shodan", "ip", "Shodan", true, "Open ports, known flaws and who runs a server", "Works without a key for non-commercial use. The key of a paid Shodan membership adds detail.", askShodan},
	{"Registries", "ip domain url email", "", false, "Who holds an address, and how old a domain is", "Free, no key.", askRegistry},
	{"CISA", "cve", "", false, "Flaws that attackers are using right now", "Free, no key.", askCISA},
	{"EPSS", "cve", "", false, "How likely a flaw is to be attacked", "Free, no key.", askEPSS},
	{"NVD", "cve", "", false, "How serious a flaw is", "Free, no key.", askNVD},
	{"mempool.space", "btc", "", false, "Activity of a Bitcoin address", "Free, no key.", askMempool},
}

// LookUp asks every source that knows this kind of indicator, has the key it needs, and
// isn't turned off.
func LookUp(ctx context.Context, i Indicator, key func(name string) string, off []string) []Finding {
	return lookUp(newLookup(ctx, live()), i, key, off)
}

// TestKey asks a service one harmless question, to see if it accepts a key.
func TestKey(ctx context.Context, name, key string) (string, error) {
	return testKey(newLookup(ctx, live()), name, key)
}

func testKey(l *lookup, name, key string) (string, error) {
	harmless := Indicator{Kind: "ip", Value: "9.9.9.9"} // Shodan answers for 8.8.8.8 whatever the key
	if name == "Shodan" {
		var plan struct{ Plan string }
		if err := l.keyed("GET", "https://api.shodan.io/api-info?key="+url.QueryEscape(key), nil, "", &plan); err != nil {
			return "", err
		}
		if _, _, err := shodanHost(l, key, harmless); errors.Is(err, errKey) {
			return "The key is real, but it's a free one, and Shodan only gives full details to paid members. Outpost keeps using Shodan's free data.", nil
		} else if err != nil && !errors.Is(err, errNone) {
			return "", err
		}
		return "The key works.", nil
	}
	n := slices.IndexFunc(Sources, func(s Source) bool { return s.Key == name })
	if n < 0 {
		return "", errors.New("Outpost can't test that key")
	}
	if _, _, err := Sources[n].ask(l, key, harmless); err != nil && !errors.Is(err, errNone) {
		return "", err
	}
	return "The key works.", nil
}

func lookUp(l *lookup, i Indicator, key func(string) string, off []string) []Finding {
	if i.Local {
		return nil
	}
	var use []Source
	for _, s := range Sources {
		if slices.Contains(strings.Fields(s.Kinds), i.Kind) && !slices.Contains(off, s.Name) && (s.Key == "" || s.Bare || key(s.Key) != "") {
			use = append(use, s)
		}
	}
	out := make([]Finding, len(use))
	var wg sync.WaitGroup
	for n, s := range use {
		wg.Go(func() {
			k := ""
			if s.Key != "" {
				k = key(s.Key)
			}
			state, text, err := s.ask(l, k, i)
			if errors.Is(err, errNone) {
				state, text = "none", "Nothing known"
			} else if err != nil {
				state, text = "error", sentence(err)
			}
			out[n] = Finding{s.Name, state, clean(text, 400)}
		})
	}
	wg.Wait()
	return append(ownView(i), out...)
}

func askVirusTotal(l *lookup, key string, i Indicator) (string, string, error) {
	path := "files/" + i.Value
	switch i.Kind {
	case "ip":
		path = "ip_addresses/" + i.Value
	case "domain", "email":
		path = "domains/" + hostOf(i)
	case "url":
		path = "urls/" + base64.RawURLEncoding.EncodeToString([]byte(shortURL(i.Value)))
	}
	var d struct {
		Data struct {
			Attributes struct {
				Stats struct{ Malicious, Suspicious, Harmless, Undetected int } `json:"last_analysis_stats"`
			}
		}
	}
	if err := l.keyed("GET", "https://www.virustotal.com/api/v3/"+path, map[string]string{"x-apikey": key}, "", &d); err != nil {
		return "", "", err
	}
	s := d.Data.Attributes.Stats
	all := s.Malicious + s.Suspicious + s.Harmless + s.Undetected
	text := fmt.Sprintf("%d of %d engines call it malicious", s.Malicious, all)
	switch {
	case all == 0:
		return "", "", errNone
	case s.Malicious >= 3:
		return "bad", text, nil
	case i.Kind == "ip" && s.Malicious+s.Suspicious > 0 && s.Malicious+s.Suspicious < 3:
		return "info", text + ", which alone is often a false alarm", nil // it happens to 9.9.9.9 and other shared addresses
	case s.Malicious+s.Suspicious > 0:
		return "odd", fmt.Sprintf("%s, %d suspicious", text, s.Suspicious), nil
	}
	return "clean", text, nil
}

func askAbuseIPDB(l *lookup, key string, i Indicator) (string, string, error) {
	var d struct {
		Data struct {
			Score   int `json:"abuseConfidenceScore"`
			Total   int `json:"totalReports"`
			ISP     string
			Country string `json:"countryCode"`
			IsTor   bool
		}
	}
	if err := l.keyed("GET", "https://api.abuseipdb.com/api/v2/check?"+url.Values{"ipAddress": {i.Value}, "maxAgeInDays": {"90"}}.Encode(), map[string]string{"Key": key}, "", &d); err != nil {
		return "", "", err
	}
	text := fmt.Sprintf("Abuse score %d of 100 from %s in 90 days. %s, %s.", d.Data.Score, plural(d.Data.Total, "report", "reports"), d.Data.ISP, d.Data.Country)
	if d.Data.IsTor {
		text += " Tor exit."
	}
	switch {
	case d.Data.Score >= 75:
		return "bad", text, nil
	case d.Data.Score >= 25 || d.Data.IsTor:
		return "odd", text, nil
	case d.Data.Total == 0:
		return "clean", "No reports in 90 days. " + d.Data.ISP + ", " + d.Data.Country + ".", nil
	}
	return "clean", text, nil
}

func askURLhaus(l *lookup, key string, i Indicator) (string, string, error) {
	path, form := "host/", url.Values{"host": {hostOf(i)}}
	switch i.Kind {
	case "url":
		path, form = "url/", url.Values{"url": {shortURL(i.Value)}}
	case "md5", "sha256":
		path, form = "payload/", url.Values{i.Kind + "_hash": {i.Value}}
	}
	var d struct {
		Status    string `json:"query_status"`
		URLStatus string `json:"url_status"`
		Threat    string
		Signature string
		Count     json.Number `json:"url_count"`
		URLs      []struct {
			Status string `json:"url_status"`
		}
	}
	if err := l.keyed("POST", "https://urlhaus-api.abuse.ch/v1/"+path, map[string]string{"Auth-Key": key}, form.Encode(), &d); err != nil {
		return "", "", err
	}
	if d.Status != "ok" {
		return "", "", notFound(d.Status)
	}
	switch i.Kind {
	case "url":
		return "bad", "Listed for spreading malware (" + strings.ReplaceAll(d.Threat, "_", " ") + "). Now " + d.URLStatus + ".", nil
	case "md5", "sha256":
		return "bad", "A known malware file. " + d.Signature, nil
	}
	for _, u := range d.URLs {
		if u.Status == "online" {
			return "bad", "Spreading malware now. " + d.Count.String() + " listed addresses.", nil
		}
	}
	return "odd", "Spread malware before, but not now. " + d.Count.String() + " listed addresses.", nil
}

func askThreatFox(l *lookup, key string, i Indicator) (string, string, error) {
	q := map[string]any{"query": "search_ioc", "search_term": i.Value, "exact_match": i.Kind != "ip"} // addresses are listed with their port
	switch i.Kind {
	case "email":
		q["search_term"] = hostOf(i)
	case "url":
		q["search_term"] = shortURL(i.Value)
	case "md5", "sha256":
		q = map[string]any{"query": "search_hash", "hash": i.Value}
	}
	b, _ := json.Marshal(q)
	var d struct {
		Status string          `json:"query_status"`
		Data   json.RawMessage // a list when something is found, otherwise text
	}
	if err := l.keyed("POST", "https://threatfox-api.abuse.ch/api/v1/", map[string]string{"Auth-Key": key}, string(b), &d); err != nil {
		return "", "", err
	}
	var hits []struct {
		IOC     string
		Type    string `json:"threat_type_desc"`
		Malware string `json:"malware_printable"`
		Sure    int    `json:"confidence_level"`
	}
	if d.Status != "ok" || json.Unmarshal(d.Data, &hits) != nil {
		return "", "", notFound(d.Status)
	}
	for _, h := range hits {
		if i.Kind == "ip" && h.IOC != i.Value && !strings.HasPrefix(h.IOC, i.Value+":") {
			continue // the search also returns longer addresses that contain this one
		}
		return "bad", fmt.Sprintf("Tied to %s, %d%% sure. %s", h.Malware, h.Sure, h.Type), nil
	}
	return "", "", errNone
}

func askBazaar(l *lookup, key string, i Indicator) (string, string, error) {
	var d struct {
		Status string `json:"query_status"`
		Data   []struct {
			Name      string `json:"file_name"`
			Type      string `json:"file_type"`
			Signature string
			First     string `json:"first_seen"`
		}
	}
	if err := l.keyed("POST", "https://mb-api.abuse.ch/api/v1/", map[string]string{"Auth-Key": key}, url.Values{"query": {"get_info"}, "hash": {i.Value}}.Encode(), &d); err != nil {
		return "", "", err
	}
	if d.Status != "ok" || len(d.Data) == 0 {
		return "", "", notFound(d.Status)
	}
	f := d.Data[0]
	family := f.Signature
	if family == "" {
		family = "malware"
	}
	return "bad", fmt.Sprintf("Known %s, a %s file first seen %s.", family, f.Type, f.First), nil
}

// notFound tells "never heard of it" apart from a real problem, such as a wrong key.
func notFound(status string) error {
	if strings.HasPrefix(status, "no_result") || status == "hash_not_found" {
		return errNone
	}
	return errors.New("answered " + status)
}

func askFilter(l *lookup, _ string, i Indicator) (string, string, error) {
	bad, err := l.blocked(hostOf(i))
	if err != nil {
		return "", "", err
	}
	if bad {
		return "bad", "Blocked as dangerous", nil
	}
	if r, err := l.dns(hostOf(i), typeA); err == nil && r.Status == nxdomain {
		return "info", "The name doesn't exist now", nil
	}
	return "clean", "Not blocked", nil
}

// askShodan uses the person's key if it gives full details, and the free data otherwise.
func askShodan(l *lookup, key string, i Indicator) (string, string, error) {
	if key != "" {
		if state, text, err := shodanHost(l, key, i); !errors.Is(err, errKey) {
			return state, text, err
		}
	}
	return internetDB(l, i)
}

func shodanHost(l *lookup, key string, i Indicator) (string, string, error) {
	var d struct {
		Ports           []int
		Tags, Hostnames []string
		Vulns           []string
		Org, OS         string
		Country         string `json:"country_code"`
		Seen            string `json:"last_update"`
	}
	// Shodan only takes the key in the address, so this address must never reach an error or a log.
	if err := l.keyed("GET", "https://api.shodan.io/shodan/host/"+i.Value+"?minify=true&key="+url.QueryEscape(key), nil, "", &d); err != nil {
		return "", "", err
	}
	state, text := shodanSays(d.Ports, d.Tags, d.Vulns)
	if d.Org != "" {
		text += " Run by " + d.Org + " " + d.Country + "."
	}
	if d.OS != "" {
		text += " Runs " + d.OS + "."
	}
	if len(d.Hostnames) > 0 {
		text += " Also known as " + some(d.Hostnames, 3) + "."
	}
	if day, _, ok := strings.Cut(d.Seen, "T"); ok {
		text += " Last seen " + day + "."
	}
	return state, text, nil
}

func internetDB(l *lookup, i Indicator) (string, string, error) {
	b, code, err := l.fetch("https://internetdb.shodan.io/"+i.Value, "application/json", 1<<20)
	if err != nil {
		return "", "", err
	}
	if code == 404 {
		return "", "", errNone
	}
	var d struct {
		Ports       []int
		Tags, Vulns []string
	}
	if code != 200 || json.Unmarshal(b, &d) != nil {
		return "", "", fmt.Errorf("answered %d", code)
	}
	state, text := shodanSays(d.Ports, d.Tags, d.Vulns)
	return state, text, nil
}

func shodanSays(ports []int, tags, vulns []string) (state, text string) {
	text = "Open ports: " + strings.Trim(fmt.Sprint(ports), "[]") + "."
	if len(tags) > 0 {
		text += " Tagged " + strings.Join(tags, ", ") + "."
	}
	if len(vulns) > 0 {
		text += " " + plural(len(vulns), "known flaw", "known flaws") + ", such as " + vulns[0] + "."
	}
	if slices.ContainsFunc(tags, func(t string) bool { return slices.Contains([]string{"compromised", "malware", "c2", "botnet"}, t) }) {
		return "bad", text
	}
	if len(vulns) > 0 || slices.Contains(tags, "tor") {
		return "odd", text
	}
	return "info", text
}

func askRegistry(l *lookup, _ string, i Indicator) (string, string, error) {
	if i.Kind == "ip" {
		var d struct {
			Name, Country string
			Entities      []struct {
				Roles []string
				VCard []any `json:"vcardArray"`
			}
		}
		if err := l.getJSON("https://rdap.arin.net/registry/ip/"+i.Value, 2<<20, &d); err != nil { // it forwards to the right region
			return "", "", err
		}
		text := "Network " + d.Name
		for _, e := range d.Entities {
			if !slices.Contains(e.Roles, "registrant") || len(e.VCard) < 2 {
				continue
			}
			lines, _ := e.VCard[1].([]any)
			for _, v := range lines {
				if f, ok := v.([]any); ok && len(f) > 3 && f[0] == "fn" {
					text += ", held by " + fmt.Sprint(f[3])
				}
			}
		}
		if d.Country != "" {
			text += ", " + d.Country
		}
		return "info", text, nil
	}
	zone, err := l.zone(hostOf(i))
	if err != nil {
		return "", "", err
	}
	d, err := l.rdap(zone)
	if err != nil {
		return "", "", err
	}
	since := d.event("registration")
	if since.IsZero() {
		return "", "", errNone
	}
	if age := time.Since(since); age < 60*24*time.Hour {
		return "odd", zone + " was registered only " + days(age) + " ago", nil
	}
	return "info", zone + " has been registered since " + since.Format("January 2, 2006"), nil
}

var kev struct {
	sync.Mutex
	at   time.Time
	list map[string]string
}

func askCISA(l *lookup, _ string, i Indicator) (string, string, error) {
	kev.Lock()
	defer kev.Unlock()
	if time.Since(kev.at) > 12*time.Hour {
		var d struct {
			Vulnerabilities []struct {
				ID         string `json:"cveID"`
				Name       string `json:"vulnerabilityName"`
				Added      string `json:"dateAdded"`
				Ransomware string `json:"knownRansomwareCampaignUse"`
			}
		}
		if err := l.getJSON("https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json", 16<<20, &d); err != nil {
			return "", "", err
		}
		m := map[string]string{}
		for _, v := range d.Vulnerabilities {
			m[v.ID] = v.Name + ". On CISA's list of flaws in active use since " + v.Added + "."
			if v.Ransomware == "Known" {
				m[v.ID] += " Used by ransomware groups."
			}
		}
		kev.at, kev.list = time.Now(), m
	}
	if t := kev.list[i.Value]; t != "" {
		return "bad", t, nil
	}
	return "info", "Not on CISA's list of flaws in active use", nil
}

func askEPSS(l *lookup, _ string, i Indicator) (string, string, error) {
	var d struct {
		Data []struct {
			EPSS json.Number
		}
	}
	if err := l.getJSON("https://api.first.org/data/v1/epss?cve="+i.Value, 1<<20, &d); err != nil {
		return "", "", err
	}
	if len(d.Data) == 0 {
		return "", "", errNone
	}
	p, _ := d.Data[0].EPSS.Float64()
	text := fmt.Sprintf("%.1f%% chance of being attacked in the next 30 days", p*100)
	if p > 0.99 {
		text = "Over 99% chance of being attacked in the next 30 days" // it's never certain
	}
	if p >= 0.5 {
		return "bad", text, nil
	} else if p >= 0.1 {
		return "odd", text, nil
	}
	return "info", text, nil
}

func askNVD(l *lookup, _ string, i Indicator) (string, string, error) {
	var d struct {
		Vulnerabilities []struct {
			CVE struct {
				Descriptions []struct{ Lang, Value string }
				Metrics      map[string]json.RawMessage
			}
		}
	}
	if err := l.getJSON("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId="+i.Value, 8<<20, &d); err != nil {
		return "", "", err
	}
	if len(d.Vulnerabilities) == 0 {
		return "", "", errNone
	}
	v := d.Vulnerabilities[0].CVE
	worst, text := 0.0, ""
	for _, raw := range v.Metrics {
		var m []struct{ CVSSData struct{ BaseScore float64 } }
		if json.Unmarshal(raw, &m) == nil {
			for _, x := range m {
				worst = max(worst, x.CVSSData.BaseScore)
			}
		}
	}
	for _, x := range v.Descriptions {
		if x.Lang == "en" {
			text = clean(x.Value, 260)
		}
	}
	text = fmt.Sprintf("Severity %.1f of 10. %s", worst, text)
	if worst >= 7 {
		return "odd", text, nil
	}
	return "info", text, nil
}

func askMempool(l *lookup, _ string, i Indicator) (string, string, error) {
	var d struct {
		Chain struct {
			In  int64 `json:"funded_txo_sum"`
			Out int64 `json:"spent_txo_sum"`
			N   int   `json:"tx_count"`
		} `json:"chain_stats"`
	}
	if err := l.getJSON("https://mempool.space/api/address/"+i.Value, 1<<20, &d); err != nil {
		return "", "", err
	}
	return "info", fmt.Sprintf("%s, %.4f BTC received, %.4f BTC left", plural(d.Chain.N, "transaction", "transactions"), float64(d.Chain.In)/1e8, float64(d.Chain.In-d.Chain.Out)/1e8), nil
}

// hostOf is the name behind a domain, link or email address. Mailbox names are never sent anywhere.
func hostOf(i Indicator) string {
	switch i.Kind {
	case "url":
		if u, err := url.Parse(i.Value); err == nil {
			return u.Hostname()
		}
	case "email":
		return i.Value[strings.Index(i.Value, "@")+1:]
	}
	return i.Value
}

// shortURL drops everything after the question mark, which can hold tokens and names.
func shortURL(raw string) string {
	raw, _, _ = strings.Cut(raw, "#")
	raw, _, _ = strings.Cut(raw, "?")
	return raw
}

// pages are websites with more about an indicator. The window can only open these.
var pages = []struct{ name, kinds, address string }{
	{"VirusTotal", "ip", "https://www.virustotal.com/gui/ip-address/"}, {"VirusTotal", "domain", "https://www.virustotal.com/gui/domain/"}, {"VirusTotal", "md5 sha1 sha256", "https://www.virustotal.com/gui/file/"},
	{"AbuseIPDB", "ip", "https://www.abuseipdb.com/check/"}, {"Shodan", "ip", "https://www.shodan.io/host/"}, {"GreyNoise", "ip", "https://viz.greynoise.io/ip/"}, {"Censys", "ip", "https://search.censys.io/hosts/"},
	{"Cisco Talos", "ip domain", "https://talosintelligence.com/reputation_center/lookup?search="}, {"AlienVault OTX", "ip", "https://otx.alienvault.com/indicator/ip/"}, {"AlienVault OTX", "domain", "https://otx.alienvault.com/indicator/domain/"}, {"AlienVault OTX", "md5 sha1 sha256", "https://otx.alienvault.com/indicator/file/"},
	{"urlscan.io", "ip domain", "https://urlscan.io/search/#"}, {"Cloudflare Radar", "domain", "https://radar.cloudflare.com/domains/domain/"}, {"URLhaus", "domain ip url", "https://urlhaus.abuse.ch/browse.php?search="}, {"crt.sh", "domain", "https://crt.sh/?q="},
	{"MalwareBazaar", "sha256", "https://bazaar.abuse.ch/browse.php?search=sha256%3A"}, {"Hybrid Analysis", "md5 sha1 sha256", "https://www.hybrid-analysis.com/search?query="},
	{"NVD", "cve", "https://nvd.nist.gov/vuln/detail/"}, {"CVE.org", "cve", "https://www.cve.org/CVERecord?id="}, {"mempool.space", "btc", "https://mempool.space/address/"}, {"Blockchair", "btc", "https://blockchair.com/bitcoin/address/"}, {"Etherscan", "eth", "https://etherscan.io/address/"},
}

// Pages names the websites that can show more about a kind of indicator.
func Pages(kind string) (names []string) {
	for _, p := range pages {
		if slices.Contains(strings.Fields(p.kinds), kind) {
			names = append(names, p.name)
		}
	}
	return names
}

// PageFor builds the address of one of them.
func PageFor(name string, i Indicator) (string, error) {
	// The value is found again from scratch, so nothing but a real indicator can end up in the address.
	if l := FindIndicators(i.Value, nil, nil); len(l) == 0 || l[0].Kind != i.Kind || l[0].Value != i.Value || l[0].Local {
		return "", errors.New("that isn't an indicator Outpost can look up")
	}
	for _, p := range pages {
		if p.name == name && slices.Contains(strings.Fields(p.kinds), i.Kind) {
			return p.address + url.QueryEscape(i.Value), nil
		}
	}
	return "", errors.New("that website doesn't cover this kind of indicator")
}

// Same reports whether an indicator from the window is one Outpost would find itself, and returns
// the trusted version of it.
func Same(i Indicator) (Indicator, bool) {
	for _, x := range FindIndicators(i.Value, nil, nil) {
		if x.Kind == i.Kind && x.Value == i.Value {
			return x, true
		}
	}
	return i, false
}
