package scan

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Hack signs: traces that attackers leave on websites they've broken into.

// tricks are ways to make Windows or a Mac download and run something in one line. A fake
// "verify you are human" page copies one of these and asks the visitor to paste it.
var tricks = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\bmshta(?:\.exe)?["']?\s+["']?(?:https?:|javascript:|vbscript:|\\\\)`), "opens a remote script with mshta"},
	{regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}?\s-e(?:n|nc|nco\w*)?\s+["']?[A-Za-z0-9+/=]{16,}`), "runs an encoded PowerShell command"},
	{regexp.MustCompile(`(?i)\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,400}?\s-w(?:in\w*)?\s+["']?(?:h\w*|1)\b`), "hides the PowerShell window"},
	{regexp.MustCompile(`(?i)(?:\biex\b|invoke-expression)[^\n]{0,300}(?:https?://|downloadstring|\birm\b|\biwr\b|invoke-(?:webrequest|restmethod))|(?:\birm\b|\biwr\b|downloadstring|invoke-(?:webrequest|restmethod))[^\n]{0,400}\|\s*(?:iex|invoke-expression)\b`), "downloads code and runs it at once"},
	{regexp.MustCompile(`(?i)\bcertutil(?:\.exe)?\b[^\n]{0,200}-(?:urlcache|decode)\b`), "downloads or unpacks a file with certutil"},
	{regexp.MustCompile(`(?i)\bbitsadmin(?:\.exe)?\b[^\n]{0,200}/transfer\b`), "downloads a file with bitsadmin"},
	{regexp.MustCompile(`(?i)\brundll32(?:\.exe)?\b[^\n]{0,200}(?:javascript:|https?:|\\\\)`), "runs remote code with rundll32"},
	{regexp.MustCompile(`(?i)\bregsvr32(?:\.exe)?\b[^\n]{0,200}(?:scrobj|/i:https?)`), "runs remote code with regsvr32"},
	{regexp.MustCompile(`(?i)\bmsiexec(?:\.exe)?\b[^\n]{0,200}https?://`), "installs a program from the internet"},
	{regexp.MustCompile(`(?i)\b[cw]script(?:\.exe)?\b[^\n]{0,200}(?:https?://|\\\\)`), "runs a remote script"},
	{regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^\n|]{0,400}\|\s*(?:sudo\s+)?(?:ba|z)?sh\b`), "downloads a script and runs it at once"},
	{regexp.MustCompile(`(?i)base64\s+(?:-d|-D|--decode)\b[^\n]{0,100}\|\s*(?:ba|z)?sh\b`), "unpacks a hidden script and runs it"},
}

var (
	base64RE = regexp.MustCompile(`[A-Za-z0-9+/]{24,}={0,2}`)
	joinRE   = regexp.MustCompile(`["']\s*\+\s*["']`)
	hexRE    = regexp.MustCompile(`\\x([0-9a-fA-F]{2})`)
)

// unfold undoes the usual ways of hiding a command. It returns the text and everything it unpacked.
func unfold(text string) (hidden []string) {
	const limit = 1 << 20
	todo, total := []string{text}, 0
	for depth := 0; depth < 4 && len(todo) > 0; depth++ {
		var next []string
		for _, t := range todo {
			add := func(s string) {
				if s != t && total < limit && !slices.Contains(hidden, s) {
					total += len(s)
					hidden, next = append(hidden, s), append(next, s)
				}
			}
			plain := strings.NewReplacer("^", "", "`", "").Replace(joinRE.ReplaceAllString(t, ""))
			plain = hexRE.ReplaceAllStringFunc(plain, func(m string) string {
				var b byte
				fmt.Sscanf(m[2:], "%02x", &b)
				return string(rune(b))
			})
			add(plain)
			if strings.Count(t, "%") > 5 {
				if u, err := url.PathUnescape(t); err == nil {
					add(u)
				}
			}
			for _, m := range base64RE.FindAllString(plain, 200) {
				if b, err := base64.StdEncoding.DecodeString(m[:len(m)-len(m)%4]); err == nil {
					if s := readable(b); s != "" {
						add(s)
					}
				}
			}
		}
		todo = next
	}
	return hidden
}

// readable returns bytes as text if that's what they are. PowerShell's encoded commands are UTF-16.
func readable(b []byte) string {
	wide := 0
	for i := 1; i < len(b); i += 2 {
		if b[i] == 0 {
			wide++
		}
	}
	if len(b) >= 8 && len(b)%2 == 0 && wide > len(b)/4 { // over half the letters, because an emoji or accent has no zero byte
		u := make([]uint16, len(b)/2)
		for i := range u {
			u[i] = binary.LittleEndian.Uint16(b[2*i:])
		}
		b = []byte(string(utf16.Decode(u)))
	}
	// Any language is text, and so is an emoji. Control characters mean it's a picture or a program.
	if !utf8.Valid(b) || strings.ContainsFunc(string(b), func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\r' && r != '\t' }) {
		return ""
	}
	return string(b)
}

// Trap explains what a pasted command would do, and shows what was hidden inside it.
func Trap(text string) (does []string, hidden string) {
	all := append([]string{text}, unfold(text)...)
	for _, t := range all {
		for _, k := range tricks {
			if !slices.Contains(does, k.what) && k.re.MatchString(t) {
				does = append(does, k.what)
			}
		}
	}
	if len(does) == 0 {
		return nil, ""
	}
	// The last piece unpacked is the innermost, unless nothing but quoting was removed.
	for _, h := range all[1:] {
		if !strings.Contains(strings.NewReplacer("^", "", "`", "").Replace(text), h) {
			hidden = clean(h, 1200)
		}
	}
	return does, hidden
}

var (
	clipboardRE = regexp.MustCompile(`(?i)clipboard\s*\.\s*write|execCommand\(\s*["']copy`)
	runBoxRE    = regexp.MustCompile(`(?is)\bwin(?:dows)?(?:[\s-]+(?:key|button|logo|taste|tipk[au]|tecla|touche))*\s*(?:\+|&|and|then|und|et|i|y|e)?\s*R\b.{0,500}\b(?:ctrl|control|strg)\s*(?:\+|&|and|then|und|et|i|y|e)?\s*V\b`)
	anyTagRE    = regexp.MustCompile(`<[^>]{0,200}>`)
)

// asksToPaste spots the instructions that fake verification pages show.
func asksToPaste(html string) bool {
	return runBoxRE.MatchString(strings.Join(strings.Fields(anyTagRE.ReplaceAllString(html, " ")), " "))
}

func (s *scanner) fakeCheck() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found []string
	for _, src := range s.sources() {
		if !clipboardRE.MatchString(src.text) {
			continue
		}
		does, _ := Trap(src.text)
		does = slices.DeleteFunc(does, func(d string) bool { return strings.HasPrefix(d, "downloads a script") }) // normal in install guides
		if asksToPaste(src.text) {
			does = append(does, "tells visitors to press Windows and R, then paste")
		}
		if len(does) > 0 {
			found = append(found, src.name+" "+strings.Join(does, ", "))
		}
	}
	if len(found) > 0 {
		return Result{State: Gap, Title: "The site tricks visitors into running a harmful command", Why: "Hacked sites show a fake \"verify you are human\" box that copies a command and asks the visitor to paste it into Windows. Doing so installs malware.",
			Proof: some(found, 3) + ".", Where: "Website code", Fix: hacked, Plain: "Your site appears to be hacked and may be harming visitors."}
	}
	return holding("No page copies a command for visitors to run.")
}

// looksHacked reports whether any of the hack signs are there. A policy is drafted from what the
// pages use, so on a hacked site the draft would approve the attacker's code.
func (s *scanner) looksHacked() bool {
	return slices.ContainsFunc([]func() Result{s.fakeCheck, s.injectedCode, s.hiddenSpam, s.safetyList, s.badCompany}, func(sign func() Result) bool { return sign().State == Gap })
}

// hacked is what to do whenever a site looks broken into.
var hacked = []string{"Take the site offline or show a holding page today.", "Restore it from a clean copy made before the change, then update everything it runs on.", "Change every password for the site, its host and its domain, and turn on two-step sign-in.", "Look for accounts, plugins and files nobody remembers adding."}

var injected = []struct {
	re   *regexp.Regexp
	what string
}{
	{regexp.MustCompile(`(?i)\b(?:eval|Function)\s*\(\s*(?:window\.)?(?:atob|unescape|decodeURIComponent)\s*\(`), "runs code that was scrambled to hide it"},
	{regexp.MustCompile(`(?i)\beval\s*\(\s*String\.fromCharCode\s*\(`), "runs code that was scrambled to hide it"},
	{regexp.MustCompile(`(?i)document\.write(?:ln)?\s*\(\s*(?:unescape|atob)\s*\(`), "writes scrambled code into the page"},
	{regexp.MustCompile(`String\.fromCharCode\s*\(\s*(?:\d{2,3}\s*,\s*){40,}`), "holds a long scrambled message"},
	{regexp.MustCompile(`(?i)\b(?:coinhive|coin-hive|cryptoloot|crypto-loot|coinimp|webminepool|deepminer|minero\.cc)\b`), "mines cryptocurrency on visitors' computers"},
}

func (s *scanner) injectedCode() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found []string
	for _, src := range s.sources() {
		for _, k := range injected {
			if note := src.name + " " + k.what; k.re.MatchString(src.text) && !slices.Contains(found, note) {
				found = append(found, note)
			}
		}
	}
	if len(found) > 0 {
		return Result{State: Gap, Title: "Some code on the site hides what it does", Why: "Honest code rarely needs to hide. This pattern is typical of code that attackers add to steal details or redirect visitors.", Proof: some(found, 3) + ".", Where: "Website code",
			Fix: append([]string{"Ask whoever built the site whether they added this code. If nobody recognizes it, treat the site as hacked."}, hacked...), Plain: "Your site contains hidden code that may have been added by an attacker."}
	}
	return holding("None of the code Outpost read hides itself.")
}

var spamRE = regexp.MustCompile(`(?i)viagra|cialis|levitra|payday-?loan|replica-?(?:watch|bag)|slot-?gacor|judi-?online|togel|situs-?slot|essay-?writ|escort|porn|xxx|onlyfans-?leak`)

func (s *scanner) hiddenSpam() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found []string
	for _, p := range s.pages {
		for _, t := range p.tags {
			if u, err := p.URL.Parse(t.attr["href"]); t.name == "a" && err == nil && strings.HasPrefix(u.Scheme, "http") && spamRE.MatchString(u.Host+u.Path) && !slices.Contains(found, u.Host+u.Path) {
				found = append(found, u.Host+u.Path)
			}
		}
	}
	// One match can be an odd page name. Planted spam comes in bunches.
	if len(found) >= 3 {
		return Result{State: Gap, Title: "The pages hold links that look like planted spam", Why: "Attackers hide links to pharmacies, casinos and fake goods in sites they've broken into. Search engines then push the site down or label it as hacked.", Proof: some(found, 3) + ".", Where: "Website code", Fix: hacked, Plain: "Your site links to spam that someone else may have planted."}
	}
	return holding("No planted spam links on " + plural(len(s.pages), "page", "pages") + ".")
}

// blocked asks Cloudflare's malware-filtering DNS about a name. It answers 0.0.0.0 for
// names it knows to be dangerous.
func (l *lookup) blocked(host string) (bool, error) {
	l.mu.Lock()
	bad, known := l.danger[host]
	l.mu.Unlock()
	if known {
		return bad, nil
	}
	b, code, err := l.fetch("https://security.cloudflare-dns.com/dns-query?"+url.Values{"name": {host}, "type": {"A"}}.Encode(), "application/dns-json", 64<<10)
	if err != nil {
		return false, err
	}
	var r dnsReply
	if code != 200 || json.Unmarshal(b, &r) != nil {
		return false, errors.New("the safety list didn't answer")
	}
	bad = slices.Contains(r.values(typeA), "0.0.0.0")
	l.mu.Lock()
	l.danger[host] = bad
	l.mu.Unlock()
	return bad, nil
}

func (s *scanner) safetyList() Result {
	bad, err := s.look.blocked(s.host)
	if err != nil {
		return unknown("The safety list didn't answer.")
	}
	if bad {
		return Result{State: Gap, Title: "The site is on a list of dangerous sites", Why: "Networks and browsers that use lists like this one block the site for their visitors. It usually means the site was hacked or used for phishing.", Proof: "Cloudflare's malware filter blocks " + s.host + ".", Where: "Website code",
			Fix: append(slices.Clone(hacked), "Once it's clean, ask Cloudflare to review the listing at radar.cloudflare.com."), Plain: "Your site is listed as dangerous, so some visitors can't open it."}
	}
	return holding("Cloudflare's malware filter doesn't block " + s.host + ".")
}

// outside lists the other sites that the pages link to or load from. runs marks those whose
// code, frames or forms the site relies on.
func (s *scanner) outside() (names []string, runs map[string]bool) {
	runs = map[string]bool{}
	for _, p := range s.pages {
		for _, t := range p.tags {
			for _, k := range []string{"href", "src", "action"} {
				u, err := p.URL.Parse(t.attr[k])
				if t.attr[k] == "" || err != nil || !strings.HasPrefix(u.Scheme, "http") || s.web.inScope(u.Hostname()) {
					continue
				}
				h := strings.ToLower(u.Hostname())
				if !hostRE.MatchString(h) || !slices.Contains(names, h) && len(names) >= 60 {
					continue
				}
				if !slices.Contains(names, h) {
					names = append(names, h)
				}
				runs[h] = runs[h] || t.name == "script" || t.name == "iframe" || t.name == "form" || t.name == "link" && strings.Contains(strings.ToLower(t.attr["rel"]), "stylesheet")
			}
		}
	}
	return names, runs
}

func (s *scanner) badCompany() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	names, runs := s.outside()
	var bad []string
	missed, active := 0, false
	for _, n := range names {
		b, err := s.look.blocked(n)
		if err != nil {
			if missed++; missed > 3 {
				return unknown("The safety list didn't answer.")
			}
		} else if b {
			bad, active = append(bad, n), active || runs[n]
		}
	}
	if len(bad) > 0 {
		r := Result{State: Weak, Title: plural(len(bad), "link goes", "links go") + " to a site known to be dangerous", Why: "The other site was hacked, changed hands or was never safe. Your visitors trust the links you give them.", Proof: "Cloudflare's malware filter blocks " + some(bad, 4) + ".", Where: "Website code", Fix: []string{"Remove each link listed."}, Plain: "Your site links to other sites that are known to be dangerous."}
		if active {
			r.State, r.Title, r.Plain = Gap, "The site loads something from a dangerous site", "Your site loads content from another site that's known to be dangerous."
			r.Fix = append([]string{"Remove the script, frame or form that uses it now."}, hacked[1:]...)
		}
		return r
	}
	if len(names) == 0 {
		return holding("The pages Outpost read don't link to other sites.")
	}
	return holding(fmt.Sprintf("Cloudflare's malware filter doesn't block any of the %s the site uses or links to.", plural(len(names)-missed, "other site", "other sites")))
}
