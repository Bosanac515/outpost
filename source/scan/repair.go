package scan

import (
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"unicode"
)

var (
	keyBlockRE = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY.*?(?:-----END [A-Z ]*-----|\z)`)
	passwordRE = regexp.MustCompile(`(?i)\b(passw(?:or)?d|passphrase|passcode|pwd|pin|otp|secret|token|cookie|bearer|authorization|api[ _-]?key)\b["']?(\s*(?:=|:|\bis\b)\s*(?:bearer\s+|basic\s+)?|\s+(?:bearer|basic)\s+)["']?[^\s"',;]+`)
	bearerRE   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[0-9a-z._~+/=-]{12,}`)
	longRE     = regexp.MustCompile(`[0-9A-Za-z+/_=-]{24,}`)
	unfinished = regexp.MustCompile(`(?i)^\s*(?:[\[({]\s*)?(?:\.|dot\b)`)
)

// Unread is the text an AI may see: only what Outpost couldn't read by itself. Keys, passwords,
// names the person left out and everything FindIndicators already finds are taken out.
func Unread(text string, own []Pattern, ignore []string) string {
	const secret, known = "[removed]", "[already found]"
	text = keyBlockRE.ReplaceAllString(text, secret)
	for _, s := range secrets {
		if s.has == "" || strings.Contains(text, s.has) {
			text = s.re.ReplaceAllString(text, secret)
		}
	}
	text = passwordRE.ReplaceAllString(text, "$1 "+secret)
	text = bearerRE.ReplaceAllString(text, "$1 "+secret)
	for _, p := range own {
		text = p.RE.ReplaceAllString(text, known)
	}
	text = refang(text)
	var b strings.Builder
	at := 0
	for _, m := range urlRE.FindAllStringIndex(text, -1) {
		u, err := url.Parse(text[m[0]:m[1]])
		if err == nil && !strings.Contains(u.Hostname(), ".") && unfinished.MatchString(text[m[1]:min(len(text), m[1]+12)]) {
			continue // the rest of the address follows, as in "https://bad . example"
		}
		b.WriteString(text[at:m[0]] + known)
		at = m[1]
	}
	text = b.String() + text[at:]
	for _, re := range []*regexp.Regexp{emailRE, cveRE, ethRE, hashRE, btcRE} {
		text = re.ReplaceAllString(text, known)
	}
	hide := func(re *regexp.Regexp, is func(string) bool) {
		text = re.ReplaceAllStringFunc(text, func(m string) string {
			if is(m) {
				return known
			}
			return m
		})
	}
	hide(regexp.MustCompile(`(?:\d{1,3}\.){3}\d{1,3}`), func(m string) bool { _, err := netip.ParseAddr(m); return err == nil })
	hide(ip6RE, func(m string) bool { _, err := netip.ParseAddr(m); return err == nil && len(m) > 4 })
	hide(nameRE, func(m string) bool { _, _, ok := domain(m, false); return ok })
	hide(longRE, func(m string) bool {
		return strings.ContainsAny(m, "0123456789") && strings.ToLower(m) != m && strings.ToUpper(m) != m
	})
	for _, i := range ignore {
		if len(i) > 2 {
			text = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(i)).ReplaceAllString(text, secret)
		}
	}
	return text
}

// Repair is one change to messy text that an AI suggested.
type Repair struct {
	Was  string `json:"was"`
	Now  string `json:"now"`
	Sure bool   `json:"sure"` // only spaces, brackets and spelled-out symbols changed, no letter or digit
}

// Repairs checks an AI's suggestions, because it can make things up. Each must point at text that's
// really there and turn it into an indicator Outpost didn't have. The person approves the rest.
func Repairs(text string, l []Repair, own []Pattern, ignore []string) []Repair {
	out := []Repair{}
	have := map[Indicator]bool{}
	for _, i := range FindIndicators(text, own, ignore) {
		have[Indicator{Kind: i.Kind, Value: i.Value}] = true
	}
	for _, r := range l[:min(len(l), 50)] {
		was, now := within(text, r.Was), strings.TrimSpace(r.Now)
		if was == "" || now != clean(now, 2000) || strings.ContainsFunc(now, unicode.IsSpace) {
			continue
		}
		fresh := false
		for _, i := range FindIndicators(now, nil, ignore) {
			if k := (Indicator{Kind: i.Kind, Value: i.Value}); !have[k] {
				have[k], fresh = true, true
			}
		}
		if fresh {
			out = append(out, Repair{was, refang(now), sameLetters(was, now)}) // look-alike letters show here
		}
	}
	return out
}

// within finds a quote in the text and returns it as it's written there. The AI saw the text with
// its safe spellings undone, so "." also matches "[.]".
func within(text, quote string) string {
	words := strings.Fields(quote)
	if len(words) == 0 || len(quote) > 600 {
		return ""
	}
	for i, w := range words {
		w = regexp.QuoteMeta(w)
		w = strings.ReplaceAll(w, `\.`, `(?:\.|\s?[\[({]\s?(?:\.|dot)\s?[\])}]\s?)`)
		w = strings.ReplaceAll(w, `@`, `(?:@|\s?[\[({]\s?(?:@|at)\s?[\])}]\s?)`)
		w = strings.NewReplacer("'", "['\u2019\u2018]", "\u2019", "['\u2019\u2018]", `"`, "[\"\u201c\u201d]", "\u201c", "[\"\u201c\u201d]", "\u201d", "[\"\u201c\u201d]").Replace(w)
		words[i] = strings.ReplaceAll(w, `http`, `h(?:tt|xx|\*\*)p`)
	}
	re, err := regexp.Compile(`(?i)` + strings.Join(words, `\s+`))
	if err != nil {
		return ""
	}
	return re.FindString(text)
}

// Quote returns the part of an AI's quote that's really in the text, or nothing.
func Quote(text, quote string) string {
	best := ""
	for _, part := range regexp.MustCompile(`\[(?:already found|removed)\]|\.\.\.|\x{2026}`).Split(quote, -1) {
		if q := within(text, strings.Trim(part, " \t\n\"\u201c\u201d")); len(q) > len(best) {
			best = q
		}
	}
	if len(best) < 4 {
		return ""
	}
	return clean(strings.Join(strings.Fields(best), " "), 160)
}

var symbolWords = regexp.MustCompile(`(?i)\b(?:dot|period|point|slash|colon|dash|hyphen|underscore|at)\b`)

// sameLetters reports whether two spellings hold the same letters and digits in the same order.
func sameLetters(was, now string) bool {
	letters := func(s string) string {
		return strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				return unicode.ToLower(r)
			}
			return -1
		}, s)
	}
	_, rest, ok := strings.Cut(now, "://")
	if !ok {
		rest = now
	}
	w, n := letters(symbolWords.ReplaceAllString(was, " ")), letters(rest)
	for _, start := range []string{"", "http", "https", "hxxp", "hxxps", "hp", "hps"} {
		if w == start+n {
			return true
		}
	}
	return false
}

// Shared is an indicator as it leaves this PC: no mailbox name, and nothing after a link's question mark.
func Shared(i Indicator) Indicator {
	switch i.Kind {
	case "url":
		i.Value = shortURL(i.Value)
	case "email":
		i.Value = "someone@" + hostOf(i)
	}
	return i
}
