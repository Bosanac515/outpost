package scan

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

func nonce() string { return strings.ToLower(rand.Text()) }

// Exposure

// A file only counts as exposed when its contents match, because many sites answer 200 to everything.
var privateFiles = []struct{ path, what, is string }{
	{"/.env", "settings and passwords", `(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`},
	{"/.env.local", "settings and passwords", `(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`},
	{"/.env.production", "settings and passwords", `(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`},
	{"/.env.backup", "settings and passwords", `(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`},
	{"/.git/config", "the site's source history", `\[core\]`},
	{"/.git/HEAD", "the site's source history", `^ref: refs/|^[0-9a-f]{40}\s*$`},
	{"/.svn/wc.db", "the site's source history", `^SQLite format 3`},
	{"/.DS_Store", "a list of file names", `^\x00\x00\x00\x01Bud1`},
	{"/.htpasswd", "sign-in names and password hashes", `(?m)^[^:\s<]+:(\$|\{SHA\}|[./0-9A-Za-z]{13}$)`},
	{"/.npmrc", "a package access token", `_authToken\s*=`},
	{"/.aws/credentials", "Amazon access keys", `aws_access_key_id`},
	{"/.vscode/sftp.json", "a file-transfer sign-in", `"(password|privateKeyPath|username)"\s*:`},
	{"/id_rsa", "a private key", `-----BEGIN [A-Z ]*PRIVATE KEY`},
	{"/wp-config.php.bak", "the WordPress database password", `DB_PASSWORD`},
	{"/wp-config.php~", "the WordPress database password", `DB_PASSWORD`},
	{"/wp-config.txt", "the WordPress database password", `DB_PASSWORD`},
	{"/config.php.bak", "site settings", `<\?php`},
	{"/docker-compose.yml", "how the server is set up", `(?m)^services:`},
	{"/backup.sql", "a database copy", `(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`},
	{"/dump.sql", "a database copy", `(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`},
	{"/database.sql", "a database copy", `(?i)(CREATE TABLE|INSERT INTO|-- MySQL dump|PostgreSQL database dump)`},
	{"/backup.zip", "a site backup", `^PK\x03\x04`},
	{"/site.zip", "a site backup", `^PK\x03\x04`},
	{"/backup.tar.gz", "a site backup", `^\x1f\x8b\x08`},
}

func (s *scanner) files() Result {
	if s.blocked != "" {
		return unknown(s.blocked)
	}
	var found, kinds []string
	missed := 0
	for _, f := range privateFiles {
		r, err := s.web.do("GET", "https://"+s.host+f.path, map[string]string{"Range": "bytes=0-2047", "Accept-Encoding": "identity"}, 2048)
		if err != nil {
			missed++
			continue
		}
		// The bytes are compared here and then dropped. Nothing from the file is kept.
		if (r.Status == 200 || r.Status == 206) && regexp.MustCompile(f.is).Match(r.Body) {
			found = append(found, f.path)
			if !slices.Contains(kinds, f.what) {
				kinds = append(kinds, f.what)
			}
		}
	}
	if len(found) > 0 {
		return Result{State: Gap, Title: "Private files are open to anyone", Why: "Automated scanners look for these files all day. They hold " + strings.Join(kinds, ", ") + ".", Proof: strings.Join(found, ", ") + " can be downloaded. Outpost confirmed the type and saved nothing.", Where: "Hosting",
			Fix: []string{"Remove the files from the published site now.", "Treat every password and key inside as stolen, and replace each one.", "Publish only the built site folder, so this can't happen again."}, Plain: "Private files from your site can be downloaded by anyone."}
	}
	if missed > len(privateFiles)/3 {
		return unknown("The site stopped answering before Outpost could finish looking.")
	}
	return holding(fmt.Sprintf("Asked for %d files that should never be public. None were there.", len(privateFiles)-missed))
}

type secret struct {
	name string
	re   *regexp.Regexp
	mild bool   // meant for browsers, but worth restricting
	has  string // text every one of these holds, which is quicker to look for
}

var secrets = []secret{
	{"Stripe secret key", regexp.MustCompile(`\b(?:sk|rk)_live_[0-9A-Za-z]{16,}`), false, ""},
	{"Amazon access key", regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`), false, ""},
	{"GitHub token", regexp.MustCompile(`\b(?:gh[pousr]_[0-9A-Za-z]{36,}|github_pat_[0-9A-Za-z_]{60,})`), false, ""},
	{"GitLab token", regexp.MustCompile(`\bglpat-[0-9A-Za-z_-]{20,}`), false, ""},
	{"OpenAI key", regexp.MustCompile(`\bsk-(?:proj-|svcacct-|admin-)?[0-9A-Za-z_-]{20,}T3BlbkFJ[0-9A-Za-z_-]{20,}`), false, ""},
	{"Anthropic key", regexp.MustCompile(`\bsk-ant-[0-9A-Za-z_-]{30,}`), false, ""},
	{"Groq key", regexp.MustCompile(`\bgsk_[0-9A-Za-z]{40,}`), false, ""},
	{"SendGrid key", regexp.MustCompile(`\bSG\.[0-9A-Za-z_-]{16,32}\.[0-9A-Za-z_-]{32,64}`), false, ""},
	{"Mailgun key", regexp.MustCompile(`\bkey-[0-9a-f]{32}\b`), false, ""},
	{"Mailchimp key", regexp.MustCompile(`\b[0-9a-f]{32}-us[0-9]{1,2}\b`), false, ""},
	{"Resend key", regexp.MustCompile(`\bre_[0-9A-Za-z]{6,}_[0-9A-Za-z]{16,}`), false, ""},
	{"Slack token", regexp.MustCompile(`\bxox[abprs]-[0-9A-Za-z-]{20,}`), false, ""},
	{"Slack webhook", regexp.MustCompile(`https://hooks\.slack\.com/services/T[0-9A-Za-z_]+/B[0-9A-Za-z_]+/[0-9A-Za-z_]{16,}`), false, ""},
	{"Discord webhook", regexp.MustCompile(`https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[0-9]{17,20}/[0-9A-Za-z_-]{60,}`), false, ""},
	{"Telegram bot token", regexp.MustCompile(`\b[0-9]{8,10}:AA[0-9A-Za-z_-]{33}\b`), false, ""},
	{"Square token", regexp.MustCompile(`\b(?:EAAA[0-9A-Za-z_-]{60}|sq0csp-[0-9A-Za-z_-]{43})`), false, ""},
	{"Shopify token", regexp.MustCompile(`\bshp(?:at|ca|pa|ss)_[0-9a-fA-F]{32}\b`), false, ""},
	{"npm token", regexp.MustCompile(`\bnpm_[0-9A-Za-z]{36}\b`), false, ""},
	{"private key", regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----`), false, ""},
	{"database sign-in", regexp.MustCompile(`\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s:@/"'<>]+:[^\s@/"'<>]{4,}@[^\s"'<>]+`), false, ""},
	{"Google API key", regexp.MustCompile(`\bAIza[0-9A-Za-z_-]{35}`), true, ""},
	{"Mapbox secret token", regexp.MustCompile(`\bsk\.eyJ[0-9A-Za-z_-]{20,}\.[0-9A-Za-z_-]{20,}`), false, ""},
}

// More keys that always start the same way. Their shapes come from Betterleaks, by Zach Rice.
func init() {
	for _, k := range [][3]string{
		{"Gemini key", "AQ.Ab8RN6", `[0-9A-Za-z_-]{44}`}, {"OpenRouter key", "sk-or-v1-", `[0-9a-f]{64}`}, {"xAI key", "xai-", `[0-9A-Za-z_-]{70,120}`},
		{"Perplexity key", "pplx-", `[0-9A-Za-z]{48}\b`}, {"Hugging Face token", "hf_", `[A-Za-z]{34}\b`}, {"Replicate token", "r8_", `[0-9A-Za-z]{37}\b`},
		{"Pinecone key", "pcsk_", `[0-9A-Za-z]{5,6}_[0-9A-Za-z]{63}\b`}, {"Tavily key", "tvly-", `(?:[0-9A-Za-z]{6}-[0-9A-Za-z]{42}|[0-9A-Za-z]{32})\b`}, {"Langfuse secret key", "sk-lf-", `[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\b`},
		{"Supabase secret key", "sb_secret_", `[0-9A-Za-z_-]{31}`}, {"Supabase account token", "sbp_", `[0-9a-f]{40}\b`}, {"Neon key", "napi_", `[0-9A-Za-z]{64}\b`},
		{"Cloudflare token", "cfut_", `[0-9A-Za-z]{40}[0-9a-f]{8}\b`}, {"Cloudflare token", "cfat_", `[0-9A-Za-z]{40}[0-9a-f]{8}\b`}, {"Vercel token", "vcp_", `[0-9A-Za-z_-]{56}`}, {"Vercel AI key", "vck_", `[0-9A-Za-z_-]{56}`},
		{"DigitalOcean token", "dop_v1_", `[0-9a-f]{64}\b`}, {"Heroku key", "HRKU-AA", `[0-9A-Za-z_-]{58}`}, {"Databricks token", "dapi", `[0-9a-f]{32}\b`}, {"Grafana token", "glsa_", `[0-9A-Za-z]{32}_[0-9A-Fa-f]{8}\b`}, {"Sentry account token", "sntryu_", `[0-9a-f]{64}\b`},
		{"Airtable token", "pat", `[0-9A-Za-z]{14}\.[0-9a-f]{64}\b`}, {"Notion token", "ntn_", `[0-9]{11}[0-9A-Za-z]{35}\b`}, {"Linear key", "lin_api_", `[0-9A-Za-z]{40}\b`}, {"Figma token", "figd_", `[0-9A-Za-z_-]{38,42}`},
		{"Atlassian token", "ATAT", `[0-9A-Za-z_=-]{100,}`}, {"Postman key", "PMAK-", `[0-9a-f]{24}-[0-9a-f]{34}\b`}, {"Brevo key", "xkeysib-", `[0-9a-fA-F]{64}-[0-9A-Za-z]{16}\b`},
		{"Paddle key", "pdl_live_apikey_", `[0-9a-z]{26}_[0-9A-Za-z]{22}_[0-9A-Za-z]{3}\b`}, {"Shippo key", "shippo_live_", `[0-9a-fA-F]{40}\b`}, {"EasyPost key", "EZAK", `[0-9A-Za-z]{54}\b`},
	} {
		secrets = append(secrets, secret{k[0], regexp.MustCompile(`\b` + regexp.QuoteMeta(k[1]) + k[2]), false, k[1]})
	}
}

// geminiNear finds a Google key that the page itself uses for Gemini, which Google says must never be public.
var geminiNear = regexp.MustCompile(`(?i)generativelanguage\.googleapis|GoogleGenerativeAI|GoogleGenAI|gemini`)

var placeholder = regexp.MustCompile(`(?i)example|your[_-]?|x{6,}|0{8,}|1234567890|placeholder|dummy|<[a-z]`)

// mask shows just enough of a key to recognize it, and never enough to use it.
func mask(k string) string {
	if strings.HasPrefix(k, "-----") {
		return "a private key block"
	}
	if i := strings.Index(k, "://"); i > 0 {
		return k[:i+3] + "••••••••"
	}
	return k[:min(7, len(k)/5)] + "••••••••" + k[len(k)-2:]
}

func (s *scanner) keys() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var bad, mild, kinds []string
	seen := map[string]bool{}
	for _, src := range s.sources() {
		note := func(name, k string, soft bool) {
			if seen[k] || placeholder.MatchString(k) {
				return
			}
			seen[k] = true
			line := fmt.Sprintf("%s in %s, line %d: %s", name, src.name, 1+strings.Count(src.text[:strings.Index(src.text, k)], "\n"), mask(k))
			if soft {
				mild = append(mild, line)
				return
			}
			bad = append(bad, line)
			if !slices.Contains(kinds, name) {
				kinds = append(kinds, name)
			}
		}
		for _, sec := range secrets {
			if !strings.Contains(src.text, sec.has) {
				continue
			}
			for _, k := range sec.re.FindAllString(src.text, 10) {
				name, mild := sec.name, sec.mild
				if at := strings.Index(src.text, k); mild && geminiNear.MatchString(src.text[max(0, at-300):min(len(src.text), at+len(k)+300)]) {
					name, mild = "Gemini key", false
				}
				note(name, k, mild)
			}
		}
		for _, raw := range jwtRE.FindAllString(src.text, 20) {
			if t, ok := readJWT(raw); ok && t.role == "service_role" {
				note("Supabase master key", raw, false)
			}
		}
	}
	if len(bad) > 0 {
		title := "A " + kinds[0] + " is readable in the site's code"
		if strings.ContainsRune("AEIOU", rune(kinds[0][0])) {
			title = "An" + title[1:]
		}
		if len(kinds) > 1 {
			title = plural(len(bad), "secret key is", "secret keys are") + " readable in the site's code"
		}
		return Result{State: Gap, Title: title, Why: "Anyone who opens the page source can copy it and act as this business.", Proof: some(bad, 3) + ". Outpost never stores or tests the full key.", Where: "Website code",
			Fix: []string{"Create a new key with that service, then delete this one.", "Move the step that uses it off the page, for example into a Cloudflare Worker that keeps the key as a secret.", "Treat the old key as stolen. It stays in the Git history even after the line is deleted."}, Plain: "A password-like key for one of your services is visible to anyone."}
	}
	if len(mild) > 0 {
		return Result{State: Weak, Title: "A Google key is public, so make sure it's limited", Why: "Google expects map keys to be visible. Without limits, though, anyone can use it and you pay the bill. Some public keys like this have also opened Gemini and the private files in it.", Proof: some(mild, 2) + ".", Where: "Google Cloud", Fix: []string{"In Google Cloud, open APIs & Services, then Credentials, and select this key.", "Limit it to https://" + s.host + "/* and to only the APIs the site uses.", "Make sure Generative Language API, which is Gemini, isn't one of them."}, Plain: "A Google key on your site should be limited to your site only."}
	}
	n := 0
	for _, sc := range s.scripts {
		if sc.body != "" {
			n++
		}
	}
	return holding("Read " + plural(len(s.pages), "page", "pages") + " and " + plural(n, "script", "scripts") + ". No known type of secret key was in them.")
}

var debugPages = []struct{ path, what, is string }{
	{"/phpinfo.php", "PHP settings page", `(?i)<title>phpinfo\(\)|PHP Version`},
	{"/info.php", "PHP settings page", `(?i)<title>phpinfo\(\)|PHP Version`},
	{"/server-status", "Apache status page", `(?i)Apache Server Status`},
	{"/server-info", "Apache settings page", `(?i)Apache Server Information`},
	{"/_profiler/", "Symfony profiler", `(?i)Symfony Profiler`},
	{"/actuator/env", "Spring settings page", `"propertySources"|"activeProfiles"`},
	{"/elmah.axd", "ASP.NET error log", `(?i)Error Log for`},
	{"/trace.axd", "ASP.NET trace page", `(?i)Application Trace`},
	{"/telescope", "Laravel Telescope", `(?i)<title>Telescope`},
	{"/debug/pprof/", "Go profiler", `(?i)Types of profiles available`},
}

var debugText = regexp.MustCompile(`(?i)you're seeing this error because you have <code>DEBUG = True|Whoops, looks like something went wrong|Werkzeug Debugger|<title>Action Controller: Exception caught|Stack trace:\s*(<br\s*/?>)?\s*#0 |Fatal error</b>:.{0,200} on line <b>|class="xdebug-error`)

func (s *scanner) debug() Result {
	if s.blocked != "" {
		return unknown(s.blocked)
	}
	var found []string
	for _, d := range debugPages {
		r, err := s.web.do("GET", "https://"+s.host+d.path, nil, 256<<10)
		if err == nil && r.Status == 200 && regexp.MustCompile(d.is).Match(r.Body) {
			found = append(found, d.what+" at "+d.path)
		}
	}
	if r, err := s.web.do("GET", "https://"+s.host+"/outpost-"+nonce()[:10], nil, 256<<10); err == nil && debugText.Match(r.Body) {
		found = append(found, "detailed errors on missing pages")
	}
	for _, p := range s.pages {
		if debugText.Match(p.Body) {
			found = append(found, "a detailed error on "+p.URL.Path)
		}
	}
	if len(found) > 0 {
		return Result{State: Gap, Title: "Debug details are public", Why: "They show file paths, settings and sometimes passwords, which gives an attacker a map.", Proof: "Found " + some(found, 3) + ". Outpost saved none of the contents.", Where: "Hosting", Fix: []string{"Turn off debug mode on the live site.", "Delete these pages, or limit them to your own address."}, Plain: "Technical details meant for developers are public."}
	}
	return holding("No debug pages or detailed errors were found.")
}

var passwordField = regexp.MustCompile(`(?i)<input[^>]+type\s*=\s*["']?password`)

func (s *scanner) admin() Result {
	if s.blocked != "" {
		return unknown(s.blocked)
	}
	var gaps, weak []string
	for _, a := range []struct {
		path, name string
		db         bool
	}{{"/phpmyadmin/", "phpMyAdmin", true}, {"/adminer.php", "Adminer", true}, {"/pma/", "phpMyAdmin", true}, {"/wp-login.php", "WordPress sign-in", false}, {"/administrator/", "Joomla sign-in", false}, {"/user/login", "sign-in page", false}, {"/admin/", "admin sign-in", false}, {"/admin/login", "admin sign-in", false}} {
		r, err := s.web.do("GET", "https://"+s.host+a.path, nil, 256<<10)
		if err != nil || r.Status != 200 || !passwordField.Match(r.Body) {
			continue
		}
		if a.db && strings.Contains(strings.ToLower(string(r.Body)), strings.ToLower(a.name)) {
			gaps = append(gaps, a.name+" at "+a.path)
		} else if !a.db {
			weak = append(weak, a.name+" at "+a.path)
		}
	}
	fix := []string{"Put the page behind Cloudflare Access, or allow only your own address.", "Turn on two-step sign-in for every account."}
	if len(gaps) > 0 {
		return Result{State: Gap, Title: "The database tool is open to the internet", Why: "One guessed password gives full control of the site's data.", Proof: "Found " + strings.Join(gaps, ", ") + ".", Where: "Hosting", Fix: append([]string{"Remove it from the public site. Use it only through a private connection."}, fix[1:]...), Plain: "The tool that controls your site's data is reachable by anyone."}
	}
	if len(weak) > 0 {
		return Result{State: Weak, Title: "The admin sign-in is open to the internet", Why: "Bots guess passwords on pages like this all day.", Proof: "Found " + strings.Join(weak, ", ") + ". Outpost didn't try to sign in.", Where: "Hosting", Fix: fix, Plain: "Anyone can reach your site's admin sign-in page."}
	}
	return holding("No admin sign-in was found at the usual addresses.")
}

var sourceMapRE = regexp.MustCompile(`//[#@]\s*sourceMappingURL=([^\s'"*]+)`)

func (s *scanner) sourceMaps() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found []string
	asked := 0
	for _, sc := range s.scripts {
		m := sourceMapRE.FindAllStringSubmatch(sc.body, -1)
		if len(m) == 0 || asked == 3 {
			continue
		}
		u, err := url.Parse(sc.src)
		if err != nil {
			continue
		}
		ref := m[len(m)-1][1]
		if strings.HasPrefix(ref, "data:") {
			found = append(found, "inside "+u.Path)
			continue
		}
		if u, err = u.Parse(ref); err != nil || !s.web.inScope(u.Hostname()) {
			continue
		}
		asked++
		if r, err := s.web.do("GET", u.String(), nil, 1<<20); err == nil && r.Status == 200 && strings.Contains(string(r.Body), `"mappings"`) || err == nil && r.Status == 200 && strings.Contains(string(r.Body), `"sourcesContent"`) {
			found = append(found, u.Path)
		}
	}
	if len(found) == 0 {
		return holding("No source maps were published with the scripts Outpost read.")
	}
	return Result{State: Weak, Title: "The original source code is published", Why: "Source maps undo the scrambling of scripts. Comments and unused features become readable too.", Proof: "Found " + some(found, 3) + ".", Where: "Website code", Fix: []string{"Turn off source maps in the production build, or keep the .map files private."}, Plain: "The readable version of your site's code is public."}
}

// Software

type library struct {
	name     string
	file     []*regexp.Regexp
	content  []*regexp.Regexp
	problems []problem
}

type problem struct {
	AtOrAbove   string `json:"atOrAbove"`
	Below       string `json:"below"`
	Severity    string `json:"severity"`
	Identifiers struct {
		CVE     []string `json:"CVE"`
		Summary string   `json:"summary"`
	} `json:"identifiers"`
}

var lookBehind = regexp.MustCompile(`\(\?<=[^)]*\)`)

var longRepeat = regexp.MustCompile(`(\[[^\]]+\]|\\.|\.)\{(\d+),(\d{4,})\}`)

// splitRepeat turns x{0,1800} into x{0,1000}x{0,800}, because Go stops at 1000.
func splitRepeat(m string) string {
	g := longRepeat.FindStringSubmatch(m)
	least, _ := strconv.Atoi(g[2])
	out := ""
	for left, _ := strconv.Atoi(g[3]); left > 0; left -= 1000 {
		out += fmt.Sprintf("%s{%d,%d}", g[1], least, min(left, 1000))
		least = 0
	}
	return out
}

const versionMark = "§§version§§"

// readAdvisories loads the retire.js list. Any pattern Go can't run is skipped.
func readAdvisories(b []byte) (libs []library, err error) {
	var db map[string]struct {
		Vulnerabilities []problem
		Extractors      struct{ Uri, Filename, Filecontent []string }
	}
	if err := json.Unmarshal(b, &db); err != nil {
		return nil, err
	}
	compile := func(ps []string, wrap string) (out []*regexp.Regexp) {
		for _, p := range ps {
			if !strings.Contains(p, "("+versionMark+")") {
				continue
			}
			// Go has no look-behind or back-references. The list uses one of each, only to be
			// extra strict, so a slightly looser match does the same job.
			p = strings.ReplaceAll(lookBehind.ReplaceAllString(p, ""), `(\2)`, `(.)`)
			p = longRepeat.ReplaceAllStringFunc(p, splitRepeat)
			if re, err := regexp.Compile(strings.Replace(wrap, "%s", strings.ReplaceAll(p, versionMark, `[0-9][0-9.a-z_\-]*`), 1)); err == nil {
				out = append(out, re)
			}
		}
		return out
	}
	for name, l := range db {
		if name == "retire-example" || len(l.Vulnerabilities) == 0 {
			continue
		}
		libs = append(libs, library{name, append(compile(l.Extractors.Uri, "%s"), compile(l.Extractors.Filename, `(?:^|/)%s$`)...), compile(l.Extractors.Filecontent, "%s"), l.Vulnerabilities})
	}
	slices.SortFunc(libs, func(a, b library) int { return strings.Compare(a.name, b.name) })
	return libs, nil
}

// fileSuffix is the part of a file name that isn't the version, as in 3.5.0.min.
var fileSuffix = regexp.MustCompile(`(?i)[.\-_](min|slim|js|bundle|prod|production|esm|umd|pack|packed|full|core|all)\b.*$`)

func version(res []*regexp.Regexp, text string) string {
	for _, re := range res {
		m := re.FindStringSubmatch(text)
		for _, g := range m[min(1, len(m)):] {
			if g != "" && g[0] >= '0' && g[0] <= '9' && strings.Contains(g, ".") {
				return strings.TrimRight(fileSuffix.ReplaceAllString(g, ""), ".-_")
			}
		}
	}
	return ""
}

// older compares dotted versions. A pre-release such as 3.0.0-beta counts as older than 3.0.0.
func older(a, b string) bool {
	split := func(v string) []string {
		return strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	x, y := split(a), split(b)
	for i := range max(len(x), len(y)) {
		p, q := "0", "0"
		if i < len(x) {
			p = x[i]
		}
		if i < len(y) {
			q = y[i]
		}
		m, e1 := strconv.Atoi(p)
		n, e2 := strconv.Atoi(q)
		switch {
		case e1 == nil && e2 == nil:
			if m != n {
				return m < n
			}
		case e1 != nil && e2 == nil:
			return true
		case e1 == nil:
			return false
		case p != q:
			return p < q
		}
	}
	return false
}

type software struct{ name, version, eol, cpe string }

var bannerRE = []struct {
	re   *regexp.Regexp
	soft software
}{
	{regexp.MustCompile(`(?i)\bnginx/(\d+\.\d+\.\d+)`), software{"nginx", "", "nginx", "f5:nginx"}},
	{regexp.MustCompile(`(?i)\bApache/(\d+\.\d+\.\d+)`), software{"Apache", "", "apache-http-server", "apache:http_server"}},
	{regexp.MustCompile(`(?i)\bPHP/(\d+\.\d+\.\d+)`), software{"PHP", "", "php", "php:php"}},
	{regexp.MustCompile(`(?i)\bWordPress (\d+\.\d+(?:\.\d+)?)`), software{"WordPress", "", "wordpress", "wordpress:wordpress"}},
	{regexp.MustCompile(`(?i)\bDrupal (\d+(?:\.\d+)*)`), software{"Drupal", "", "drupal", ""}},
	{regexp.MustCompile(`(?i)\bJoomla! (\d+\.\d+(?:\.\d+)?)`), software{"Joomla", "", "joomla", ""}},
}

func (s *scanner) banners() (out []software) {
	seen := map[string]bool{}
	for _, p := range s.pages {
		text := strings.Join(append(p.Header.Values("Server"), p.Header.Values("X-Powered-By")...), " ") + " " + p.Header.Get("X-Generator")
		for _, t := range p.tags {
			if t.name == "meta" && strings.EqualFold(t.attr["name"], "generator") {
				text += " " + t.attr["content"]
			}
		}
		for _, b := range bannerRE {
			if m := b.re.FindStringSubmatch(text); m != nil && !seen[b.soft.name] {
				seen[b.soft.name] = true
				b.soft.version = m[1]
				out = append(out, b.soft)
			}
		}
	}
	return out
}

func (s *scanner) outdated() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	libs, err := readAdvisories(s.advisories)
	if err != nil || len(libs) == 0 {
		return unknown("The list of known flaws couldn't be read.")
	}
	var notes, found, fix []string
	severe := false
	hits := make([][]string, len(libs))
	var wg sync.WaitGroup
	gate := make(chan struct{}, 4)
	for i, l := range libs {
		wg.Add(1)
		gate <- struct{}{}
		go func() {
			defer func() { recover(); <-gate; wg.Done() }()
			for _, sc := range s.scripts {
				u, err := url.Parse(sc.src)
				if err != nil {
					continue
				}
				v := version(l.file, u.Path)
				if v == "" && sc.body != "" {
					v = version(l.content, sc.body)
				}
				if v != "" && !slices.Contains(hits[i], v) {
					hits[i] = append(hits[i], v)
				}
			}
		}()
	}
	wg.Wait()
	for i, l := range libs {
		for _, v := range hits[i] {
			found = append(found, l.name+" "+v)
			var cves []string
			safe := ""
			for _, p := range l.problems {
				if p.Below == "" || !older(v, p.Below) || (p.AtOrAbove != "" && older(v, p.AtOrAbove)) {
					continue
				}
				if safe == "" || older(safe, p.Below) {
					safe = p.Below
				}
				severe = severe || p.Severity == "critical"
				if len(p.Identifiers.CVE) == 0 {
					cves = append(cves, clean(p.Identifiers.Summary, 60))
				}
				cves = append(cves, p.Identifiers.CVE...)
			}
			if len(cves) > 0 {
				notes = append(notes, l.name+" "+v+" has "+plural(len(cves), "known flaw", "known flaws")+" ("+some(cves, 2)+")")
				fix = append(fix, "Update "+l.name+" to "+safe+" or later.")
			}
		}
	}
	missed := false
	for _, sw := range s.banners() {
		found = append(found, sw.name+" "+sw.version)
		old, latest, err := s.support(sw)
		missed = missed || err != nil
		n, worst, ids, err := s.advisoriesFor(sw)
		missed = missed || err != nil
		switch {
		case n > 0:
			notes = append(notes, fmt.Sprintf("%s %s has %s, the worst rated %.1f of 10 (%s)", sw.name, sw.version, plural(n, "published flaw", "published flaws"), worst, some(ids, 2)))
			severe = severe || worst >= 9
		case old:
			notes = append(notes, sw.name+" "+sw.version+" no longer gets security updates")
		default:
			continue
		}
		if old && n > 0 {
			notes[len(notes)-1] += " and no longer gets updates"
		}
		if latest != "" {
			fix = append(fix, "Update "+sw.name+" to "+latest+" or a newer supported version.")
		} else {
			fix = append(fix, "Update "+sw.name+" to a supported version.")
		}
	}
	if len(notes) == 0 {
		if missed {
			return unknown("The public flaw lists didn't answer. Seen: " + strings.Join(found, ", ") + ".")
		}
		if len(found) == 0 {
			return holding("No software versions are visible from outside.")
		}
		return holding("Seen and current: " + some(found, 6) + ".")
	}
	r := Result{State: Weak, Title: "Some software has known flaws", Why: "The details are published, so attackers search for sites still running these versions. Outpost matched version numbers only and tried nothing.", Proof: strings.Join(notes, "; ") + ".", Where: "Website code",
		Fix: append(fix, "Hosts sometimes patch without changing the version number, so confirm with them before treating it as urgent."), Plain: "Your site runs software with known security problems."}
	if len(notes) == 1 {
		name, _, _ := strings.Cut(notes[0], " has ")
		name, _, _ = strings.Cut(name, " no longer")
		r.Title = name + " has known flaws"
		if strings.Contains(notes[0], " no longer") && !strings.Contains(notes[0], " has ") {
			r.Title = name + " no longer gets updates"
		}
	}
	if severe {
		r.State = Gap
	}
	return r
}

// support asks endoflife.date whether a version line still gets security updates.
func (s *scanner) support(sw software) (ended bool, latest string, err error) {
	var d struct {
		Result struct {
			Releases []struct {
				Name   string
				IsEol  bool
				Latest struct{ Name string }
			}
		}
	}
	if err := s.look.getJSON("https://endoflife.date/api/v1/products/"+sw.eol+"/", 2<<20, &d); err != nil {
		return false, "", err
	}
	for _, r := range d.Result.Releases {
		if sw.version == r.Name || strings.HasPrefix(sw.version, r.Name+".") {
			if r.IsEol && len(d.Result.Releases) > 0 {
				return true, d.Result.Releases[0].Latest.Name, nil
			}
			return false, r.Latest.Name, nil
		}
	}
	return false, "", nil
}

// advisoriesFor asks the US National Vulnerability Database about one exact version.
func (s *scanner) advisoriesFor(sw software) (n int, worst float64, ids []string, err error) {
	if sw.cpe == "" {
		return 0, 0, nil, nil
	}
	type metric struct {
		CvssData struct{ BaseScore float64 }
	}
	var d struct {
		TotalResults    int
		Vulnerabilities []struct {
			Cve struct {
				ID      string
				Metrics map[string]json.RawMessage
			}
		}
	}
	u := "https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=" + url.QueryEscape("cpe:2.3:a:"+sw.cpe+":"+sw.version+":*:*:*:*:*:*:*") + "&isVulnerable&noRejected"
	if err := s.look.getJSON(u, 24<<20, &d); err != nil {
		return 0, 0, nil, err
	}
	best := map[string]float64{}
	for _, v := range d.Vulnerabilities {
		ids = append(ids, v.Cve.ID)
		for _, k := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40"} {
			var ms []metric
			if json.Unmarshal(v.Cve.Metrics[k], &ms) == nil {
				for _, m := range ms {
					best[v.Cve.ID] = max(best[v.Cve.ID], m.CvssData.BaseScore)
				}
			}
		}
		worst = max(worst, best[v.Cve.ID])
	}
	slices.SortStableFunc(ids, func(a, b string) int { return int(10*best[b]) - int(10*best[a]) })
	return d.TotalResults, worst, ids, nil
}

var defaultPage = regexp.MustCompile(`(?i)<title>(Welcome to nginx!|Apache2 [a-z]+ Default Page|IIS Windows Server|Test Page for the)`)
var listing = regexp.MustCompile(`(?i)<title>(Index of /|Directory listing for /)`)

func (s *scanner) defaults() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found, fix []string
	if defaultPage.Match(s.pages[0].Body) {
		found = append(found, "the server's starter page is showing")
		fix = append(fix, "Publish the real site or take the server down.")
	}
	dirs := []string{"/images/", "/uploads/", "/assets/"}
	wp := strings.Contains(string(s.pages[0].Body), "/wp-content/")
	if wp {
		dirs = append(dirs, "/wp-content/uploads/")
	}
	for _, d := range dirs {
		if r, err := s.web.do("GET", "https://"+s.host+d, nil, 64<<10); err == nil && r.Status == 200 && listing.Match(r.Body) {
			found = append(found, d+" lists every file in it")
			fix = append(fix, "Turn off directory listing on the web server.")
		}
	}
	if wp {
		if r, err := s.web.do("GET", "https://"+s.host+"/wp-json/wp/v2/users", nil, 64<<10); err == nil && r.Status == 200 && strings.Contains(string(r.Body), `"slug"`) {
			found = append(found, "WordPress lists its account names")
			fix = append(fix, "Hide the WordPress users list with a security plugin.")
		}
		if r, err := s.web.do("GET", "https://"+s.host+"/xmlrpc.php", nil, 4096); err == nil && strings.Contains(string(r.Body), "XML-RPC server accepts POST requests only") {
			found = append(found, "the old WordPress remote access (xmlrpc.php) is on")
			fix = append(fix, "Block xmlrpc.php unless an app still needs it.")
		}
	}
	if len(found) == 0 {
		return holding("No file listings, starter pages or risky defaults were found.")
	}
	slices.Sort(fix)
	return Result{State: Weak, Title: plural(len(found), "unsafe default is", "unsafe defaults are") + " still on", Why: "Settings like these ship switched on and give attackers a head start.", Proof: "Found: " + strings.Join(found, "; ") + ".", Where: "Hosting", Fix: slices.Compact(fix), Plain: "Some starter settings on your site should be switched off."}
}

func (s *scanner) firewall() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	h := s.pages[0].Header
	seen := ""
	for _, p := range []struct{ name, header, has string }{
		{"Cloudflare", "Cf-Ray", ""}, {"Amazon CloudFront", "X-Amz-Cf-Id", ""}, {"Fastly", "X-Fastly-Request-Id", ""}, {"Fastly", "X-Served-By", "cache-"},
		{"Akamai", "X-Akamai-Transformed", ""}, {"Akamai", "Server", "AkamaiGHost"}, {"Sucuri", "X-Sucuri-Id", ""}, {"Imperva", "X-Iinfo", ""}, {"Vercel", "X-Vercel-Id", ""}, {"Netlify", "X-Nf-Request-Id", ""}, {"Azure Front Door", "X-Azure-Ref", ""}, {"Bunny", "Cdn-Pullzone", ""},
	} {
		if v := h.Get(p.header); v != "" && strings.Contains(v, p.has) {
			seen = p.name
			break
		}
	}
	if seen != "" {
		return holding(seen + " sits in front of the site.")
	}
	return Result{State: Weak, Title: "Nothing shields the server", Why: "Without a CDN or firewall in front, floods and scans hit the server directly.", Proof: "The answers show no known CDN or firewall. Seen: " + clean(headerNames(h), 200), Where: "Hosting", Fix: []string{"Put the site behind a service such as Cloudflare's free plan.", "Then allow web traffic to the server only from that service."}, Plain: "Nothing protects your site from floods of traffic."}
}

// FetchAdvisories downloads the current retire.js list and makes sure it's usable before anyone relies on it.
func FetchAdvisories(ctx context.Context) ([]byte, error) {
	b, code, err := newLookup(ctx, live()).fetch("https://raw.githubusercontent.com/RetireJS/retire.js/master/repository/jsrepository.json", "application/json", 8<<20)
	if err != nil {
		return nil, err
	}
	if code != 200 {
		return nil, fmt.Errorf("answered %d", code)
	}
	if libs, err := readAdvisories(b); err != nil || len(libs) < 50 {
		return nil, errors.New("the new list looks incomplete")
	}
	return b, nil
}
