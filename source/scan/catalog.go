package scan

import (
	"slices"
	"strings"
)

// Check describes one of the 45 checks. Good is what a client reads when it's holding.
// Rank orders fixes: lower is more urgent.
type Check struct {
	ID, Wall, Name, Good string
	Rank                 int
	run                  func(*scanner) Result
}

// Checks run in this order, five to a wall.
var Checks []Check

func init() {
	Checks = []Check{
		{"cert", "Encryption", "Certificate", "The certificate is valid and has time left", 3, (*scanner).cert},
		{"tls", "Encryption", "TLS versions", "Only modern encryption is accepted", 12, (*scanner).tlsVersions},
		{"https", "Encryption", "HTTPS redirect", "Visitors are always moved to a secure connection", 6, (*scanner).httpsRedirect},
		{"loops", "Encryption", "Redirect path", "Visitors reach the site without a detour", 14, (*scanner).redirects},
		{"mixed", "Encryption", "Mixed content", "Everything on the page loads securely", 13, (*scanner).mixed},

		{"expiry", "Domain", "Domain expiry", "The domain is paid up", 4, (*scanner).domainExpiry},
		{"dns", "Domain", "DNS records", "DNS records are set up safely", 26, (*scanner).dnsRecords},
		{"dnssec", "Domain", "DNSSEC", "DNS answers are signed", 21, (*scanner).dnssec},
		{"subdomains", "Domain", "Old subdomains", "No forgotten address can be claimed by a stranger", 5, (*scanner).subdomains},
		{"contact", "Domain", "Security contact", "Researchers know how to report a problem", 32, (*scanner).contact},

		{"spf", "Email", "SPF", "The domain lists who may send its email", 7, (*scanner).spf},
		{"dkim", "Email", "DKIM", "Email is signed", 15, (*scanner).dkim},
		{"dmarc", "Email", "DMARC", "Forged email is blocked", 8, (*scanner).dmarc},
		{"mtasts", "Email", "MTA-STS", "Incoming email must be encrypted", 27, (*scanner).mtaSTS},
		{"tlsrpt", "Email", "TLS reporting", "Email encryption failures get reported", 33, (*scanner).tlsReporting},

		{"headers", "Browser rules", "Privacy headers", "Browsers are told what they may share", 25, (*scanner).headers},
		{"csp", "Browser rules", "Script policy", "Only approved scripts can run", 17, (*scanner).csp},
		{"hsts", "Browser rules", "HSTS", "Browsers refuse insecure connections", 18, (*scanner).hsts},
		{"nosniff", "Browser rules", "File type safeguard", "Browsers can't be tricked about file types", 24, (*scanner).nosniff},
		{"cookies", "Browser rules", "Cookies", "Cookies are protected", 16, (*scanner).cookies},

		{"cors", "Trust", "Access from other sites", "Other sites can't read private answers", 9, (*scanner).cors},
		{"framing", "Trust", "Clickjacking", "Other sites can't hide this one in a frame", 20, (*scanner).framing},
		{"openredirect", "Trust", "Open redirects", "Links can't be bent to send visitors elsewhere", 11, (*scanner).openRedirect},
		{"hostheader", "Trust", "Host header", "The site ignores a forged address", 10, (*scanner).hostHeader},
		{"tokens", "Trust", "Login tokens", "Login tokens are signed and expire", 9, (*scanner).tokens},

		{"files", "Exposure", "Private files", "No private files are exposed", 1, (*scanner).files},
		{"keys", "Exposure", "Leaked keys", "No secret keys are visible in the site's code", 2, (*scanner).keys},
		{"debug", "Exposure", "Debug pages", "No debug pages are public", 9, (*scanner).debug},
		{"admin", "Exposure", "Admin pages", "No admin sign-in is public", 19, (*scanner).admin},
		{"maps", "Exposure", "Source maps", "Original source code isn't published", 28, (*scanner).sourceMaps},

		{"outdated", "Software", "Outdated software", "No outdated software was seen", 10, (*scanner).outdated},
		{"defaults", "Software", "Unsafe defaults", "No risky default settings were seen", 15, (*scanner).defaults},
		{"firewall", "Software", "Firewall and CDN", "A protective service sits in front of the site", 30, (*scanner).firewall},
		{"methods", "Software", "HTTP methods", "Only needed request types are allowed", 29, (*scanner).methods},
		{"thirdparty", "Software", "Third-party scripts", "Outside scripts are locked where they can be", 19, (*scanner).thirdParty},

		{"fakecheck", "Hack signs", "Fake verification", "No page tricks visitors into running commands", 1, (*scanner).fakeCheck},
		{"injected", "Hack signs", "Hidden code", "No code hides what it does", 2, (*scanner).injectedCode},
		{"listed", "Hack signs", "Safety list", "The site isn't listed as dangerous", 1, (*scanner).safetyList},
		{"company", "Hack signs", "Dangerous neighbors", "The site doesn't use or link to dangerous sites", 7, (*scanner).badCompany},
		{"spam", "Hack signs", "Planted spam", "No planted spam links were found", 3, (*scanner).hiddenSpam},

		{"www", "Loose ends", "www address", "The address works with and without www", 9, (*scanner).www},
		{"photos", "Loose ends", "Photo locations", "Photos don't reveal where they were taken", 8, (*scanner).photos},
		{"deadlinks", "Loose ends", "Dead links", "Links to other sites still work", 11, (*scanner).deadLinks},
		{"privacy", "Loose ends", "Privacy page", "Visitors can read what happens to their details", 22, (*scanner).privacy},
		{"leftovers", "Loose ends", "Leftover text", "No unfinished template text is left", 23, (*scanner).leftovers},
	}
}

// Quick reports whether a fix is usually one setting, one record or a small edit.
func Quick(id string) bool {
	return slices.Contains(strings.Fields("https expiry contact dns dnssec spf tlsrpt headers hsts nosniff framing tls www photos deadlinks leftovers"), id)
}

// place names where a fix is made, based on what the site runs on.
func (s *scanner) place(kind string) string {
	switch {
	case kind == "dns" && s.onCloudflareDNS():
		return "Cloudflare DNS"
	case kind == "dns":
		return "DNS host"
	case kind == "header" && s.platform.cloudflare:
		return "Cloudflare rules"
	case kind == "header":
		return "Web server"
	}
	return "Website code"
}

func (s *scanner) onCloudflareDNS() bool {
	r, err := s.look.dns(s.zone, typeNS)
	if err != nil {
		return false
	}
	for _, ns := range r.values(typeNS) {
		if len(ns) > 20 && ns[len(ns)-19:] == ".ns.cloudflare.com." {
			return true
		}
	}
	return false
}

// headerStep explains how to add a response header on this site's setup.
func (s *scanner) headerStep() string {
	if s.platform.cloudflare && s.platform.github {
		return "In Cloudflare, open Rules and create a response header transform rule. GitHub Pages can't set headers itself."
	}
	if s.platform.cloudflare {
		return "In Cloudflare, open Rules and create a response header transform rule."
	}
	if s.platform.github {
		return "GitHub Pages can't set headers. Put the site behind Cloudflare, then add a response header rule there."
	}
	return "Add the header in the web server or hosting settings."
}
