package scan

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Encryption

func (s *scanner) handshake(what, host string, c *tls.Config) (*tls.ConnectionState, error) {
	if err := s.web.spend(what); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(s.web.ctx, 10*time.Second)
	defer cancel()
	raw, err := s.web.dial(ctx, host, "443")
	if err != nil {
		return nil, err
	}
	defer raw.Close()
	c.ServerName, c.InsecureSkipVerify = host, true // judged by hand in trusted()
	conn := tls.Client(raw, c)
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, err
	}
	st := conn.ConnectionState()
	return &st, nil
}

var testRoots *x509.CertPool // nil outside tests, which means the roots Windows trusts

func (s *scanner) cert() Result {
	st, err := s.handshake("TLS certificate", s.host, &tls.Config{MinVersion: tls.VersionTLS10})
	if err != nil {
		if errors.Is(err, errBudget) || errors.Is(err, errSlow) || s.blocked != "" && len(s.pages) == 0 {
			return unknown("Outpost couldn't open a secure connection to read the certificate.")
		}
		return Result{State: Gap, Title: "The site has no working HTTPS", Why: "Visitors can't get a secure connection, so anyone on the same network could read or change what they see.",
			Proof: "Secure connection failed: " + err.Error(), Where: "Hosting", Plain: "Visitors can't get a secure connection to your site.",
			Fix: []string{"Turn on HTTPS with your host. In GitHub Pages, tick Enforce HTTPS. In Cloudflare, set SSL/TLS to Full (strict).", "Run this check again once the certificate is issued."}}
	}
	leaf := st.PeerCertificates[0]
	s.rep.CertEnds = leaf.NotAfter
	left, life := time.Until(leaf.NotAfter), leaf.NotAfter.Sub(leaf.NotBefore)
	ends := "Ends " + leaf.NotAfter.Format("January 2, 2006") + ". Issued by " + issuer(leaf) + "."
	renew := []string{"Find out why it didn't renew by itself. A changed DNS record is the usual cause.", "Renew it in your hosting or Cloudflare settings, then check again."}
	if left <= 0 {
		return Result{State: Gap, Title: "The certificate has expired", Why: "Browsers now show visitors a full-page warning instead of the site.", Proof: ends, Where: "Hosting", Fix: renew, Plain: "Visitors see a security warning instead of your site."}
	}
	if err := trusted(st, s.host); err != nil {
		return Result{State: Gap, Title: "Browsers won't trust this certificate", Why: "Visitors see a security warning, and learn to click past warnings that matter.", Proof: err.Error(), Where: "Hosting",
			Fix: []string{"Issue a certificate for " + s.host + " from a trusted provider such as Let's Encrypt.", "Make sure the server sends the full chain, not only its own certificate."}, Plain: "Visitors can see a security warning when they open your site."}
	}
	// Certificates now last from days to months, so "soon" is measured against each one's own lifetime.
	if left < min(7*24*time.Hour, life/10) {
		return Result{State: Gap, Title: "The certificate ends in " + days(left), Why: "It should have renewed by now. When it ends, browsers will block the site.", Proof: ends, Where: "Hosting", Fix: renew, Plain: "Your site's security certificate is about to run out."}
	}
	if left < min(21*24*time.Hour, life/5) {
		return Result{State: Weak, Title: "The certificate ends in " + days(left), Why: "Automatic renewal normally happens before this point, so it may have stalled.", Proof: ends, Where: "Hosting", Fix: renew, Plain: "Your site's security certificate should be renewed soon."}
	}
	return holding(ends)
}

func issuer(c *x509.Certificate) string {
	if len(c.Issuer.Organization) > 0 {
		return c.Issuer.Organization[0]
	}
	return c.Issuer.CommonName
}

func days(d time.Duration) string { return plural(int(d.Hours()/24), "day", "days") }

func (s *scanner) tlsVersions() Result {
	accepts := func(name string, v uint16, suites []uint16) (bool, error) {
		_, err := s.handshake(name, s.host, &tls.Config{MinVersion: v, MaxVersion: v, CipherSuites: suites})
		if errors.Is(err, errBudget) || errors.Is(err, errSlow) {
			return false, err
		}
		return err == nil, nil
	}
	var old, weak []uint16
	for _, c := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if slices.Contains(c.SupportedVersions, tls.VersionTLS10) {
			old = append(old, c.ID)
		}
		if strings.Contains(c.Name, "RC4") || strings.Contains(c.Name, "3DES") {
			weak = append(weak, c.ID)
		}
	}
	new13, err := accepts("TLS 1.3", tls.VersionTLS13, nil)
	if err != nil {
		return unknown(err.Error() + ".")
	}
	new12, err := accepts("TLS 1.2", tls.VersionTLS12, nil)
	if err != nil {
		return unknown(err.Error() + ".")
	}
	var bad []string
	for _, t := range []struct {
		name   string
		v      uint16
		suites []uint16
	}{{"TLS 1.0", tls.VersionTLS10, old}, {"TLS 1.1", tls.VersionTLS11, old}, {"RC4 or 3DES ciphers", tls.VersionTLS12, weak}} {
		ok, err := accepts(t.name, t.v, t.suites)
		if err != nil {
			return unknown(err.Error() + ".")
		}
		if ok {
			bad = append(bad, t.name)
		}
	}
	fix := []string{"Set the lowest allowed version to TLS 1.2 on the web server and turn off RC4 and 3DES."}
	where := "Web server"
	if s.platform.cloudflare {
		where, fix = "Cloudflare", []string{"In Cloudflare, open SSL/TLS, then Edge Certificates.", "Set Minimum TLS Version to 1.2 and turn on TLS 1.3."}
	}
	switch {
	case !new12 && !new13 && len(bad) == 0:
		return unknown("Outpost couldn't open a secure connection to test.")
	case !new12 && !new13:
		return Result{State: Gap, Title: "Only outdated encryption is available", Why: "Every version this site accepts was retired years ago. Current browsers will refuse to connect.", Proof: "Accepts " + strings.Join(bad, ", ") + " only.", Where: where, Fix: fix, Plain: "Your site uses encryption that browsers no longer trust."}
	case len(bad) > 0:
		return Result{State: Weak, Title: "Outdated encryption is still accepted", Why: "Old versions have known flaws. Real visitors don't need them, and card-payment rules forbid them.", Proof: "Accepts " + strings.Join(bad, ", ") + ".", Where: where, Fix: fix, Plain: "Your site still accepts outdated encryption."}
	case new13:
		return holding("Accepts TLS 1.2 or later, including 1.3.")
	}
	return holding("Accepts TLS 1.2 only. TLS 1.3 would be faster.")
}

func (s *scanner) httpsRedirect() Result {
	r, err := s.web.get("http://" + s.host + "/")
	if errors.Is(err, errBudget) || errors.Is(err, errSlow) {
		return unknown(err.Error() + ".")
	}
	if err != nil {
		return holding("The insecure address doesn't answer at all.")
	}
	for range 5 {
		to := r.location()
		if to == nil {
			break
		}
		if to.Scheme == "https" {
			return holding("http:// sends visitors to " + to.Scheme + "://" + to.Host + ".")
		}
		if r, err = s.web.get(to.String()); err != nil {
			return unknown("The insecure address redirects somewhere Outpost couldn't follow.")
		}
	}
	if r.Status >= 400 {
		return holding(fmt.Sprintf("The insecure address answers %d and shows no page.", r.Status))
	}
	fix := []string{"Redirect every http:// request to https:// in the hosting settings."}
	where := "Hosting"
	if s.platform.cloudflare {
		where, fix = "Cloudflare", []string{"In Cloudflare, open SSL/TLS, then Edge Certificates.", "Turn on Always Use HTTPS."}
	} else if s.platform.github {
		where, fix = "GitHub Pages", []string{"In the repository, open Settings, then Pages, and tick Enforce HTTPS."}
	}
	return Result{State: Gap, Title: "The site also opens without encryption", Why: "On shared Wi-Fi, someone could read or change the page, including where a form or donation button points.", Proof: fmt.Sprintf("http://%s/ answers %d with a page and no redirect.", s.host, r.Status), Where: where, Fix: fix, Plain: "Your site can be opened without a secure connection."}
}

func (s *scanner) redirects() Result {
	path := strings.Join(s.chain, " → ")
	if s.loop {
		return Result{State: Gap, Title: "The site redirects in a circle", Why: "Visitors get an error instead of the page.", Proof: path, Where: s.place("header"), Plain: "Your home page sends visitors in circles.",
			Fix: []string{"Check that only one place forces HTTPS or www, not both your host and Cloudflare.", "In Cloudflare, set SSL/TLS to Full (strict). Flexible mode is the usual cause."}}
	}
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	for i, hop := range s.chain {
		if i > 0 && strings.HasPrefix(hop, "http://") && strings.HasPrefix(s.chain[i-1], "https://") {
			return Result{State: Gap, Title: "A redirect drops encryption", Why: "Visitors on a secure link are sent through an insecure one, where the page can be swapped.", Proof: path, Where: s.place("header"), Fix: []string{"Change that redirect so it points straight to the https:// address."}, Plain: "Part of the way to your site isn't secure."}
		}
	}
	if len(s.chain) > 4 {
		return Result{State: Weak, Title: "Visitors pass through " + plural(len(s.chain)-1, "redirect", "redirects"), Why: "Each extra step is slower and one more thing that can break or be hijacked.", Proof: path, Where: s.place("header"), Fix: []string{"Point the first redirect straight at the final address."}, Plain: "Your site takes too many steps to open."}
	}
	return holding(path)
}

func (s *scanner) mixed() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var active, passive []string
	for _, p := range s.pages {
		if p.URL.Scheme != "https" {
			continue
		}
		for _, t := range p.tags {
			src := t.attr["src"]
			risky := false
			switch t.name {
			case "script", "iframe", "embed":
				risky = true
			case "form":
				src, risky = t.attr["action"], true
			case "object":
				src, risky = t.attr["data"], true
			case "link":
				if src = t.attr["href"]; !strings.Contains(strings.ToLower(t.attr["rel"]), "stylesheet") {
					continue
				}
				risky = true
			case "img", "source", "video", "audio":
			default:
				continue
			}
			if !strings.HasPrefix(strings.ToLower(src), "http://") {
				continue
			}
			line := p.URL.Path + " loads " + trimURL(src)
			if risky && !slices.Contains(active, line) {
				active = append(active, line)
			} else if !risky && !slices.Contains(passive, line) {
				passive = append(passive, line)
			}
		}
	}
	fix := []string{"Change each http:// address to https://.", "If that file has no secure version, host a copy yourself."}
	if len(active) > 0 {
		return Result{State: Gap, Title: "A secure page relies on something insecure", Why: "A script, frame or form that isn't encrypted can be swapped in transit, and it controls the whole page.", Proof: some(active, 3), Where: "Website code", Fix: fix, Plain: "Part of your secure site loads over an insecure connection."}
	}
	if len(passive) > 0 {
		return Result{State: Weak, Title: plural(len(passive), "image or video loads", "images or videos load") + " without encryption", Why: "They can be seen or swapped on the way, and some browsers won't show them.", Proof: some(passive, 3), Where: "Website code", Fix: fix, Plain: "Some pictures on your site load insecurely."}
	}
	return holding("")
}

func trimURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "an unreadable address"
	}
	u.RawQuery, u.Fragment, u.User = "", "", nil // queries can carry keys
	return u.String()
}

func some(l []string, n int) string {
	if len(l) <= n {
		return strings.Join(l, "; ")
	}
	return strings.Join(l[:n], "; ") + fmt.Sprintf("; and %d more", len(l)-n)
}

// Domain

func (s *scanner) domainExpiry() Result {
	tld := s.zone[strings.LastIndex(s.zone, ".")+1:]
	d, err := s.look.rdap(s.zone)
	if err != nil {
		return unknown(sentence(err))
	}
	end := d.event("expiration")
	if end.IsZero() {
		return unknown("The ." + tld + " registry didn't give a date.")
	}
	s.rep.DomainEnds = end
	left := time.Until(end)
	proof := s.zone + " is registered until " + end.Format("January 2, 2006") + "."
	fix := []string{"Renew " + s.zone + " with its registrar.", "Turn on auto-renew and check that the card on file still works."}
	if left < 14*24*time.Hour {
		return Result{State: Gap, Title: "The domain runs out in " + days(max(0, left)), Why: "If it lapses, the website and all email stop, and anyone can buy the name.", Proof: proof, Where: "Registrar", Fix: fix, Plain: "Your domain name is about to run out."}
	}
	if left < 45*24*time.Hour {
		return Result{State: Weak, Title: "The domain runs out in " + days(left), Why: "If it lapses, the website and all email stop, and anyone can buy the name.", Proof: proof, Where: "Registrar", Fix: fix, Plain: "Your domain name should be renewed soon."}
	}
	// Only registries known to report locks are judged on it.
	if slices.Contains([]string{"com", "net", "org"}, tld) && len(d.Status) > 0 && !strings.Contains(strings.ToLower(strings.Join(d.Status, " ")), "transfer prohibited") {
		return Result{State: Weak, Title: "The domain isn't locked against transfers", Why: "With the lock off, someone who gets into the registrar account or tricks its support can move the domain away faster.", Proof: proof + " Its transfer lock is off.", Where: "Registrar",
			Fix: []string{"Turn on the transfer lock, sometimes called registrar lock, in the registrar's settings.", "Turn on two-step sign-in for that account too."}, Plain: "Your domain name could be better protected against being taken."}
	}
	return holding(proof)
}

func (s *scanner) dnsRecords() Result {
	caa, err := s.look.dns(s.zone, typeCAA)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	wild := s.wildcard()
	var bad, fix []string
	if wild {
		bad = append(bad, "a wildcard record answers for any name under "+s.zone)
		fix = append(fix, "Replace the wildcard (*) record with one record for each address you use.")
	}
	if len(caa.values(typeCAA)) == 0 {
		bad = append(bad, "no CAA record, so any certificate company may issue for "+s.zone)
		fix = append(fix, "Add a CAA record naming only the certificate companies you use. In Cloudflare, universal certificates add theirs for you once one exists.")
	}
	if ns, err := s.look.dns(s.zone, typeNS); err == nil && len(ns.values(typeNS)) == 1 {
		bad = append(bad, "only one name server")
		fix = append(fix, "Add a second name server so one failure can't take the site down.")
	}
	if len(bad) == 0 {
		return holding("CAA limits who can issue certificates. No wildcard record.")
	}
	return Result{State: Weak, Title: "DNS is looser than it needs to be", Why: "Tighter records make it harder for someone to get a certificate or a working address in this domain's name.", Proof: "Found " + strings.Join(bad, "; ") + ".", Where: s.place("dns"), Fix: fix, Plain: "Your domain's address records could be tighter."}
}

func (s *scanner) wildcard() bool {
	r, err := s.look.dns("outpost-"+strings.ToLower(rand.Text()[:12])+"."+s.zone, typeA)
	return err == nil && r.Status == 0 && len(r.Answer) > 0
}

func (s *scanner) dnssec() Result {
	ds, err := s.look.dns(s.zone, typeDS)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	if len(ds.values(typeDS)) == 0 && ds.Status == 0 {
		fix := []string{"Turn on DNSSEC with your DNS host.", "Copy the DS record it shows you to the domain's registrar."}
		if s.onCloudflareDNS() {
			fix = []string{"In Cloudflare, open DNS, then Settings, and turn on DNSSEC.", "If the domain is registered somewhere else, copy the DS record it shows to that registrar."}
		}
		return Result{State: Weak, Title: "DNS answers aren't signed", Why: "Without DNSSEC, a tampered DNS answer can quietly send visitors to the wrong server.", Proof: "The registry has no DS record for " + s.zone + ".", Where: s.place("dns"), Fix: fix, Plain: "Someone could tamper with the directions that lead visitors to your site."}
	}
	a, err := s.look.dns(s.zone, typeSOA)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	if a.Status == servfail {
		if raw, err := s.look.query(s.zone, typeSOA, true); err == nil && raw.Status == 0 {
			return Result{State: Gap, Title: "DNSSEC signatures are broken", Why: "Networks that check signatures can't reach this site or its email at all.", Proof: "Signed lookups fail and unsigned lookups work.", Where: s.place("dns"), Fix: []string{"Compare the DS record at the registrar with the one your DNS host shows.", "Correct it, or remove it until DNSSEC is set up again."}, Plain: "Some people can't reach your site because of a broken setting."}
		}
		return unknown("The domain's DNS didn't answer.")
	}
	if !a.AD {
		return unknown("A signature exists, but the lookup service didn't confirm it.")
	}
	return holding("Signed and confirmed by the lookup service.")
}

var commonNames = strings.Fields("www old new dev test staging stage beta demo blog shop store mail webmail m mobile app portal admin login donate donation donations give member members events forms api cdn status help support docs preview inventory order orders book booking bookings schedule calendar pay payments billing invoice invoices client clients customer customers account accounts auth sso vpn remote files media img images assets static web home links testing qa uat sandbox backup archive legacy v1 v2 git jenkins wiki intranet ftp cpanel autodiscover example sample lab learn training courses careers jobs news photos gallery menu survey crm dashboard data db reports share team community forum landing site website")

// claimable lists services where an abandoned name can be taken by a stranger,
// with the words their servers show when nobody has claimed it.
var claimable = []struct{ name, suffix, says string }{
	{"GitHub Pages", ".github.io", "There isn't a GitHub Pages site here."},
	{"Vercel", ".vercel-dns.com", "DEPLOYMENT_NOT_FOUND"},
	{"Vercel", ".vercel.app", "DEPLOYMENT_NOT_FOUND"},
	{"Heroku", ".herokuapp.com", "No such app"},
	{"Heroku", ".herokudns.com", "No such app"},
	{"Amazon S3", ".amazonaws.com", "NoSuchBucket"},
	{"Bitbucket", ".bitbucket.io", "Repository not found"},
	{"Surge", ".surge.sh", "project not found"},
	{"Pantheon", ".pantheonsite.io", "The gods are wise, but do not know of the site which you seek."},
	{"Read the Docs", ".readthedocs.io", "unknown to Read the Docs"},
	{"Azure", ".azurewebsites.net", ""},
	{"Azure", ".cloudapp.net", ""},
	{"Azure", ".cloudapp.azure.com", ""},
	{"Azure", ".trafficmanager.net", ""},
	{"Azure", ".blob.core.windows.net", ""},
	{"Azure", ".azureedge.net", ""},
}

// maxNames is how many requests subdomains may use, out of the limit for the whole check.
const maxNames = 40

func (s *scanner) subdomains() Result {
	logged, hidden, ok := s.loggedNames()
	names := slices.Clone(s.names) // the owner's list goes first, because it's the most complete
	add := func(l []string) {
		for _, n := range l {
			if !slices.Contains(names, n) {
				names = append(names, n)
			}
		}
	}
	for _, p := range s.pages {
		add(NamesIn(s.host, string(p.Body)))
	}
	add(logged)
	if !s.wildcard() {
		for _, c := range commonNames {
			add([]string{c + "." + s.host})
		}
	}
	var gaps, dangling []string
	var ask []string
	for i, r := range s.look.many(names, typeA) {
		if r == nil {
			continue
		}
		cname := r.values(typeCNAME)
		if r.Status == nxdomain && len(cname) > 0 {
			end := strings.TrimSuffix(strings.ToLower(cname[len(cname)-1]), ".")
			note := names[i] + " points to " + end + ", which no longer exists"
			if slices.ContainsFunc(claimable, func(c struct{ name, suffix, says string }) bool { return strings.HasSuffix(end, c.suffix) }) {
				gaps = append(gaps, note)
			} else {
				dangling = append(dangling, note)
			}
			continue
		}
		if r.Status != 0 || len(r.values(typeA)) == 0 || strings.TrimPrefix(names[i], "www.") == s.host {
			continue
		}
		hosted := slices.ContainsFunc(cname, func(c string) bool {
			return slices.ContainsFunc(claimable, func(k struct{ name, suffix, says string }) bool {
				return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(c), "."), k.suffix)
			})
		})
		if hosted {
			ask = append([]string{names[i]}, ask...) // most likely to be claimable, so ask these first
		} else {
			ask = append(ask, names[i])
		}
	}
	// A dead subdomain says nothing about the site itself, so its stalls are counted apart.
	// The limits leave enough requests and time for the checks that follow.
	stalls, last, end := s.web.stalls, s.web.used+maxNames, time.Now().Add(time.Minute)
	s.web.stalls = 0
	tried := 0
	for _, n := range ask {
		if s.web.slowed || s.web.used >= last || time.Now().After(end) {
			break
		}
		tried++
		// https comes first because http usually only answers with a redirect to it.
		r, err := s.web.do("GET", "https://"+n+"/", nil, 64<<10)
		if err != nil {
			r, err = s.web.do("GET", "http://"+n+"/", nil, 64<<10)
		}
		if err != nil {
			continue
		}
		if r.Status < 400 {
			if to := r.location(); to == nil || strings.TrimPrefix(to.Hostname(), "www.") != s.host { // one that only leads back here is covered already
				s.rep.Live = append(s.rep.Live, n)
			}
			continue
		}
		for _, c := range claimable {
			if c.says != "" && strings.Contains(string(r.Body), c.says) {
				gaps = append(gaps, n+" points to "+c.name+", but no site there uses that name")
				break
			}
		}
	}
	if s.web.stalls >= maxStalls {
		s.web.slowed = false
	}
	s.web.stalls = stalls
	fix := []string{"In your DNS settings, delete the record for each name listed.", "If the name is on GitHub Pages, also verify the domain in GitHub under Settings, then Pages, so no other account can use it."}
	if len(gaps) > 0 {
		return Result{State: Gap, Title: "An old subdomain may be open to a stranger", Why: "Unless that service has verified who owns this domain, someone else could publish a page there under its name, with a valid certificate.", Proof: some(gaps, 3) + ".", Where: s.place("dns"), Fix: fix, Plain: "A stranger may be able to put their own page on one of your old web addresses."}
	}
	if len(dangling) > 0 {
		return Result{State: Weak, Title: plural(len(dangling), "subdomain points", "subdomains point") + " at something that's gone", Why: "Leftover records are how forgotten addresses get taken over later.", Proof: some(dangling, 3) + ".", Where: s.place("dns"), Fix: fix[:1], Plain: "Some old web addresses should be cleaned up."}
	}
	found := fmt.Sprintf("Looked up %d names and opened %d that have an address. None of those can be claimed.", len(names), tried)
	slices.Sort(s.rep.Live)
	if len(s.rep.Live) > 0 {
		found += " " + plural(len(s.rep.Live), "has", "have") + " a page of " + map[bool]string{true: "its", false: "their"}[len(s.rep.Live) == 1] + " own, which this check doesn't cover: " + some(s.rep.Live, 5) + "."
	}
	switch {
	case tried < len(ask):
		return unknown(fmt.Sprintf("%s There wasn't time to open %d more.", found, len(ask)-tried))
	case len(s.names) == 0 && !ok:
		return unknown(found + " The public certificate logs didn't answer, so there may be others. To check them all, choose Edit this site and paste the domain's DNS export.")
	case len(s.names) == 0 && hidden:
		return unknown(found + " A wildcard certificate can hide others. To check them all, choose Edit this site and paste the domain's DNS export.")
	}
	return holding(found)
}

// loggedNames reads public certificate logs for names under the approved host. A wildcard
// certificate covers names without listing them, so those stay hidden.
func (s *scanner) loggedNames() (names []string, hidden, ok bool) {
	add := func(n string) {
		n = strings.ToLower(strings.TrimSpace(n))
		hidden = hidden || n == "*."+s.host
		n = strings.TrimPrefix(n, "*.")
		if strings.HasSuffix(n, "."+s.host) && hostRE.MatchString(n) && !slices.Contains(names, n) && len(names) < 80 {
			names = append(names, n)
		}
	}
	for try := range 2 { // these logs are often busy, so they get a second chance
		if try > 0 {
			if ok || s.web.ctx.Err() != nil {
				break
			}
			time.Sleep(6 * s.web.interval)
		}
		after := ""
		for range 3 {
			var certs []struct {
				ID       string   `json:"id"`
				DNSNames []string `json:"dns_names"`
			}
			q := url.Values{"domain": {s.host}, "include_subdomains": {"true"}, "expand": {"dns_names"}}
			if after != "" {
				q.Set("after", after)
			}
			if err := s.look.getJSON("https://api.certspotter.com/v1/issuances?"+q.Encode(), 8<<20, &certs); err != nil {
				break
			}
			ok = true
			if len(certs) == 0 {
				break
			}
			for _, c := range certs {
				after = c.ID
				for _, n := range c.DNSNames {
					add(n)
				}
			}
		}
		if !ok {
			var rows []struct {
				Names string `json:"name_value"`
			}
			if err := s.look.getJSON("https://crt.sh/?"+url.Values{"q": {"%." + s.host}, "output": {"json"}, "exclude": {"expired"}}.Encode(), 16<<20, &rows); err == nil {
				ok = true
				for _, r := range rows {
					for _, n := range strings.Split(r.Names, "\n") {
						add(n)
					}
				}
			}
		}
	}
	return names, hidden, ok
}

var expiresRE = regexp.MustCompile(`(?im)^expires:\s*(\S+)`)

func (s *scanner) contact() Result {
	fix := []string{"Publish a text file at `/.well-known/security.txt` with a Contact line and an Expires date.", "Example: `Contact: mailto:security@" + s.host + "`, then on the next line `Expires: " + time.Now().AddDate(1, 0, 0).UTC().Format("2006-01-02T15:04:05Z") + "`"}
	if s.platform.github {
		fix = append(fix, "GitHub Pages skips folders that start with a dot, so also add an empty file named `.nojekyll` next to the home page.")
	}
	if s.blocked != "" {
		return unknown(s.blocked)
	}
	r, err := s.web.get("https://" + s.host + "/.well-known/security.txt")
	if err != nil {
		return unknown("Outpost couldn't ask for the file.")
	}
	body := string(r.Body)
	if r.Status != 200 || !strings.Contains(strings.ToLower(body), "contact:") {
		return Result{State: Weak, Title: "There's no security contact", Why: "Someone who finds a problem has no clear way to tell you before they tell others.", Proof: fmt.Sprintf("/.well-known/security.txt answers %d.", r.Status), Where: "Website code", Fix: fix, Plain: "There's no clear way for someone to report a security problem."}
	}
	if m := expiresRE.FindStringSubmatch(body); m == nil {
		return Result{State: Weak, Title: "The security contact has no end date", Why: "The standard requires an Expires line so people know the details are current.", Proof: "security.txt has no Expires line.", Where: "Website code", Fix: fix[:1], Plain: "Your security contact file needs a date."}
	} else if t, err := time.Parse(time.RFC3339, m[1]); err != nil || time.Now().After(t) {
		return Result{State: Weak, Title: "The security contact is out of date", Why: "Past its end date, researchers are told not to rely on it.", Proof: "Expires: " + clean(m[1], 40), Where: "Website code", Fix: []string{"Check that the contact is right, then set a new Expires date."}, Plain: "Your security contact file is out of date."}
	}
	return holding("security.txt is published and current.")
}

// Email

func (s *scanner) mail() (gets bool, err error) {
	r, err := s.look.dns(s.zone, typeMX)
	if err != nil {
		return false, err
	}
	for _, v := range r.values(typeMX) {
		if f := strings.Fields(v); len(f) == 2 && f[1] != "." {
			return true, nil
		}
	}
	return false, nil
}

func startsWith(l []string, p string) (out []string) {
	for _, v := range l {
		if f := strings.ToLower(v); f == p || strings.HasPrefix(f, p+" ") || strings.HasPrefix(f, p+";") {
			out = append(out, v)
		}
	}
	return out
}

func (s *scanner) spf() Result {
	recs, err := s.look.txt(s.zone)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	mail, err := s.mail()
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	where, spf := s.place("dns"), startsWith(recs, "v=spf1")
	switch {
	case len(spf) == 0 && mail:
		return Result{State: Gap, Title: "Nothing says who may send this domain's email", Why: "Without SPF, other mail servers can't tell a real message from a forged one, and real mail lands in spam more often.", Proof: "No v=spf1 record at " + s.zone + ".", Where: where,
			Fix: []string{"List every service that sends email for this domain, such as Google Workspace or a newsletter tool.", "Add one TXT record that includes them and ends in ~all. For Google Workspace alone: `v=spf1 include:_spf.google.com ~all`"}, Plain: "Nothing tells email services which messages are really from you."}
	case len(spf) == 0:
		fix := []string{"Add the TXT record `v=spf1 -all`"}
		if s.published() != "" {
			fix = []string{"The site shows an email address at this domain, so set up its email first. Your email provider gives you the SPF record to add.", "If the domain won't send any email, add the TXT record `v=spf1 -all` instead."}
		}
		return Result{State: Weak, Title: "A domain without email can still be forged", Why: "It doesn't receive email, but nothing tells other servers to reject messages that claim to come from it.", Proof: "No v=spf1 record at " + s.zone + ".", Where: where, Fix: fix, Plain: "Someone could send fake email using your domain."}
	case len(spf) > 1:
		return Result{State: Gap, Title: "There are " + strconv.Itoa(len(spf)) + " SPF records", Why: "Only one is allowed. With more, mail servers ignore all of them.", Proof: plural(len(spf), "record", "records") + " start with v=spf1.", Where: where, Fix: []string{"Combine them into a single record, then delete the others."}, Plain: "Your email protection is switched off by a duplicate setting."}
	}
	rec := strings.ToLower(spf[0])
	seen := map[string]bool{}
	n, end := s.spfLookups(rec, seen, 0)
	proof := clean(spf[0], 220)
	switch {
	case strings.Contains(end, "+all") || end == "all":
		return Result{State: Gap, Title: "SPF lets anyone send as this domain", Why: "The record ends in +all, which approves every server on the internet.", Proof: proof, Where: where, Fix: []string{"Change the ending to ~all, or -all once you're sure every sender is listed."}, Plain: "Anyone can send email that looks like it's from you."}
	case n > 10:
		return Result{State: Gap, Title: "SPF is too long to work", Why: "Mail servers stop after 10 lookups and treat the record as broken.", Proof: fmt.Sprintf("Needs %d lookups. %s", n, proof), Where: where, Fix: []string{"Remove services you no longer use from the record.", "Move bulk senders to a subdomain with its own record."}, Plain: "Your email protection is too complicated to work."}
	case end == "" || end == "?all":
		return Result{State: Weak, Title: "SPF doesn't say what to do with forgeries", Why: "Without a firm ending, mail servers treat unlisted senders as neutral.", Proof: proof, Where: where, Fix: []string{"End the record with ~all."}, Plain: "Your email protection doesn't reject fakes."}
	}
	return holding(proof)
}

// spfLookups counts DNS lookups the way mail servers do, following includes, and returns the final rule.
func (s *scanner) spfLookups(rec string, seen map[string]bool, depth int) (n int, end string) {
	for _, t := range strings.Fields(rec)[1:] {
		bare := strings.TrimLeft(t, "+-~?")
		switch {
		case bare == "all":
			end = t
		case strings.HasPrefix(bare, "include:"), strings.HasPrefix(t, "redirect="):
			n++
			_, name, _ := strings.Cut(strings.Replace(bare, "redirect=", "redirect:", 1), ":")
			if seen[name] || depth > 6 || len(seen) > 20 {
				continue
			}
			seen[name] = true
			if recs, err := s.look.txt(name); err == nil {
				if inner := startsWith(recs, "v=spf1"); len(inner) == 1 {
					m, e := s.spfLookups(strings.ToLower(inner[0]), seen, depth+1)
					n += m
					if strings.HasPrefix(t, "redirect=") {
						end = e
					}
				}
			}
		case bare == "a", bare == "mx", bare == "ptr", strings.HasPrefix(bare, "a:"), strings.HasPrefix(bare, "a/"), strings.HasPrefix(bare, "mx:"), strings.HasPrefix(bare, "mx/"), strings.HasPrefix(bare, "ptr:"), strings.HasPrefix(bare, "exists:"):
			n++
		}
	}
	return n, end
}

var selectors = strings.Fields("google selector1 selector2 default dkim mail k1 k2 k3 s1 s2 smtp sig1 resend mandrill pm zoho zmail protonmail protonmail2 protonmail3 cf2024-1 mxvault everlytickey1 hs1 hs2 fm1 fm2 fm3 mte1 brevo1 brevo2 sib krs ctct1 ctct2 email")

// mailboxes lists who runs a domain's mailboxes, by the mail server or SPF entry that gives them
// away, with the names of their signing keys.
var mailboxes = []struct{ name, mx, spf, keys string }{
	{"Google", "google.com", "_spf.google.com", "google"},
	{"Google", "googlemail.com", "_spf.google.com", "google"},
	{"Microsoft 365", "outlook.com", "spf.protection.outlook.com", "selector1 selector2"},
	{"Microsoft 365", "mx.microsoft", "spf.protection.outlook.com", "selector1 selector2"},
	{"Zoho", "zoho.com", "zoho.com", "zoho zmail"},
	{"Proton", "protonmail.ch", "_spf.protonmail.ch", "protonmail protonmail2 protonmail3"},
	{"Fastmail", "messagingengine.com", "spf.messagingengine.com", "fm1 fm2 fm3"},
	{"iCloud", "icloud.com", "icloud.com", "sig1"},
}

const (
	forwardKey = "cf2024-1"                     // Cloudflare Email Routing signs what it forwards, never what you send
	plainKeys  = "default dkim mail email smtp" // names that any provider may use
)

// sender names whoever runs this domain's mailboxes, and the signing keys they use.
func (s *scanner) sender() (name, keys string) {
	r, _ := s.look.dns(s.zone, typeMX)
	recs, _ := s.look.txt(s.zone)
	spf := strings.ToLower(strings.Join(startsWith(recs, "v=spf1"), " "))
	for _, m := range mailboxes {
		if slices.ContainsFunc(r.values(typeMX), func(v string) bool { return strings.HasSuffix(strings.TrimSuffix(strings.ToLower(v), "."), "."+m.mx) }) {
			return m.name, m.keys
		}
	}
	for _, m := range mailboxes { // mail that's only forwarded is sent from somewhere else
		if strings.Contains(spf+" ", "include:"+m.spf+" ") {
			return m.name, m.keys
		}
	}
	return "", ""
}

func (s *scanner) dkim() Result {
	mail, err := s.mail()
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	names := make([]string, len(selectors))
	for i, sel := range selectors {
		names[i] = sel + "._domainkey." + s.zone
	}
	s.look.many(names, typeTXT)
	var good, short []string
	forwards := false
	for i, n := range names {
		recs, err := s.look.txt(n)
		if err != nil {
			continue
		}
		for _, r := range recs {
			bits := dkimBits(r)
			if selectors[i] == forwardKey {
				forwards = forwards || bits != 0
			} else if bits > 0 && bits < 2048 {
				short = append(short, fmt.Sprintf("%s (%d-bit)", selectors[i], bits))
			} else if bits != 0 {
				good = append(good, selectors[i])
			}
		}
	}
	switch {
	case len(short) > 0:
		return Result{State: Weak, Title: "An email signing key is too short", Why: "Keys under 2048 bits can be worked out by a well-funded attacker, who could then sign forged email.", Proof: "Short keys: " + strings.Join(short, ", ") + ".", Where: "Email provider", Fix: []string{"Create a new 2048-bit DKIM key with the email provider.", "Publish it in DNS, switch over, then remove the old one."}, Plain: "The signature on your email uses a short key."}
	case len(good) > 0:
		who, keys := s.sender()
		if who != "" && !slices.ContainsFunc(good, func(k string) bool { return slices.Contains(strings.Fields(keys+" "+plainKeys), k) }) {
			return unknown("The signing keys found (" + strings.Join(good, ", ") + ") belong to other services, not to " + who + ", which sends this domain's everyday email. " + lookInside)
		}
		return holding("Signing keys found: " + strings.Join(good, ", ") + ".")
	case forwards:
		return unknown("The only signing key found belongs to Cloudflare, which signs the mail it forwards to you. It says nothing about the mail you send. " + lookInside)
	case !mail:
		return unused("This domain doesn't receive email, so it likely doesn't send any either.")
	}
	return unknown("DKIM keys can only be found by guessing their names, and none of the common ones matched. " + lookInside)
}

const lookInside = "To be sure, send an email to a Gmail address, open it there, choose Show original, and look for DKIM: PASS."

var hiddenMailRE = regexp.MustCompile(`(?:data-cfemail=["']|/cdn-cgi/l/email-protection#)([0-9a-f]{6,300})`)

// published returns an email address at this domain that the pages show, if there is one.
// Cloudflare hides addresses from robots by scrambling them, so those are put back first.
func (s *scanner) published() string {
	at := regexp.MustCompile(`(?i)[a-z0-9][a-z0-9._%+-]{0,63}@` + regexp.QuoteMeta(s.zone) + `\b`)
	for _, src := range s.sources() {
		text := placeholderRE.ReplaceAllString(src.text, "")
		for _, m := range hiddenMailRE.FindAllStringSubmatch(text, 50) {
			if b, err := hex.DecodeString(m[1]); err == nil {
				for i := range b[1:] {
					b[i+1] ^= b[0]
				}
				text += " " + string(b[1:])
			}
		}
		for _, a := range at.FindAllString(text, 50) {
			if name, _, _ := strings.Cut(strings.ToLower(a), "@"); !slices.Contains(strings.Fields("you your name yourname user username example email someone"), name) {
				return strings.ToLower(a)
			}
		}
	}
	return ""
}

var placeholderRE = regexp.MustCompile(`(?i)placeholder\s*=\s*(?:"[^"]*"|'[^']*')`)

// dkimBits returns the RSA key length, -1 for a modern Ed25519 key, or 0 if the record holds no usable key.
func dkimBits(rec string) int {
	tags := map[string]string{}
	for _, p := range strings.Split(rec, ";") {
		if k, v, ok := strings.Cut(p, "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.Join(strings.Fields(v), "")
		}
	}
	if tags["p"] == "" {
		return 0
	}
	if tags["k"] == "ed25519" {
		return -1
	}
	der, err := base64.StdEncoding.DecodeString(tags["p"])
	if err != nil {
		return 0
	}
	if k, err := x509.ParsePKIXPublicKey(der); err == nil {
		if rk, ok := k.(*rsa.PublicKey); ok {
			return rk.N.BitLen()
		}
	}
	if rk, err := x509.ParsePKCS1PublicKey(der); err == nil {
		return rk.N.BitLen()
	}
	return 0
}

func (s *scanner) dmarc() Result {
	recs, err := s.look.txt("_dmarc." + s.zone)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	where, found := s.place("dns"), startsWith(recs, "v=dmarc1")
	if len(found) == 0 {
		return Result{State: Gap, Title: "Forged email isn't blocked or even noticed", Why: "Without DMARC, a fake message from this domain can reach an inbox, and nobody is told.", Proof: "No _dmarc record at " + s.zone + ".", Where: where,
			Fix: []string{"Add a TXT record named `_dmarc` with the content `v=DMARC1; p=none; rua=mailto:you@" + s.zone + "`", "Read two weeks of reports and fix any real sender that fails.", "Raise it to `p=quarantine`, then `p=reject`."}, Plain: "Fake email sent in your name isn't blocked."}
	}
	if len(found) > 1 {
		return Result{State: Gap, Title: "There are " + strconv.Itoa(len(found)) + " DMARC records", Why: "Only one is allowed. With more, mail servers ignore all of them.", Proof: plural(len(found), "record", "records") + " at _dmarc." + s.zone + ".", Where: where, Fix: []string{"Keep one record and delete the others."}, Plain: "Your fake-email protection is switched off by a duplicate setting."}
	}
	tags := map[string]string{}
	for _, p := range strings.Split(found[0], ";") {
		if k, v, ok := strings.Cut(p, "="); ok {
			tags[strings.ToLower(strings.TrimSpace(k))] = strings.ToLower(strings.TrimSpace(v))
		}
	}
	proof := "p=" + tags["p"]
	if tags["sp"] != "" {
		proof += "; sp=" + tags["sp"]
	}
	if tags["pct"] != "" {
		proof += "; pct=" + tags["pct"]
	}
	proof = "_dmarc: " + proof
	switch {
	case tags["p"] != "quarantine" && tags["p"] != "reject":
		return Result{State: Weak, Title: "Forged email is reported but not blocked", Why: "The policy only watches, so a fake message from this domain can still reach an inbox.", Proof: proof, Where: where,
			Fix: []string{"Read two weeks of reports and confirm that every real sender passes.", "Change `p=none` to `p=quarantine`.", "After another two clean weeks, change it to `p=reject`."}, Plain: "Fake email sent in your name is noticed but not blocked."}
	case tags["sp"] == "none":
		return Result{State: Weak, Title: "Subdomains aren't covered by DMARC", Why: "Forgers can use a made-up subdomain, which the policy lets through.", Proof: proof, Where: where, Fix: []string{"Remove sp=none so subdomains follow the main policy."}, Plain: "Fake email can still use made-up versions of your domain."}
	case tags["pct"] != "" && tags["pct"] != "100":
		return Result{State: Weak, Title: "DMARC only covers part of the email", Why: "The rest of the forged messages still get through.", Proof: proof, Where: where, Fix: []string{"Remove the pct setting so the policy covers everything."}, Plain: "Only some fake email in your name is blocked."}
	}
	return holding(proof)
}

func (s *scanner) mtaSTS() Result {
	mail, err := s.mail()
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	if !mail {
		if at := s.published(); at != "" {
			fix := []string{"Set up email for " + s.zone + " with your email provider, which gives you the MX records to add.", "Or change the address on the site to one that works.", "Then send it a message from another account to make sure it arrives."}
			if s.onCloudflareDNS() {
				fix[0] = "In Cloudflare, open Email, then Email Routing, and forward " + at + " to an inbox you already use. It's free, and it adds the MX records for you."
			}
			return Result{State: Gap, Rank: 6, Title: "The email address on the site can't receive mail", Why: "People who write to it get an error back, or hear nothing, and you never see the message.", Proof: "The site shows " + at + ", but " + s.zone + " has no MX record, which is what tells other mail servers where to deliver.", Where: s.place("dns"), Fix: fix, Plain: "Email sent to the address on your website doesn't reach you."}
		}
		return unused("This domain doesn't receive email.")
	}
	recs, err := s.look.txt("_mta-sts." + s.zone)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	fix := []string{"Publish a policy file at `https://mta-sts." + s.zone + "/.well-known/mta-sts.txt`, starting with `mode: testing`.", "Add a TXT record named `_mta-sts` with the content `v=STSv1; id=1`", "After two clean weeks, change the mode to enforce."}
	if len(startsWith(recs, "v=stsv1")) == 0 {
		return Result{State: Weak, Title: "Incoming email can skip encryption", Why: "Someone between two mail servers can force messages to travel in the open.", Proof: "No _mta-sts record at " + s.zone + ".", Where: s.place("dns"), Fix: fix, Plain: "Email sent to you isn't always protected on the way."}
	}
	if !s.web.inScope("mta-sts." + s.zone) {
		return unknown("The policy sits on the main domain, which is outside the site you approved.")
	}
	r, err := s.web.do("GET", "https://mta-sts."+s.zone+"/.well-known/mta-sts.txt", nil, 64<<10)
	if err != nil || r.Status != 200 || !strings.Contains(strings.ToLower(string(r.Body)), "version: stsv1") {
		return Result{State: Weak, Title: "The email encryption policy can't be read", Why: "The DNS record promises a policy file, but the file is missing, so mail servers ignore it.", Proof: "mta-sts." + s.zone + " didn't return a policy.", Where: "Hosting", Fix: fix[:1], Plain: "Your email encryption setting is only half set up."}
	}
	if !strings.Contains(strings.ToLower(string(r.Body)), "mode: enforce") {
		return Result{State: Weak, Title: "Email encryption is in test mode", Why: "Mail servers report problems but still deliver without encryption.", Proof: "mta-sts.txt isn't set to enforce.", Where: "Hosting", Fix: []string{"Check that reports are clean, then set mode: enforce and change the id in the DNS record."}, Plain: "Your email encryption setting is still being tested."}
	}
	return holding("Policy is published and enforced.")
}

func (s *scanner) tlsReporting() Result {
	mail, err := s.mail()
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	if !mail {
		return unused("This domain doesn't receive email.")
	}
	recs, err := s.look.txt("_smtp._tls." + s.zone)
	if err != nil {
		return unknown("DNS lookups didn't answer.")
	}
	if len(startsWith(recs, "v=tlsrptv1")) > 0 {
		return holding("Reports are turned on.")
	}
	return Result{State: Weak, Title: "Nobody hears about it when email encryption fails", Why: "TLS reporting sends a daily note when other mail servers can't connect securely.", Proof: "No _smtp._tls record at " + s.zone + ".", Where: s.place("dns"), Fix: []string{"Add a TXT record named `_smtp._tls` with the content `v=TLSRPTv1; rua=mailto:you@" + s.zone + "`"}, Plain: "You aren't told when email to you fails to arrive securely."}
}
