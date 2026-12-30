package scan

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Loose ends: small things that are easy to miss and quick to fix.

func (s *scanner) www() Result {
	if s.host != s.zone {
		return unused("This site lives on a subdomain, so it doesn't need a www address.")
	}
	name := "www." + s.host
	if r, err := s.look.dns(name, typeA); err != nil || r.Status == servfail {
		return unknown("DNS lookups didn't answer.")
	}
	bad := func(title, proof, where string, fix ...string) Result {
		return Result{State: Weak, Title: title, Why: "Plenty of people still type www. If it doesn't work, they think the site is down or unsafe.", Proof: proof, Where: where, Fix: fix, Plain: "People who type www in front of your address don't reach your site properly."}
	}
	if _, err := s.look.addresses(name); err != nil {
		return bad("The www address doesn't work", name+" has no address in DNS.", s.place("dns"), "Add a CNAME record for www that points to "+s.host+".", "Send www to the main address with a permanent redirect.")
	}
	st, err := s.handshake("Certificate of "+name, name, &tls.Config{MinVersion: tls.VersionTLS10})
	if errors.Is(err, errBudget) || errors.Is(err, errSlow) {
		return unknown("The site stopped answering before Outpost could try the www address.")
	}
	certFix := []string{"Issue a certificate that also covers " + name + ". In GitHub Pages, remove the custom domain and save it again. In Cloudflare, turn on the orange cloud for www."}
	if err != nil {
		return bad("The www address has no secure connection", "Secure connection to "+name+" failed: "+err.Error(), "Hosting", certFix...)
	}
	if err := trusted(st, name); err != nil {
		return bad("The www address shows a security warning", err.Error(), "Hosting", certFix...)
	}
	r, err := s.web.get("https://" + name + "/")
	if err != nil || r.Status == 401 || r.Status == 403 || r.Status == 429 || r.Status >= 500 {
		return unknown("The www address wouldn't show its page to Outpost.")
	}
	if r.Status >= 400 {
		return bad("The www address leads to an error page", fmt.Sprintf("%s answers %d.", name, r.Status), "Hosting", "Send "+name+" to "+s.host+" with a permanent redirect.")
	}
	return holding(s.host + " and " + name + " both work over a secure connection.")
}

// trusted reports why a browser wouldn't accept a certificate for this name.
func trusted(st *tls.ConnectionState, name string) error {
	pool := x509.NewCertPool()
	for _, c := range st.PeerCertificates[1:] {
		pool.AddCert(c)
	}
	_, err := st.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: name, Intermediates: pool, Roots: testRoots})
	return err
}

// Text that templates and guides tell people to replace. Each pattern is narrow, so what it
// matches is safe to show.
var leftoverRE = []*regexp.Regexp{
	regexp.MustCompile(`\b(?:REPLACE|INSERT|CHANGE)[_-](?:WITH|ME|THIS|YOUR|HERE)(?:[_-][A-Z]{2,20}){0,6}\b`),
	regexp.MustCompile(`\bYOUR[_-](?:[A-Z]{2,20}[_-]){0,5}(?:ID|KEY|CODE|TOKEN|URL|DOMAIN|EMAIL|NAME|HERE)\b`),
	regexp.MustCompile(`\b(?:G|GTM|UA|AW)-X{4,12}\b`),
	regexp.MustCompile(`(?i)\blorem ipsum\b`),
	regexp.MustCompile(`(?i)\bjust another wordpress site\b`),
	regexp.MustCompile(`\[(?:Your|Insert) [A-Za-z ]{2,40}\]`),
}

func (s *scanner) leftovers() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var found []string
	add := func(what, path string) {
		if note := what + " on " + path; !slices.Contains(found, note) {
			found = append(found, note)
		}
	}
	for _, p := range s.pages {
		text := commentRE.ReplaceAllString(string(p.Body), "")
		for _, re := range leftoverRE {
			for _, m := range re.FindAllString(text, 20) {
				add(m, p.URL.Path)
			}
		}
		for _, t := range p.tags {
			for _, k := range []string{"href", "src", "action"} {
				if u, err := url.Parse(t.attr[k]); err == nil && (u.Hostname() == "localhost" || u.Hostname() == "127.0.0.1") {
					add("a link to "+u.Host, p.URL.Path)
				}
			}
		}
	}
	if len(found) == 0 {
		return holding("No unfinished template text on " + plural(len(s.pages), "page", "pages") + ".")
	}
	return Result{State: Weak, Title: plural(len(found), "piece", "pieces") + " of template text never got filled in", Why: "It looks unfinished to anyone who notices, and whatever it was meant to set up, such as search or visitor statistics, isn't working.",
		Proof: some(found, 4) + ".", Where: "Website code", Fix: []string{"Search the site's code for each one.", "Put in the real value, or delete the line if you don't need it."}, Plain: "Some unfinished template text is still in your site."}
}

const maxPhotos = 12

var photoRE = regexp.MustCompile(`(?i)\.jpe?g$`)

var cssPhotoRE = regexp.MustCompile(`(?i)url\(\s*["']?([^"')]{1,300}\.jpe?g)`)

func (s *scanner) photos() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var all []string
	for _, p := range s.pages {
		add := func(raw string) {
			if u, err := p.URL.Parse(raw); err == nil && s.web.inScope(u.Hostname()) && photoRE.MatchString(u.Path) && safePath(u.Path) {
				if u.Scheme, u.Fragment = "https", ""; !slices.Contains(all, u.String()) {
					all = append(all, u.String())
				}
			}
		}
		for _, t := range p.tags {
			add(t.attr["src"])
			add(t.attr["href"])
			add(t.attr["content"])
			first, _, _ := strings.Cut(strings.TrimSpace(t.attr["srcset"]), " ")
			add(first)
		}
		for _, m := range cssPhotoRE.FindAllStringSubmatch(string(p.Body), 50) {
			add(m[1])
		}
	}
	if len(all) == 0 {
		return unused("The pages Outpost read don't use any JPEG photos.")
	}
	var found []string
	seen := 0
	for _, raw := range all[:min(maxPhotos, len(all))] {
		// The location sits in the first part of the file. It's looked for here and never kept.
		r, err := s.web.do("GET", raw, map[string]string{"Range": "bytes=0-65535", "Accept-Encoding": "identity"}, 64<<10)
		if err != nil || r.Status != 200 && r.Status != 206 {
			continue
		}
		seen++
		if hasLocation(r.Body) {
			found = append(found, r.URL.Path)
		}
	}
	looked := fmt.Sprintf("Looked at %d of %s.", seen, plural(len(all), "photo", "photos"))
	if len(found) > 0 {
		return Result{State: Weak, Title: plural(len(found), "photo reveals", "photos reveal") + " where it was taken", Why: "Phones save the exact spot inside each photo, and anyone who downloads the picture can read it. On project photos, that can be a client's home.",
			Proof: some(found, 3) + ". GPS coordinates are inside. Outpost didn't save them. " + looked, Where: "Website code",
			Fix: []string{"On Windows, right-click the photo, choose Properties, then Details, then Remove Properties and Personal Information.", "Upload the cleaned photos over the old ones, then clear the site's cache.", "Check photos added later too, or turn off location for the camera."}, Plain: "Some photos on your site reveal exactly where they were taken."}
	}
	if seen == 0 {
		return unknown("None of the photos could be opened.")
	}
	return holding(looked + " None holds a location.")
}

// hasLocation reports whether a JPEG carries GPS coordinates. The file is hostile input,
// so every offset is checked before it's used.
func hasLocation(b []byte) bool {
	if !bytes.HasPrefix(b, []byte{0xFF, 0xD8}) {
		return false
	}
	for i := 2; i+4 <= len(b) && b[i] == 0xFF && b[i+1] != 0xDA; { // 0xDA is where the picture itself starts
		size := int(binary.BigEndian.Uint16(b[i+2:]))
		if size < 2 {
			return false
		}
		if x, ok := bytes.CutPrefix(b[i+4:max(i+4, min(i+2+size, len(b)))], []byte("Exif\x00\x00")); ok && b[i+1] == 0xE1 {
			return exifLocation(x)
		}
		i += 2 + size
	}
	return false
}

func exifLocation(x []byte) bool {
	var o binary.ByteOrder = binary.LittleEndian
	if bytes.HasPrefix(x, []byte("MM")) {
		o = binary.BigEndian
	} else if !bytes.HasPrefix(x, []byte("II")) {
		return false
	}
	// find returns where the value of a tag is, or 0.
	find := func(dir uint32, tag uint16) uint32 {
		if uint64(dir)+2 > uint64(len(x)) {
			return 0
		}
		for n, p := int(o.Uint16(x[dir:])), int(dir)+2; n > 0 && p+12 <= len(x); n, p = n-1, p+12 {
			if o.Uint16(x[p:]) == tag {
				return o.Uint32(x[p+8:])
			}
		}
		return 0
	}
	if len(x) < 8 {
		return false
	}
	gps := find(o.Uint32(x[4:]), 0x8825)
	if gps == 0 {
		return false
	}
	at := find(gps, 2) // latitude: degrees, minutes and seconds
	// Some cameras write an empty location, which gives nothing away.
	return at != 0 && uint64(at)+24 <= uint64(len(x)) && (o.Uint32(x[at:]) != 0 || o.Uint32(x[at+8:]) != 0 || o.Uint32(x[at+16:]) != 0)
}

// deadLinks only looks names up in DNS. It never contacts the sites themselves.
func (s *scanner) deadLinks() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	names, runs := s.outside()
	if len(names) == 0 {
		return holding("The pages Outpost read don't link to other sites.")
	}
	var dead, open []string
	missed := 0
	for i, r := range s.look.many(names, typeA) {
		if r == nil {
			missed++
		} else if r.Status == nxdomain {
			if dead = append(dead, names[i]); runs[names[i]] && s.free(names[i]) {
				open = append(open, names[i])
			}
		}
	}
	fix := []string{"Remove each link, or point it at the right address."}
	if len(open) > 0 {
		return Result{State: Gap, Title: "The site relies on a domain nobody owns", Why: "Anyone could register it and run their own code on this site, or collect what visitors send.", Proof: some(open, 3) + " doesn't exist anymore, but the site still loads code or sends forms there.", Where: "Website code",
			Fix: []string{"Remove the script, frame or form that uses it today."}, Plain: "Your site depends on a web address that anyone could buy."}
	}
	if len(dead) > 0 {
		return Result{State: Weak, Title: plural(len(dead), "link goes", "links go") + " to a site that no longer exists", Why: "Visitors hit a dead end. If someone buys the old name, your link sends people to them.", Proof: some(dead, 4) + ".", Where: "Website code", Fix: fix, Plain: "Some links on your site lead nowhere."}
	}
	if missed > len(names)/2 {
		return unknown("DNS lookups didn't answer.")
	}
	return holding(fmt.Sprintf("Looked up %s that the site links to. All of them exist.", plural(len(names)-missed, "other site", "other sites")))
}

// free reports whether a whole domain is gone, not only one name under it.
// shortcut: takes the last two labels, so a free name under co.uk counts as a dead link only. Use a public suffix list if that matters.
func (s *scanner) free(host string) bool {
	l := strings.Split(host, ".")
	r, err := s.look.dns(strings.Join(l[max(0, len(l)-2):], "."), typeSOA)
	return err == nil && r.Status == nxdomain
}

var trackers = []struct{ host, name string }{
	{"googletagmanager.com", "Google Analytics"}, {"google-analytics.com", "Google Analytics"}, {"connect.facebook.net", "the Meta pixel"}, {"clarity.ms", "Microsoft Clarity"},
	{"hotjar.com", "Hotjar"}, {"doubleclick.net", "Google ads"}, {"analytics.tiktok.com", "the TikTok pixel"}, {"snap.licdn.com", "LinkedIn tracking"},
}

var (
	privacyRE  = regexp.MustCompile(`(?i)privacy[\s_-]*(?:policy|notice|statement|center|terms)|href\s*=\s*["'][^"']{0,200}privac|privatnost|privacidad|privacit[éà]|datenschutz|confidentialit`)
	personalRE = regexp.MustCompile(`(?i)email|e-mail|phone|^tel$|name|address|message`)
)

func (s *scanner) privacy() Result {
	if len(s.pages) == 0 {
		return unknown(s.blocked)
	}
	var takes []string
	add := func(what string) {
		if !slices.Contains(takes, what) {
			takes = append(takes, what)
		}
	}
	links := 0
	for _, p := range s.pages {
		form := false
		for _, t := range p.tags {
			switch {
			case t.name == "a":
				links++
			case t.name == "form":
				form = true
			case t.name == "input" && form && t.attr["type"] != "hidden" && personalRE.MatchString(t.attr["type"]+" "+t.attr["name"]):
				add("a form that asks for personal details")
			}
		}
	}
	for _, h := range s.rep.ScriptHosts {
		for _, t := range trackers {
			if h == t.host || strings.HasSuffix(h, "."+t.host) {
				add(t.name)
			}
		}
	}
	if len(takes) == 0 {
		return unused("The pages Outpost read don't ask visitors for details or use common tracking tools.")
	}
	for _, src := range s.sources() {
		if privacyRE.MatchString(src.text) {
			return holding("The site uses " + strings.Join(takes, " and ") + ", and it links to a privacy page.")
		}
	}
	if links == 0 {
		return unknown("Scripts build this page, so Outpost couldn't see its links.")
	}
	return Result{State: Weak, Title: "There's no privacy page", Why: "The site collects information about visitors. People expect to see what happens to it, many privacy laws ask for it, and so do Google Analytics' own terms.",
		Proof: "Found " + strings.Join(takes, " and ") + ", but no link to a privacy page on " + plural(len(s.pages), "page", "pages") + ".", Where: "Website code",
		Fix: []string{"Write a short page that says what the site collects, why, who receives it, and how to ask for it to be deleted.", "Link to it in the footer and next to each form.", "Ask a lawyer if the site handles health, payment or children's information."}, Plain: "Your site collects visitors' details but doesn't say what happens to them."}
}
