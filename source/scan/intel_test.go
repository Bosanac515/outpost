package scan

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestFindIndicators(t *testing.T) {
	text := `Alert 2026-12-23 12:30:45 from hxxps://login[.]paypal.com.evil-site[.]ru:8443/x?id=1). See http://10.0.0.5/admin, dc01.corp.internal and 192.168.1.20.
Source 45.33.32.156, 2606:4700:4700::1111 and 999.1.1.1, version 1.2.3.4.5. Mail bob[at]phish-mail[.]com. Files report.pdf setup.exe kernel32.dll run.sh index.html
MD5 44d88612fea8a8f36de82e1278abb02f SHA256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f cve-2021-44228 INC-4471
Pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa not 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNb or 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe. Good.example.org and skip.me.com`
	own, err := ReadPatterns("Ticket = INC-[0-9]+\n\n")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Indicator{}
	for _, i := range FindIndicators(text, own, []string{"me.com"}) {
		got[i.Kind+" "+i.Value] = i
	}
	for k, local := range map[string]bool{
		"url https://login.paypal.com.evil-site.ru:8443/x?id=1": false, "domain login.paypal.com.evil-site.ru": false, "url http://10.0.0.5/admin": true, "ip 10.0.0.5": true,
		"domain dc01.corp.internal": true, "ip 192.168.1.20": true, "ip 45.33.32.156": false, "ip 2606:4700:4700::1111": false, "email bob@phish-mail.com": false,
		"md5 44d88612fea8a8f36de82e1278abb02f": false, "sha256 275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f": false, "cve CVE-2021-44228": false,
		"Ticket INC-4471": true, "btc 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa": false, "eth 0xde0B295669a9FD93d5F28D9Ec85E40f4cb697BAe": false, "domain good.example.org": false,
	} {
		i, ok := got[k]
		if !ok || i.Local != local {
			t.Errorf("%s: found %v, local %v", k, ok, i.Local)
		}
		delete(got, k)
	}
	if len(got) > 0 {
		t.Errorf("these aren't indicators: %v", got)
	}
	if n := FindIndicators("https://login.paypal.com.evil-site.ru/", nil, nil)[0].Note; !strings.Contains(n, "paypal") {
		t.Errorf("a borrowed name wasn't noticed: %q", n)
	}
	for _, fine := range []string{"https://www.paypal.com/", "https://www.google-analytics.com/x", "https://github.com/google/x", "https://login.microsoftonline.com/"} {
		if n := FindIndicators(fine, nil, nil)[0].Note; n != "" {
			t.Errorf("%s: %s", fine, n)
		}
	}
	for host, want := range map[string]string{
		"paypal.account-verify.example.net": "odd", "paypal.com.evil-site.ru": "odd", "xn--pypal-4ve.com": "odd", "microsoft-support.net": "odd",
		"www.paypal.co.uk": "", "www.paypal.com": "", "apple.stackexchange.com": "", "amazon.com.au": "", "evil-site.ru": "",
	} {
		got := ""
		for _, f := range ownView(FindIndicators("https://"+host+"/", nil, nil)[0]) {
			got = f.State
		}
		if got != want {
			t.Errorf("Outpost's own view of %s: %q, want %q", host, got, want)
		}
	}
	for text, want := range map[string]string{
		"p\u0430ypal.com wants my login":                              "xn--pypal-4ve.com",
		"https://p\u0430ypal.com/caf\u00e9.html?a=\u00e9.b":           "https://xn--pypal-4ve.com/caf\u00e9.html?a=\u00e9.b xn--pypal-4ve.com",
		"mail bob.smith@M\u00dcNCHEN.de, b\u00fccher.example":         "bob.smith@xn--mnchen-3ya.de",
		"https://\u043f\u0440\u0438\u043c\u0435\u0440.\u0440\u0444/x": "https://xn--e1afmkfd.xn--p1ai/x xn--e1afmkfd.xn--p1ai",
		"Nice caf\u00e9.Then we left. Ends na\u00efve.":               "",
	} {
		var got []string
		for _, i := range FindIndicators(text, nil, nil) {
			got = append(got, i.Value)
			if i.Kind == "domain" && !strings.Contains(i.Note, "look-alike") {
				t.Errorf("%s isn't marked as using look-alike letters", i.Value)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %v, want %s", text, got, want)
		}
	}
	for _, bad := range []string{"no equals", "x = (", "x = a*", "= y"} {
		if _, err := ReadPatterns(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	start := time.Now()
	FindIndicators(strings.Repeat("a.", 300000)+strings.Repeat("[(", 100000), own, nil)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("a hostile text took %v", d)
	}
}

type services func(r *http.Request, body string) (int, string)

func (s services) RoundTrip(r *http.Request) (*http.Response, error) {
	b := []byte{}
	if r.Body != nil {
		b, _ = io.ReadAll(r.Body)
	}
	code, body := s(r, string(b))
	h := http.Header{}
	if code == 302 {
		h.Set("Location", "https://thief.example/")
	}
	return &http.Response{StatusCode: code, Header: h, Body: io.NopCloser(strings.NewReader(body)), Request: r}, nil
}

func TestLookUp(t *testing.T) {
	asked := map[string]string{}
	answers := map[string]string{}
	var off []string
	lookup := func(kind, value string, keys bool) map[string]Finding {
		clear(asked)
		ch := make(chan struct{}, 1)
		n := network{services: services(func(r *http.Request, body string) (int, string) {
			ch <- struct{}{}
			defer func() { <-ch }()
			asked[r.URL.Host] += r.URL.String() + " " + body
			for name := range r.Header {
				if (name == "X-Apikey" || name == "Key" || name == "Auth-Key") && r.URL.Host == "thief.example" {
					t.Error("a key followed a redirect")
				}
			}
			a, ok := answers[r.URL.Host]
			if !ok {
				return 404, "{}"
			}
			if a == "redirect" {
				return 302, ""
			}
			return 200, a
		})}
		out := map[string]Finding{}
		for _, f := range lookUp(newLookup(context.Background(), n), Indicator{Kind: kind, Value: value}, func(string) string {
			if keys {
				return "k"
			}
			return ""
		}, off) {
			out[f.Source] = f
		}
		return out
	}
	answers["www.virustotal.com"] = `{"data":{"attributes":{"last_analysis_stats":{"malicious":9,"suspicious":1,"harmless":50,"undetected":10}}}}`
	answers["api.abuseipdb.com"] = `{"data":{"abuseConfidenceScore":97,"totalReports":1204,"isp":"Bad Host","countryCode":"NL","isTor":false}}`
	answers["api.shodan.io"] = `{"ports":[22,80],"tags":["cloud"],"vulns":["CVE-2020-1"]}`
	answers["internetdb.shodan.io"] = `{"ports":[22,80],"tags":["cloud"],"vulns":["CVE-2020-1"]}`
	answers["rdap.arin.net"] = `{"name":"NET1","country":"NL","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["version",{},"text","4.0"],["fn",{},"text","Bad Host BV"]]]}]}`
	answers["threatfox-api.abuse.ch"] = `{"query_status":"ok","data":[{"ioc":"145.33.32.15:80","malware_printable":"Wrong"},{"ioc":"45.33.32.1:443","malware_printable":"Cobalt Strike","confidence_level":100,"threat_type_desc":"C2"}]}`
	answers["urlhaus-api.abuse.ch"] = `{"query_status":"ok","url_count":"3","urls":[{"url_status":"offline"}]}`
	got := lookup("ip", "45.33.32.1", true)
	for name, want := range map[string]string{"VirusTotal": "bad 9 of 70", "AbuseIPDB": "bad Abuse score 97", "Shodan": "odd Open ports: 22 80", "Registries": "info Network NET1, held by Bad Host BV, NL", "ThreatFox": "bad Tied to Cobalt Strike", "URLhaus": "odd Spread malware before"} {
		if f := got[name]; !strings.HasPrefix(f.State+" "+f.Text, want) {
			t.Errorf("%s: %+v", name, f)
		}
	}
	if got := lookup("ip", "45.33.32.1", false); len(got) != 2 {
		t.Errorf("without keys, only the free sources should be asked: %v", got)
	}
	off = []string{"Shodan", "VirusTotal"}
	if got := lookup("ip", "45.33.32.1", true); len(got) != 4 || asked["api.shodan.io"]+asked["internetdb.shodan.io"]+asked["www.virustotal.com"] != "" {
		t.Errorf("a service that's turned off was asked: %v", asked)
	}
	off = nil
	answers["www.virustotal.com"], answers["api.abuseipdb.com"] = "redirect", `{"data":{"abuseConfidenceScore":0,"totalReports":0,"isp":"X","countryCode":"US"}}`
	answers["threatfox-api.abuse.ch"], answers["urlhaus-api.abuse.ch"] = `{"query_status":"no_result","data":"Your search did not yield any results"}`, `{"query_status":"no_results"}`
	got = lookup("ip", "45.33.32.1", true)
	if got["VirusTotal"].State != "error" || got["AbuseIPDB"].State != "clean" || got["ThreatFox"].State != "none" || got["URLhaus"].State != "none" {
		t.Errorf("%+v", got)
	}
	// What's sent must never include a mailbox name, a private address or anything after a link's question mark.
	lookup("email", "bob.secret@phish.com", true)
	for host, q := range asked {
		if strings.Contains(q, "bob") {
			t.Errorf("%s was sent a mailbox name: %s", host, q)
		}
	}
	lookup("url", "https://phish.com/reset?token=hunter2", true)
	for host, q := range asked {
		if strings.Contains(q, "hunter2") {
			t.Errorf("%s was sent a link's token: %s", host, q)
		}
	}
	if got := lookUp(nil, Indicator{Kind: "ip", Value: "10.0.0.5", Local: true}, func(string) string { return "k" }, nil); got != nil {
		t.Error("a private address was looked up")
	}
}

func TestPagesOnlyOpenForRealIndicators(t *testing.T) {
	if p, err := PageFor("Cisco Talos", Indicator{Kind: "domain", Value: "evil.com"}); err != nil || p != "https://talosintelligence.com/reputation_center/lookup?search=evil.com" {
		t.Error(p, err)
	}
	for _, i := range []Indicator{{Kind: "domain", Value: "evil.com/../../x"}, {Kind: "ip", Value: "10.0.0.1"}, {Kind: "domain", Value: ""}, {Kind: "sha256", Value: "evil.com"}} {
		if p, err := PageFor("Cisco Talos", i); err == nil {
			t.Errorf("opened %s", p)
		}
	}
	for _, p := range pages {
		if u, err := url.Parse(p.address); err != nil || u.Scheme != "https" {
			t.Error(p.address)
		}
	}
}

func TestLiveCISA(t *testing.T) {
	if os.Getenv("OUTPOST_LIVE") == "" {
		t.Skip()
	}
	s, text, err := askCISA(newLookup(context.Background(), live()), "", Indicator{Kind: "cve", Value: "CVE-2021-44228"})
	t.Log(s, text, err)
	if s != "bad" {
		t.Fail()
	}
}

func TestShodanKey(t *testing.T) {
	const key = "SECRETSECRETSECRETSECRETSECRET12"
	real, member, down := true, true, false
	l := newLookup(context.Background(), network{services: failing{&down, services(func(r *http.Request, _ string) (int, string) {
		switch {
		case r.URL.Host == "internetdb.shodan.io":
			return 200, `{"ports":[443]}`
		case strings.HasSuffix(r.URL.Path, "/8.8.8.8"):
			return 200, `{"ports":[53]}` // the real one does this for any key
		case r.URL.Query().Get("key") != key || !real:
			return 401, `{"error":"Invalid API key"}`
		case r.URL.Path == "/api-info":
			return 200, `{"plan":"oss"}`
		case !member:
			return 403, `{"error":"Requires membership or higher to access"}`
		}
		return 200, `{"ports":[22],"org":"Bad Host","country_code":"NL","hostnames":["a.example"],"vulns":["CVE-2020-1"],"last_update":"2026-12-01T01:02:03"}`
	})}})
	ip := Indicator{Kind: "ip", Value: "45.33.32.1"}
	if state, text, err := askShodan(l, key, ip); state != "odd" || text != "Open ports: 22. 1 known flaw, such as CVE-2020-1. Run by Bad Host NL. Also known as a.example. Last seen 2026-12-01." || err != nil {
		t.Error(state, text, err)
	}
	if text, err := testKey(l, "Shodan", key); text != "The key works." || err != nil {
		t.Error(text, err)
	}
	member = false
	if _, text, err := askShodan(l, key, ip); text != "Open ports: 443." || err != nil {
		t.Errorf("a free key should fall back to the free data: %q %v", text, err)
	}
	if text, err := testKey(l, "Shodan", key); !strings.Contains(text, "free one") || err != nil {
		t.Error(text, err)
	}
	real = false
	if _, err := testKey(l, "Shodan", key); !errors.Is(err, errKey) {
		t.Error(err)
	}
	down = true
	for _, f := range []func() error{
		func() error { _, err := testKey(l, "Shodan", key); return err },
		func() error { _, _, err := askShodan(l, key, ip); return err },
		func() error { _, _, err := shodanHost(l, key, Indicator{Kind: "ip", Value: "bad\x7f"}); return err },
	} {
		if err := f(); err == nil || strings.Contains(err.Error(), "SECRET") {
			t.Errorf("the key could show up in an error: %v", err)
		}
	}
}

// failing breaks the connection when down is set.
type failing struct {
	down *bool
	next http.RoundTripper
}

func (f failing) RoundTrip(r *http.Request) (*http.Response, error) {
	if *f.down {
		return nil, errors.New("no route to " + r.URL.String())
	}
	return f.next.RoundTrip(r)
}
