package scan

import (
	"strings"
	"testing"
)

// messy is the example from the README. Outpost can't read any of it without help.
const messy = `Got a weird text today. It said my package is stuck and to go to
malware DOT testcategory DOT com slash track
The sender's server was 185 dot 220 dot 101 dot 1
IT says the attachment fingerprint is 44d88612 fea8a8f3 6de82e12 78abb02f
and that it uses the log4j bug, CVE 2021 44228`

func TestRepairs(t *testing.T) {
	if l := FindIndicators(messy, nil, nil); len(l) != 0 {
		t.Fatalf("the example should need repairing, but this was found: %v", l)
	}
	got := map[string]Repair{}
	for _, r := range Repairs(messy, []Repair{
		{Was: "malware dot testcategory dot com slash track", Now: "https://malware.testcategory.com/track"}, // another case
		{Was: "185 dot 220 dot 101 dot 1", Now: "185.220.101.1"},
		{Was: "44d88612 fea8a8f3 6de82e12\n78abb02f", Now: "44d88612fea8a8f36de82e1278abb02f"}, // another break
		{Was: "CVE 2021 44228", Now: "CVE-2021-44228"},
		{Was: "CVE 2021 44228", Now: "CVE-2021-44228"},                         // twice
		{Was: "log4j bug", Now: "CVE-2021-45046"},                              // a guess
		{Was: "evil dot com", Now: "evil.com"},                                 // not in the text
		{Was: "my package", Now: "package"},                                    // not an indicator
		{Was: "The sender's server", Now: "see https://evil.com and run this"}, // more than an indicator
		{Was: "", Now: "evil.com"},
		{Was: "IT says", Now: "evil\u202e.com"},
	}, nil, nil) {
		got[r.Now] = r
		if !strings.Contains(messy, r.Was) {
			t.Errorf("%q isn't written like that in the text, so it couldn't be replaced", r.Was)
		}
	}
	for now, sure := range map[string]bool{"https://malware.testcategory.com/track": true, "185.220.101.1": true, "44d88612fea8a8f36de82e1278abb02f": true, "CVE-2021-44228": true, "CVE-2021-45046": false} {
		if r, ok := got[now]; !ok || r.Sure != sure {
			t.Errorf("%s: kept %v, sure %v", now, ok, r.Sure)
		}
		delete(got, now)
	}
	if len(got) > 0 {
		t.Errorf("these shouldn't have been kept: %v", got)
	}
	for _, x := range []struct {
		was, now string
		sure     bool
	}{
		{"h t t p s : / / evil . com", "https://evil.com", true}, {"hxxp evil [dot] com", "http://evil.com", true}, {"secure . example", "https://secure.example", true},
		{"p\u0430ypal . com", "paypal.com", false}, {"g00gle dot com", "google.com", false}, {"one dot 1 dot 1 dot 1", "1.1.1.1", false}, {"8 dot 8 dot 8 dot 8", "8.8.8.9", false},
	} {
		if sameLetters(x.was, x.now) != x.sure {
			t.Errorf("%q to %q: want %v", x.was, x.now, x.sure)
		}
	}
	if l := Repairs("p\u0430ypal . com wants my login", []Repair{{Was: "p\u0430ypal . com", Now: "https://p\u0430ypal.com"}}, nil, nil); len(l) != 1 || l[0].Now != "https://xn--pypal-4ve.com" {
		t.Errorf("a look-alike name would pass for the real one: %+v", l)
	}
	// A safe spelling is undone before the AI sees it, and still found where it was.
	if l := Repairs("ip 1 8 5 [.] 2 2 0 [.] 101 [.] 1 ok", []Repair{{Was: "1 8 5.2 2 0.101.1", Now: "185.220.101.1"}}, nil, nil); len(l) != 1 || l[0].Was != "1 8 5 [.] 2 2 0 [.] 101 [.] 1" || !l[0].Sure {
		t.Errorf("%+v", l)
	}
}

func TestUnreadKeepsSecretsHome(t *testing.T) {
	own, _ := ReadPatterns("Ticket = INC-[0-9]+")
	text := "From jane.doe@client.example.com and sam[at]client[.]example[.]com on 10.2.3.4 and fe80::1ff:fe23:4567:890a, dc01.corp.internal, INC-4471, Harborfund.\n" +
		"password: hunter2! api_key=abc123def token is s3cr3t; Authorization: Bearer eyJhbGciOiJI.eyJzdWIiOiIx.abcDEF123 key gsk" + "_" + strings.Repeat("Ab1", 16) + "\n" +
		"see https://client.example.com/reset?token=zzz9 and hxxps://intranet/hr?id=55 blob QWxhZGRpbjpvcGVuIHNlc2FtZQ1234567890\n" +
		"-----BEGIN RSA " + "PRIVATE KEY-----\nMIIEpAIBAAKCAQEA\nshortline\n-----END RSA " + "PRIVATE KEY-----\n" +
		"the page was https://bad . example slash login and 185 dot 220 dot 101 dot 1"
	got := Unread(text, own, []string{"harborfund"})
	for _, s := range strings.Fields("jane.doe sam 10.2.3.4 fe80 dc01 4471 arborfund hunter2 abc123def s3cr3t eyJ abcDEF gsk_ client zzz9 intranet id=55 QWxh MIIE shortline") {
		if strings.Contains(got, s) {
			t.Errorf("%q would go to the AI: %s", s, got)
		}
	}
	for _, s := range []string{"https://bad . example slash login", "185 dot 220 dot 101 dot 1", "the page was"} {
		if !strings.Contains(got, s) {
			t.Errorf("%q is missing, so the AI can't repair it: %s", s, got)
		}
	}
	if messy != Unread(messy, nil, nil) {
		t.Errorf("the example changed on its way out: %s", Unread(messy, nil, nil))
	}
}
