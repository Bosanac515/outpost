package scan

import (
	"html"
	"regexp"
	"strings"
)

type tag struct {
	name string
	attr map[string]string
}

var (
	commentRE = regexp.MustCompile(`(?s)<!--.*?-->`)
	inlineRE  = regexp.MustCompile(`(?is)(<script\b(?:[^>"']|"[^"]*"|'[^']*')*>)(.*?)</script>`)
	tagRE     = regexp.MustCompile(`(?is)<(script|link|img|iframe|form|a|meta|input|source|video|audio|object|embed)\b((?:[^>"']|"[^"]*"|'[^']*')*)>`)
	attrRE    = regexp.MustCompile(`(?s)([a-zA-Z_:][-a-zA-Z0-9_:.]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?`)
)

// readPage pulls out the few tags the checks need. Go's regexp runs in linear time,
// so a hostile page can't stall it.
// shortcut: not a full HTML parser, switch to golang.org/x/net/html if a check ever needs nesting.
func readPage(r *reply) *page {
	p := &page{reply: r}
	src := commentRE.ReplaceAllString(string(r.Body), "")
	for _, m := range inlineRE.FindAllStringSubmatch(src, -1) {
		if strings.TrimSpace(m[2]) != "" {
			p.inline = append(p.inline, m[2])
		}
	}
	src = inlineRE.ReplaceAllString(src, "$1") // so tags quoted inside scripts don't count
	for _, m := range tagRE.FindAllStringSubmatch(src, -1) {
		t := tag{strings.ToLower(m[1]), map[string]string{}}
		for _, a := range attrRE.FindAllStringSubmatch(m[2], -1) {
			k := strings.ToLower(a[1])
			if _, dup := t.attr[k]; !dup {
				t.attr[k] = strings.TrimSpace(html.UnescapeString(a[2] + a[3] + a[4]))
			}
		}
		p.tags = append(p.tags, t)
	}
	return p
}
