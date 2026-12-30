package main

import (
	"bytes"
	"context"
	"embed"
	"encoding/base64"
	"encoding/csv"
	"errors"
	"fmt"
	"html/template"
	"image/png"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"outpost/scan"
)

//go:embed report.html ui
var files embed.FS

type reportData struct {
	Site                                 Site
	Brand                                string
	Date, Opening, ApprovalNote          string
	Paragraphs                           []string
	By                                   string // the AI model that wrote the summary, if one did
	Edited                               bool
	Gaps, Weak, Holding, Unknown, Unused []scan.Result
	Quick, Later                         []scan.Result // the weak spots, split by effort
	Walls                                []wall
	Unchecked                            []unchecked
	Live                                 []string // subdomains that need a check of their own
	Changes                              []Change
	Dates                                []date
	Services                             []service
	History                              []past
	Requests, Total                      int
	Fort, Sans, Mono                     template.URL
}

type wall struct {
	Name       string
	Results    []scan.Result
	Fine, Used int
}

// unchecked is a reason some checks couldn't run, with all the checks it stopped.
type unchecked struct {
	Names, Why string
	Count      int
}

func byReason(l []scan.Result) (out []unchecked) {
	for _, r := range l {
		if i := slices.IndexFunc(out, func(u unchecked) bool { return u.Why == r.Why }); i >= 0 {
			out[i].Names += ", " + r.Name
			out[i].Count++
		} else {
			out = append(out, unchecked{r.Name, r.Why, 1})
		}
	}
	return out
}

// steps splits a fix at its backticks, which mark text to copy exactly as it is.
func steps(fix string) (out []step) {
	for i, t := range strings.Split(fix, "`") {
		if t != "" {
			out = append(out, step{t, i%2 == 1})
		}
	}
	return out
}

type step struct {
	Text string
	Code bool
}

type date struct{ What, When, Left string }

type service struct{ Name, For string }

type past struct {
	Date             string
	Fine, Weak, Gaps int
}

// summary is the opening of a report, and who wrote it.
type summary struct {
	Text, By string
	Edited   bool
}

// knownServices explains the outside code found on many small sites.
var knownServices = []struct{ host, name, use string }{
	{"googletagmanager.com", "Google", "Visitor statistics and ads"}, {"google-analytics.com", "Google", "Visitor statistics"}, {"static.cloudflareinsights.com", "Cloudflare", "Visitor statistics"},
	{"connect.facebook.net", "Meta", "Facebook and Instagram ads"}, {"clarity.ms", "Microsoft", "Recordings of how visitors use the page"}, {"hotjar.com", "Hotjar", "Recordings of how visitors use the page"},
	{"stripe.com", "Stripe", "Card payments"}, {"paypal.com", "PayPal", "Payments"}, {"paypalobjects.com", "PayPal", "Payments"}, {"givebutter.com", "Givebutter", "Donations"}, {"calendly.com", "Calendly", "Booking"},
	{"maps.googleapis.com", "Google", "Maps"}, {"www.google.com", "Google", "Spam protection or maps"}, {"gstatic.com", "Google", "Spam protection or maps"}, {"challenges.cloudflare.com", "Cloudflare", "Spam protection"}, {"hcaptcha.com", "hCaptcha", "Spam protection"},
	{"cdnjs.cloudflare.com", "Cloudflare", "Shared code library"}, {"cdn.jsdelivr.net", "jsDelivr", "Shared code library"}, {"unpkg.com", "unpkg", "Shared code library"}, {"code.jquery.com", "jQuery", "Shared code library"}, {"tailwindcss.com", "Tailwind", "Page styling"},
}

func services(hosts []string) (out []service) {
	for _, h := range hosts {
		x := service{h, "Ask whoever built the site what this is for"}
		for _, k := range knownServices {
			if h == k.host || strings.HasSuffix(h, "."+k.host) {
				x = service{k.name + " (" + h + ")", k.use}
				break
			}
		}
		out = append(out, x)
	}
	return out
}

func goodText(id string) string {
	for _, c := range scan.Checks {
		if c.ID == id {
			return c.Good + "."
		}
	}
	return ""
}

// opening is the summary Outpost writes by itself, with no AI.
func opening(r *scan.Report) string {
	g, w, h := count(r, scan.Gap), count(r, scan.Weak), count(r, scan.Holding)
	s := fmt.Sprintf("We looked at your site the way a stranger would, using only what anyone can see. Of %d checks, %d came back fine", g+w+h, h)
	switch {
	case g > 0 && w > 0:
		s += fmt.Sprintf(", %d could be stronger, and %s.", w, needs(g))
	case g > 0:
		s += fmt.Sprintf(", and %s.", needs(g))
	case w > 0:
		s += fmt.Sprintf(", and %d could be stronger. Nothing needs urgent attention.", w)
	default:
		s += ". Nothing needs your attention."
	}
	if g > 0 {
		s += " This check can't tell whether anyone has already used these openings, so we treat them as urgent."
	}
	return s
}

func needs(n int) string {
	if n == 1 {
		return "1 needs fixing now"
	}
	return fmt.Sprintf("%d need fixing now", n)
}

func headline(r *scan.Report) string {
	switch g, w := count(r, scan.Gap), count(r, scan.Weak); {
	case g == 1:
		return "Your website needs one fix now"
	case g > 1:
		return fmt.Sprintf("Your website needs %d fixes now", g)
	case w > 0:
		return "Your website is in good shape, with room to improve"
	}
	return "Your website is holding strong"
}

// renderReport writes the client's report. brand is who it comes from, and history holds this
// site's checks, newest first.
func renderReport(brand string, s Site, r *scan.Report, sum summary, image string, history []*scan.Report) ([]byte, error) {
	if brand == "" {
		brand = "Outpost"
	}
	text := tidy(sum.Text, 2000)
	if text == "" {
		text, sum.By = opening(r), ""
	}
	dates := []date{{"Security certificate ends", "", ""}, {"Domain name runs out", "", ""}, {"Permission to check ends", "", ""}}
	until, _ := time.ParseInLocation("2006-01-02", s.Until, time.Local)
	d := reportData{Site: s, Brand: brand, Date: r.Finished.Local().Format("January 2, 2006"), Opening: headline(r), Paragraphs: strings.Split(text, "\n\n"), By: oneLine(sum.By, 140), Edited: sum.Edited, Requests: r.Requests,
		Gaps: ranked(r, scan.Gap), Weak: ranked(r, scan.Weak), Holding: ranked(r, scan.Holding), Unknown: ranked(r, scan.Unknown), Unused: ranked(r, scan.Unused), Services: services(r.ScriptHosts), Live: r.Live}
	d.Unchecked = byReason(d.Unknown)
	for i, at := range []time.Time{r.CertEnds, r.DomainEnds, until} {
		if at.IsZero() {
			continue
		}
		x := dates[i]
		x.When = at.Local().Format("January 2, 2006")
		if n := int(at.Sub(r.Finished).Hours() / 24); n >= 0 {
			x.Left = fmt.Sprintf("%d days away", n)
		} else {
			x.Left = "already passed"
		}
		d.Dates = append(d.Dates, x)
	}
	s.Until = until.Format("January 2, 2006")
	d.Site = s
	for _, x := range d.Weak {
		if scan.Quick(x.ID) {
			d.Quick = append(d.Quick, x)
		} else {
			d.Later = append(d.Later, x)
		}
	}
	if len(history) > 1 {
		d.Changes = changes(history[1], r)
		for _, h := range history {
			day := h.Finished.Local().Format("January 2, 2006")
			if n := len(d.History); n == 6 {
				break
			} else if n > 0 && d.History[n-1].Date == day {
				continue // only the last check of each day
			}
			d.History = append(d.History, past{day, count(h, scan.Holding), count(h, scan.Weak), count(h, scan.Gap)})
		}
	}
	d.Total = len(d.Gaps) + len(d.Weak) + len(d.Holding)
	d.ApprovalNote = "Approved by " + s.ApprovedBy + " and confirmed on the site itself before the check ran."
	if s.Method == "letter" {
		d.ApprovalNote = "Approved in writing by " + s.ApprovedBy + ". The signed copy is on file."
	}
	for _, x := range r.Results {
		if n := len(d.Walls); n == 0 || d.Walls[n-1].Name != x.Wall {
			d.Walls = append(d.Walls, wall{Name: x.Wall})
		}
		w := &d.Walls[len(d.Walls)-1]
		w.Results = append(w.Results, x)
		if x.State == scan.Holding {
			w.Fine++
		}
		if x.State != scan.Unused {
			w.Used++
		}
	}
	// The picture is decoded and drawn again, so only real pixels get into the report.
	if b, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(image, "data:image/png;base64,")); err == nil && len(b) > 0 && len(b) < 8<<20 {
		if c, err := png.DecodeConfig(bytes.NewReader(b)); err == nil && c.Width <= 2000 && c.Height <= 2000 {
			if img, err := png.Decode(bytes.NewReader(b)); err == nil {
				var out bytes.Buffer
				if png.Encode(&out, img) == nil {
					d.Fort = template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(out.Bytes()))
				}
			}
		}
	}
	for name, into := range map[string]*template.URL{"ui/sans.woff2": &d.Sans, "ui/mono.woff2": &d.Mono} {
		b, err := files.ReadFile(name)
		if err != nil {
			return nil, err
		}
		*into = template.URL("data:font/woff2;base64," + base64.StdEncoding.EncodeToString(b))
	}
	t, err := template.New("report.html").Funcs(template.FuncMap{"good": goodText, "quick": scan.Quick, "steps": steps}).ParseFS(files, "report.html")
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	err = t.Execute(&out, d)
	return out.Bytes(), err
}

func quickWord(x scan.Result) string {
	if len(x.Fix) == 0 {
		return ""
	}
	if scan.Quick(x.ID) {
		return "Yes"
	}
	return "No"
}

// sheet is the report as a spreadsheet, one row for each check.
func sheet(s Site, r *scan.Report) ([]byte, error) {
	out := bytes.NewBufferString("\ufeff") // tells Excel it's UTF-8
	w := csv.NewWriter(out)
	words := map[scan.State]string{scan.Gap: "Fix now", scan.Weak: "Make stronger", scan.Holding: "Holding", scan.Unknown: "Couldn't check", scan.Unused: "Not needed"}
	rows := [][]string{{"Site", "Checked", "Area", "Check", "Result", "Finding", "Why it matters", "What Outpost saw", "Where to fix it", "How to fix it", "Quick fix"}}
	for _, st := range []scan.State{scan.Gap, scan.Weak, scan.Unknown, scan.Holding, scan.Unused} {
		for _, x := range ranked(r, st) {
			rows = append(rows, []string{s.Host, r.Finished.Local().Format("2006-01-02 15:04"), x.Wall, x.Name, words[st], x.Title, x.Why, x.Proof, x.Where, strings.ReplaceAll(strings.Join(x.Fix, " "), "`", ""), quickWord(x)})
		}
	}
	for _, row := range rows {
		for i, v := range row {
			if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
				row[i] = "'" + v // or Excel could run text from a website as a formula
			}
		}
		w.Write(row)
	}
	w.Flush()
	return out.Bytes(), w.Error()
}

// export saves a site's last result in the Downloads folder and shows it there.
func (a *app) export(ctx context.Context, id, kind string, sum summary, image string) (string, error) {
	s, err := a.site(id)
	if err != nil {
		return "", err
	}
	r, _, err := a.store.reports(id)
	if err != nil || r == nil {
		return "", errors.New("run a check first")
	}
	var b []byte
	switch kind {
	case "csv":
		b, err = sheet(s, r)
	case "html", "pdf":
		var c Settings
		if c, err = a.store.settings(); err == nil {
			b, err = renderReport(c.Brand, s, r, sum, image, a.store.history(id, 52))
		}
		if err == nil && kind == "pdf" {
			ctx, cancel := context.WithTimeout(ctx, time.Minute)
			defer cancel()
			if b, err = printPDF(ctx, b); err == nil && !bytes.HasPrefix(b, []byte("%PDF-")) {
				err = errors.New("what came back wasn't a PDF")
			}
			if err != nil {
				err = fmt.Errorf("the PDF couldn't be made (%w). Choose Web page instead, open it, and print it to PDF from there", err)
			}
		}
	default:
		err = errors.New("choose what to export")
	}
	if err != nil {
		return "", err
	}
	return saveExport(fmt.Sprintf("%s %s", s.Host, r.Finished.Local().Format("2006-01-02")), kind, b)
}

// saveExport writes a new file in Downloads, never over an old one, and shows it in its folder.
func saveExport(name, kind string, b []byte) (string, error) {
	dir, err := downloads()
	if err != nil {
		return "", err
	}
	for i := 1; i < 100; i++ {
		file := name + "." + kind
		if i > 1 {
			file = fmt.Sprintf("%s (%d).%s", name, i, kind)
		}
		f, err := os.OpenFile(filepath.Join(dir, file), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // never replaces a file
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return "", err
		}
		_, err = f.Write(b)
		if err = errors.Join(err, f.Close()); err != nil {
			return "", err
		}
		reveal(f.Name())
		return file, nil
	}
	return "", errors.New("Downloads already has too many copies of this file")
}
