package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"time"

	"outpost/scan"
)

const version = "1.6.0"

//go:embed advisories.json
var builtInAdvisories []byte

type Settings struct {
	Weekly  bool   `json:"weekly"`
	Day     int    `json:"day"` // 0 is Sunday
	Time    string `json:"time"`
	CatchUp bool   `json:"catchUp"`
	OnNew   bool   `json:"onNew"`
	OnEnds  bool   `json:"onEnds"`
	OnFail  bool   `json:"onFail"`
	AI      string `json:"ai"` // off, ollama or groq
	Model   string `json:"model"`
	// Used when investigating: the person's own patterns, and names to leave out.
	Patterns string `json:"patterns"`
	Ignore   string `json:"ignore"`
	// Lookup services the person turned off.
	Off []string `json:"off"`
	// The name or company on reports.
	Brand string `json:"brand"`
}

var defaultSettings = Settings{Day: 1, Time: "06:10", CatchUp: true, OnNew: true, OnEnds: true, OnFail: true, AI: "ollama"}

type app struct {
	store store
	scan  func(context.Context, scan.Options) (*scan.Report, error)

	mu    sync.Mutex // guards the fields below and every change to saved data
	job   *job
	queue []string

	answers map[string]answered // what sources said, by indicator
}

// job is the check running now, as the window sees it.
type job struct {
	ID     string        `json:"id"`
	Begun  time.Time     `json:"begun"`
	Log    []string      `json:"log"`
	Done   []scan.Result `json:"done"`
	stop   context.CancelFunc
	notice string
}

func newApp(dir string) *app { return &app{store: store{dir, &sync.Map{}}, scan: scan.Run} }

type siteView struct {
	Site
	Report  *scan.Report `json:"report"`
	Changes []Change     `json:"changes"`
	Problem string       `json:"problem,omitempty"`
	Queued  bool         `json:"queued"`
	Record  string       `json:"record"` // where the DNS proof goes
}

type view struct {
	Version  string        `json:"version"`
	Sites    []siteView    `json:"sites"`
	Settings Settings      `json:"settings"`
	Keys     []string      `json:"keys"` // services with a saved key
	Job      *job          `json:"job"`
	Notice   string        `json:"notice,omitempty"`
	Next     string        `json:"next,omitempty"`
	OldCopy  bool          `json:"oldCopy"` // the scheduled copy isn't this version
	Checks   []checkRef    `json:"checks"`
	Sources  []scan.Source `json:"sources"`
}

type checkRef struct {
	ID   string `json:"id"`
	Wall string `json:"wall"`
	Name string `json:"name"`
	Good string `json:"good"`
}

var checkRefs = func() (l []checkRef) {
	for _, c := range scan.Checks {
		l = append(l, checkRef{c.ID, c.Wall, c.Name, c.Good})
	}
	return l
}()

func (a *app) view() (*view, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	sites, err := a.store.sites()
	if err != nil {
		return nil, err
	}
	c, err := a.store.settings()
	if err != nil {
		return nil, err
	}
	keys := []string{}
	for name := range keyShape {
		if k, _ := loadKey(name); k != "" {
			keys = append(keys, name)
		}
	}
	v := &view{Version: version, Settings: c, Keys: keys, Checks: checkRefs, Sources: scan.Sources, Sites: []siteView{}}
	for _, s := range sites {
		last, prev, err := a.store.reports(s.ID)
		sv := siteView{Site: s, Report: last, Changes: changes(prev, last), Queued: slices.Contains(a.queue, s.ID), Record: scan.ProofRecord(s.Host)}
		if err != nil {
			sv.Problem = "A saved result couldn't be opened. Run a new check."
		}
		v.Sites = append(v.Sites, sv)
	}
	if v.Job = a.running(); a.job != nil {
		v.Notice = a.job.notice
	}
	if c.Weekly {
		v.Next = nextRun(c, time.Now()).Format("Monday, January 2 at 3:04 PM")
		v.OldCopy = !scheduledCopyIsCurrent()
	}
	return v, nil
}

// running copies the check that's under way, or returns nil. The caller holds the lock.
func (a *app) running() *job {
	if a.job == nil || a.job.ID == "" {
		return nil
	}
	j := *a.job
	j.Log, j.Done = slices.Clone(j.Log), slices.Clone(j.Done)
	return &j
}

func nextRun(c Settings, now time.Time) time.Time {
	t, err := time.Parse("15:04", c.Time)
	if err != nil {
		return time.Time{}
	}
	n := time.Date(now.Year(), now.Month(), now.Day(), t.Hour(), t.Minute(), 0, 0, now.Location())
	n = n.AddDate(0, 0, (c.Day-int(now.Weekday())+7)%7)
	if !n.After(now) {
		n = n.AddDate(0, 0, 7)
	}
	return n
}

// editSites changes the saved list in one step.
func (a *app) editSites(f func([]Site) ([]Site, error)) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.store.sites()
	if err != nil {
		return err
	}
	if l, err = f(l); err != nil {
		return err
	}
	return a.store.write("sites.dat", l)
}

func (a *app) site(id string) (Site, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	l, err := a.store.sites()
	if err != nil {
		return Site{}, err
	}
	for _, s := range l {
		if s.ID == id {
			return s, nil
		}
	}
	return Site{}, errors.New("that site isn't in the list")
}

// loneName matches a line that holds one short name, like "shop".
var loneName = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z0-9-]+)[ \t\r]*$`)

// saveSite adds a site, or updates the approval details of one already listed.
func (a *app) saveSite(in Site) (Site, error) {
	host, err := scan.CleanHost(in.Host)
	if err != nil {
		return Site{}, err
	}
	in.Client, in.ApprovedBy = oneLine(in.Client, 80), oneLine(in.ApprovedBy, 80)
	end, err := time.ParseInLocation("2006-01-02", in.Until, time.Local)
	switch {
	case in.Client == "":
		return Site{}, errors.New("enter the client's name")
	case in.ApprovedBy == "":
		return Site{}, errors.New("enter who approved the check")
	case err != nil || end.AddDate(0, 0, 1).Before(time.Now()):
		return Site{}, errors.New("choose an approval end date that hasn't passed")
	case end.After(time.Now().AddDate(3, 0, 0)):
		return Site{}, errors.New("choose an approval end date within three years")
	case !slices.Contains([]string{"dns", "file", "letter"}, in.Method):
		return Site{}, errors.New("choose how the site was approved")
	}
	in.Names = scan.NamesIn(host, loneName.ReplaceAllString(strings.Join(in.Names, "\n"), "$1."+host))
	var out Site
	err = a.editSites(func(l []Site) ([]Site, error) {
		for i := range l {
			if l[i].Host == host {
				if l[i].Method != in.Method || l[i].ApprovedBy != in.ApprovedBy || l[i].Until != in.Until {
					l[i].ProvenAt, l[i].Letter, l[i].LetterHash = time.Time{}, "", "" // new terms need new proof
				}
				l[i].Client, l[i].ApprovedBy, l[i].Until, l[i].Method, l[i].Names = in.Client, in.ApprovedBy, in.Until, in.Method, in.Names
				out = l[i]
				return l, nil
			}
		}
		id := make([]byte, 8)
		rand.Read(id)
		out = Site{ID: hex.EncodeToString(id), Host: host, Client: in.Client, ApprovedBy: in.ApprovedBy, Until: in.Until, Method: in.Method, Names: in.Names, Token: strings.ToLower(rand.Text())}
		return append(l, out), nil
	})
	return out, err
}

// confirm checks the proof and unlocks the site for scanning.
func (a *app) confirm(ctx context.Context, id, name, data string) error {
	s, err := a.site(id)
	if err != nil {
		return err
	}
	if s.Method == "letter" {
		b, err := base64.StdEncoding.DecodeString(data)
		if err != nil || len(b) == 0 {
			return errors.New("attach the signed letter or email first")
		}
		if len(b) > 10<<20 {
			return errors.New("that file is over 10 MB")
		}
		sum := sha256.Sum256(b)
		s.Letter, s.LetterHash = oneLine(filepath.Base(name), 120), hex.EncodeToString(sum[:])
		if err := a.store.write(filepath.Join("letters", id+".dat"), b); err != nil {
			return err
		}
	}
	s.ProvenAt = time.Now()
	if err := approve(ctx, s, time.Now()); err != nil {
		return err
	}
	return a.editSites(func(l []Site) ([]Site, error) {
		for i := range l {
			if l[i].ID == id {
				l[i] = s
			}
		}
		return l, nil
	})
}

func (a *app) remove(id string) error {
	if _, err := a.site(id); err != nil { // also proves the id is one of ours before it's used in a path
		return err
	}
	a.stop(id)
	return errors.Join(a.editSites(func(l []Site) ([]Site, error) {
		return slices.DeleteFunc(l, func(s Site) bool { return s.ID == id }), nil
	}), a.store.forget(id))
}

func (a *app) stop(id string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.queue = slices.DeleteFunc(a.queue, func(q string) bool { return id == "" || q == id })
	if a.job != nil && a.job.stop != nil && (id == "" || a.job.ID == id) {
		a.job.stop()
	}
}

// start queues sites and works through them one at a time in the background.
func (a *app) start(ids ...string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	busy := a.job != nil && a.job.ID != ""
	for _, id := range ids {
		if !slices.Contains(a.queue, id) && !(busy && a.job.ID == id) {
			a.queue = append(a.queue, id)
		}
	}
	if busy || len(a.queue) == 0 {
		return nil
	}
	release, ok := lockScan()
	if !ok {
		a.queue = nil
		return errors.New("the weekly check is running right now. Try again in a few minutes")
	}
	a.job = &job{ID: a.queue[0], Begun: time.Now()}
	go func() {
		var notices []string
		for {
			a.mu.Lock()
			if len(a.queue) == 0 {
				release() // before the app says it's idle, or the next check could be refused
				a.job = &job{notice: strings.Join(notices, " ")}
				a.mu.Unlock()
				return
			}
			id := a.queue[0]
			a.queue = a.queue[1:]
			ctx, cancel := context.WithCancel(context.Background())
			a.job = &job{ID: id, Begun: time.Now(), stop: cancel}
			a.mu.Unlock()
			_, _, err := a.check(ctx, id)
			if err != nil && ctx.Err() == nil {
				s, _ := a.site(id)
				notices = append(notices, s.Host+": "+err.Error()+".")
			}
			cancel()
		}
	}()
	return nil
}

// check runs one approved site and saves the result.
func (a *app) check(ctx context.Context, id string) (cur *scan.Report, news []Change, err error) {
	defer func() {
		if e := recover(); e != nil {
			err = fmt.Errorf("something went wrong (%v)", e)
			debug.PrintStack()
		}
	}()
	s, err := a.site(id)
	if err != nil {
		return nil, nil, err
	}
	if err := approve(ctx, s, time.Now()); err != nil {
		return nil, nil, err
	}
	cur, err = a.scan(ctx, scan.Options{Host: s.Host, Names: s.Names, Advisories: a.advisories(ctx), On: func(e scan.Event) {
		a.mu.Lock()
		defer a.mu.Unlock()
		if a.job == nil {
			return
		}
		if e.Text != "" {
			a.job.Log = append(a.job.Log, e.Text)
		}
		if e.Result != nil {
			a.job.Done = append(a.job.Done, *e.Result)
		}
	}})
	if err != nil {
		return nil, nil, err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if l, err := a.store.sites(); err != nil || !slices.ContainsFunc(l, func(x Site) bool { return x.ID == id }) {
		return nil, nil, errors.New("the site was removed while it was being checked")
	}
	prev, _, _ := a.store.reports(id)
	if err := a.store.saveReport(id, cur); err != nil {
		return nil, nil, err
	}
	return cur, changes(prev, cur), nil
}

// advisories returns the list of known flaws, refreshed weekly, or the copy built into the app.
func (a *app) advisories(ctx context.Context) []byte {
	var saved struct {
		At   time.Time
		List json.RawMessage
	}
	if a.store.read("advisories.dat", &saved) == nil && time.Since(saved.At) < 7*24*time.Hour {
		return saved.List
	}
	if b, err := fetchAdvisories(ctx); err == nil {
		saved.At, saved.List = time.Now(), b
		a.store.write("advisories.dat", saved)
		return b
	}
	if len(saved.List) > 0 {
		return saved.List
	}
	return builtInAdvisories
}

var fetchAdvisories = scan.FetchAdvisories

// runScheduled is what Windows starts once a week. It returns the text of the alert, if any.
func (a *app) runScheduled(ctx context.Context) string {
	release, ok := lockScan()
	if !ok {
		return ""
	}
	defer release()
	c, err := a.store.settings()
	if err != nil {
		return "Outpost couldn't open its settings, so the weekly check didn't run."
	}
	sites, err := a.store.sites()
	if err != nil {
		return "Outpost couldn't open its site list, so the weekly check didn't run."
	}
	var fresh, ending, failed int
	for _, s := range sites {
		if s.ProvenAt.IsZero() {
			continue
		}
		cur, news, err := a.check(ctx, s.ID)
		if err != nil {
			failed++
			continue
		}
		for _, n := range news {
			if n.Kind != "fixed" {
				fresh++
			}
		}
		for _, r := range cur.Results {
			if (r.ID == "cert" || r.ID == "expiry") && (r.State == scan.Gap || r.State == scan.Weak) {
				ending++
			}
		}
	}
	return alertText(c, fresh, ending, failed)
}

// alertText leaves out names, because notifications can show on a locked or shared screen.
func alertText(c Settings, fresh, ending, failed int) string {
	var l []string
	some := func(n int, one, many string) {
		if n == 1 {
			l = append(l, one)
		} else if n > 1 {
			l = append(l, fmt.Sprintf(many, n))
		}
	}
	if c.OnNew {
		some(fresh, "1 new problem was found.", "%d new problems were found.")
	}
	if c.OnEnds {
		some(ending, "A certificate or domain needs renewing.", "%d certificates or domains need renewing.")
	}
	if c.OnFail {
		some(failed, "1 site couldn't be checked.", "%d sites couldn't be checked.")
	}
	return strings.Join(l, " ")
}

func (a *app) saveSettings(c Settings) error {
	if _, err := time.Parse("15:04", c.Time); err != nil || c.Day < 0 || c.Day > 6 || !slices.Contains([]string{"off", "ollama", "groq"}, c.AI) {
		return errors.New("those settings aren't valid")
	}
	if c.Model = oneLine(c.Model, 100); c.Model != "" && !regexp.MustCompile(`^[\w./:-]+$`).MatchString(c.Model) {
		return errors.New("that model name isn't valid")
	}
	if _, err := scan.ReadPatterns(c.Patterns); err != nil {
		return err
	}
	c.Brand = oneLine(c.Brand, 60)
	c.Off = slices.DeleteFunc(slices.Clone(c.Off), func(name string) bool {
		return !slices.ContainsFunc(scan.Sources, func(s scan.Source) bool { return s.Name == name })
	})
	if len(c.Ignore) > 20000 {
		return errors.New("that list of names to leave out is too long")
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.store.settings(); err != nil {
		return err
	}
	a.answers = nil // they may hold a service that was just turned off
	if err := schedule(c); err != nil {
		return fmt.Errorf("Windows didn't accept the weekly check: %w", err)
	}
	return a.store.write("settings.dat", c)
}

func (a *app) ai() (ai, error) {
	c, err := a.store.settings()
	if err != nil {
		return ai{}, err
	}
	return newAI(c)
}

func (a *app) facts(id string) (string, error) {
	s, err := a.site(id)
	if err != nil {
		return "", err
	}
	last, _, err := a.store.reports(id)
	if err != nil || last == nil {
		return "", errors.New("run a check first")
	}
	return aiFacts(last, s.Host, s.Client, s.ApprovedBy), nil
}

// links are the only addresses the window can ask to open in a browser.
var links = map[string]string{"groq": "https://console.groq.com/keys", "ollama": "https://ollama.com/download",
	"VirusTotal": "https://www.virustotal.com/gui/my-apikey", "AbuseIPDB": "https://www.abuseipdb.com/account/api", "abuse.ch": "https://auth.abuse.ch/", "Shodan": "https://account.shodan.io/",
	"home": homepage}

const homepage = "https://github.com/Bosanac515/outpost"

func (a *app) forgetAll() error {
	a.stop("")
	a.mu.Lock()
	defer a.mu.Unlock()
	a.store.opened.Clear()
	return os.RemoveAll(filepath.Join(a.store.dir, "reports"))
}

// handle answers one request from the window. Every input is checked here or in the
// function it calls, because the window shows text that came from other people's sites.
func (a *app) handle(ctx context.Context, method string, args json.RawMessage) (any, error) {
	var in struct {
		ID, Name, Data, Text, Image, AI, Kind, By string
		Edited                                    bool
		Site                                      Site
		Settings                                  Settings
		Item                                      scan.Indicator
		Items                                     []found
		Signs                                     []string
	}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &in); err != nil {
			return nil, errors.New("that request didn't make sense")
		}
	}
	switch method {
	case "view":
		return a.view()
	case "job": // asked three times a second while a check runs, so it leaves out everything else
		a.mu.Lock()
		defer a.mu.Unlock()
		return a.running(), nil
	case "saveSite":
		return a.saveSite(in.Site)
	case "confirm":
		return nil, a.confirm(ctx, in.ID, in.Name, in.Data)
	case "remove":
		return nil, a.remove(in.ID)
	case "check":
		if _, err := a.site(in.ID); err != nil {
			return nil, err
		}
		return nil, a.start(in.ID)
	case "checkAll":
		v, err := a.view()
		if err != nil {
			return nil, err
		}
		var ids []string
		for _, s := range v.Sites {
			if !s.ProvenAt.IsZero() {
				ids = append(ids, s.ID)
			}
		}
		return nil, a.start(ids...)
	case "stop":
		a.stop("")
		return nil, nil
	case "saveSettings":
		return nil, a.saveSettings(in.Settings)
	case "saveKey":
		a.mu.Lock()
		a.answers = nil // so the next lookup uses the change
		a.mu.Unlock()
		return nil, setKey(in.Name, in.Text)
	case "testKey":
		return testKey(ctx, in.Name)
	case "models":
		m, err := newAI(Settings{AI: in.AI})
		if err != nil {
			return nil, err
		}
		return m.models(ctx)
	case "facts":
		return a.facts(in.ID)
	case "draft":
		facts, err := a.facts(in.ID)
		if err != nil {
			return nil, err
		}
		m, err := a.ai()
		if err != nil {
			return nil, err
		}
		return m.write(ctx, aiRules, facts)
	case "export":
		return a.export(ctx, in.ID, in.Kind, summary{in.Text, in.By, in.Edited}, in.Image)
	case "find":
		return a.find(in.Text)
	case "look":
		return a.look(ctx, in.Item)
	case "forRead":
		return a.forRead(in.Text)
	case "read":
		return a.read(ctx, in.Text)
	case "forMeaning":
		return forMeaning(in.Items, in.Text, in.Signs), nil
	case "meaning":
		return a.explain(ctx, in.Items, in.Text, in.Signs)
	case "page":
		u, err := scan.PageFor(in.Name, in.Item)
		if err != nil {
			return nil, err
		}
		return nil, openLink(u)
	case "exportFound":
		return a.exportFound(in.Items, in.Kind)
	case "zoom":
		return windowZoom(map[string]uint{"in": 0xBB, "out": 0xBD, "reset": 0x30}[in.Name])
	case "open":
		u, ok := links[in.Name]
		if !ok {
			return nil, errors.New("Outpost doesn't open that address")
		}
		return nil, openLink(u)
	case "testAlert":
		return nil, testAlert()
	case "forgetAll":
		return nil, a.forgetAll()
	}
	return nil, errors.New("unknown request")
}
