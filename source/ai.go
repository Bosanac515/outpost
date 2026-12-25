package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"outpost/scan"
)

var ollamaURL = "http://127.0.0.1:11434" // tests point this at a stand-in

const (
	groqURL = "https://api.groq.com/openai/v1"

	// bestGroq is Groq's own featured model and the replacement it names for most retired ones.
	bestGroq = "openai/gpt-oss-120b"

	aiRules = "You write the opening paragraph of a website security report for a small-business or nonprofit owner who isn't technical. " +
		"Use only the facts in the list. Say what matters most, and what should be done next. Name each urgent problem, then sum up the smaller ones in one sentence without listing them all. " +
		"Never invent numbers, names, causes or dates, and never promise that anyone will do something. " +
		"Plain words, calm tone, under 110 words, one or two short paragraphs, no greeting, no headings, no lists."
)

// aiFacts is everything the AI is given. It holds only sentences written into Outpost
// itself, never a site name, proof, or anything read from the website, so a hostile
// page can't slip in instructions and a key can't leak out.
func aiFacts(r *scan.Report, hide ...string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "Checks that are fine: %d. Could be stronger: %d. Need fixing now: %d.\n", count(r, scan.Holding), count(r, scan.Weak), count(r, scan.Gap))
	for _, st := range []scan.State{scan.Gap, scan.Weak} {
		l, rest := ranked(r, st), 0
		if st == scan.Weak && len(l) > 4 { // a model that gets them all lists them all
			l, rest = l[:4], len(l)-4
		}
		for _, x := range l {
			fmt.Fprintf(&b, "- %s: %s\n", map[scan.State]string{scan.Gap: "Fix now", scan.Weak: "Make stronger"}[st], x.Plain)
		}
		if rest > 0 {
			fmt.Fprintf(&b, "- Make stronger: %d smaller things.\n", rest)
		}
	}
	return redact(b.String(), hide...)
}

var redactions = []struct {
	re *regexp.Regexp
	to string
}{
	{regexp.MustCompile(`https?://\S+`), "[LINK]"},
	{regexp.MustCompile(`[\w.+-]+@[\w-]+(\.[\w-]+)+`), "[EMAIL]"},
	{regexp.MustCompile(`\b\d{1,3}(\.\d{1,3}){3}\b`), "[ADDRESS]"},
	{regexp.MustCompile(`\b([a-z0-9-]+\.)+[a-z]{2,}\b`), "[SITE]"},
	{regexp.MustCompile(`[A-Za-z0-9_\-+/=]{20,}`), "[REMOVED]"},
}

// redact is the second lock on the door: aiFacts shouldn't contain any of this to begin with.
func redact(s string, hide ...string) string {
	for _, r := range redactions {
		s = r.re.ReplaceAllString(s, r.to)
	}
	for _, h := range hide {
		if h = strings.TrimSpace(h); len(h) > 2 {
			s = regexp.MustCompile(`(?i)`+regexp.QuoteMeta(h)).ReplaceAllString(s, "[CLIENT]")
		}
	}
	return s
}

func ranked(r *scan.Report, st scan.State) (out []scan.Result) {
	for _, x := range r.Results {
		if x.State == st {
			out = append(out, x)
		}
	}
	slices.SortStableFunc(out, func(a, b scan.Result) int { return a.Rank - b.Rank })
	return out
}

type ai struct {
	kind, model, key string
	base             string // tests point this at a local server
}

func newAI(c Settings) (ai, error) {
	switch c.AI {
	case "ollama":
		return ai{kind: "ollama", model: c.Model, base: ollamaURL}, nil
	case "groq":
		k, err := loadKey("Groq")
		if err != nil || k == "" {
			return ai{}, errors.New("add your Groq key in Settings first")
		}
		return ai{kind: "groq", model: c.Model, key: k, base: groqURL}, nil
	}
	return ai{}, errors.New("AI is turned off in Settings")
}

func (a ai) call(ctx context.Context, path string, body, into any) error {
	var rd io.Reader
	method := "GET"
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd, method = bytes.NewReader(b), "POST"
	}
	req, err := http.NewRequestWithContext(ctx, method, a.base+path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if a.key != "" {
		req.Header.Set("Authorization", "Bearer "+a.key)
	}
	// Redirects are refused so the key can only ever go to the address above.
	c := http.Client{Timeout: 3 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := c.Do(req)
	if err != nil {
		if a.kind == "ollama" {
			return errors.New("Ollama isn't running on this PC. Start it, then try again")
		}
		return errors.New("couldn't reach Groq")
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == 401:
		return errors.New("Groq didn't accept the key")
	case res.StatusCode == 429:
		wait := "a minute"
		if s, _ := strconv.Atoi(res.Header.Get("Retry-After")); s > 5400 {
			wait = fmt.Sprintf("about %d hours", (s+1800)/3600)
		} else if s > 90 {
			wait = fmt.Sprintf("about %d minutes", (s+59)/60)
		}
		return fmt.Errorf("Groq's free limit was reached. Try again in %s, or choose another model in Settings, because each has its own limit", wait)
	case res.StatusCode == 413:
		return errors.New("that's too much text for Groq's free plan. Try a smaller part")
	case res.StatusCode == 400:
		return errNoAnswer
	case res.StatusCode != 200:
		return fmt.Errorf("the AI answered with error %d", res.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(into)
}

func (a ai) models(ctx context.Context) ([]string, error) {
	var d struct {
		Models []struct{ Name string } // Ollama
		Data   []struct{ ID string }   // Groq
	}
	path := "/api/tags"
	if a.kind == "groq" {
		path = "/models"
	}
	if err := a.call(ctx, path, nil, &d); err != nil {
		return nil, err
	}
	var out []string
	for _, m := range d.Models {
		out = append(out, m.Name)
	}
	for _, m := range d.Data {
		if !regexp.MustCompile(`(?i)whisper|tts|guard|orpheus|embed`).MatchString(m.ID) {
			out = append(out, m.ID)
		}
	}
	slices.Sort(out)
	if i := slices.Index(out, bestGroq); a.kind == "groq" && i > 0 {
		out = slices.Insert(slices.Delete(out, i, i+1), 0, bestGroq) // the first one is what's used by default
	}
	return out, nil
}

var thinking = regexp.MustCompile(`(?s)<think>.*?</think>`)

// draft is a summary and the model that wrote it, so a report can say so.
type draft struct {
	Text string `json:"text"`
	By   string `json:"by"`
}

func (a ai) write(ctx context.Context, rules, facts string) (*draft, error) {
	out, by, err := a.chat(ctx, rules, facts, false)
	if err != nil {
		return nil, err
	}
	if out = tidy(plainMarks.Replace(out), 1500); out == "" {
		return nil, errors.New("the AI returned nothing. Try another model")
	}
	return &draft{out, by}, nil
}

// chat sends one text to the model. It returns the answer and the model that wrote it.
func (a ai) chat(ctx context.Context, rules, text string, asJSON bool) (out, by string, err error) {
	if a.model == "" {
		l, err := a.models(ctx)
		if err != nil {
			return "", "", err
		}
		if len(l) == 0 {
			return "", "", errors.New("no AI model is installed. In a terminal, run: ollama pull llama3.2")
		}
		a.model = l[0]
	}
	msgs := []map[string]string{{"role": "system", "content": rules}, {"role": "user", "content": text}}
	var d struct {
		Message struct{ Content string }
		Choices []struct{ Message struct{ Content string } }
	}
	path, body := "/api/chat", map[string]any{"model": a.model, "messages": msgs, "stream": false}
	switch {
	case a.kind == "groq" && asJSON:
		path, body["temperature"], body["response_format"] = "/chat/completions", 0, map[string]string{"type": "json_object"}
	case a.kind == "groq":
		path, body["temperature"] = "/chat/completions", 0.3
	case asJSON:
		body["format"], body["options"] = "json", map[string]any{"temperature": 0, "num_ctx": 8192}
	}
	err = a.call(ctx, path, body, &d)
	if asJSON && errors.Is(err, errNoAnswer) { // Groq says this when the model's JSON came out broken
		err = a.call(ctx, path, body, &d)
	}
	if err != nil {
		return "", "", err
	}
	out = d.Message.Content
	if len(d.Choices) > 0 {
		out = d.Choices[0].Message.Content
	}
	return thinking.ReplaceAllString(out, ""), a.model + map[string]string{"groq": " on Groq", "ollama": " on this PC with Ollama"}[a.kind], nil
}

var errNoAnswer = errors.New("the AI couldn't answer that. Try again, or choose another model in Settings")

// plainMarks drops Markdown and the odd hyphens and spaces that some models use.
var plainMarks = strings.NewReplacer("**", "", "__", "", "#", "", "\u2011", "-", "\u202f", " ", "\u00a0", " ")

// tidy keeps paragraphs but drops everything else that isn't plain text.
func tidy(s string, max int) string {
	var out []string
	for _, p := range strings.Split(strings.ReplaceAll(s, "\r", ""), "\n") {
		if p = oneLine(p, max); p != "" {
			out = append(out, p)
		}
	}
	s = strings.Join(out, "\n\n")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return s
}
