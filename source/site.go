package main

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"outpost/scan"
)

// Site is a website someone has approved for checking.
type Site struct {
	ID         string    `json:"id"`
	Host       string    `json:"host"`
	Client     string    `json:"client"`
	ApprovedBy string    `json:"approvedBy"`
	Until      string    `json:"until"`  // last day the approval covers, 2006-01-02
	Method     string    `json:"method"` // dns, file or letter
	Token      string    `json:"token"`
	Names      []string  `json:"names,omitempty"`      // subdomains to look up, as the owner listed them
	Letter     string    `json:"letter,omitempty"`     // file name of the written approval
	LetterHash string    `json:"letterHash,omitempty"` // SHA-256 of that file
	ProvenAt   time.Time `json:"provenAt"`
}

var prove = scan.Proven

// approve is the gate every scan passes through. DNS and file proofs are read again
// each time, so a client can withdraw approval by deleting them.
func approve(ctx context.Context, s Site, now time.Time) error {
	if s.ProvenAt.IsZero() {
		return errors.New("finish the approval step first")
	}
	end, err := time.ParseInLocation("2006-01-02", s.Until, time.Local)
	if err != nil || s.ApprovedBy == "" {
		return errors.New("the approval record is incomplete")
	}
	if !now.Before(end.AddDate(0, 0, 1)) {
		return fmt.Errorf("the approval ended on %s", end.Format("January 2, 2006"))
	}
	switch s.Method {
	case "dns", "file":
		if s.Token == "" {
			return errors.New("the approval record is incomplete")
		}
		if err := prove(ctx, s.Method, s.Host, s.Token); err != nil {
			return fmt.Errorf("couldn't confirm the approval: %w", err)
		}
		return nil
	case "letter":
		if s.LetterHash == "" {
			return errors.New("attach the written approval first")
		}
		return nil
	}
	return errors.New("the approval record is incomplete")
}

type Change struct {
	Kind  string `json:"kind"` // gap, weak or fixed
	Text  string `json:"text"`
	Check string `json:"check"`
}

// changes compares two reports. A check that couldn't run says nothing either way.
func changes(prev, cur *scan.Report) []Change {
	if prev == nil || cur == nil {
		return nil
	}
	level := map[scan.State]int{scan.Holding: 0, scan.Unused: 0, scan.Weak: 1, scan.Gap: 2}
	before := map[string]scan.Result{}
	for _, r := range prev.Results {
		before[r.ID] = r
	}
	var out []Change
	for _, r := range cur.Results {
		b, ok := before[r.ID]
		if !ok || b.State == scan.Unknown || r.State == scan.Unknown {
			continue
		}
		if level[r.State] > level[b.State] {
			out = append(out, Change{string(r.State), r.Title, r.ID})
		} else if level[r.State] < level[b.State] && level[r.State] == 0 {
			out = append(out, Change{"fixed", b.Title, r.ID})
		} else if level[r.State] < level[b.State] {
			out = append(out, Change{string(r.State), r.Title + " (better than before)", r.ID})
		}
	}
	for _, h := range cur.ScriptHosts {
		if !slices.Contains(prev.ScriptHosts, h) {
			out = append(out, Change{"weak", "A script now loads from " + h, "thirdparty"})
		}
	}
	return out
}

func count(r *scan.Report, st scan.State) (n int) {
	if r != nil {
		for _, x := range r.Results {
			if x.State == st {
				n++
			}
		}
	}
	return n
}

func oneLine(s string, max int) string {
	s = strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r < 32 || r == 127 }), " ")
	if r := []rune(s); len(r) > max {
		s = string(r[:max])
	}
	return strings.TrimSpace(s)
}
