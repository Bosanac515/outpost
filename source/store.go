package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"

	"outpost/scan"
)

// store keeps everything in one folder on this PC. Each file is encrypted for the
// signed-in Windows account before it touches the disk.
type store struct {
	dir    string
	opened *sync.Map // reports read since Outpost started, by file name. A saved report never changes.
}

const keepReports = 52 // a year of weekly checks

func (s store) read(name string, into any) error {
	b, err := os.ReadFile(filepath.Join(s.dir, name))
	if err != nil {
		return err
	}
	if b, err = unseal(b); err != nil {
		return fmt.Errorf("%s can't be opened by this Windows account", name)
	}
	return json.Unmarshal(b, into)
}

// write replaces a file in one step, so a crash or power cut can't leave half of one.
func (s store) write(name string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if b, err = seal(b); err != nil {
		return err
	}
	path := filepath.Join(s.dir, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "new-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, err = tmp.Write(b)
	if err = errors.Join(err, tmp.Sync(), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func (s store) sites() ([]Site, error) {
	var l []Site
	if err := s.read("sites.dat", &l); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return l, nil
}

func (s store) settings() (Settings, error) {
	c := defaultSettings
	if err := s.read("settings.dat", &c); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return c, err
	}
	return c, nil
}

func (s store) reportNames(id string) []string {
	l, _ := os.ReadDir(filepath.Join(s.dir, "reports", id))
	var out []string
	for _, e := range l {
		if strings.HasSuffix(e.Name(), ".dat") {
			out = append(out, filepath.Join("reports", id, e.Name()))
		}
	}
	slices.Sort(out)
	return out
}

func (s store) saveReport(id string, r *scan.Report) error {
	name := filepath.Join("reports", id, strconv.FormatInt(r.Finished.Unix(), 10)+".dat")
	if err := s.write(name, r); err != nil {
		return err
	}
	s.opened.Delete(name)
	names := s.reportNames(id)
	for _, old := range names[:max(0, len(names)-keepReports)] {
		s.opened.Delete(old)
		os.Remove(filepath.Join(s.dir, old))
	}
	return nil
}

func (s store) report(name string) (*scan.Report, error) {
	if r, ok := s.opened.Load(name); ok {
		return r.(*scan.Report), nil
	}
	var r scan.Report
	if err := s.read(name, &r); err != nil {
		return nil, err
	}
	s.opened.Store(name, &r)
	return &r, nil
}

// reports returns the newest report and the one before it, either of which may be nil.
func (s store) reports(id string) (last, prev *scan.Report, err error) {
	names := s.reportNames(id)
	slices.Reverse(names)
	for i, into := range []**scan.Report{&last, &prev} {
		if i < len(names) {
			r, err := s.report(names[i])
			if err != nil {
				return last, prev, err
			}
			*into = r
		}
	}
	return last, prev, nil
}

// history returns up to n reports, newest first. One that can't be opened is skipped.
func (s store) history(id string, n int) (out []*scan.Report) {
	names := s.reportNames(id)
	slices.Reverse(names)
	for _, name := range names[:min(n, len(names))] {
		if r, err := s.report(name); err == nil {
			out = append(out, r)
		}
	}
	return out
}

func (s store) forget(id string) error {
	for _, name := range s.reportNames(id) {
		s.opened.Delete(name)
	}
	return errors.Join(os.RemoveAll(filepath.Join(s.dir, "reports", id)), removeIfThere(filepath.Join(s.dir, "letters", id+".dat")))
}

func removeIfThere(path string) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
