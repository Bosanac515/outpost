//go:build !windows

package main

// Stand-ins that let the tests and the screens run on a development machine.
// Outpost itself is only built for Windows.

import (
	"bytes"
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
)

var (
	testKeys  = map[string]string{}
	testLock  sync.Mutex
	scheduled *Settings
	downloads = func() (string, error) { return os.MkdirTemp("", "downloads-") }
)

func seal(b []byte) ([]byte, error) { return append([]byte("test:"), b...), nil }

func unseal(b []byte) ([]byte, error) {
	if !bytes.HasPrefix(b, []byte("test:")) {
		return nil, errors.New("not sealed")
	}
	return b[5:], nil
}

func saveKey(name, k string) error        { testKeys[name] = k; return nil }
func loadKey(name string) (string, error) { return testKeys[name], nil }
func windowZoom(uint) (float64, error)    { return 1, nil }
func reveal(string)                       {}
func openLink(string) error               { return nil }
func testAlert() error                    { return nil }
func scheduledCopyIsCurrent() bool        { return true }
func schedule(c Settings) error           { scheduled = &c; return nil }

func lockScan() (func(), bool) { return testLock.Unlock, testLock.TryLock() }

// printPDF uses Chrome here. On Windows the window's own web view prints, with the same engine.
func printPDF(ctx context.Context, page []byte) ([]byte, error) {
	dir, err := os.MkdirTemp("", "print-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	src, out := filepath.Join(dir, "report.html"), filepath.Join(dir, "report.pdf")
	if err := os.WriteFile(src, page, 0o600); err != nil {
		return nil, err
	}
	if err := exec.CommandContext(ctx, "google-chrome", "--no-sandbox", "--headless=new", "--user-data-dir="+filepath.Join(dir, "profile"), "--no-pdf-header-footer", "--print-to-pdf="+out, "file://"+src).Run(); err != nil {
		return nil, err
	}
	return os.ReadFile(out)
}
