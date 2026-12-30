package main

import (
	"bytes"
	"encoding/xml"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// apart keeps the tests away from a weekly check that's really in use on this PC.
func apart(t *testing.T) {
	name, dir, tmp := taskName, programs, t.TempDir()
	taskName, programs = "Outpost test", func() string { return tmp }
	t.Cleanup(func() { taskName, programs = name, dir })
}

func TestWindowsEncryption(t *testing.T) {
	secret := []byte("client findings")
	s, err := seal(secret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(s, secret) {
		t.Fatal("saved in the clear")
	}
	if got, err := unseal(s); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("%q %v", got, err)
	}
	s[len(s)/2] ^= 1
	if _, err := unseal(s); err == nil {
		if windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil {
			t.Log("Wine doesn't detect tampering. Windows does, so run this test there too")
		} else {
			t.Error("opened a file that was changed")
		}
	}
	st := store{t.TempDir(), &sync.Map{}}
	for range 2 { // the second write replaces the first
		if err := st.write("x/y.dat", []string{"a"}); err != nil {
			t.Fatal(err)
		}
	}
	var out []string
	if err := st.read("x/y.dat", &out); err != nil || len(out) != 1 {
		t.Errorf("%v %v", out, err)
	}
}

func TestCredentialManager(t *testing.T) {
	credPrefix = "Outpost/Test"
	defer func() { credPrefix = "Outpost/" }()
	saveKey("Groq", "")
	if k, err := loadKey("Groq"); k != "" || err != nil {
		t.Fatalf("%q %v", k, err)
	}
	if err := saveKey("Groq", "gsk_abc123"); err != nil {
		t.Fatal(err)
	}
	if k, err := loadKey("Groq"); k != "gsk_abc123" || err != nil {
		t.Errorf("%q %v", k, err)
	}
	if err := saveKey("Groq", ""); err != nil {
		t.Error(err)
	}
	if k, _ := loadKey("Groq"); k != "" {
		t.Error("the key wasn't removed")
	}
}

func TestOnlyOneScanAtATime(t *testing.T) {
	free, ok := lockScan()
	if !ok {
		t.Fatal("couldn't take the lock")
	}
	if _, ok := lockScan(); ok {
		t.Error("took the lock twice")
	}
	free()
	free, ok = lockScan()
	if !ok {
		t.Fatal("the lock wasn't released")
	}
	free()
}

func TestWeeklyTask(t *testing.T) {
	c := defaultSettings
	c.Weekly = true
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		t.Fatal(err)
	}
	x := string(taskXML(c, u.User.Sid.String(), `C:\Users\a & b\Outpost.exe`, time.Date(2026, 12, 22, 9, 0, 0, 0, time.Local)))
	for _, w := range []string{"2026-12-28T06:10:00", "<Monday />", "LeastPrivilege", "a &amp; b", "<StartWhenAvailable>true", "--weekly", "S-1-"} {
		if !strings.Contains(x, w) {
			t.Errorf("the task doesn't say %s", w)
		}
	}
	var any struct{ XMLName xml.Name }
	if err := xml.Unmarshal([]byte(strings.Replace(x, `encoding="UTF-16"`, "", 1)), &any); err != nil {
		t.Error(err)
	}
	if !strings.HasSuffix(scheduledCopy(), `\Programs\Outpost\Outpost.exe`) || strings.Contains(scheduledCopy(), "OneDrive") {
		t.Error(scheduledCopy())
	}
	apart(t)
	if err := copySelf(); err != nil {
		t.Fatal(err)
	}
	if !scheduledCopyIsCurrent() {
		t.Error("the copy doesn't match")
	}
	os.WriteFile(scheduledCopy(), []byte("changed"), 0o700)
	if scheduledCopyIsCurrent() {
		t.Error("a changed copy looks current")
	}
}

func TestDataStaysOutOfOneDrive(t *testing.T) {
	if d := dataDir(); !filepath.IsAbs(d) || filepath.Base(d) != "Outpost" || strings.Contains(d, "OneDrive") || !strings.Contains(d, `Local`) {
		t.Error(d)
	}
}

func TestWindowsAcceptsTheWeeklyTask(t *testing.T) {
	if os.Getenv("OUTPOST_NOTIFY") == "" {
		t.Skip()
	}
	apart(t)
	c := defaultSettings
	c.Weekly = true
	if err := schedule(c); err != nil {
		t.Fatal(err)
	}
	if err := schtasks("/Query", "/TN", taskName); err != nil {
		t.Error(err)
	}
	c.Weekly = false
	if err := schedule(c); err != nil {
		t.Error(err)
	}
	if schtasks("/Query", "/TN", "no such task") == nil {
		t.Log("Wine's task scheduler says yes to everything, so removal is only tested on Windows")
	} else if schtasks("/Query", "/TN", taskName) == nil {
		t.Error("the task is still there after turning it off")
	}
}

func TestNotificationIsAccepted(t *testing.T) {
	if os.Getenv("OUTPOST_NOTIFY") == "" {
		t.Skip()
	}
	if err := notify("1 new problem was found."); err != nil {
		t.Error(err)
	}
}
