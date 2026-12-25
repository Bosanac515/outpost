package main

import (
	"crypto/sha256"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
)

var taskName = "Outpost weekly check"

// Every system library is loaded from System32 only, never from the folder the app sits in.
var (
	advapi32 = windows.NewLazySystemDLL("advapi32.dll")
	shell32  = windows.NewLazySystemDLL("shell32.dll")
	user32   = windows.NewLazySystemDLL("user32.dll")

	credWrite  = advapi32.NewProc("CredWriteW")
	credRead   = advapi32.NewProc("CredReadW")
	credDelete = advapi32.NewProc("CredDeleteW")
	credFree   = advapi32.NewProc("CredFree")
)

func dataDir() string {
	d, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		d = os.Getenv("LOCALAPPDATA")
	}
	return filepath.Join(d, "Outpost")
}

// Encryption with the key Windows keeps for this account (DPAPI).

var purpose = []byte("Outpost saved data v1")

func blob(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(o windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(o.Data)))
	return append([]byte(nil), unsafe.Slice(o.Data, o.Size)...)
}

func seal(b []byte) ([]byte, error) {
	var o windows.DataBlob
	if err := windows.CryptProtectData(blob(b), nil, blob(purpose), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &o); err != nil {
		return nil, err
	}
	return takeBlob(o), nil
}

func unseal(b []byte) ([]byte, error) {
	var o windows.DataBlob
	if err := windows.CryptUnprotectData(blob(b), nil, blob(purpose), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &o); err != nil {
		return nil, err
	}
	return takeBlob(o), nil
}

// The Groq key lives in Windows Credential Manager.

type credential struct {
	Flags, Type               uint32
	TargetName, Comment       *uint16
	LastWritten               windows.Filetime
	CredentialBlobSize        uint32
	CredentialBlob            *byte
	Persist, AttributeCount   uint32
	Attributes                uintptr
	TargetAlias, UserNameText *uint16
}

const (
	credGeneric      = 1
	credLocalMachine = 2 // kept on this PC, not roamed to others
)

var credPrefix = "Outpost/"

func saveKey(service, k string) error {
	name, _ := windows.UTF16PtrFromString(credPrefix + service)
	if k == "" {
		if r, _, err := credDelete.Call(uintptr(unsafe.Pointer(name)), credGeneric, 0); r == 0 && err != windows.ERROR_NOT_FOUND {
			return err
		}
		return nil
	}
	user, _ := windows.UTF16PtrFromString("Outpost")
	b := []byte(k)
	c := credential{Type: credGeneric, TargetName: name, CredentialBlobSize: uint32(len(b)), CredentialBlob: &b[0], Persist: credLocalMachine, UserNameText: user}
	if r, _, err := credWrite.Call(uintptr(unsafe.Pointer(&c)), 0); r == 0 {
		return fmt.Errorf("Windows couldn't save the key: %w", err)
	}
	return nil
}

func loadKey(service string) (string, error) {
	name, _ := windows.UTF16PtrFromString(credPrefix + service)
	var c *credential
	if r, _, err := credRead.Call(uintptr(unsafe.Pointer(name)), credGeneric, 0, uintptr(unsafe.Pointer(&c))); r == 0 {
		if err == windows.ERROR_NOT_FOUND {
			return "", nil
		}
		return "", err
	}
	defer credFree.Call(uintptr(unsafe.Pointer(c)))
	return string(unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize)), nil
}

// lockScan makes sure the window and the weekly check never scan at the same time.
func lockScan() (release func(), ok bool) {
	name, _ := windows.UTF16PtrFromString(`Local\OutpostScan`)
	h, err := windows.CreateMutex(nil, false, name)
	if h == 0 {
		return nil, false
	}
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		windows.CloseHandle(h)
		return nil, false
	}
	return func() { windows.CloseHandle(h) }, true
}

func hide(c *exec.Cmd) { c.SysProcAttr = &syscall.SysProcAttr{HideWindow: true} }

func system32(name string) string {
	d, err := windows.GetSystemDirectory()
	if err != nil {
		d = `C:\Windows\System32`
	}
	return filepath.Join(d, name)
}

func reveal(path string) {
	w, err := windows.GetSystemWindowsDirectory()
	if err != nil {
		return
	}
	c := exec.Command(filepath.Join(w, "explorer.exe"))
	c.SysProcAttr = &syscall.SysProcAttr{CmdLine: `explorer.exe /select,"` + path + `"`}
	c.Start()
}

var downloads = func() (string, error) { return windows.KnownFolderPath(windows.FOLDERID_Downloads, 0) }

// openLink opens a web address in the default browser. Only addresses written into Outpost get here.
func openLink(address string) error {
	open, _ := windows.UTF16PtrFromString("open")
	u, err := windows.UTF16PtrFromString(address)
	if err != nil {
		return err
	}
	got := make(chan error, 1)
	onUI(func() { got <- windows.ShellExecute(0, open, u, nil, nil, windows.SW_SHOWNORMAL) }) // it needs that thread's COM setup
	return <-got
}

// testAlert starts a second Outpost, because that's how the weekly check shows its alerts.
func testAlert() error {
	me, err := os.Executable()
	if err != nil {
		return err
	}
	return exec.Command(me, "--test-alert").Start()
}

// The weekly check runs from a copy outside OneDrive, so nothing synced from another
// device can change what Windows starts on its own.

var programs = func() string {
	d, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		d = os.Getenv("LOCALAPPDATA")
	}
	return filepath.Join(d, "Programs")
}

func scheduledCopy() string { return filepath.Join(programs(), "Outpost", "Outpost.exe") }

func fileHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return string(h.Sum(nil))
}

func scheduledCopyIsCurrent() bool {
	me, err := os.Executable()
	return err == nil && fileHash(me) != "" && fileHash(me) == fileHash(scheduledCopy())
}

func copySelf() error {
	if scheduledCopyIsCurrent() {
		return nil
	}
	me, err := os.Executable()
	if err != nil {
		return err
	}
	to := scheduledCopy()
	if err := os.MkdirAll(filepath.Dir(to), 0o700); err != nil {
		return err
	}
	b, err := os.ReadFile(me)
	if err != nil {
		return err
	}
	if err := os.WriteFile(to+".new", b, 0o700); err != nil {
		return err
	}
	return os.Rename(to+".new", to)
}

func taskXML(c Settings, sid, exe string, now time.Time) []byte {
	esc := func(s string) string { var b strings.Builder; xml.EscapeText(&b, []byte(s)); return b.String() }
	day := time.Weekday(c.Day).String()
	return []byte(`<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Runs Outpost's checks on the sites you approved.</Description></RegistrationInfo>
  <Triggers><CalendarTrigger><StartBoundary>` + nextRun(c, now).Format("2006-01-02T15:04:05") + `</StartBoundary><Enabled>true</Enabled><ScheduleByWeek><DaysOfWeek><` + day + ` /></DaysOfWeek><WeeksInterval>1</WeeksInterval></ScheduleByWeek></CalendarTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>` + esc(sid) + `</UserId><LogonType>InteractiveToken</LogonType><RunLevel>LeastPrivilege</RunLevel></Principal></Principals>
  <Settings><MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy><DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries><StopIfGoingOnBatteries>false</StopIfGoingOnBatteries><StartWhenAvailable>` + fmt.Sprint(c.CatchUp) + `</StartWhenAvailable><RunOnlyIfNetworkAvailable>true</RunOnlyIfNetworkAvailable><ExecutionTimeLimit>PT4H</ExecutionTimeLimit></Settings>
  <Actions Context="Author"><Exec><Command>` + esc(exe) + `</Command><Arguments>--weekly</Arguments></Exec></Actions>
</Task>`)
}

func schtasks(args ...string) error {
	c := exec.Command(system32("schtasks.exe"), args...)
	hide(c)
	if out, err := c.CombinedOutput(); err != nil {
		return errors.New(oneLine(string(out), 200))
	}
	return nil
}

// schedule sets up the weekly check, or removes it when it's turned off.
func schedule(c Settings) error {
	if !c.Weekly {
		if schtasks("/Query", "/TN", taskName) != nil {
			return nil // there is none
		}
		return schtasks("/Delete", "/TN", taskName, "/F")
	}
	if err := copySelf(); err != nil {
		return err
	}
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(dataDirMade(), "task-*.xml")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	text := utf16.Encode([]rune("\ufeff" + string(taskXML(c, u.User.Sid.String(), scheduledCopy(), time.Now()))))
	_, err = f.Write(unsafe.Slice((*byte)(unsafe.Pointer(&text[0])), len(text)*2))
	if err = errors.Join(err, f.Close()); err != nil {
		return err
	}
	return schtasks("/Create", "/TN", taskName, "/XML", f.Name(), "/F")
}

func dataDirMade() string {
	os.MkdirAll(dataDir(), 0o700)
	return dataDir()
}

// notify shows a Windows notification. Clicking it opens Outpost.

type notifyIconData struct {
	Size                       uint32
	Wnd                        windows.Handle
	ID, Flags, CallbackMessage uint32
	Icon                       windows.Handle
	Tip                        [128]uint16
	State, StateMask           uint32
	Info                       [256]uint16
	Version                    uint32
	InfoTitle                  [64]uint16
	InfoFlags                  uint32
	GUID                       windows.GUID
	BalloonIcon                windows.Handle
}

func notify(text string) error {
	const wmTray, clicked, timedOut = 0x8001, 0x0405, 0x0404
	open := false
	wnd, err := makeWindow("OutpostAlert", "Outpost", 0, 0, func(h windows.Handle, msg uint32, wp, lp uintptr) (uintptr, bool) {
		if msg == wmTray && (lp&0xffff == clicked || lp&0xffff == timedOut) {
			open = lp&0xffff == clicked
			postQuitMessage.Call(0)
			return 0, true
		}
		if msg == 0x0113 { // WM_TIMER
			postQuitMessage.Call(0)
			return 0, true
		}
		return 0, false
	})
	if err != nil {
		return err
	}
	d := notifyIconData{Wnd: wnd, ID: 1, Flags: 0x1 | 0x2 | 0x4 | 0x10, CallbackMessage: wmTray, Icon: appIcon(), InfoFlags: 0x4}
	d.Size = uint32(unsafe.Sizeof(d))
	copy(d.Tip[:127], windows.StringToUTF16("Outpost"))
	copy(d.InfoTitle[:63], windows.StringToUTF16("Outpost weekly check"))
	u := windows.StringToUTF16(text)
	copy(d.Info[:255], u[:min(len(u), 255)])
	icon := shell32.NewProc("Shell_NotifyIconW")
	if r, _, err := icon.Call(0, uintptr(unsafe.Pointer(&d))); r == 0 {
		return err
	}
	user32.NewProc("SetTimer").Call(uintptr(wnd), 1, 45000, 0)
	pump()
	icon.Call(2, uintptr(unsafe.Pointer(&d)))
	if open {
		if me, err := os.Executable(); err == nil {
			return exec.Command(me).Start()
		}
	}
	return nil
}
