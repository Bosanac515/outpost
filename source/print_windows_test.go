package main

import (
	"encoding/base64"
	"math"
	"strings"
	"syscall"
	"testing"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

// A pretend web view with Microsoft's own table layout. It checks that every call lands in
// the right slot with the right arguments, and that replies come back through COM.
type fake struct{ table *[70]uintptr }

func newFake(slots map[int]any) *fake {
	f := &fake{new([70]uintptr)}
	for i := range f.table {
		f.table[i] = windows.NewCallback(func(uintptr) uintptr { panic("an unexpected web view method was called") })
	}
	f.table[1] = windows.NewCallback(func(uintptr) uintptr { return 2 })
	f.table[2] = windows.NewCallback(func(uintptr) uintptr { return 1 })
	for i, fn := range slots {
		f.table[i] = windows.NewCallback(fn)
	}
	return f
}

// fire asks the handler for one of its own interfaces, as COM may, then calls it.
func fire(t *testing.T, handler uintptr, id string, a, b uintptr) {
	table := *at[*[4]uintptr](handler)
	iid, _ := windows.GUIDFromString(id)
	var same uintptr
	if r, _, _ := syscall.SyscallN(table[0], handler, uintptr(unsafe.Pointer(&iid)), uintptr(unsafe.Pointer(&same))); r != 0 || same != handler {
		t.Errorf("the handler doesn't answer to %s", id)
	}
	other := windows.GUID{Data1: 1}
	if r, _, _ := syscall.SyscallN(table[0], handler, uintptr(unsafe.Pointer(&other)), uintptr(unsafe.Pointer(&same))); uint32(r) != 0x80004002 || same != 0 {
		t.Error("the handler claims to be something it isn't")
	}
	syscall.SyscallN(table[3], handler, a, b)
}

func TestPrintingThroughTheWebView(t *testing.T) {
	var later []func()
	onUI = func(f func()) { later = append(later, f) }
	defer func() { onUI = nil }()
	var steps []string
	var loaded uintptr
	answer := `{"data":"` + base64.StdEncoding.EncodeToString([]byte("%PDF-1.4 ok")) + `"}`
	fail := uintptr(0)
	view := newFake(map[int]any{
		15: func(_, h, token uintptr) uintptr { loaded = h; steps = append(steps, "listen"); return 0 },
		6: func(_, html uintptr) uintptr {
			steps = append(steps, windows.UTF16PtrToString(at[uint16](html)))
			later = append(later, func() { fire(t, loaded, "{D33A35BF-1C49-4F98-93AB-006E0533FE1C}", 0, 0) })
			return 0
		},
		36: func(_, method, how, h uintptr) uintptr {
			steps = append(steps, windows.UTF16PtrToString(at[uint16](method)), windows.UTF16PtrToString(at[uint16](how)))
			text, _ := windows.UTF16PtrFromString(answer)
			later = append(later, func() { fire(t, h, "{5C4889F0-5EF6-4C5A-952C-D8F1B92D0574}", fail, uintptr(unsafe.Pointer(text))) })
			return 0
		},
	})
	ctl := newFake(map[int]any{
		6:  func(_, bounds uintptr) uintptr { return 0 },
		25: func(_, out uintptr) uintptr { *at[*fake](out) = view; return 0 },
		24: func(uintptr) uintptr { steps = append(steps, "close"); return 0 },
	})
	env := newFake(map[int]any{3: func(_, wnd, h uintptr) uintptr {
		later = append(later, func() { fire(t, h, "{6C4819F3-C9B7-4260-8127-C9F5BDE7F68C}", 0, uintptr(unsafe.Pointer(ctl))) })
		return 0
	}})
	print := func() (b []byte, err error) {
		steps = nil
		startPrint((*edge.ICoreWebView2Environment)(unsafe.Pointer(env)), 0, "<p>hello", func(x []byte, e error) { b, err = x, e })
		for len(later) > 0 {
			f := later[0]
			later = later[1:]
			f()
		}
		return b, err
	}
	b, err := print()
	if err != nil || string(b) != "%PDF-1.4 ok" {
		t.Errorf("got %q, %v", b, err)
	}
	if got := strings.Join(steps, "|"); got != `listen|<p>hello|Page.printToPDF|{"printBackground":true,"preferCSSPageSize":true}|close` {
		t.Errorf("steps: %s", got)
	}
	fail = 0x80004005
	if _, err := print(); err == nil || !strings.Contains(err.Error(), "80004005") || steps[len(steps)-1] != "close" {
		t.Errorf("a failed print gave %v, %q", err, steps)
	}
}

func TestWindowFitsTheScreen(t *testing.T) {
	if r := centered(rect{0, 0, 1920, 1032}, 86); r != (rect{134, 72, 1785, 959}) {
		t.Errorf("not centered: %v", r)
	}
	if r := centered(rect{-1280, 0, 0, 680}, 86); r.Left < -1280 || r.Right > 0 || r.Top < 0 || r.Bottom > 680 {
		t.Errorf("off a small second screen: %v", r)
	}
	h, err := makeWindow("OutpostSizeTest", "t", 0x00CF0000, 60, func(h windows.Handle, msg uint32, wp, lp uintptr) (uintptr, bool) { return 0, false })
	if err != nil {
		t.Skip(err)
	}
	defer user32.NewProc("DestroyWindow").Call(uintptr(h))
	user32.NewProc("ShowWindow").Call(uintptr(h), 3) // maximize
	area := workArea(screenOf(h))
	place(h, rect{area.Left, area.Top, area.Right, area.Bottom + 48}) // the wrong size from the screenshot
	fillScreen(h)
	var c rect
	var corner [2]int32
	user32.NewProc("GetClientRect").Call(uintptr(h), uintptr(unsafe.Pointer(&c)))
	user32.NewProc("ClientToScreen").Call(uintptr(h), uintptr(unsafe.Pointer(&corner)))
	if corner[0] != area.Left || corner[0]+c.Right != area.Right || corner[1]+c.Bottom != area.Bottom {
		t.Errorf("the content covers %d to %d and ends at %d, but the screen is %v", corner[0], corner[0]+c.Right, corner[1]+c.Bottom, area)
	}
	if zoomed, _, _ := user32.NewProc("IsZoomed").Call(uintptr(h)); zoomed == 0 {
		t.Error("it's no longer maximized")
	}
}

func TestEverythingScalesWithTheScreen(t *testing.T) {
	for _, c := range []struct {
		area rect
		dpi  int32
		want float64
	}{
		{rect{0, 0, 1920, 1032}, 96, 1.25},         // a 23 inch monitor at 100%
		{rect{0, 0, 3840, 2112}, 96, 2.5},          // 4K at 100%
		{rect{0, 0, 3840, 2064}, 144, 2.5},         // 4K at 150%
		{rect{0, 0, 1366, 720}, 96, 1},             // a small laptop
		{rect{-1366, 0, 0, 720}, 120, 1.25},        // Windows asks for more than would fit
		{rect{0, 0, 3440, 1392}, 96, 1392.0 / 820}, // very wide, so the height decides
	} {
		if got := screenScale(c.area, c.dpi); got != c.want {
			t.Errorf("%v at %d: %v, not %v", c.area, c.dpi, got, c.want)
		}
	}
}

func TestWindowsGetsTheScaleItself(t *testing.T) {
	var got uintptr
	c := &edge.ICoreWebView2Controller3{Vtbl: &edge.ICoreWebView2Controller3Vtbl{PutRasterizationScale: edge.NewComProc(func(_, v uintptr) uintptr { got = v; return 0 })}}
	if setScale(c, 1.25); math.Float64frombits(uint64(got)) != 1.25 {
		t.Errorf("Windows was told %x, not 1.25", got)
	}
}

func TestWindowReopensWhereItWas(t *testing.T) {
	h, err := makeWindow("OutpostPlaceTest", "t", 0x00CF0000, 60, func(h windows.Handle, msg uint32, wp, lp uintptr) (uintptr, bool) { return 0, false })
	if err != nil {
		t.Skip(err)
	}
	defer user32.NewProc("DestroyWindow").Call(uintptr(h))
	var p placement
	if unsafe.Sizeof(p) != 44 {
		t.Fatalf("Windows expects 44 bytes, not %d", unsafe.Sizeof(p))
	}
	openAt(h, p) // the first start has nothing to go by
	if v, _, _ := user32.NewProc("IsWindowVisible").Call(uintptr(h)); v == 0 {
		t.Error("the first start doesn't show the window")
	}
	want := rect{40, 50, 640, 450}
	openAt(h, placement{Show: 1, Normal: want})
	if got := placementOf(h); got.Normal != want || got.Show != 1 {
		t.Errorf("opened at %+v", got)
	}
	openAt(h, placement{Show: 3, Normal: want})
	if got := placementOf(h); got.Normal != want || got.Show != 3 {
		t.Errorf("a maximized window came back as %+v", got)
	}
	openAt(h, placement{Show: 2, Normal: want})
	if got := placementOf(h); got.Show != 1 {
		t.Errorf("a minimized window came back as %+v", got)
	}
}

func TestZoomKeys(t *testing.T) {
	z := 1.0
	for _, k := range []uint{0xBB, 0xBB, 0x6B, 0x41} {
		z = zoomStep(z, k)
	}
	if z != 1.5 || zoomStep(z, 0xBD) != 1.25 || zoomStep(z, 0x30) != 1 || zoomStep(3, 0xBB) != 3 || zoomStep(0.5, 0xBD) != 0.5 {
		t.Errorf("zoom ended at %v", z)
	}
}
