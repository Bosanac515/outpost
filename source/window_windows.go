package main

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

type wndClassEx struct {
	Size, Style                        uint32
	Proc                               uintptr
	ClsExtra, WndExtra                 int32
	Instance, Icon, Cursor, Background windows.Handle
	MenuName, ClassName                *uint16
	IconSm                             windows.Handle
}

type message struct {
	Wnd     windows.Handle
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	X, Y    int32
	_       uint32
}

func instance() windows.Handle {
	var h windows.Handle
	windows.GetModuleHandleEx(0, nil, &h)
	return h
}

func appIcon() windows.Handle {
	h, _, _ := user32.NewProc("LoadImageW").Call(uintptr(instance()), 1, 1, 0, 0, 0x8040) // LR_DEFAULTSIZE | LR_SHARED
	return windows.Handle(h)
}

// makeWindow creates a window, hidden at first. handle returns true for messages it has dealt with.
// share is how much of the screen it takes, in percent.
func makeWindow(class, title string, style uint32, share int32, handle func(h windows.Handle, msg uint32, wp, lp uintptr) (uintptr, bool)) (windows.Handle, error) {
	name, _ := windows.UTF16PtrFromString(class)
	text, _ := windows.UTF16PtrFromString(title)
	cursor, _, _ := user32.NewProc("LoadCursorW").Call(0, 32512)
	brush, _, _ := windows.NewLazySystemDLL("gdi32.dll").NewProc("CreateSolidBrush").Call(0x00171005) // the app's night color, so no white flash
	wc := wndClassEx{Instance: instance(), Icon: appIcon(), IconSm: appIcon(), Cursor: windows.Handle(cursor), Background: windows.Handle(brush), ClassName: name,
		Proc: windows.NewCallback(func(h windows.Handle, msg uint32, wp, lp uintptr) uintptr {
			if r, done := handle(h, msg, wp, lp); done {
				return r
			}
			r, _, _ := defWindowProc.Call(uintptr(h), uintptr(msg), wp, lp)
			return r
		})}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := user32.NewProc("RegisterClassExW").Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return 0, err
	}
	var at rect
	if share > 0 {
		var mouse [2]int32
		user32.NewProc("GetCursorPos").Call(uintptr(unsafe.Pointer(&mouse)))
		screen, _, _ := user32.NewProc("MonitorFromPoint").Call(*(*uintptr)(unsafe.Pointer(&mouse)), 2) // the one being used
		at = centered(workArea(screen), share)
	}
	h, _, err := user32.NewProc("CreateWindowExW").Call(0, uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(text)), uintptr(style), uintptr(at.Left), uintptr(at.Top), uintptr(at.Right-at.Left), uintptr(at.Bottom-at.Top), 0, 0, uintptr(instance()), 0)
	if h == 0 {
		return 0, err
	}
	return windows.Handle(h), nil
}

type rect struct{ Left, Top, Right, Bottom int32 }

// workArea is the part of a screen that the taskbar leaves free.
func workArea(screen uintptr) rect {
	info := struct {
		Size          uint32
		Monitor, Work rect
		Flags         uint32
	}{Size: 40}
	user32.NewProc("GetMonitorInfoW").Call(screen, uintptr(unsafe.Pointer(&info)))
	return info.Work
}

// placement is how Windows describes where a window is, including where it returns to
// after being maximized.
type placement struct {
	Size, Flags, Show uint32
	Min, Max          [2]int32
	Normal            rect
}

// openAt shows a window where it was last time. Windows moves it back on screen if that
// monitor is gone.
func openAt(h windows.Handle, p placement) {
	if p.Size = uint32(unsafe.Sizeof(p)); p.Normal.Right-p.Normal.Left > 200 {
		p.Flags = 0
		if p.Show != 3 { // anything but maximized, such as minimized, opens as a normal window
			p.Show = 1
		}
		if ok, _, _ := user32.NewProc("SetWindowPlacement").Call(uintptr(h), uintptr(unsafe.Pointer(&p))); ok != 0 {
			return
		}
	}
	user32.NewProc("ShowWindow").Call(uintptr(h), 5)
}

func placementOf(h windows.Handle) (p placement) {
	p.Size = uint32(unsafe.Sizeof(p))
	user32.NewProc("GetWindowPlacement").Call(uintptr(h), uintptr(unsafe.Pointer(&p)))
	return p
}

// centered places a window in the middle of an area, taking up a share of it in percent.
func centered(area rect, share int32) rect {
	w, h := area.Right-area.Left, area.Bottom-area.Top
	width, height := w*share/100, h*share/100
	x, y := area.Left+(w-width)/2, area.Top+(h-height)/2
	return rect{x, y, x + width, y + height}
}

func dpiOf(h windows.Handle) int32 {
	dpi, _, _ := user32.NewProc("GetDpiForWindow").Call(uintptr(h))
	return int32(max(dpi, 96))
}

// screenScale is how big to draw things so the window looks alike on every screen: maximized,
// it always has about 1536 by 820 points to work with. It's never below Windows' own scale.
func screenScale(area rect, dpi int32) float64 {
	return max(float64(dpi)/96, min(float64(area.Right-area.Left)/1536, float64(area.Bottom-area.Top)/820, 5))
}

func screenOf(h windows.Handle) uintptr {
	m, _, _ := user32.NewProc("MonitorFromWindow").Call(uintptr(h), 2)
	return m
}

func place(h windows.Handle, r rect) {
	user32.NewProc("SetWindowPos").Call(uintptr(h), 0, uintptr(r.Left), uintptr(r.Top), uintptr(r.Right-r.Left), uintptr(r.Bottom-r.Top), 0x0014) // SWP_NOZORDER | SWP_NOACTIVATE
}

// fillScreen puts a maximized window exactly over the work area, with its hidden borders just
// outside. Windows sometimes sizes it for a different screen, which shows the borders and
// pushes the bottom under the taskbar.
func fillScreen(h windows.Handle) {
	if zoomed, _, _ := user32.NewProc("IsZoomed").Call(uintptr(h)); zoomed == 0 {
		return
	}
	border := func(kind uintptr) int32 {
		edge, _, _ := user32.NewProc("GetSystemMetricsForDpi").Call(kind, uintptr(dpiOf(h)))
		pad, _, _ := user32.NewProc("GetSystemMetricsForDpi").Call(92, uintptr(dpiOf(h))) // SM_CXPADDEDBORDER
		return int32(edge + pad)
	}
	x, y, want := border(32), border(33), workArea(screenOf(h)) // SM_CXSIZEFRAME, SM_CYSIZEFRAME
	want = rect{want.Left - x, want.Top - y, want.Right + x, want.Bottom + y}
	var is rect
	user32.NewProc("GetWindowRect").Call(uintptr(h), uintptr(unsafe.Pointer(&is)))
	if is != want {
		place(h, want)
	}
}

func pump() {
	get, tr, dis := user32.NewProc("GetMessageW"), user32.NewProc("TranslateMessage"), user32.NewProc("DispatchMessageW")
	var m message
	for {
		if r, _, _ := get.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0); int32(r) <= 0 {
			return
		}
		tr.Call(uintptr(unsafe.Pointer(&m)))
		dis.Call(uintptr(unsafe.Pointer(&m)))
	}
}
