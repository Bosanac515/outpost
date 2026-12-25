package main

import (
	"context"
	"errors"
	"fmt"
	"math"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

const (
	wmReply  = 0x8002
	wndClass = "OutpostWindow"
)

var (
	postQuitMessage = user32.NewProc("PostQuitMessage")
	defWindowProc   = user32.NewProc("DefWindowProcW")
	postMessage     = user32.NewProc("PostMessageW")
)

func main() {
	runtime.LockOSThread() // windows and the web view belong to one thread
	windows.SetDefaultDllDirectories(windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	a := newApp(dataDir())
	if len(os.Args) == 2 && os.Args[1] == "--weekly" {
		if text := a.runScheduled(context.Background()); text != "" {
			notify(text)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--test-alert" {
		notify("This is a test. Real alerts look like this one, after a weekly check finds something.")
		return
	}
	if len(os.Args) > 1 {
		return
	}
	if raiseOpenWindow() {
		return
	}
	if err := openWindow(a); err != nil {
		fail(err.Error())
	}
}

func fail(text string) {
	t, _ := windows.UTF16PtrFromString(text)
	c, _ := windows.UTF16PtrFromString("Outpost")
	windows.MessageBox(0, t, c, windows.MB_ICONERROR)
	os.Exit(1)
}

func raiseOpenWindow() bool {
	name, _ := windows.UTF16PtrFromString(wndClass)
	h, _, _ := user32.NewProc("FindWindowW").Call(uintptr(unsafe.Pointer(name)), 0)
	if h == 0 {
		return false
	}
	if small, _, _ := user32.NewProc("IsIconic").Call(h); small != 0 {
		user32.NewProc("ShowWindow").Call(h, 9) // SW_RESTORE, which would also shrink a maximized window
	}
	user32.NewProc("SetForegroundWindow").Call(h)
	return true
}

// windowState is how the window was left, so it opens the same way next time.
type windowState struct {
	Place placement
	Zoom  float64 `json:"zoom2"` // zooms saved before 1.3 made up for a window drawn at half size
}

// setScale replaces the library's own PutRasterizationScale, which passes a pointer where Windows
// expects the number. That drew everything at half size.
func setScale(c *edge.ICoreWebView2Controller3, scale float64) {
	c.Vtbl.PutRasterizationScale.Call(uintptr(unsafe.Pointer(c)), uintptr(math.Float64bits(scale)))
}

func openWindow(a *app) error {
	var last windowState
	a.store.read("window.dat", &last) // missing on the first start, which is fine
	var mu sync.Mutex
	var jobs []func()
	web := edge.NewChromium()
	ready, filling, screen := false, false, uintptr(0)
	// The library exits the app if these fail, and they can fail harmlessly while minimized,
	// so they're called directly and a failure is ignored.
	fit := func(h windows.Handle) {
		var r edge.Rect
		if ok, _, _ := user32.NewProc("GetClientRect").Call(uintptr(h), uintptr(unsafe.Pointer(&r))); ready && ok != 0 && r.Right > 0 {
			web.GetController().PutBounds(r)
		}
	}
	focus := func() {
		if ready {
			web.GetController().MoveFocus(edge.COREWEBVIEW2_MOVE_FOCUS_REASON_PROGRAMMATIC)
		}
	}
	scale := func(h windows.Handle) { // the library leaves this to the app
		if c := web.GetController(); ready && c != nil {
			if c3 := c.GetICoreWebView2Controller3(); c3 != nil {
				setScale(c3, screenScale(workArea(screenOf(h)), dpiOf(h)))
			}
		}
	}
	wnd, err := makeWindow(wndClass, "Outpost", 0x00CF0000, 86, func(h windows.Handle, msg uint32, wp, lp uintptr) (uintptr, bool) {
		switch msg {
		case 0x0005: // WM_SIZE
			fit(h)
		case 0x0003, 0x0216: // WM_MOVE, WM_MOVING
			if ready {
				web.NotifyParentWindowPositionChanged()
			}
		case 0x007E: // WM_DISPLAYCHANGE
			scale(h)
		case 0x0047: // WM_WINDOWPOSCHANGED
			if now := screenOf(h); now != screen {
				screen = now
				scale(h)
			}
			if !filling {
				filling = true
				fillScreen(h)
				filling = false
			}
		case 0x02E0: // WM_DPICHANGED: moved to a screen with another scale
			place(h, *at[rect](lp))
			scale(h)
			fit(h)
			return 0, true
		case 0x0007: // WM_SETFOCUS
			focus()
		case 0x0024: // WM_GETMINMAXINFO: smallest window that still fits the layout
			track, area := at[[10]int32](lp), workArea(screenOf(h))
			by := screenScale(area, dpiOf(h))
			track[6], track[7] = min(int32(1040*by), area.Right-area.Left), min(int32(700*by), area.Bottom-area.Top)
			return 0, true
		case wmReply:
			mu.Lock()
			l := jobs
			jobs = nil
			mu.Unlock()
			for _, f := range l {
				f()
			}
			return 0, true
		case 0x0010: // WM_CLOSE
			if ready {
				last.Place = placementOf(h)
				if z, err := web.GetController().GetZoomFactor(); err == nil {
					last.Zoom = z
				}
				a.store.write("window.dat", last)
			}
		case 0x0002: // WM_DESTROY
			a.stop("")
			postQuitMessage.Call(0)
			return 0, true
		}
		return 0, false
	})
	if err != nil {
		return err
	}
	dark := int32(1)
	windows.NewLazySystemDLL("dwmapi.dll").NewProc("DwmSetWindowAttribute").Call(uintptr(wnd), 20, uintptr(unsafe.Pointer(&dark)), 4)
	openAt(wnd, last.Place)
	user32.NewProc("UpdateWindow").Call(uintptr(wnd))

	web.DataPath = filepath.Join(dataDirMade(), "Window")
	web.AdditionalBrowserArgs = []string{"--disable-features=msSmartScreenProtection,Translate", "--disable-background-networking", "--disable-sync", "--no-pings"}
	web.SetGlobalPermission(edge.CoreWebView2PermissionStateDeny)
	web.SetErrorCallback(func(err error) {
		fail("Outpost couldn't open its window. Install the free Microsoft Edge WebView2 Runtime, then try again.\n\n" + err.Error())
	})
	web.MessageCallback = func(text string, _ *edge.ICoreWebView2, args *edge.ICoreWebView2WebMessageReceivedEventArgs) {
		if from, err := args.GetSource(); err != nil || !strings.HasPrefix(from, origin+"/") {
			return
		}
		go func() {
			js := answer(a, text)
			if js == "" {
				return
			}
			onUI(func() { web.Eval(js) })
		}()
	}
	onUI = func(f func()) {
		mu.Lock()
		jobs = append(jobs, f)
		mu.Unlock()
		postMessage.Call(uintptr(wnd), wmReply, 0, 0)
	}
	printer = func() (*edge.ICoreWebView2Environment, windows.Handle) { return web.Environment(), wnd }
	zoom := func(key uint) (float64, error) {
		now, err := web.GetController().GetZoomFactor()
		if to := zoomStep(now, key); err == nil && to != now {
			now, err = to, web.GetController().PutZoomFactor(to)
		}
		return now, err
	}
	windowZoom = func(key uint) (at float64, err error) {
		done := make(chan struct{})
		onUI(func() { at, err = zoom(key); close(done) })
		<-done
		return at, err
	}
	web.AcceleratorKeyCallback = func(key uint) bool {
		if ctrl, _, _ := user32.NewProc("GetKeyState").Call(0x11); int16(ctrl) < 0 {
			zoom(key)
		}
		return false
	}
	web.WebResourceRequestedCallback = func(r *edge.ICoreWebView2WebResourceRequest, args *edge.ICoreWebView2WebResourceRequestedEventArgs) {
		status, head, body := 403, "Content-Type: text/plain", []byte("Outpost's window never loads anything from outside.")
		if u, err := r.GetUri(); err == nil {
			if b, typ, ok := asset(u); ok {
				status, head, body = 200, "Content-Type: "+typ+"\nContent-Security-Policy: "+windowPolicy+"\nX-Content-Type-Options: nosniff\nCache-Control: no-store", b
			}
		}
		if res, err := web.Environment().CreateWebResourceResponse(nil, status, "OK", head); err == nil {
			res.PutByteContent(body) // the library drops a body passed to the line above
			args.PutResponse(res)
			res.Release()
		}
	}
	if !web.Embed(uintptr(wnd)) {
		return errors.New("Outpost couldn't open its window")
	}
	ready = true
	scale(wnd)
	web.SetBackgroundColour(5, 16, 23, 255)
	web.AddWebResourceRequestedFilter("*", edge.COREWEBVIEW2_WEB_RESOURCE_CONTEXT_ALL)
	st, err := web.GetSettings()
	if err != nil {
		return err
	}
	if err := errors.Join(st.PutAreDevToolsEnabled(false), st.PutAreDefaultContextMenusEnabled(false), st.PutAreHostObjectsAllowed(false), st.PutIsStatusBarEnabled(false),
		st.PutAreBrowserAcceleratorKeysEnabled(false), st.PutIsBuiltInErrorPageEnabled(false), st.PutIsSwipeNavigationEnabled(false)); err != nil {
		return fmt.Errorf("the window's safety settings didn't apply: %w", err)
	}
	if c := web.GetController().GetICoreWebView2Controller4(); c != nil {
		c.PutAllowExternalDrop(false) // a dropped file must not replace the page
	}
	if last.Zoom >= 0.5 && last.Zoom <= 3 {
		web.GetController().PutZoomFactor(last.Zoom)
	}
	fit(wnd)
	web.Navigate(origin + "/index.html")
	focus()
	pump()
	return nil
}

// windowZoom changes the size of everything in the window and returns the new zoom. A key of 0 only reads it.
var windowZoom func(key uint) (float64, error)

// zoomStep answers Ctrl with plus, minus or 0. Any other key leaves the zoom as it is.
func zoomStep(now float64, key uint) float64 {
	steps := []float64{0.5, 0.67, 0.8, 0.9, 1, 1.1, 1.25, 1.5, 1.75, 2, 2.5, 3}
	switch key {
	case 0xBB, 0x6B: // the plus keys
		for _, s := range steps {
			if s > now+0.01 {
				return s
			}
		}
	case 0xBD, 0x6D: // the minus keys
		for _, s := range slices.Backward(steps) {
			if s < now-0.01 {
				return s
			}
		}
	case 0x30, 0x60: // zero
		return 1
	}
	return now
}
