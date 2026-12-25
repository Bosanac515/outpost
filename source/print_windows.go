package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"syscall"
	"unsafe"

	"github.com/wailsapp/go-webview2/pkg/edge"
	"golang.org/x/sys/windows"
)

// The report is printed by the same web view that shows the window, so no other program has to start.

// onUI runs a function on the window's thread. printer is the web view's environment. Both are set by openWindow.
var (
	onUI    func(func())
	printer func() (*edge.ICoreWebView2Environment, windows.Handle)
)

func printPDF(ctx context.Context, page []byte) ([]byte, error) {
	if onUI == nil {
		return nil, errors.New("the window isn't open")
	}
	type answer struct {
		pdf []byte
		err error
	}
	got := make(chan answer, 1)
	onUI(func() {
		env, wnd := printer()
		startPrint(env, wnd, string(page), func(b []byte, err error) { got <- answer{b, err} })
	})
	select {
	case r := <-got:
		return r.pdf, r.err
	case <-ctx.Done():
		return nil, errors.New("Windows took too long")
	}
}

// startPrint loads the page in a web view that's never shown and prints it. done is called once.
func startPrint(env *edge.ICoreWebView2Environment, wnd windows.Handle, page string, done func([]byte, error)) {
	var ctl *edge.ICoreWebView2Controller
	var view *edge.ICoreWebView2
	ended := false
	end := func(b []byte, err error) {
		if ended {
			return
		}
		ended = true
		done(b, err)
		onUI(func() { // a web view mustn't be closed from inside its own event
			if view != nil {
				view.Release()
			}
			if ctl != nil {
				invoke(ctl, "Close")
				ctl.Release()
			}
		})
	}
	printed := newReply(func(code, text uintptr) {
		var d struct{ Data string }
		if int32(code) < 0 || text == 0 {
			end(nil, fmt.Errorf("printing failed with code %08x", uint32(code)))
			return
		}
		if err := json.Unmarshal([]byte(windows.UTF16PtrToString(at[uint16](text))), &d); err != nil {
			end(nil, err)
			return
		}
		end(base64.StdEncoding.DecodeString(d.Data))
	})
	loaded := newReply(func(_, _ uintptr) {
		method, _ := windows.UTF16PtrFromString("Page.printToPDF")
		how, _ := windows.UTF16PtrFromString(`{"printBackground":true,"preferCSSPageSize":true}`)
		if err := invoke(view, "CallDevToolsProtocolMethod", ptr(method), ptr(how), ptr(printed)); err != nil {
			end(nil, err)
		}
		runtime.KeepAlive(method)
		runtime.KeepAlive(how)
	})
	ready := newReply(func(code, made uintptr) {
		if int32(code) < 0 || made == 0 {
			end(nil, fmt.Errorf("the page couldn't open, code %08x", uint32(code)))
			return
		}
		ctl = at[edge.ICoreWebView2Controller](made)
		ctl.AddRef()
		ctl.PutBounds(edge.Rect{Left: -3000, Top: -3000, Right: -2000, Bottom: -1800}) // out of sight, but still drawn
		var err error
		if view, err = ctl.GetCoreWebView2(); err != nil {
			end(nil, err)
			return
		}
		var token int64
		if err = invoke(view, "AddNavigationCompleted", ptr(loaded), ptr(&token)); err == nil {
			err = view.NavigateToString(page)
		}
		if err != nil {
			end(nil, err)
		}
	})
	if err := invoke(env, "CreateCoreWebView2Controller", uintptr(wnd), ptr(ready)); err != nil {
		end(nil, err)
	}
}

func ptr[T any](p *T) uintptr { return uintptr(unsafe.Pointer(p)) }

// at reads a pointer that Windows handed over as a number.
func at[T any](p uintptr) *T { return *(**T)(unsafe.Pointer(&p)) }

// invoke calls a web view method the library doesn't wrap. The library's own table
// gives its position, so no slot numbers are typed in here.
func invoke[T any](obj *T, method string, args ...uintptr) error {
	table := reflect.ValueOf(obj).Elem().Field(0)
	f, ok := table.Type().Elem().FieldByName(method)
	if !ok {
		return errors.New("the web view has no " + method)
	}
	call := *(*uintptr)(unsafe.Add(table.UnsafePointer(), f.Offset))
	r, _, _ := syscall.SyscallN(call, append([]uintptr{ptr(obj)}, args...)...)
	runtime.KeepAlive(obj)
	if int32(r) < 0 {
		return fmt.Errorf("%s failed with code %08x", method, uint32(r))
	}
	return nil
}

// reply is a COM object that the web view calls when something finishes.
type reply struct {
	table *[4]uintptr
	done  func(a, b uintptr)
}

var (
	replies    []*reply // never dropped, because the web view may still hold one. Each is a few bytes.
	replyTable = [4]uintptr{
		windows.NewCallback(func(r, id, out uintptr) uintptr { // QueryInterface
			if slices.Contains(replyIDs, *at[windows.GUID](id)) {
				*at[uintptr](out) = r
				return 0
			}
			*at[uintptr](out) = 0
			return 0x80004002 // E_NOINTERFACE
		}),
		windows.NewCallback(func(uintptr) uintptr { return 1 }), // AddRef
		windows.NewCallback(func(uintptr) uintptr { return 1 }), // Release
		windows.NewCallback(func(r *reply, a, b uintptr) uintptr { r.done(a, b); return 0 }),
	}
)

// replyIDs are the interfaces a reply can stand in for: IUnknown, then the handlers for a
// new web view, a loaded page and a finished DevTools command.
var replyIDs = func() (l []windows.GUID) {
	for _, s := range []string{"{00000000-0000-0000-C000-000000000046}", "{6C4819F3-C9B7-4260-8127-C9F5BDE7F68C}", "{D33A35BF-1C49-4F98-93AB-006E0533FE1C}", "{5C4889F0-5EF6-4C5A-952C-D8F1B92D0574}"} {
		id, err := windows.GUIDFromString(s)
		if err != nil {
			panic(err)
		}
		l = append(l, id)
	}
	return l
}()

func newReply(done func(a, b uintptr)) *reply {
	r := &reply{&replyTable, done}
	replies = append(replies, r)
	return r
}
