//go:build windows

package main

import (
	"errors"
	"fmt"
	"html"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"argus/internal/monitor"
	"argus/internal/proto"
)

// Toast notifications through WinRT, called directly (no PowerShell, no
// cgo). An unpackaged app needs an AppUserModelID registered under
// HKCU\Software\Classes\AppUserModelId to show toasts with its own name and
// icon; the process takes the same ID so Windows ties them together.

const appID = "Argus.Monitor"

var (
	combase  = windows.NewLazySystemDLL("combase.dll")
	pRoInit  = combase.NewProc("RoInitialize")
	pRoAct   = combase.NewProc("RoActivateInstance")
	pRoFact  = combase.NewProc("RoGetActivationFactory")
	pWinStr  = combase.NewProc("WindowsCreateString")
	pWinDel  = combase.NewProc("WindowsDeleteString")
	pSetAUMI = shell32.NewProc("SetCurrentProcessExplicitAppUserModelID")

	iidXmlDocument     = windows.GUID{Data1: 0xF7F3A506, Data2: 0x1E87, Data3: 0x42D6, Data4: [8]byte{0xBC, 0xFB, 0xB8, 0xC8, 0x09, 0xFA, 0x54, 0x94}}
	iidXmlDocumentIO   = windows.GUID{Data1: 0x6CD0E74E, Data2: 0xEE65, Data3: 0x4489, Data4: [8]byte{0x9E, 0xBF, 0xCA, 0x43, 0xE8, 0x7B, 0xA6, 0x37}}
	iidToastMgrStatics = windows.GUID{Data1: 0x50AC103F, Data2: 0xD235, Data3: 0x4598, Data4: [8]byte{0xBB, 0xEF, 0x98, 0xFE, 0x4D, 0x1A, 0x3A, 0xD4}}
	iidToastFactory    = windows.GUID{Data1: 0x04124B20, Data2: 0x82C6, Data3: 0x4229, Data4: [8]byte{0xB1, 0x09, 0xFD, 0x9E, 0xD4, 0x66, 0x2B, 0x53}}
)

// vcall invokes method idx of a COM/WinRT interface pointer.
func vcall(obj uintptr, idx int, args ...uintptr) uintptr {
	vt := **(***[64]uintptr)(unsafe.Pointer(&obj))
	r, _, _ := syscall.SyscallN(vt[idx], append([]uintptr{obj}, args...)...)
	return r
}

func release(obj uintptr) {
	if obj != 0 {
		vcall(obj, 2)
	}
}

func hstring(s string) (uintptr, error) {
	u, err := windows.UTF16FromString(s)
	if err != nil {
		return 0, err
	}
	var h uintptr
	if r, _, _ := pWinStr.Call(uintptr(unsafe.Pointer(&u[0])), uintptr(len(u)-1), uintptr(unsafe.Pointer(&h))); r != 0 {
		return 0, fmt.Errorf("WindowsCreateString: %#x", r)
	}
	return h, nil
}

func hr(name string, r uintptr) error {
	if int32(r) < 0 {
		return fmt.Errorf("%s: HRESULT %#x", name, uint32(r))
	}
	return nil
}

// toaster owns a thread initialised for WinRT and shows toasts on it.
type toaster struct {
	ch       chan notification
	icons    map[uint32]string // notification level → PNG path
	fallback func(notification)
}

// registerAppID tells Windows the name and icon of our toasts.
func registerAppID(iconPath string) error {
	k, _, err := registry.CreateKey(registry.CURRENT_USER, `Software\Classes\AppUserModelId\`+appID, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer k.Close()
	if err := k.SetStringValue("DisplayName", "Argus"); err != nil {
		return err
	}
	return k.SetStringValue("IconUri", iconPath)
}

func newToaster(fallback func(notification)) *toaster {
	pSetAUMI.Call(ptr(utf16p(appID)))
	t := &toaster{ch: make(chan notification, 32), icons: map[uint32]string{}, fallback: fallback}
	if dir, err := monitor.Dir(); err == nil {
		icons := filepath.Join(dir, "icons")
		_ = os.MkdirAll(icons, 0o700)
		for lvl, st := range map[uint32]proto.State{niifError: proto.Critical, niifWarning: proto.Warning, niifInfo: proto.OK} {
			p := filepath.Join(icons, strings.ToLower(st.String())+".png")
			if writeMarkPNG(p, 96, stateColor(st)) == nil {
				t.icons[lvl] = p
			}
		}
		app := filepath.Join(icons, "argus.png")
		if writeMarkPNG(app, 96, colAccent) == nil {
			if err := registerAppID(app); err != nil {
				logf("registering app id: %v", err)
			}
		}
	}
	go t.run()
	return t
}

func (t *toaster) show(n notification) {
	select {
	case t.ch <- n:
	default: // a burst beyond 32 pending toasts is dropped
	}
}

func (t *toaster) run() {
	runtime.LockOSThread()
	initErr := hr("RoInitialize", func() uintptr { r, _, _ := pRoInit.Call(1); return r }()) // multithreaded
	for n := range t.ch {
		err := initErr
		if err == nil {
			err = t.toast(n)
		}
		if err != nil {
			logf("toast failed, using a balloon: %v", err)
			t.fallback(n)
		}
	}
}

func (t *toaster) xml(n notification) string {
	esc := html.EscapeString
	lines := strings.SplitN(n.body, "\n", 2)
	var b strings.Builder
	fmt.Fprintf(&b, `<toast activationType="protocol" launch="%s"><visual><binding template="ToastGeneric">`, esc(showURL(n.hostID)))
	fmt.Fprintf(&b, `<text>%s</text>`, esc(n.title))
	for _, l := range lines {
		fmt.Fprintf(&b, `<text>%s</text>`, esc(l))
	}
	if p, ok := t.icons[n.level&0x0F]; ok {
		u := url.URL{Scheme: "file", Path: "/" + filepath.ToSlash(p)}
		fmt.Fprintf(&b, `<image placement="appLogoOverride" src="%s"/>`, esc(u.String()))
	}
	b.WriteString(`</binding></visual>`)
	if n.level&niifNoSound != 0 {
		b.WriteString(`<audio silent="true"/>`)
	}
	b.WriteString(`</toast>`)
	return b.String()
}

func (t *toaster) toast(n notification) error {
	clsXML, err := hstring("Windows.Data.Xml.Dom.XmlDocument")
	if err != nil {
		return err
	}
	defer pWinDel.Call(clsXML)
	var inspect uintptr
	if r, _, _ := pRoAct.Call(clsXML, uintptr(unsafe.Pointer(&inspect))); hr("activate XmlDocument", r) != nil {
		return hr("activate XmlDocument", r)
	}
	defer release(inspect)

	var docIO, doc uintptr
	if err := hr("QI IXmlDocumentIO", vcall(inspect, 0, uintptr(unsafe.Pointer(&iidXmlDocumentIO)), uintptr(unsafe.Pointer(&docIO)))); err != nil {
		return err
	}
	defer release(docIO)
	xs, err := hstring(t.xml(n))
	if err != nil {
		return err
	}
	defer pWinDel.Call(xs)
	if err := hr("LoadXml", vcall(docIO, 6, xs)); err != nil {
		return err
	}
	if err := hr("QI IXmlDocument", vcall(inspect, 0, uintptr(unsafe.Pointer(&iidXmlDocument)), uintptr(unsafe.Pointer(&doc)))); err != nil {
		return err
	}
	defer release(doc)

	clsToast, err := hstring("Windows.UI.Notifications.ToastNotification")
	if err != nil {
		return err
	}
	defer pWinDel.Call(clsToast)
	var factory uintptr
	if r, _, _ := pRoFact.Call(clsToast, uintptr(unsafe.Pointer(&iidToastFactory)), uintptr(unsafe.Pointer(&factory))); int32(r) < 0 {
		return hr("ToastNotification factory", r)
	}
	defer release(factory)
	var toast uintptr
	if err := hr("CreateToastNotification", vcall(factory, 6, doc, uintptr(unsafe.Pointer(&toast)))); err != nil {
		return err
	}
	defer release(toast)

	clsMgr, err := hstring("Windows.UI.Notifications.ToastNotificationManager")
	if err != nil {
		return err
	}
	defer pWinDel.Call(clsMgr)
	var mgr uintptr
	if r, _, _ := pRoFact.Call(clsMgr, uintptr(unsafe.Pointer(&iidToastMgrStatics)), uintptr(unsafe.Pointer(&mgr))); int32(r) < 0 {
		return hr("ToastNotificationManager", r)
	}
	defer release(mgr)
	id, err := hstring(appID)
	if err != nil {
		return err
	}
	defer pWinDel.Call(id)
	var notifier uintptr
	if err := hr("CreateToastNotifierWithId", vcall(mgr, 7, id, uintptr(unsafe.Pointer(&notifier)))); err != nil {
		return err
	}
	defer release(notifier)
	if notifier == 0 {
		return errors.New("no toast notifier")
	}
	return hr("Show", vcall(notifier, 6, toast))
}
