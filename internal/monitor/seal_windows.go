//go:build windows

package monitor

import (
	"encoding/base64"
	"unsafe"

	"golang.org/x/sys/windows"
)

// seal protects a token with DPAPI for the current Windows user.
func seal(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	in := windows.DataBlob{Size: uint32(len(s)), Data: unsafe.SliceData([]byte(s))}
	var out windows.DataBlob
	if err := windows.CryptProtectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return "dpapi:" + base64.StdEncoding.EncodeToString(unsafe.Slice(out.Data, out.Size)), nil
}

func unseal(s string) (string, error) {
	b, ok, err := sealedBytes(s)
	if !ok || err != nil {
		return s, err
	}
	if len(b) == 0 {
		return "", nil
	}
	in := windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(&in, nil, nil, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", err
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	return string(unsafe.Slice(out.Data, out.Size)), nil
}
