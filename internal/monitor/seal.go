package monitor

import (
	"encoding/base64"
	"strings"
)

// sealedBytes decodes "scheme:base64". ok is false for a value written by hand.
func sealedBytes(s string) (b []byte, ok bool, err error) {
	_, enc, found := strings.Cut(s, ":")
	if !found || !(strings.HasPrefix(s, "dpapi:") || strings.HasPrefix(s, "plain:")) {
		return nil, false, nil
	}
	b, err = base64.StdEncoding.DecodeString(enc)
	return b, true, err
}
