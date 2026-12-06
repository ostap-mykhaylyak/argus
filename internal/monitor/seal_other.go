//go:build !windows

package monitor

import "encoding/base64"

// Outside Windows there is no DPAPI; tokens are only encoded. The console
// itself runs on Windows; this exists so the package builds and tests anywhere.
func seal(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	return "plain:" + base64.StdEncoding.EncodeToString([]byte(s)), nil
}

func unseal(s string) (string, error) {
	b, ok, err := sealedBytes(s)
	if !ok || err != nil {
		return s, err
	}
	return string(b), nil
}
