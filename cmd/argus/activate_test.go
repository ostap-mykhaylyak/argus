//go:build windows

package main

import "testing"

func TestHostFromURL(t *testing.T) {
	cases := []struct {
		in, id string
		ok     bool
	}{
		{"argus://show/0a1b2c3d4e5f6a7b", "0a1b2c3d4e5f6a7b", true},
		{"argus://show/", "", true},
		{"argus://show", "", true},
		{"ARGUS://SHOW/ABC", "abc", true},
		{"argus://show/../../etc", "", true},
		{"argus://delete/abc", "", false},
		{"https://example.com", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		id, ok := hostFromURL(c.in)
		if id != c.id || ok != c.ok {
			t.Errorf("%q → %q %v, want %q %v", c.in, id, ok, c.id, c.ok)
		}
	}
	if got := showURL("bad id"); got != "argus://show" {
		t.Errorf("showURL with bad id = %q", got)
	}
}
