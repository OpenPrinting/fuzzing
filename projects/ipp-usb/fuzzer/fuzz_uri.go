package main

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
)

// FuzzURI fuzzes the encoding of the CUPS-compatible device URI
// (usb://MFG/MDL?serial=SN). The three parts come from the device.
// The input is split on NUL bytes into MFG, MDL and SN.
func FuzzURI(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		parts := bytes.SplitN(data, []byte{0}, 3)
		for len(parts) < 3 {
			parts = append(parts, nil)
		}

		u := URI{
			MFG: string(parts[0]),
			MDL: string(parts[1]),
			SN:  string(parts[2]),
		}
		s := u.String()

		// Every part must decode back to what it was.
		rest := strings.TrimPrefix(s, "usb://")
		slash := strings.IndexByte(rest, '/')
		query := strings.Index(rest, "?serial=")
		if slash < 0 || query < slash {
			t.Fatalf("%q: malformed URI", s)
		}

		decoded := []string{
			rest[:slash],
			rest[slash+1 : query],
			rest[query+len("?serial="):],
		}
		want := []string{u.MFG, u.MDL, u.SN}

		for i := range want {
			got, err := url.PathUnescape(decoded[i])
			if err != nil || got != want[i] {
				t.Fatalf("%q: part %d decodes to %q (err %v), want %q",
					s, i, got, err, want[i])
			}
		}
	})
}

// FuzzHWIDPattern fuzzes the VVVV:DDDD pattern parser used by quirks.
func FuzzHWIDPattern(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		p := ParseHWIDPattern(string(data))
		if p == nil {
			return
		}

		if p.Match(p.vid, p.pid) < 0 {
			t.Fatalf("%q doesn't match its own VID:PID", data)
		}
	})
}
