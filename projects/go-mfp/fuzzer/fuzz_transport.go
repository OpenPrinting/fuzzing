package fuzzer

import (
	"testing"

	"github.com/OpenPrinting/go-mfp/transport"
)

// FuzzTransportURL fuzzes the URL and address parsers. URLs come from
// the network too, e.g. WS-Discovery XAddrs and DNS-SD TXT records.
func FuzzTransportURL(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		s := string(data)
		transport.ParseURL(s)
		transport.ParseAddr(s, "")
		transport.ParseAddr(s, "ipp://localhost:631/ipp/print")
	})
}
