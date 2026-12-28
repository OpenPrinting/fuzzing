package fuzzer

import (
	"testing"

	"github.com/OpenPrinting/go-mfp/proto/lpd"
)

// FuzzLPDControlFile fuzzes the LPD control file parser, which the LPD
// server runs on data received from the network.
func FuzzLPDControlFile(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		cf, err := lpd.ParseControlFile(data)
		if err != nil {
			return
		}

		cf.Title()
		cf.DataFiles()
	})
}
