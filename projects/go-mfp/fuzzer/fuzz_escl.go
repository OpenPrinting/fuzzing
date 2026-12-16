package fuzzer

import (
	"bytes"
	"testing"

	"github.com/OpenPrinting/go-mfp/proto/escl"
	"github.com/OpenPrinting/go-mfp/util/xmldoc"
)

// FuzzESCL fuzzes the eSCL XML documents: the ones the client receives
// from the scanner and ScanSettings, which the server receives from the
// client. The root element selects the decoder.
func FuzzESCL(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		root, err := xmldoc.Decode(escl.NsMap, bytes.NewReader(data))
		if err != nil {
			return
		}

		switch root.Name {
		case escl.NsScan + ":ScannerCapabilities":
			xmlRoundTrip(t, escl.NsMap, root, escl.DecodeScannerCapabilities,
				(*escl.ScannerCapabilities).ToXML)
		case escl.NsScan + ":ScanSettings":
			xmlRoundTrip(t, escl.NsMap, root, escl.DecodeScanSettings,
				(*escl.ScanSettings).ToXML)
		case escl.NsScan + ":ScannerStatus":
			xmlRoundTrip(t, escl.NsMap, root, escl.DecodeScannerStatus,
				(*escl.ScannerStatus).ToXML)
		case escl.NsScan + ":ScanImageInfo":
			xmlRoundTrip(t, escl.NsMap, root, escl.DecodeScanImageInfo,
				(*escl.ScanImageInfo).ToXML)
		case escl.NsScan + ":ScanBufferInfo":
			xmlRoundTrip(t, escl.NsMap, root, escl.DecodeScanBufferInfo,
				(*escl.ScanBufferInfo).ToXML)
		}
	})
}
