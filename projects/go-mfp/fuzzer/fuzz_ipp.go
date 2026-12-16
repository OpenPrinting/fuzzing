package fuzzer

import (
	"testing"

	"github.com/OpenPrinting/go-mfp/proto/ipp"
	"github.com/OpenPrinting/goipp"
)

// FuzzIPPAttributes fuzzes decoding of IPP printer and job attributes
// into go-mfp's typed structures, as the client does with responses
// from the printer.
func FuzzIPPAttributes(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		var msg goipp.Message
		if msg.DecodeBytes(data) != nil {
			return
		}

		opt := &ipp.DecoderOptions{}
		ipp.DecodePrinterAttributes(msg.Printer, opt)
		ipp.DecodeJobDescriptionAndStatus(msg.Job, opt)
		ipp.DecodeJobTemplate(msg.Job, opt)
		ipp.DecodeDocumentStatusAttributes(msg.Document, opt)
	})
}
