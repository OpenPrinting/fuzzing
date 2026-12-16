package main

import (
	"testing"

	"github.com/OpenPrinting/goipp"
)

// FuzzIppService fuzzes the handling of the printer's Get-Printer-Attributes
// response: IPP decoding, logging, attribute decoding and building the
// DNS-SD TXT record (IppService and ippAttrs.decode).
func FuzzIppService(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		info, client := fuzzDevice(data)

		var services DNSSdServices
		log := fuzzLog()
		IppService(log, &services, 60000, info, &Quirks{}, client)
		log.Commit()

		for _, svc := range services {
			checkTxt(t, svc)
		}

		// IppService rejects IPP error statuses and, by default,
		// malformed responses that the "buggy-ipp-responses" quirk
		// lets through, so decode those here directly.
		var msg goipp.Message
		opts := goipp.DecoderOptions{EnableWorkarounds: true}
		if msg.DecodeBytesEx(data, opts) != nil {
			return
		}

		_, svc := newIppAttrs(msg.Printer).decode(info)
		checkTxt(t, svc)
	})
}
