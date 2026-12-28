package main

import (
	"testing"
)

// FuzzEsclService fuzzes the handling of the scanner's eSCL
// ScannerCapabilities XML (EsclService and esclCapsDecoder).
func FuzzEsclService(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		info, client := fuzzDevice(data)

		var services DNSSdServices
		log := fuzzLog()
		EsclService(log, &services, 60000, info, nil, client)
		log.Commit()

		for _, svc := range services {
			checkTxt(t, svc)
		}
	})
}
