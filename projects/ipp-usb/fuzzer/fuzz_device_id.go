package main

import (
	"testing"
)

// FuzzDeviceIDParse fuzzes the IEEE 1284 Device ID parser. The Device ID
// comes from the printer ("printer-device-id").
func FuzzDeviceIDParse(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		devid := DeviceIDParse(string(data))

		for _, rec := range devid.Records {
			if devid.Get(rec.Key) == nil {
				t.Fatalf("Get(%q) can't find its own record", rec.Key)
			}
		}

		devid.Manufacturer()
		devid.Model()
		devid.SerialNumber()
		devid.CommandSet()
	})
}
