package main

import (
	"bytes"
	"io/ioutil"
	"net/http"
)

// fuzzTransport is an http.RoundTripper that answers every request
// with the fuzzer input as a 200 OK body, standing in for the printer
// on the other side of the IPP-over-USB connection.
type fuzzTransport struct {
	body []byte
}

func (t fuzzTransport) RoundTrip(rq *http.Request) (*http.Response, error) {
	if rq.Body != nil {
		rq.Body.Close()
	}

	return &http.Response{
		Status:     "200 OK",
		StatusCode: http.StatusOK,
		Proto:      "HTTP/1.1",
		ProtoMajor: 1,
		ProtoMinor: 1,
		Header:     http.Header{},
		Body:       ioutil.NopCloser(bytes.NewReader(t.body)),
		Request:    rq,
	}, nil
}

// fuzzDevice returns the USB device information and an HTTP client
// backed by fuzzTransport.
func fuzzDevice(data []byte) (UsbDeviceInfo, *http.Client) {
	info := UsbDeviceInfo{
		Vendor:       0x03f0,
		Product:      0x0001,
		SerialNumber: "FUZZ0001",
		Manufacturer: "Fuzz",
		ProductName:  "Fuzz Printer",
		BasicCaps: UsbIppBasicCapsPrint | UsbIppBasicCapsScan |
			UsbIppBasicCapsFax,
	}

	return info, &http.Client{Transport: fuzzTransport{data}}
}

// fuzzLog returns a LogMessage that formats everything (so the
// logging of device responses is exercised too) but writes nowhere.
func fuzzLog() *LogMessage {
	return NewLogger().ToNowhere().Begin()
}

// checkTxt fails the test if a TXT record item can't be registered
// with DNS-SD.
func checkTxt(t interface{ Fatalf(string, ...interface{}) }, svc DNSSdSvcInfo) {
	for _, item := range svc.Txt {
		if item.Key == "pdl" && len(item.Key)+1+len(item.Value) > 255 {
			t.Fatalf("%s: pdl TXT item is %d bytes, exceeds 255",
				svc.Type, len(item.Key)+1+len(item.Value))
		}
	}
}
