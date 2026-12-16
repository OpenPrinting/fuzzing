package fuzzer

import (
	"bytes"
	"testing"

	"github.com/OpenPrinting/go-mfp/proto/wsscan"
	"github.com/OpenPrinting/go-mfp/util/xmldoc"
)

// decodeWSScan decodes a WS-Scan message from its wire representation.
func decodeWSScan(data []byte) (wsscan.Message, error) {
	root, err := xmldoc.Decode(wsscan.NsMap, bytes.NewReader(data))
	if err != nil {
		return wsscan.Message{}, err
	}

	return wsscan.DecodeMessage(root)
}

// FuzzWSScanMessage fuzzes WS-Scan SOAP messages, received both by the
// client (from the scanner) and by the server (from the client).
func FuzzWSScanMessage(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := decodeWSScan(data)
		if err != nil {
			return
		}

		checkReEncode(t, msg.Encode(), decodeWSScan, wsscan.Message.Encode)
	})
}
