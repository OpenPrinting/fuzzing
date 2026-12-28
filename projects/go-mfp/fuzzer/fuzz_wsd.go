package fuzzer

import (
	"testing"

	"github.com/OpenPrinting/go-mfp/proto/wsd"
)

// FuzzWSDMsg fuzzes WS-Discovery messages. They arrive by UDP multicast,
// so anyone on the local network can send them.
func FuzzWSDMsg(f *testing.F) {
	f.Fuzz(func(t *testing.T, data []byte) {
		msg, err := wsd.DecodeMsg(data)
		if err != nil {
			return
		}

		checkReEncode(t, msg.Encode(), wsd.DecodeMsg, wsd.Msg.Encode)
	})
}
