package fuzzer

import (
	"bytes"
	"testing"

	"github.com/OpenPrinting/go-mfp/util/xmldoc"
)

// xmlRoundTrip checks that a document decoded from XML, encoded and
// decoded again, encodes to the same XML. Comparing encodings rather
// than the decoded values ignores differences such as nil vs. empty
// slices, but still catches data that is lost or changed.
func xmlRoundTrip[T any](t *testing.T, ns xmldoc.Namespace, root xmldoc.Element,
	decode func(xmldoc.Element) (T, error), toXML func(T) xmldoc.Element) {

	v, err := decode(root)
	if err != nil {
		return
	}

	enc := toXML(v).EncodeString(ns)
	root2, err := xmldoc.Decode(ns, bytes.NewReader([]byte(enc)))
	if err != nil {
		t.Fatalf("can't parse re-encoded XML: %s\n%s", err, enc)
	}

	v2, err := decode(root2)
	if err != nil {
		t.Fatalf("can't decode re-encoded XML: %s\n%s", err, enc)
	}

	enc2 := toXML(v2).EncodeString(ns)
	if enc != enc2 {
		t.Fatalf("round trip mismatch:\nfirst:  %s\nsecond: %s", enc, enc2)
	}
}

// checkReEncode is xmlRoundTrip for messages that encode to bytes.
func checkReEncode[T any](t *testing.T, enc []byte,
	decode func([]byte) (T, error), encode func(T) []byte) {

	v2, err := decode(enc)
	if err != nil {
		t.Fatalf("can't decode re-encoded message: %s\n%s", err, enc)
	}

	enc2 := encode(v2)
	if !bytes.Equal(enc, enc2) {
		t.Fatalf("round trip mismatch:\nfirst:  %s\nsecond: %s", enc, enc2)
	}
}
