#!/bin/bash -eu

mkdir -p $SRC/ipp-usb/fuzzer
# Copy the fuzzers in as _test.go files: the coverage build compiles them
# with "go test -c", which ignores non-test files and produces no binary.
for f in $SRC/fuzzing/projects/ipp-usb/fuzzer/*.go; do
  cp "$f" "$SRC/ipp-usb/fuzzer/$(basename "$f" .go)_test.go"
done

# Create seed corpus (zip)
mkdir -p $WORK/usb_ipp_seed_corpus
if [ -d "$SRC/fuzzing/projects/ipp-usb/seeds" ]; then
    find $SRC/fuzzing/projects/ipp-usb/seeds -name "*.bin" -exec cp {} $WORK/usb_ipp_seed_corpus/ \;
fi
cd $WORK
if [ "$(ls -A usb_ipp_seed_corpus)" ]; then
    zip -r $OUT/fuzz_usb_layer_seed_corpus.zip usb_ipp_seed_corpus/
    zip -r $OUT/fuzz_daemon_integration_seed_corpus.zip usb_ipp_seed_corpus/
fi

mkdir -p $WORK/http_seed_corpus
if [ -d "$SRC/fuzzing/projects/ipp-usb/seeds" ]; then
    find $SRC/fuzzing/projects/ipp-usb/seeds -name "*.txt" -exec cp {} $WORK/http_seed_corpus/ \;
fi
if [ "$(ls -A http_seed_corpus)" ]; then
    zip -r $OUT/fuzz_http_client_seed_corpus.zip http_seed_corpus/
fi

# Build ipp-usb binary
cd $SRC/ipp-usb
go mod tidy
CGO_ENABLED=1 go build -o ipp-usb .


# Build fuzzers
go install github.com/AdamKorcz/go-118-fuzz-build@latest
go get github.com/AdamKorcz/go-118-fuzz-build/testing

compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb/fuzzer FuzzUSBLayer fuzz_usb_layer
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb/fuzzer FuzzHTTPClient fuzz_http_client
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb/fuzzer FuzzDaemonIntegration fuzz_daemon_integration