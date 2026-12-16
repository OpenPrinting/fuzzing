#!/bin/bash -eu

# The fuzzers test unexported code, so they are compiled into the ipp-usb
# package as _test.go files (the coverage build uses "go test -c", which
# needs test files anyway). go-118-fuzz-build can't build a fuzzer for
# "package main", so rename the package; the daemon itself isn't needed.
for f in $SRC/fuzzing/projects/ipp-usb/fuzzer/*.go; do
  cp "$f" "$SRC/ipp-usb/$(basename "$f" .go)_test.go"
done
sed -i 's/^package main$/package ippusb/' $SRC/ipp-usb/*.go

# Seed corpora, one directory per fuzzer
seeds=$SRC/fuzzing/projects/ipp-usb/seeds
for pair in ipp:fuzz_ipp_service escl:fuzz_escl_service \
            device_id:fuzz_device_id_parse uri:fuzz_uri hwid:fuzz_hwid_pattern; do
  dir=${pair%%:*}
  fuzzer=${pair#*:}
  zip -j $OUT/${fuzzer}_seed_corpus.zip $seeds/$dir/*
done

# Link libusb and Avahi statically: the OSS-Fuzz runners don't have them.
# The .so links are removed so the coverage build (linked by Go) picks the
# static libraries. The libFuzzer link puts CXXFLAGS before the fuzzer
# archive, so it needs --whole-archive.
libdir=/usr/lib/$(uname -m)-linux-gnu
for l in usb-1.0 avahi-client avahi-common dbus-1; do
  rm -f $libdir/lib$l.so
done
static_libs="-lusb-1.0 -lavahi-client -lavahi-common -ldbus-1"
shared_libs="-ludev -l:libsystemd.so.0"
export CGO_LDFLAGS="${CGO_LDFLAGS:-} $static_libs $shared_libs"
export CXXFLAGS="$CXXFLAGS -Wl,--whole-archive $static_libs -Wl,--no-whole-archive $shared_libs"

cd $SRC/ipp-usb
go mod tidy

go install github.com/AdamKorcz/go-118-fuzz-build@latest
go get github.com/AdamKorcz/go-118-fuzz-build/testing

compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb FuzzIppService fuzz_ipp_service
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb FuzzEsclService fuzz_escl_service
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb FuzzDeviceIDParse fuzz_device_id_parse
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb FuzzURI fuzz_uri
compile_native_go_fuzzer_v2 github.com/OpenPrinting/ipp-usb FuzzHWIDPattern fuzz_hwid_pattern
