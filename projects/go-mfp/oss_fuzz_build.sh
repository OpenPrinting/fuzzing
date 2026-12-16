#!/bin/bash -eu

# The fuzzers are copied in as _test.go files: the coverage build uses
# "go test -c", which ignores non-test files.
mkdir -p $SRC/go-mfp/fuzzer
for f in $SRC/fuzzing/projects/go-mfp/fuzzer/*.go; do
  cp "$f" "$SRC/go-mfp/fuzzer/$(basename "$f" .go)_test.go"
done

# Seed corpora, one directory per fuzzer
seeds=$SRC/fuzzing/projects/go-mfp/seeds
for pair in wsd:fuzz_wsd_msg escl:fuzz_escl wsscan:fuzz_wsscan_message \
            ipp:fuzz_ipp_attributes lpd:fuzz_lpd_control_file url:fuzz_transport_url; do
  dir=${pair%%:*}
  fuzzer=${pair#*:}
  zip -j $OUT/${fuzzer}_seed_corpus.zip $seeds/$dir/*
done

# imgconv (used by proto/escl) links libjpeg and libpng. The OSS-Fuzz
# runners don't have them, so link them statically: remove the .so links
# for the coverage build (linked by Go), and use --whole-archive for the
# libFuzzer link, which puts CXXFLAGS before the fuzzer archive.
libdir=/usr/lib/$(uname -m)-linux-gnu
for l in jpeg png png16; do
  rm -f $libdir/lib$l.so
done
static_libs="-ljpeg -lpng16"
export CGO_LDFLAGS="${CGO_LDFLAGS:-} $static_libs -lz -lm"
export CXXFLAGS="$CXXFLAGS -Wl,--whole-archive $static_libs -Wl,--no-whole-archive -lz -lm"

cd $SRC/go-mfp
go mod tidy

go install github.com/AdamKorcz/go-118-fuzz-build@latest
go get github.com/AdamKorcz/go-118-fuzz-build/testing

pkg=github.com/OpenPrinting/go-mfp/fuzzer
compile_native_go_fuzzer_v2 $pkg FuzzWSDMsg fuzz_wsd_msg
compile_native_go_fuzzer_v2 $pkg FuzzESCL fuzz_escl
compile_native_go_fuzzer_v2 $pkg FuzzWSScanMessage fuzz_wsscan_message
compile_native_go_fuzzer_v2 $pkg FuzzIPPAttributes fuzz_ipp_attributes
compile_native_go_fuzzer_v2 $pkg FuzzLPDControlFile fuzz_lpd_control_file
compile_native_go_fuzzer_v2 $pkg FuzzTransportURL fuzz_transport_url
