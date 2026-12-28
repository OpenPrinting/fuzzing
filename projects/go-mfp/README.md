# Fuzzing Harness for go-mfp

This directory contains fuzzers for [`go-mfp`](https://github.com/OpenPrinting/go-mfp).
They target the protocol decoders that handle data from the network.

## Fuzzers

- `FuzzWSDMsg` (`fuzz_wsd_msg`): WS-Discovery messages (UDP multicast, so
  anyone on the local network can send them).
- `FuzzESCL` (`fuzz_escl`): eSCL ScannerCapabilities, ScannerStatus,
  ScanImageInfo and ScanBufferInfo (from the scanner) and ScanSettings
  (from the client). The root element selects the decoder.
- `FuzzWSScanMessage` (`fuzz_wsscan_message`): WS-Scan SOAP messages.
- `FuzzIPPAttributes` (`fuzz_ipp_attributes`): IPP printer, job and
  document attributes, decoded into go-mfp's typed structures.
- `FuzzLPDControlFile` (`fuzz_lpd_control_file`): the LPD server's control
  file parser.
- `FuzzTransportURL` (`fuzz_transport_url`): URL and address parsing.

The XML fuzzers also check that a decoded document, encoded and decoded
again, encodes to the same XML, so they catch data that is lost or changed,
not only crashes.

Seed corpora are in `seeds/<name>/`. The eSCL, WS-Scan and IPP seeds
include real device responses from go-mfp's test data.

## Run without OSS-Fuzz

```bash
git clone https://github.com/OpenPrinting/go-mfp
cd go-mfp
mkdir -p fuzzer
for f in ../fuzzing/projects/go-mfp/fuzzer/*.go; do
  cp "$f" "fuzzer/$(basename "$f" .go)_test.go"
done
go test -run '^$' -fuzz '^FuzzWSDMsg$' -fuzztime 60s -fuzzminimizetime 0 ./fuzzer
```

This needs the libjpeg and libpng development packages, as for building
go-mfp. `-fuzzminimizetime 0` avoids long stalls when Go minimizes large
XML inputs.

## Build with OSS-Fuzz

go-mfp is not in OSS-Fuzz yet. With the project files in place:

```bash
python3 infra/helper.py build_fuzzers go-mfp
python3 infra/helper.py run_fuzzer go-mfp fuzz_wsd_msg
```
