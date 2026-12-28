# Fuzzing Harness for ipp-usb

This directory contains fuzzers for the [`ipp-usb`](https://github.com/OpenPrinting/ipp-usb) project.

They target the code that parses data coming from the USB device. ipp-usb is
`package main`, so the fuzzers can't import it: `oss_fuzz_build.sh` copies
them into the ipp-usb source directory as `_test.go` files and renames the
package. The IPP and eSCL fuzzers use an in-process `http.RoundTripper` that
returns the fuzzer input as the device's response, so no sockets or USB
devices are involved.

## Fuzzers

- `FuzzIppService` (`fuzz_ipp_service`): the device's Get-Printer-Attributes
  response, decoded by `IppService` into the DNS-SD TXT record.
- `FuzzEsclService` (`fuzz_escl_service`): the device's eSCL
  ScannerCapabilities XML, decoded by `EsclService`.
- `FuzzDeviceIDParse` (`fuzz_device_id_parse`): the IEEE 1284 Device ID parser.
- `FuzzURI` (`fuzz_uri`): encoding of the `usb://MFG/MDL?serial=SN` device URI;
  checks that every part decodes back to the original string.
- `FuzzHWIDPattern` (`fuzz_hwid_pattern`): the `VVVV:DDDD` quirks pattern parser.

Seed corpora are in `seeds/<name>/`.

## Run without OSS-Fuzz

```bash
git clone https://github.com/OpenPrinting/ipp-usb
cd ipp-usb
for f in ../fuzzing/projects/ipp-usb/fuzzer/*.go; do
  cp "$f" "./$(basename "$f" .go)_test.go"
done
go test -run '^$' -fuzz '^FuzzIppService$' -fuzztime 60s .
```

This needs the libusb and Avahi development packages, as for building ipp-usb.

## Build with OSS-Fuzz

```bash
git clone https://github.com/google/oss-fuzz
cd oss-fuzz
python3 infra/helper.py build_fuzzers ipp-usb
python3 infra/helper.py run_fuzzer ipp-usb fuzz_ipp_service
```
