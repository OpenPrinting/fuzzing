# Fuzzing Harness for PAPPL

This directory contains fuzzers for [PAPPL](https://github.com/michaelrsweet/pappl),
the printer application framework that the OpenPrinting printer applications
are built on.  PAPPL is built against libcups 3, and both are linked statically.

## Fuzzers

Each fuzzer targets a parser that reads data from the network or from a printer:

- `fuzz_pappl_snmp`: the SNMPv1 response decoder (`asn1_decode_snmp()` in
  `pappl/snmp.c`).  PAPPL queries printers over SNMP during network discovery
  and supply polling, and any host on the LAN can answer.  The input is one
  UDP datagram (at most 1472 bytes, like `_papplSNMPRead()`).  Decoded names
  are encoded again as the next Get-Next-Request, the way `_papplSNMPWalk()`
  does.
- `fuzz_pappl_device_id`: `papplDeviceParseID()`, the IEEE-1284 device ID
  parser.  Device IDs come from USB descriptors and from SNMP replies.
- `fuzz_pappl_form`: `papplClientGetForm()`, the web interface form parser.
  The input is sent as a real HTTP POST over a local socket and read through
  `httpRead()`.  Byte 0 selects `application/x-www-form-urlencoded` (bit 0
  clear) or `multipart/form-data` (bit 0 set); for multipart, byte 1 is the
  boundary length and the boundary follows.

The seed corpora were generated for this project: SNMP Get-Response packets
for the OIDs PAPPL queries (sysName, hrDeviceType, Printer MIB supplies and
colorants, vendor device ID OIDs), real-world device ID strings, and the
login and printer settings forms of the web interface.

## Bugs found

- Undefined left shifts in `asn1_get_integer()` (any negative INTEGER) and
  `asn1_get_packed()` (OID components wider than 31 bits) in the SNMP decoder.
- `papplClientGetForm()` read past the end of the form data after a trailing
  `%` or `\r`; a 65535-byte urlencoded body ending in `%` read one byte past
  the 64k buffer.

Both are fixed in michaelrsweet/pappl#467.

## Build with OSS-Fuzz locally

```bash
git clone https://github.com/google/oss-fuzz
cd oss-fuzz
# Copy the OSS-Fuzz project files (Dockerfile, build.sh, project.yaml) into
# projects/pappl, then:
python3 infra/helper.py build_image pappl
python3 infra/helper.py build_fuzzers --sanitizer address pappl
python3 infra/helper.py check_build pappl
python3 infra/helper.py run_fuzzer pappl fuzz_pappl_snmp
```

To test changes to this directory before they are merged, mount a local
checkout of this repository over `/src/fuzzing`:

```bash
docker run --rm -e FUZZING_ENGINE=libfuzzer -e SANITIZER=address \
    -e ARCHITECTURE=x86_64 -e FUZZING_LANGUAGE=c \
    -v /path/to/fuzzing:/src/fuzzing -v $PWD/out:/out \
    gcr.io/oss-fuzz/pappl compile
```
