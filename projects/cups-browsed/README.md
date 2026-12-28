# cups-browsed OSS-Fuzz integration

cups-browsed creates local print queues for printers it finds on the
network. For each printer it fetches the IPP printer attributes, which are
whatever the announcing device sends. When several printers form a cluster,
cups-browsed merges their attributes with its own code before libppd turns
the result into a PPD. Nothing fuzzed this path before.

## Fuzzers

| Target | Code under test |
| --- | --- |
| `fuzz_cups_browsed_cluster` | `get_cluster_attributes()`, `generate_cluster_conflicts()`, `get_cluster_sizes()`, `get_cluster_default_attributes()`, then `ppdCreatePPDFromIPP2()` |

The harness runs that code in-process, with no network, cupsd or Avahi. It
follows the order `create_queue()` uses for a cluster.

`cups-browsed.c` is one file with static functions and its own `main()`, so
the harness `#include`s it and renames `main`. That gives it the real static
functions, so it doesn't need a copy of them.

### What one run does

1. Decode up to three IPP messages from the input and register each one as a
   confirmed printer of the same queue in `remote_printers`.
2. With two or three printers, merge them as `create_queue()` does:
   - `get_cluster_attributes()` builds the union of the printers' keywords,
     MIME types, enums, resolutions, margins, media sizes,
     `media-col-database` and job presets.
   - `generate_cluster_conflicts()` looks for option pairs that no single
     printer in the cluster supports, and turns them into PPD constraints.
   - `get_cluster_sizes()` and `get_cluster_default_attributes()` collect the
     page sizes and choose the defaults.
3. Pass the result to libppd's `ppdCreatePPDFromIPP2()`, which writes the PPD
   file, then delete that file. With one printer, step 2 is skipped and the
   printer's own attributes are used, also as in `create_queue()`.

There is no check on the resulting PPD. The harness looks for memory errors,
leaks, undefined behavior and hangs.

### Coverage

Code regions reached by the seeds alone (cups-browsed f0215db, libppd
0d106a8):

| Function | Regions |
| --- | --- |
| `get_cluster_attributes()` | 30 of 33 |
| `generate_cluster_conflicts()` | 87 of 94 |
| `get_cluster_sizes()` | 46 of 47 |
| `get_cluster_default_attributes()` | 151 of 215 |

In libppd's `ppd-generator.c` they reach 1072 of 2251 lines. DNS-SD
discovery, the HTTP requests to printers and the queue handling in cupsd are
not covered.

### Input format

```
byte 0     number of printers in the cluster (1 + byte % 3)
byte 1     flags: bit 0 = color, bit 1 = duplex (applied to printer 0)
bytes 2... IPP messages, one after another, one per printer
```

Each message is decoded with `ippReadIO()`. Messages that fail
`ippValidateAttributes()` are dropped, the same as
`cfGetPrinterAttributes()` does with responses from the network.

### Seeds

Each seed is the 2-byte header followed by the Get-Printer-Attributes
responses of go-mfp's printer models (`modeling/examples/`), as served by
go-mfp's `mfp-virtual` simulator. Five models are used: HP LaserJet M402dn,
HP LaserJet MFP M426fdn, Kyocera ECOSYS M2040dn, Xerox B235, and
Broken-Supplies-Xerox-B235, a Xerox B235 whose `marker-levels` has 8 values
while the other `marker-*` attributes have 2
([go-mfp#30](https://github.com/OpenPrinting/go-mfp/issues/30)).

| Seeds | Header | Why |
| --- | --- | --- |
| `single-<model>` (5) | 1 printer, color + duplex | One queue per model, without clustering, with both options the PPD generator handles |
| `cluster2-<a>+<b>` (10) | 2 printers, color | Every pair of models, so attributes are merged and conflicts generated between different vendors |
| `cluster3-Kyocera…+Xerox…+Broken…` (1) | 3 printers | The largest cluster the harness builds, including the malformed model |

The request is the one cups-browsed sends: `requested-attributes` =
`all`, `media-col-database`. With `media-col-database` the HP models answer
about 450 KB, more than `max_len`, so for them the script uses the fallback
that `cfGetPrinterAttributes()` also uses: `all` alone.

To regenerate the seeds (needs Python 3 and a go-mfp checkout; this corpus
was made from go-mfp
[fdc19f32](https://github.com/OpenPrinting/go-mfp/commit/fdc19f32)):

```bash
go build -C path/to/go-mfp -o /tmp/mfp-virtual ./cmd/mfp-virtual
cd projects/cups-browsed
python3 seeds/make_seeds.py /tmp/mfp-virtual path/to/go-mfp \
  seeds/fuzz_cups_browsed_cluster
```

The output is deterministic: two runs give identical files.

## Build

`oss_fuzz_build.sh` builds CUPS 2.x, PDFio, libcupsfilters and libppd as
static, instrumented libraries. It then configures cups-browsed to get
`config.h` and the gdbus-generated `cups-notifier.[ch]`, and links the
harness. CUPS 2.5 no longer ships `cups-config`, so the script uses a small
pkg-config shim, the same way cups-browsed's own CI does. GLib, GIO and Avahi
are linked dynamically and copied into `$OUT` with `$ORIGIN` rpaths.

The UBSan build leaves out the `shift` check. CUPS's IPP parser assembles
32-bit values with signed shifts, so nearly every IPP message would stop the
fuzzer there.

To test locally with an OSS-Fuzz checkout:

```bash
python3 infra/helper.py build_image cups-browsed
python3 infra/helper.py build_fuzzers --sanitizer address cups-browsed
python3 infra/helper.py check_build cups-browsed
python3 infra/helper.py run_fuzzer cups-browsed fuzz_cups_browsed_cluster
```

## Bugs found

- Leaks in `check_printer_with_options()` and
  `add_mediadatabase_attributes()`, fixed in
  [cups-browsed#88](https://github.com/OpenPrinting/cups-browsed/pull/88).
  On the same 512 inputs, 478,592 bytes leaked before the fix and 0 after.
- Leaks from cluster list elements being copied twice, fixed in
  [cups-browsed#96](https://github.com/OpenPrinting/cups-browsed/pull/96).
  113 of the 512 inputs leaked before the fix and none after.
- A NULL pointer dereference in libppd's `ppdCreatePPDFromIPP2()` when a
  printer sends two printer-attributes groups,
  [GHSA-fg24-gc9p-h89h](https://github.com/OpenPrinting/libppd/security/advisories/GHSA-fg24-gc9p-h89h),
  fixed in libppd c14a0ad1.
