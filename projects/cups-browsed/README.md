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

`seeds/fuzz_cups_browsed_cluster/` has single printers and 2- and 3-printer
clusters. They're built from the Get-Printer-Attributes responses of the
printer models in go-mfp (HP LaserJet M402dn and MFP M426fdn, Kyocera ECOSYS
M2040dn, Xerox B235, plus one Xerox B235 with broken supply attributes).

## Build

`oss_fuzz_build.sh` builds CUPS 2.x, PDFio, libcupsfilters and libppd as
static, instrumented libraries. It then configures cups-browsed to get
`config.h` and the gdbus-generated `cups-notifier.[ch]`, and links the
harness. CUPS 2.5 no longer ships `cups-config`, so the script uses a small
pkg-config shim, the same way cups-browsed's own CI does. GLib, GIO and Avahi
are linked dynamically and copied into `$OUT` with `$ORIGIN` rpaths.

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
