#!/usr/bin/env python3
#
# Regenerate the seed corpus of fuzz_cups_browsed_cluster.
#
# Each seed is the 2-byte harness header followed by one IPP
# Get-Printer-Attributes response per printer in the cluster. The responses
# come from go-mfp's mfp-virtual simulator, serving the printer models in
# go-mfp's modeling/examples/ directory.
#
# Usage:
#   make_seeds.py MFP_VIRTUAL GO_MFP_DIR OUT_DIR
#
#   MFP_VIRTUAL  the mfp-virtual binary (go-mfp, cmd/mfp-virtual)
#   GO_MFP_DIR   a go-mfp checkout, for modeling/examples/*.py
#   OUT_DIR      where to write the .bin seeds
#
# Only the Python standard library is needed.

import itertools
import os
import re
import struct
import subprocess
import sys
import urllib.request

# The go-mfp models used. Broken-Supplies-Xerox-B235 is a Xerox B235 whose
# marker-levels has 8 values while the other marker-* attributes have 2
# (go-mfp#30), so the corpus starts with one malformed real-world input.
MODELS = [
    "Broken-Supplies-Xerox-B235",
    "HP-LaserJet-M402dn",
    "HP-LaserJet-MFP-M426fdn",
    "Kyocera-ECOSYS-M2040dn",
    "Xerox-B235",
]

# Header byte 1: bit 0 = color, bit 1 = duplex, applied to the first printer.
COLOR = 0x01
DUPLEX = 0x02


def ipp_attr(tag, name, value):
    name = name.encode()
    value = value.encode()
    return (bytes([tag]) + struct.pack(">H", len(name)) + name +
            struct.pack(">H", len(value)) + value)


# fuzz_cups_browsed_cluster.options sets max_len to this.
MAX_LEN = 262144


def get_printer_attributes(host, requested):
    """Send Get-Printer-Attributes and return the raw IPP response."""
    uri = "ipp://%s/ipp/print" % host
    request = (struct.pack(">BBHI", 2, 0, 0x000B, 1) +  # IPP/2.0, op, id 1
               b"\x01" +                                 # operation group
               ipp_attr(0x47, "attributes-charset", "utf-8") +
               ipp_attr(0x48, "attributes-natural-language", "en-us") +
               ipp_attr(0x45, "printer-uri", uri) +
               ipp_attr(0x44, "requested-attributes", requested[0]) +
               b"".join(ipp_attr(0x44, "", r) for r in requested[1:]) +
               b"\x03")                                  # end of attributes
    req = urllib.request.Request("http://%s/ipp/print" % host, data=request,
                                 headers={"Content-Type": "application/ipp"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def capture(mfp_virtual, model_file):
    """Run mfp-virtual for one model and return its IPP response."""
    proc = subprocess.Popen([mfp_virtual, "-m", model_file],
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True)
    try:
        for line in proc.stdout:
            m = re.match(r"\s*http://(localhost:\d+)", line)
            if m:
                # cups-browsed asks for "all" and "media-col-database", and
                # falls back to "all" alone (cfGetPrinterAttributes() in
                # libcupsfilters). With media-col-database the HP models
                # answer ~450 KB, more than max_len; use the fallback when
                # a response is over half of max_len, so that a 2-printer
                # seed still fits.
                host = m.group(1)
                resp = get_printer_attributes(
                    host, ["all", "media-col-database"])
                if len(resp) > MAX_LEN // 2:
                    resp = get_printer_attributes(host, ["all"])
                return resp
        sys.exit("mfp-virtual exited without starting an HTTP server: %s"
                 % model_file)
    finally:
        proc.terminate()
        proc.wait()


def write_seed(out_dir, name, num_printers, flags, responses):
    # Header byte 0 is "number of printers - 1": the harness uses
    # 1 + byte % 3.
    data = bytes([num_printers - 1, flags]) + b"".join(responses)
    with open(os.path.join(out_dir, name + ".bin"), "wb") as f:
        f.write(data)


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: make_seeds.py MFP_VIRTUAL GO_MFP_DIR OUT_DIR")
    mfp_virtual, go_mfp, out_dir = sys.argv[1:]
    os.makedirs(out_dir, exist_ok=True)

    ipp = {}
    for model in MODELS:
        path = os.path.join(go_mfp, "modeling", "examples", model + ".py")
        ipp[model] = capture(mfp_virtual, path)

    # One printer, color and duplex on: the non-cluster path, with every
    # option the PPD generator handles for a single queue.
    for model in MODELS:
        write_seed(out_dir, "single-" + model, 1, COLOR | DUPLEX,
                   [ipp[model]])

    # Every pair of models: merging and conflict generation between two
    # different printers. Color on for the first one.
    for a, b in itertools.combinations(MODELS, 2):
        write_seed(out_dir, "cluster2-%s+%s" % (a, b), 2, COLOR,
                   [ipp[a], ipp[b]])

    # The largest cluster the harness builds: three printers with different
    # vendors, including the malformed one.
    three = ["Kyocera-ECOSYS-M2040dn", "Xerox-B235",
             "Broken-Supplies-Xerox-B235"]
    write_seed(out_dir, "cluster3-" + "+".join(three), 3, 0,
               [ipp[m] for m in three])


if __name__ == "__main__":
    main()
