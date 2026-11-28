#!/usr/bin/env python3
"""Terminal demo for the incremental ROP patch session.

Run from the repository root::

    PYTHONPATH=<capstone> python3 scripts/patch_demo.py

The script never re-scans the whole image after a patch: every batch result
is produced by the bounded window update inside PatchSession.  At the end an
independent full scan over a freshly written image is used solely to prove
the incremental result is exact.
"""

import binascii
import os
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# -I (isolated mode) ignores PYTHONPATH; allow an explicit dependency path.
for extra in os.environ.get("ROPGADGET_DEPS", "").split(os.pathsep):
    if extra:
        sys.path.insert(0, extra)
sys.path.insert(0, ROOT)

from types import SimpleNamespace  # noqa: E402

from ropgadget.binary import Binary  # noqa: E402
from ropgadget.gadgets import Gadgets  # noqa: E402
from ropgadget.options import Options  # noqa: E402
from ropgadget.patchsession import PatchError, PatchSession  # noqa: E402
from ropgadget.rgutils import deleteDuplicateGadgetsKeepingAddresses  # noqa: E402

FIXTURE = os.path.join(ROOT, "test-suite-binaries", "Linux_lib64.so")
DEPTH = 10


def full_scan_oracle(image_path):
    """Reference full scan; used only for the final correctness proof."""
    opts = SimpleNamespace(
        binary=image_path, rawArch=None, rawMode=None, rawEndian=None,
        thumb=False, filter=None, align=None, depth=DEPTH, noinstr=False,
        dump=True, callPreceded=False, multibr=False, all=True,
        set_reg=None, offset=None, badbytes=None, only=None,
        range="0x0-0x0", re=None,
    )
    binary = Binary(opts)
    finder = Gadgets(binary, opts, 0)
    gadgets = []
    for section in binary.getExecSections():
        gadgets += finder.addROPGadgets(section)
    gadgets = Options(
        opts, binary, deleteDuplicateGadgetsKeepingAddresses(gadgets),
    ).getGadgets()
    return sorted((g["vaddr"], bytes(g["bytes"])) for g in gadgets)


def show_diff(diff):
    print("  batch %d: %d added, %d removed, %d bytes sent to the disassembler"
          % (diff["batch"], len(diff["added"]), len(diff["removed"]),
             diff["disasm_bytes"]))
    for gadget in diff["added"][:4]:
        print("    + 0x%016x : %-40s // %s"
              % (gadget["vaddr"], gadget["gadget"],
                 binascii.hexlify(gadget["bytes"]).decode()))
    for gadget in diff["removed"][:4]:
        print("    - 0x%016x : %-40s // %s"
              % (gadget["vaddr"], gadget["gadget"],
                 binascii.hexlify(gadget["bytes"]).decode()))


def main():
    print("=" * 78)
    print("Incremental ROP patch session on %s (depth=%d)"
          % (os.path.basename(FIXTURE), DEPTH))
    print("=" * 78)

    session = PatchSession(FIXTURE, depth=DEPTH)
    segment = session.segments()[0]
    print("executable segment: file 0x%x-0x%x -> vaddr 0x%x"
          % (segment["offset"], segment["offset"] + segment["size"],
             segment["vaddr"]))
    print("initial gadgets (all addresses kept): %d" % len(session.gadgets()))

    offset = 0x10000
    original = session.rawBytes(offset, 16)
    print("\n[1] Create a 'pop rax ; ret' (58 c3) inside one 16-byte region")
    crafted = b"\x58\xc3" + b"\x90" * 14
    show_diff(session.applyPatch([(hex(offset), binascii.hexlify(crafted).decode())]))

    print("\n[2] Erase the new ret (c3 -> 90): the shared-tail gadgets go away")
    erased = b"\x58\x90" + b"\x90" * 14
    show_diff(session.applyPatch([(hex(offset), binascii.hexlify(erased).decode())]))

    print("\n[3] Invalid batch (odd hex length) is rejected atomically")
    try:
        session.applyPatch([(hex(offset), "abc")])
    except PatchError as error:
        print("  rejected: %s" % error)
    print("  gadget count unchanged: %d, batches applied: %d"
          % (len(session.gadgets()), session.batchCount()))

    print("\n[4] Two adjacent ranges in one batch, then restore original bytes")
    batch = [
        (hex(offset), binascii.hexlify(b"\x5f\xc3" + b"\x90" * 6).decode()),
        (hex(offset + 8), binascii.hexlify(b"\x59\xc3" + b"\x90" * 6).decode()),
    ]
    show_diff(session.applyPatch(batch))
    show_diff(session.applyPatch([(hex(offset), binascii.hexlify(original).decode())]))

    final_image = bytearray(open(FIXTURE, "rb").read())
    # Replay every accepted write onto a standalone image for the oracle.
    final_image[offset:offset + 16] = original
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "patched.elf")
        with open(path, "wb") as handle:
            handle.write(bytes(final_image))
        oracle = full_scan_oracle(path)

    current = sorted((g["vaddr"], bytes(g["bytes"])) for g in session.gadgets())
    print("\n[5] Exactness check against an independent full rescan")
    print("  incremental == full scan:", current == oracle)
    print("  final gadget count: %d" % len(current))

    print("\nTotal bytes disassembled by incremental updates: %d over %d calls"
          % (session.disasmCounter().total_bytes,
             session.disasmCounter().total_calls))
    print("(a full scan decodes every candidate in the %d-byte segment)"
          % segment["size"])
    info = session.indexInfo()
    print("\nIncremental index footprint (O(gadgets), no per-section copy):")
    print("  gadget records: %(gadget_records)d across %(indexed_addresses)d "
          "addresses, ~%(approx_record_bytes)d bytes" % info)
    print("  window shape per patch: back_step=%(back_step)d, "
          "terminal_extra=%(terminal_extra)d, prev_lookback=%(prev_lookback)d"
          % info)
    return 0 if current == oracle else 1


if __name__ == "__main__":
    sys.exit(main())
