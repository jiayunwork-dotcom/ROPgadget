"""Tests for the incremental ROP patch session.

A PatchSession opens one ELF x86-64 little-endian image, accepts repeated
equal-length byte replacement batches by *file offset* and maintains the ROP
gadget set incrementally instead of re-scanning the whole image.

Every correctness assertion is cross-checked against an independent oracle:
the classic full-section Gadgets scan run over a freshly written patched
image.  The patch session itself never performs that full comparison when
delivering a result; the oracle lives only in these tests.

Run from the repository root with::

    PYTHONPATH=<capstone+pytest> python3 -m pytest tests/test_patch_session.py -v
"""

import binascii
import os
import subprocess
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from types import SimpleNamespace  # noqa: E402

from ropgadget.binary import Binary  # noqa: E402
from ropgadget.gadgets import Gadgets  # noqa: E402
from ropgadget.loaders.elf import ELF  # noqa: E402
from ropgadget.options import Options  # noqa: E402
from ropgadget.patchsession import PatchError, PatchSession  # noqa: E402
from ropgadget.rgutils import deleteDuplicateGadgetsKeepingAddresses  # noqa: E402

FIXTURE_X64 = os.path.join(ROOT, "test-suite-binaries", "elf-Linux-x64")
FIXTURE_LIB64 = os.path.join(ROOT, "test-suite-binaries", "Linux_lib64.so")
WRAPPER = os.path.join(ROOT, "ROPgadget.py")


# ---------------------------------------------------------------------------
# Independent oracle: classic full scan over a patched image on disk
# ---------------------------------------------------------------------------

def full_scan(image_path, depth=10, align=None, multibr=False,
              callPreceded=False, mnemonic_filter=None, offset=None,
              badbytes=None, only=None, expr_range="0x0-0x0", re_expr=None):
    """The reference implementation: a complete, non-incremental scan."""
    off = int(offset, 16) if offset else 0
    opts = SimpleNamespace(
        binary=image_path, rawArch=None, rawMode=None, rawEndian=None,
        thumb=False, filter=mnemonic_filter, align=align, depth=depth,
        noinstr=False, dump=True, callPreceded=callPreceded,
        multibr=multibr, all=True, set_reg=None, offset=offset,
        badbytes=badbytes, only=only, range=expr_range, re=re_expr,
    )
    binary = Binary(opts)
    finder = Gadgets(binary, opts, off)
    gadgets = []
    for section in binary.getExecSections():
        gadgets += finder.addROPGadgets(section)
    gadgets = deleteDuplicateGadgetsKeepingAddresses(gadgets)
    gadgets = Options(opts, binary, gadgets).getGadgets()
    return sorted((g["vaddr"], bytes(g["bytes"]), g["gadget"]) for g in gadgets)


def write_patched(tmp_path, source, writes, name="patched.elf"):
    """Write a new image with (offset, data) writes applied; returns path."""
    image = bytearray(open(source, "rb").read())
    for offset, data in writes:
        image[offset:offset + len(data)] = data
    path = os.path.join(str(tmp_path), name)
    with open(path, "wb") as handle:
        handle.write(bytes(image))
    return path


def session_keys(session):
    return sorted((g["vaddr"], bytes(g["bytes"]), g["gadget"])
                  for g in session.gadgets())


def hexpatch(data):
    return binascii.hexlify(data).decode("ascii")


# ---------------------------------------------------------------------------
# Clause 1: opening a session, batch submission and query record shape
# ---------------------------------------------------------------------------

def test_session_opens_elf_x64_le_and_indexes_gadgets():
    session = PatchSession(FIXTURE_X64, depth=10)
    gadgets = session.gadgets()
    assert gadgets
    for gadget in gadgets:
        # Every record keeps a virtual address and the raw instruction bytes.
        assert isinstance(gadget["vaddr"], int)
        assert isinstance(gadget["bytes"], (bytes, bytearray)) and gadget["bytes"]
        assert gadget["gadget"]

    # The on-disk fixture really is the little-endian x86-64 ELF we support.
    loader = session._PatchSession__loader  # internal but asserted by design
    assert isinstance(loader, ELF)
    assert session.options().dump is True and session.options().nojop is True


def test_initial_index_equals_full_scan_keeping_all_addresses():
    session = PatchSession(FIXTURE_X64, depth=10)
    assert session_keys(session) == full_scan(FIXTURE_X64)


def test_batch_returns_current_set_and_this_batch_diff(tmp_path):
    raw = open(FIXTURE_X64, "rb").read()
    offset = 0x5000
    new = b"\x58\xc3"  # pop rax ; ret
    session = PatchSession(FIXTURE_X64, depth=10)
    before = session_keys(session)

    diff = session.applyPatch([(hex(offset), hexpatch(new))])
    assert diff["batch"] == 1
    assert diff["patched"] == [(offset, new)]

    added_vaddrs = {g["vaddr"] for g in diff["added"]}
    assert 0x400000 + offset in added_vaddrs
    # Removed/added are computed against the sets immediately around this batch.
    assert all(g["vaddr"] not in {x[0] for x in before} or
               g["bytes"] not in {x[1] for x in before} for g in diff["added"])

    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, new)])
    assert session_keys(session) == full_scan(oracle_path)

    # The current query still carries virtual addresses and raw bytes.
    crafted = next(g for g in session.gadgets() if g["vaddr"] == 0x400000 + offset)
    assert crafted["bytes"] == new and crafted["gadget"] == "pop rax ; ret"


# ---------------------------------------------------------------------------
# Clause 2: patches only touch file-backed executable bytes and bad batches
# are rejected atomically
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("bad_batch", [
    [],                                     # empty batch
    [("0x1000", "zz")],                     # invalid hex
    [("0x1000", "abc")],                    # odd-length hex
    [("0x1000", "")],                       # empty payload
    [(-1, "90")],                           # negative offset
    [("not-an-offset", "90")],              # non-numeric offset
    [("0x1000", 0x90)],                     # payload not a hex string
    [("0xffffffffffff", "90")],             # beyond the file
    [("0x2000", "9090"), ("0x2001", "9090")],  # overlapping ranges
])
def test_invalid_batches_are_rejected_and_state_unchanged(bad_batch):
    session = PatchSession(FIXTURE_X64, depth=10)
    snapshot = session_keys(session)
    with pytest.raises(PatchError):
        session.applyPatch(bad_batch)
    # Session continues; gadget query and image bytes are unchanged.
    assert session_keys(session) == snapshot
    assert session.batchCount() == 0
    assert session.lastDiff() is None


def test_patch_outside_executable_segment_is_rejected():
    session = PatchSession(FIXTURE_LIB64, depth=10)
    tail = os.path.getsize(FIXTURE_LIB64) - 8
    with pytest.raises(PatchError):
        session.applyPatch([(hex(tail), "90" * 8)])


def test_only_little_endian_elf_x86_64_is_supported():
    x86 = os.path.join(ROOT, "test-suite-binaries", "elf-Linux-x86")
    arm64 = os.path.join(ROOT, "test-suite-binaries", "elf-ARM64-bash")
    raw = os.path.join(ROOT, "test-suite-binaries", "raw-x86.raw")
    for path in (x86, arm64, raw):
        with pytest.raises(PatchError):
            PatchSession(path, depth=10)
    with pytest.raises(PatchError):
        PatchSession(FIXTURE_X64, depth=1)  # depth must be >= 2


def test_noop_batch_writing_identical_bytes_has_empty_diff():
    raw = open(FIXTURE_X64, "rb").read()
    session = PatchSession(FIXTURE_X64, depth=10)
    before = session_keys(session)
    diff = session.applyPatch(
        [("0x1000", hexpatch(raw[0x1000:0x1004]))])
    assert diff["added"] == [] and diff["removed"] == []
    assert session_keys(session) == before
    assert session.batchCount() == 1  # the batch was still processed


def test_adjacent_non_overlapping_ranges_accepted_together(tmp_path):
    session = PatchSession(FIXTURE_X64, depth=10)
    offset = 0x4000
    writes = [(offset, b"\x58\xc3" + b"\x90" * 6),
              (offset + 8, b"\x5f\xc3" + b"\x90" * 6)]
    diff = session.applyPatch(
        [(hex(off), hexpatch(data)) for off, data in writes])
    assert diff["batch"] == 1
    oracle_path = write_patched(tmp_path, FIXTURE_X64, writes)
    assert session_keys(session) == full_scan(oracle_path)


def test_rejected_batch_does_not_mutate_image_bytes():
    raw = open(FIXTURE_X64, "rb").read()
    session = PatchSession(FIXTURE_X64, depth=10)
    with pytest.raises(PatchError):
        # Second range overlaps the first, so the whole batch must be dropped.
        session.applyPatch([("0x3000", "9090"), ("0x3001", "9090")])
    assert raw[0x3000:0x3002] == bytes(session.rawBytes(0x3000, 2))


# ---------------------------------------------------------------------------
# Clause 3: incremental results equal a full scan over the current bytes,
# covering created/erased rets, mid-instruction edits and adjacent patches
# ---------------------------------------------------------------------------

def test_creating_a_ret_matches_full_rescan(tmp_path):
    offset = 0x1000
    raw = open(FIXTURE_X64, "rb").read()
    patched = bytearray(raw[offset:offset + 16])
    patched[7] = 0xc3
    patched[8] = 0x90
    session = PatchSession(FIXTURE_X64, depth=10)
    session.applyPatch([(hex(offset), hexpatch(bytes(patched)))])
    oracle_path = write_patched(
        tmp_path, FIXTURE_X64, [(offset, bytes(patched))])
    assert session_keys(session) == full_scan(oracle_path)


def test_erasing_an_existing_ret_matches_full_rescan(tmp_path):
    raw = open(FIXTURE_X64, "rb").read()
    ret_offset = raw.index(b"\xc3")
    session = PatchSession(FIXTURE_X64, depth=10)
    diff = session.applyPatch([(hex(ret_offset), "90")])
    assert diff["removed"], "erasing a ret must remove at least one gadget"
    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(ret_offset, b"\x90")])
    assert session_keys(session) == full_scan(oracle_path)


def test_mid_instruction_edit_matches_full_rescan(tmp_path):
    # Patch a byte in the middle of an existing instruction stream without
    # touching any terminal byte; re-synchronisation must still be exact.
    offset = 0xb000
    patch = b"\xe8\x11\x22\x33\x44\x58\xc3" + b"\x90" * 9
    session = PatchSession(FIXTURE_X64, depth=10, multibr=True)
    session.applyPatch([(hex(offset), hexpatch(patch))])
    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, patch)])
    assert session_keys(session) == full_scan(oracle_path, multibr=True)


def test_many_random_batches_always_match_the_oracle(tmp_path):
    import random
    random.seed(0xC0FFEE)
    session = PatchSession(FIXTURE_X64, depth=10)
    segment = session.segments()[0]
    lo, hi = segment["offset"], segment["offset"] + segment["size"]
    writes = []
    for _ in range(12):
        size = random.randint(1, 16)
        offset = random.randrange(lo, hi - size)
        if random.random() < 0.4:  # frequently restore original bytes
            data = open(FIXTURE_X64, "rb").read()[offset:offset + size]
        else:
            data = bytes(random.randrange(256) for _ in range(size))
        session.applyPatch([(hex(offset), hexpatch(data))])
        writes.append((offset, data))
    oracle_path = write_patched(tmp_path, FIXTURE_X64, writes)
    assert session_keys(session) == full_scan(oracle_path)


# ---------------------------------------------------------------------------
# Clause 4: loader mapping, candidate decoding and result index share one
# patch fact; Options filters act on the updated addresses/instructions
# ---------------------------------------------------------------------------

def test_file_offset_to_vaddr_mapping_follows_the_elf_loader():
    session = PatchSession(FIXTURE_X64, depth=10)
    # The fixture maps file offset 0 to vaddr 0x400000 in its exec segment.
    assert session.fileOffsetToVaddr(0x1234) == 0x401234
    assert session.vaddrToFileOffset(0x401234) == 0x1234


def test_badbytes_filter_uses_the_new_addresses(tmp_path):
    offset = 0x5000
    new_vaddr = 0x400000 + offset
    banned = "%02x" % (new_vaddr & 0xff)
    session = PatchSession(FIXTURE_X64, depth=10, badbytes=banned)
    session.applyPatch([(hex(offset), "58c3")])
    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, b"\x58\xc3")])
    assert session_keys(session) == full_scan(oracle_path, badbytes=banned)
    assert all((g["vaddr"] & 0xff) != int(banned, 16) for g in session.gadgets())
    assert all(g["vaddr"] != new_vaddr for g in session.gadgets())


def test_offset_shifts_new_gadget_addresses(tmp_path):
    offset = 0x5000
    session = PatchSession(FIXTURE_X64, depth=10, offset="0x1000")
    diff = session.applyPatch([(hex(offset), "58c3")])
    new_vaddr = 0x400000 + offset + 0x1000
    assert any(g["vaddr"] == new_vaddr for g in diff["added"])
    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, b"\x58\xc3")])
    assert session_keys(session) == full_scan(oracle_path, offset="0x1000")


def test_only_re_range_filters_see_updated_instructions(tmp_path):
    offset = 0x5000
    writes = [(offset, b"\x58\xc3")]
    oracle_path = write_patched(tmp_path, FIXTURE_X64, writes)
    session = PatchSession(FIXTURE_X64, depth=10, only="pop|ret")
    session.applyPatch([(hex(offset), "58c3")])
    assert session_keys(session) == full_scan(oracle_path, only="pop|ret")

    session = PatchSession(FIXTURE_X64, depth=10, re_expr="pop rax")
    session.applyPatch([(hex(offset), "58c3")])
    assert session_keys(session) == full_scan(oracle_path, re_expr="pop rax")

    rng = "0x%x-0x%x" % (0x400000 + offset - 1, 0x400000 + offset + 1)
    session = PatchSession(FIXTURE_X64, depth=10, expr_range=rng)
    session.applyPatch([(hex(offset), "58c3")])
    assert session_keys(session) == full_scan(oracle_path, expr_range=rng)


def test_call_preceded_lookback_reacts_to_patched_preceding_bytes(tmp_path):
    offset = 0xb000
    patch = b"\xe8\x11\x22\x33\x44\x58\xc3" + b"\x90" * 9
    session = PatchSession(FIXTURE_X64, depth=10, callPreceded=True)
    session.applyPatch([(hex(offset), hexpatch(patch))])
    target = 0x400000 + offset + 5
    assert any(g["vaddr"] == target and g["gadget"] == "pop rax ; ret"
               for g in session.gadgets())

    # Break only the preceding call; the call-preceded gadget must disappear.
    broken = b"\x90" + patch[1:]
    session.applyPatch([(hex(offset), hexpatch(broken))])
    assert all(g["vaddr"] != target for g in session.gadgets())
    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, broken)])
    assert session_keys(session) == full_scan(oracle_path, callPreceded=True)


# ---------------------------------------------------------------------------
# Clause 5: modify then restore returns to the initial set; duplicate
# instruction instances at distinct addresses stay independent
# ---------------------------------------------------------------------------

def test_modify_then_restore_returns_to_initial_set(tmp_path):
    raw = open(FIXTURE_X64, "rb").read()
    offset = 0x1000
    original = raw[offset:offset + 16]
    patched = bytearray(original)
    patched[7] = 0xc3
    session = PatchSession(FIXTURE_X64, depth=10)
    initial = session_keys(session)

    first = session.applyPatch([(hex(offset), hexpatch(bytes(patched)))])
    assert first["added"] or first["removed"]
    second = session.applyPatch([(hex(offset), hexpatch(bytes(original)))])
    assert session_keys(session) == initial

    # The restore diff is the exact inverse of the first batch's diff.
    assert {g["vaddr"] for g in second["added"]} == \
        {g["vaddr"] for g in first["removed"]}
    assert {g["vaddr"] for g in second["removed"]} == \
        {g["vaddr"] for g in first["added"]}


def test_natural_duplicate_instances_are_independent():
    # The fixture ships "pop rax ; ret" at both addresses (see the set-reg
    # regression tests).  Erasing one ret must not touch the sibling.
    session = PatchSession(FIXTURE_X64, depth=10)
    texts = {g["vaddr"]: g["gadget"] for g in session.gadgets()}
    assert texts[0x402036] == texts[0x402056] == "pop rax ; ret"

    ret_file_offset = 0x402037 - 0x400000
    diff = session.applyPatch([(hex(ret_file_offset), "90")])
    current = {g["vaddr"]: g for g in session.gadgets()}
    assert 0x402036 not in current
    assert current[0x402056]["gadget"] == "pop rax ; ret"
    removed = {g["vaddr"] for g in diff["removed"]}
    assert 0x402036 in removed and 0x402056 not in removed


def test_synthetic_identical_gadgets_are_independent_and_diff_is_per_batch():
    first, second = 0x6000, 0x7000
    session = PatchSession(FIXTURE_X64, depth=10)
    session.applyPatch([(hex(first), "58c3"), (hex(second), "58c3")])
    current = {g["vaddr"]: g for g in session.gadgets()}
    assert current[0x400000 + first]["gadget"] == "pop rax ; ret"
    assert current[0x400000 + second]["gadget"] == "pop rax ; ret"

    diff = session.applyPatch([(hex(first + 1), "90")])
    current = {g["vaddr"]: g for g in session.gadgets()}
    assert 0x400000 + first not in current
    assert current[0x400000 + second]["gadget"] == "pop rax ; ret"
    # The untouched sibling is neither added nor removed by this batch.
    assert all(g["vaddr"] != 0x400000 + second for g in diff["added"])
    assert all(g["vaddr"] != 0x400000 + second for g in diff["removed"])


# ---------------------------------------------------------------------------
# Clause 6: disassembly budget on Linux_lib64.so, depth 10, one 16-byte range
# ---------------------------------------------------------------------------

def test_lib64_single_16_byte_batch_under_disasm_budget():
    session = PatchSession(FIXTURE_LIB64, depth=10)
    offset = 0x10000
    diff = session.applyPatch(
        [(hex(offset), hexpatch(b"\x58\xc3" + b"\x90" * 14))])
    # After initialisation, this batch feeds the disassembler far less than
    # the 4096-byte ceiling; the whole section is never re-scanned.
    assert diff["disasm_bytes"] <= 4096
    assert diff["disasm_calls"] > 0


def test_lib64_budget_across_many_realistic_edits():
    session = PatchSession(FIXTURE_LIB64, depth=10)
    offset = 0x10000
    worst = 0
    for position in range(16):
        patch = bytearray(b"\x90" * 16)
        patch[position] = 0xc3
        diff = session.applyPatch([(hex(offset), hexpatch(bytes(patch)))])
        worst = max(worst, diff["disasm_bytes"])
    assert worst <= 4096


# ---------------------------------------------------------------------------
# Clause 7: index shape and shared-tail / boundary-straddling candidates
# ---------------------------------------------------------------------------

def test_shared_tail_gadgets_are_both_indexed_and_removed_together(tmp_path):
    offset = 0x8000
    # 59 c3 -> "pop rcx ; ret" at offset and "ret" at offset+1 share the tail.
    patch = b"\x59\xc3" + b"\x90" * 14
    session = PatchSession(FIXTURE_X64, depth=10)
    session.applyPatch([(hex(offset), hexpatch(patch))])
    current = {g["vaddr"]: g for g in session.gadgets()}
    base = 0x400000 + offset
    assert current[base]["gadget"] == "pop rcx ; ret"
    assert current[base + 1]["gadget"] == "ret"

    oracle_path = write_patched(tmp_path, FIXTURE_X64, [(offset, patch)])
    assert session_keys(session) == full_scan(oracle_path)

    diff = session.applyPatch([(hex(offset + 1), "90")])
    current = {g["vaddr"] for g in session.gadgets()}
    assert base not in current and base + 1 not in current
    removed = {g["vaddr"] for g in diff["removed"]}
    assert base in removed and base + 1 in removed


def test_terminal_straddling_patch_boundary_is_found(tmp_path):
    # c2 00 00 ("ret 0") starts one byte before the 16-byte patch and ends
    # inside it: the left window extension must still locate the terminal.
    offset = 0x9000
    session = PatchSession(FIXTURE_X64, depth=10)
    session.applyPatch([(hex(offset - 1), "c2")])
    session.applyPatch([(hex(offset), "0000" + "90" * 14)])
    gadget = next(g for g in session.gadgets()
                  if g["vaddr"] == 0x400000 + offset - 1)
    assert gadget["gadget"].endswith("ret 0")
    assert bytes(gadget["bytes"])[:3] == b"\xc2\x00\x00"

    writes = [(offset - 1, b"\xc2"), (offset, b"\x00\x00" + b"\x90" * 14)]
    oracle_path = write_patched(tmp_path, FIXTURE_X64, writes)
    assert session_keys(session) == full_scan(oracle_path)


def test_index_retains_vaddr_to_records_for_bounded_eviction():
    # The index keeps an address -> records map so eviction never scans the
    # whole gadget table; assert the structure exists and stays consistent.
    session = PatchSession(FIXTURE_X64, depth=10)
    addr_index = session._PatchSession__addrIndex
    index = session._PatchSession__index
    assert len(addr_index) > 1000
    for vaddr, keys in addr_index.items():
        for key in keys:
            assert key in index and key[0] == vaddr


def test_index_info_documents_footprint_and_window_tradeoff():
    session = PatchSession(FIXTURE_X64, depth=10)
    info = session.indexInfo()
    assert info["gadget_records"] == len(session._PatchSession__index)
    assert info["indexed_addresses"] == len(session._PatchSession__addrIndex)
    # depth 10 -> back step 9; longest x86 ROP terminal is 4 bytes -> extra 3.
    assert info["back_step"] == 9 and info["terminal_extra"] == 3
    assert info["approx_record_bytes"] > 0
    # Window width must stay independent of the (much larger) section size.
    segment = session.segments()[0]
    assert info["back_step"] + info["terminal_extra"] < segment["size"] // 1000


def _build_two_segment_elf(path):
    """Write a minimal ET_EXEC x86-64 ELF with two distinct PF_X segments."""
    import struct
    ehdr_size, phdr_size = 64, 56
    a_off, a_sz, a_vaddr = 0x1000, 0x100, 0x400000
    b_off, b_sz, b_vaddr = 0x2000, 0x100, 0x500000
    image = bytearray(b_off + b_sz)
    ehdr = bytearray(64)
    ehdr[0:4] = b"\x7fELF"
    ehdr[4], ehdr[5], ehdr[6] = 2, 1, 1
    struct.pack_into(
        "<HHIQQQIHHHHHH", ehdr, 16, 2, 62, 1, a_vaddr, ehdr_size,
        0, 0, ehdr_size, phdr_size, 2, 0, 0, 0)

    def phdr(off, vaddr, size):
        return struct.pack("<IIQQQQQQ", 1, 5, off, vaddr, vaddr,
                           size, size, 0x1000)

    image[0:64] = ehdr
    image[ehdr_size:ehdr_size + 56] = phdr(a_off, a_vaddr, a_sz)
    image[ehdr_size + 56:ehdr_size + 112] = phdr(b_off, b_vaddr, b_sz)
    image[a_off + 0x40] = 0xc3
    image[b_off + 0x40] = 0xc3
    with open(path, "wb") as handle:
        handle.write(bytes(image))
    return b_off


def test_patches_are_isolated_per_executable_segment(tmp_path):
    path = os.path.join(str(tmp_path), "two-segment.elf")
    b_off = _build_two_segment_elf(path)
    session = PatchSession(path, depth=10)
    assert len(session.segments()) == 2
    # Independent file-offset -> vaddr mapping per segment.
    assert session.fileOffsetToVaddr(0x1040) == 0x400040
    assert session.fileOffsetToVaddr(0x2040) == 0x500040

    before_first = [g for g in session.gadgets() if g["vaddr"] < 0x500000]
    diff = session.applyPatch([(hex(b_off + 0x40), "90")])
    after_first = [g for g in session.gadgets() if g["vaddr"] < 0x500000]
    assert before_first == after_first
    assert all(g["vaddr"] >= 0x500000 for g in diff["removed"])


# ---------------------------------------------------------------------------
# Clause 8: the non-session CLI and the register-targeted chain are unchanged
# ---------------------------------------------------------------------------

def test_command_line_scan_remains_available():
    command = [sys.executable, WRAPPER, "--binary", FIXTURE_X64,
               "--depth", "5", "--silent"]
    process = subprocess.run(command, cwd=ROOT, capture_output=True,
                             text=True, check=False)
    assert process.returncode == 0
    assert "Traceback" not in process.stderr


def test_console_patch_rejection_keeps_the_loop_alive():
    script = (
        "patch_session\n"
        "patch 0x5000 zz\n"          # invalid hex, rejected
        "patch 0x5000 58c3\n"        # next command still works
        "patch_close\n"
        "quit\n"
    )
    command = [sys.executable, WRAPPER, "--console", "--binary", FIXTURE_X64]
    process = subprocess.run(command, cwd=ROOT, input=script,
                             capture_output=True, text=True, check=False)
    assert process.returncode == 0
    assert "Batch rejected" in process.stdout
    assert "Batch 1 applied" in process.stdout
    assert "Patch session closed" in process.stdout


def test_setreg_chain_regression_suite_still_passes():
    # Imported lazily so a missing optional runner does not mask unit tests.
    result = subprocess.run(
        [sys.executable, "-m", "pytest",
         os.path.join(ROOT, "tests", "test_setreg_chain.py"), "-q"],
        cwd=ROOT, capture_output=True, text=True, check=False,
        env=dict(os.environ, PYTHONPATH=os.environ.get("PYTHONPATH", "")),
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert "passed" in result.stdout
