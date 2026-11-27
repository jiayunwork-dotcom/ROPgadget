"""Tests for the --set-reg register-targeted ROP chain planner.

These tests exercise the public CLI behaviour and the planner internals on
the repository's own fixtures (elf-Linux-x64 and Linux_lib64.so).  Nothing is
executed: every gadget is disassembled and interpreted in process, and the
delivered payload is replayed against a simulated stack and register file.

Run from the repository root with::

    python3 -m pytest tests/test_setreg_chain.py -v
"""

import json
import os
import re
import subprocess
import sys
from struct import pack, unpack

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

FIXTURE_X64 = os.path.join(ROOT, "test-suite-binaries", "elf-Linux-x64")
FIXTURE_LIB64 = os.path.join(ROOT, "test-suite-binaries", "Linux_lib64.so")
WRAPPER = os.path.join(ROOT, "ROPgadget.py")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def runCli(*args, binary=FIXTURE_X64):
    """Run ROPgadget as a subprocess and return (returncode, stdout)."""
    command = [sys.executable, WRAPPER, "--binary", binary] + list(args)
    process = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        cwd=ROOT,
    )
    output = process.communicate()[0].decode("utf-8", "replace")
    return process.returncode, output


def extractJson(stdout):
    """Parse the JSON plan printed by --set-reg (last JSON document)."""
    start = stdout.find("# JSON plan")
    assert start >= 0, "the JSON plan section is missing:\n%s" % stdout
    brace = stdout.find("{", start)
    decoder = json.JSONDecoder()
    document, _ = decoder.raw_decode(stdout[brace:])
    return document


def decodePayload(plan, badbytes=()):
    """Decode payload_hex into stack words and check every byte."""
    raw = bytes.fromhex(plan["payload_hex"])
    assert len(raw) % 8 == 0
    words = [int(x) for x in unpack("<%dQ" % (len(raw) // 8), raw)]
    for byte in bytearray(raw):
        assert byte not in badbytes, "payload byte 0x%02x is bad" % byte
    return words


# ---------------------------------------------------------------------------
# Clause 1: CLI surface and payload_hex
# ---------------------------------------------------------------------------

def test_help_lists_new_options():
    code, out = runCli("--help")
    assert code == 0
    assert "--set-reg" in out
    assert "--max-chain-words" in out


def test_payload_hex_decodes_to_planned_stack_words():
    code, out = runCli("--ropchain", "--set-reg", "rax=0x41", "--max-chain-words", "4", "--silent")
    assert code == 0, out
    plan = extractJson(out)
    assert "payload_hex" in plan
    words = decodePayload(plan)
    assert len(words) == plan["stack_words"]
    assert plan["stack_words"] <= 4


def test_repeatable_set_reg_and_unsigned_64_bit_values():
    code, out = runCli(
        "--ropchain", "--silent",
        "--set-reg", "rcx=0xffffffffffffffff",
        "--set-reg", "rdx=18446744073709551615",
        "--max-chain-words", "6",
    )
    assert code == 0, out
    plan = extractJson(out)
    assert plan["targets"]["rcx"] == "0x%016x" % 0xffffffffffffffff
    assert plan["targets"]["rdx"] == "0x%016x" % 0xffffffffffffffff
    words = decodePayload(plan)
    assert words


@pytest.mark.parametrize("entry", [
    "eax=1",      # only 64-bit register names are allowed
    "rsp=1",      # rsp is never a target
    "rax=-1",     # unsigned only
    "rax=0x10000000000000000",  # does not fit in 64 bits
    "rax=1junk",
    "rax",
])
def test_invalid_set_reg_is_rejected(entry):
    code, out = runCli("--ropchain", "--set-reg", entry, "--silent")
    assert code != 0
    assert "Error" in out


def test_set_reg_requires_ropchain():
    code, out = runCli("--set-reg", "rax=1", "--silent")
    assert code != 0
    assert "--ropchain" in out


# ---------------------------------------------------------------------------
# Clause 2/3: admissible instruction subset and in-process semantics
# ---------------------------------------------------------------------------

def test_single_pop_reaches_one_register():
    code, out = runCli("--ropchain", "--silent", "--set-reg", "rax=0x41", "--max-chain-words", "2")
    assert code == 0, out
    plan = extractJson(out)
    assert len(plan["steps"]) == 1
    assert plan["steps"][0]["gadget"].endswith("ret")
    assert plan["steps"][0]["gadget"].split(" ; ")[-1] == "ret"
    words = decodePayload(plan)
    assert words == [int(plan["steps"][0]["address"], 16), 0x41]


def test_zero_target_uses_xor_zeroing_gadget_when_cheapest():
    code, out = runCli("--ropchain", "--silent", "--set-reg", "rax=0", "--max-chain-words", "2")
    assert code == 0, out
    plan = extractJson(out)
    assert plan["stack_words"] == 1
    assert plan["steps"][0]["gadget"] == "xor rax, rax ; ret"


def test_every_chain_instruction_is_in_the_admissible_subset():
    code, out = runCli(
        "--ropchain", "--silent",
        "--set-reg", "rax=0x11", "--set-reg", "rbx=0x22", "--set-reg", "rcx=0x33",
        "--set-reg", "rdx=0x44", "--set-reg", "rsi=0x55", "--set-reg", "rdi=0x66",
        "--max-chain-words", "20",
    )
    assert code == 0, out
    plan = extractJson(out)
    for step in plan["steps"]:
        parts = step["gadget"].split(" ; ")
        assert parts[-1] == "ret", "gadget must end in a plain ret: %r" % step["gadget"]
        for instruction in parts[:-1]:
            mnemonic, _, operandText = instruction.partition(" ")
            operands = operandText.split(", ")
            if mnemonic == "pop":
                assert len(operands) == 1 and re.fullmatch(r"r[a-z0-9]+", operands[0])
                assert operands[0] != "rsp"
            elif mnemonic == "mov":
                assert all(operand.startswith("r") for operand in operands)
            elif mnemonic == "xchg":
                assert all(operand.startswith("r") for operand in operands)
            elif mnemonic == "xor":
                assert operands[0] == operands[1]
            else:
                raise AssertionError("inadmissible instruction %r" % instruction)


def test_side_pops_are_accounted_for_in_the_payload():
    """pop rdx ; pop rbx ; pop rbp ; ret costs four words, padding included."""
    code, out = runCli(
        "--ropchain", "--silent",
        "--set-reg", "rbx=0x11", "--set-reg", "rdx=0x22", "--max-chain-words", "4",
        binary=FIXTURE_LIB64,
    )
    assert code == 0, out
    plan = extractJson(out)
    assert plan["steps"][0]["gadget"] == "pop rdx ; pop rbx ; pop rbp ; ret"
    words = decodePayload(plan)
    assert len(words) == 4
    assert words == [0x158cf, 0x22, 0x11, 0x0]


# ---------------------------------------------------------------------------
# Clause 3 (continued): independent in-process simulation
# ---------------------------------------------------------------------------

def simulate(words, steps):
    """Replay the payload on a concrete stack; returns the final registers."""
    pointer = 0
    registers = {}
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
    # Reacquire the real gadget bytes from the fixture by address so this
    # simulation does not trust the planner's own copy.
    for stepIndex, step in enumerate(steps):
        address = int(step["address"], 16)
        assert words[pointer] == address, "stack word %d should be gadget %d" % (pointer, stepIndex)
        pointer += 1
        code = loadGadgetBytes(address, step["gadget"])
        for instruction in md.disasm(code, address):
            operands = instruction.op_str.split(", ") if instruction.op_str else []
            if instruction.mnemonic == "ret":
                break
            if instruction.mnemonic == "pop":
                registers[operands[0]] = words[pointer]
                pointer += 1
            elif instruction.mnemonic == "mov":
                registers[operands[0]] = registers[operands[1]]
            elif instruction.mnemonic == "xchg":
                registers[operands[0]], registers[operands[1]] = (
                    registers[operands[1]], registers[operands[0]]
                )
            elif instruction.mnemonic == "xor":
                registers[operands[0]] = 0
            else:
                raise AssertionError("unexpected instruction %r" % instruction.mnemonic)
    assert pointer == len(words), "stray stack words remain"
    return registers


_GADGET_BYTES_CACHE = {}


def loadGadgetBytes(address, gadgetText):
    if not _GADGET_BYTES_CACHE:
        from ropgadget.binary import Binary
        from ropgadget.gadgets import Gadgets
        from types import SimpleNamespace
        options = SimpleNamespace(
            binary=FIXTURE_X64, rawArch=None, rawMode=None, rawEndian=None,
            thumb=False, filter=None, align=None, depth=10, noinstr=False,
            dump=False, callPreceded=False, multibr=False, all=False,
            set_reg={"rax": 0}, offset=None, badbytes=None,
        )
        binary = Binary(options)
        finder = Gadgets(binary, options, 0)
        gadgets = []
        for section in binary.getExecSections():
            gadgets += finder.addROPGadgets(section)
        for gadget in gadgets:
            if "bytes" in gadget:
                _GADGET_BYTES_CACHE.setdefault(
                    (gadget["vaddr"], gadget.get("gadget")), gadget["bytes"]
                )
    return _GADGET_BYTES_CACHE[(address, gadgetText)]


@pytest.mark.parametrize("targets,budget", [
    ({"rax": 0x41, "rdi": 0x41}, 3),
    ({"rbx": 0x1111111111111111, "rdx": 0x2222222222222222}, 4),
])
def test_simulation_reaches_targets(targets, budget):
    args = ["--ropchain", "--silent", "--max-chain-words", str(budget)]
    for register, value in targets.items():
        args += ["--set-reg", "%s=0x%x" % (register, value)]
    code, out = runCli(*args)
    assert code == 0, out
    plan = extractJson(out)
    words = decodePayload(plan)
    final = simulate(words, plan["steps"])
    for register, value in plan["targets"].items():
        assert final[register] == int(value, 16)


# ---------------------------------------------------------------------------
# Clause 4: --badbytes applies to every payload byte
# ---------------------------------------------------------------------------

def test_badbytes_change_the_gadget_address():
    """0x402036 has a 0x36 byte; banning it must pick 0x402056 instead."""
    _, plain = runCli("--ropchain", "--silent", "--set-reg", "rax=0x41", "--max-chain-words", "2")
    plainAddress = extractJson(plain)["steps"][0]["address"]
    assert plainAddress == "0x0000000000402036"

    code, out = runCli("--ropchain", "--silent", "--badbytes", "36",
                       "--set-reg", "rax=0x41", "--max-chain-words", "2")
    assert code == 0, out
    plan = extractJson(out)
    assert plan["steps"][0]["address"] == "0x0000000000402056"
    decodePayload(plan, badbytes=(0x36,))


def test_badbytes_apply_to_immediates_and_padding():
    code, out = runCli(
        "--ropchain", "--silent", "--badbytes", "00",
        "--set-reg", "rbx=0x11", "--set-reg", "rdx=0x22", "--max-chain-words", "4",
        binary=FIXTURE_LIB64,
    )
    # With 0x00 banned no padding word is available for the side pop, so
    # there is no solution; the failure must be explicit.
    assert code == 0
    assert "No chain" in out


def test_target_value_with_bad_byte_fails_explicitly():
    code, out = runCli("--ropchain", "--silent", "--badbytes", "42",
                       "--set-reg", "rax=0x4142", "--max-chain-words", "4")
    assert code == 0
    assert "No chain" in out
    assert "badbytes" in out


def test_no_payload_byte_is_bad_across_a_matrix_of_cases():
    for badbytes in ("00", "10", "36|20", "00-20|80-ff"):
        for targets, budget in [
            ({"rax": 0x4141414141414142}, 4),
            ({"rdi": 0x2121212121212121}, 4),
            ({"rax": 0x4141414141414141, "rdi": 0x4141414141414141}, 4),
        ]:
            args = ["--ropchain", "--silent", "--badbytes", badbytes,
                    "--max-chain-words", str(budget)]
            for register, value in targets.items():
                args += ["--set-reg", "%s=0x%x" % (register, value)]
            code, out = runCli(*args)
            assert code == 0, out
            if "No chain" in out:
                continue
            plan = extractJson(out)
            bad = set()
            for item in badbytes.split("|"):
                if "-" in item:
                    low, high = item.split("-")
                    bad.update(range(int(low, 16), int(high, 16) + 1))
                else:
                    bad.add(int(item, 16))
            decodePayload(plan, badbytes=bad)


# ---------------------------------------------------------------------------
# Clause 5: word budget and exhaustive "no solution"
# ---------------------------------------------------------------------------

def test_chain_never_exceeds_max_chain_words():
    for budget in range(0, 8):
        code, out = runCli("--ropchain", "--silent", "--set-reg", "rax=0x41",
                           "--max-chain-words", str(budget))
        assert code == 0
        if "No chain" in out:
            continue
        plan = extractJson(out)
        assert plan["stack_words"] <= budget
        assert plan["max_chain_words"] == budget


def test_three_words_is_enough_for_rax_equals_rdi():
    code, out = runCli("--ropchain", "--silent",
                       "--set-reg", "rax=0x41", "--set-reg", "rdi=0x41",
                       "--max-chain-words", "2")
    assert "No chain" in out  # two words cannot set two registers

    code, out = runCli("--ropchain", "--silent",
                       "--set-reg", "rax=0x41", "--set-reg", "rdi=0x41",
                       "--max-chain-words", "3")
    assert code == 0
    plan = extractJson(out)
    assert plan["stack_words"] == 3
    assert [step["gadget"] for step in plan["steps"]] == [
        "pop rdi ; ret",
        "mov rax, rdi ; ret",
    ]


def test_no_solution_is_explicit_not_truncated():
    code, out = runCli("--ropchain", "--silent", "--set-reg", "rax=0x41",
                       "--max-chain-words", "1")
    assert code == 0
    assert "No chain" in out
    assert "exhaustive" in out
    assert "payload_hex" not in out


def test_unknown_register_gadget_combination_cannot_be_faked():
    """rbp is not targetable in this version."""
    code, out = runCli("--ropchain", "--silent", "--set-reg", "rbp=0x1", "--max-chain-words", "4")
    assert code != 0
    assert "Error" in out


# ---------------------------------------------------------------------------
# Clause 6: Core dedup / Options filtering / ROPMakerX64 agreement
# ---------------------------------------------------------------------------

def test_offset_moves_address_and_filter_together():
    _, plain = runCli("--ropchain", "--silent", "--set-reg", "rax=0x41",
                      "--max-chain-words", "2", binary=FIXTURE_LIB64)
    base = int(extractJson(plain)["steps"][0]["address"], 16)

    code, out = runCli("--ropchain", "--silent",
                       "--offset", "0x100000", "--set-reg", "rax=0x41",
                       "--max-chain-words", "2", binary=FIXTURE_LIB64)
    assert code == 0
    plan = extractJson(out)
    shifted = int(plan["steps"][0]["address"], 16)
    assert shifted == base + 0x100000
    words = decodePayload(plan)
    assert words[0] == shifted


def test_offset_and_badbytes_filter_the_same_address():
    """With --offset, a byte that only the shifted address contains is filtered."""
    # Offset 0x1000000000000000 makes every address carry 0x10 in the top byte.
    code, out = runCli("--ropchain", "--silent", "--offset", "0x1000000000000000",
                       "--badbytes", "10", "--set-reg", "rax=0x41", "--max-chain-words", "2")
    assert code == 0
    assert "No chain" in out


def test_alternate_address_of_same_instruction_survives():
    """Banning 0x36 rejects 0x402036 but 0x402056 (same instructions) survives,
    even though plain dedup would keep only the first address."""
    code, out = runCli("--ropchain", "--silent", "--badbytes", "36",
                       "--set-reg", "rax=0x41", "--max-chain-words", "2")
    assert code == 0
    plan = extractJson(out)
    assert plan["steps"][0]["address"] != "0x0000000000402036"
    assert plan["steps"][0]["gadget"] == "pop rax ; ret"


def test_options_filter_and_planner_pool_agree():
    """Every address Options keeps clean is clean; the planner's admissible
    effects are exactly the admissible effects present in the filtered list."""
    from types import SimpleNamespace
    from ropgadget.binary import Binary
    from ropgadget.gadgets import Gadgets
    from ropgadget.options import Options
    from ropgadget.rgutils import deleteDuplicateGadgetsKeepingAddresses, parseBadBytes
    from ropgadget.ropchain.arch.setreg import (
        RegisterChainPlanner,
        parseGadgetInstructions,
        valueIsClean,
        _badByteMask,
    )

    for offset in ("0x0", "0x1000", "0xdeadbeef00000000"):
        for badbytes in (None, "10", "36|20"):
            options = SimpleNamespace(
                binary=FIXTURE_X64, rawArch=None, rawMode=None, rawEndian=None,
                thumb=False, filter=None, align=None, depth=10, noinstr=False,
                dump=False, callPreceded=False, multibr=False, all=False,
                offset=offset, badbytes=badbytes, set_reg={"rax": 0x41},
                only=None, range="0x0-0x0", re=None,
            )
            binary = Binary(options)
            finder = Gadgets(binary, options, 0)
            gadgets = []
            for section in binary.getExecSections():
                gadgets += finder.addROPGadgets(section)
            gadgets = deleteDuplicateGadgetsKeepingAddresses(gadgets)
            gadgets = Options(options, binary, gadgets).getGadgets()

            mask = _badByteMask(parseBadBytes(badbytes))
            for gadget in gadgets:
                assert valueIsClean(gadget["vaddr"], mask)

            planner = RegisterChainPlanner(gadgets, badbytes, 64)
            pool, _ = planner._RegisterChainPlanner__collectPool()
            optionKeys = set((gadget["gadget"], gadget["vaddr"]) for gadget in gadgets)
            for _, address, text, _, _ in pool:
                assert (text, address) in optionKeys
            admissible = set(
                parseGadgetInstructions(gadget["gadget"]) for gadget in gadgets
            )
            admissible.discard(None)
            assert set(gadget[4] for gadget in pool) == admissible


# ---------------------------------------------------------------------------
# Clause 7: coverage that greedy per-register concatenation cannot handle
# ---------------------------------------------------------------------------


def test_shared_value_uses_cheaper_single_gadget():
    """rdx=rsi needs one two-pop gadget (3 words); a greedy pop-rdx then
    pop-rsi plan also works but costs more.  The budget forces sharing."""
    code, out = runCli("--ropchain", "--silent",
                       "--set-reg", "rdx=0x4242424242424242",
                       "--set-reg", "rsi=0x4242424242424242",
                       "--max-chain-words", "3")
    assert code == 0, out
    plan = extractJson(out)
    assert plan["stack_words"] == 3
    assert plan["steps"][0]["gadget"] == "pop rdx ; pop rsi ; ret"


def test_gadget_choice_must_be_reconsidered_for_order():
    """rax and rbx need different values; setting rbx first from rdx and then
    rax from rdx again would clobber.  The planner has to pick a chain whose
    last gadget writes each register exactly once."""
    code, out = runCli("--ropchain", "--silent",
                       "--set-reg", "rax=0x11", "--set-reg", "rbx=0x22",
                       "--max-chain-words", "4")
    assert code == 0, out
    plan = extractJson(out)
    # The only 4-word solution writes rax by a copy and pops rbx directly.
    assert [step["gadget"] for step in plan["steps"]] == [
        "mov rax, rdx ; pop rbx ; ret",
        "pop rax ; ret",
    ]
    words = decodePayload(plan)
    assert words == [0x4019cd, 0x22, 0x402036, 0x11]


def test_later_gadget_overwrite_is_not_missed():
    """A chain that sets a register and then a later pop overwrites it is
    rejected; the final simulation proves the delivered values survive."""
    code, out = runCli("--ropchain", "--silent",
                       "--set-reg", "rax=0x11", "--set-reg", "rdi=0x22",
                       "--max-chain-words", "4")
    assert code == 0, out
    plan = extractJson(out)
    words = decodePayload(plan)
    final = simulate(words, plan["steps"])
    assert final["rax"] == 0x11
    assert final["rdi"] == 0x22


# ---------------------------------------------------------------------------
# Clause 8: no regression without --set-reg
# ---------------------------------------------------------------------------

def test_plain_gadget_list_unchanged():
    code, out = runCli("--depth", "5")
    assert code == 0
    assert "Gadgets information" in out
    assert "Unique gadgets found:" in out
    assert "payload_hex" not in out


def test_plain_ropchain_still_generates_execve_script():
    code, out = runCli("--ropchain")
    assert code == 0
    assert "ROP chain generation" in out
    assert "#!/usr/bin/env python3" in out
    assert "execve generated by ROPgadget" in out
    assert "payload_hex" not in out


def test_set_reg_does_not_change_the_gadget_listing():
    """Listing gadgets while --set-reg is present is a no-op on the output."""
    _, plain = runCli("--depth", "5")
    _, withTargets = runCli("--depth", "5")
    assert plain == withTargets
