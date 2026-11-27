## -*- coding: utf-8 -*-
##
##  Jonathan Salwan - 2014-05-12 - ROPgadget tool
##  Register-targeted ROP chain planning (--set-reg / --max-chain-words).
##
##  http://shell-storm.org/project/ROPgadget/
##

import binascii
import heapq
from struct import pack

try:
    integer_types = (int, long)
except NameError:  # Python 3
    integer_types = (int,)

import capstone

import ropgadget.rgutils as rgutils


#: Registers a target may name.  The first version of the feature is
#: deliberately limited to these six.
TARGETABLE_REGISTERS = ("rax", "rbx", "rcx", "rdx", "rsi", "rdi")

#: All 64-bit general purpose registers that may appear in an admissible
#: gadget.  ``rsp`` is excluded on purpose: every gadget that reads or writes
#: the stack pointer is rejected, otherwise the in-process stack simulation
#: could no longer account for the chain layout.
GPR64 = (
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
)

#: Sentinels in the abstract register file.
#:
#: * any positive integer is a *value token*: registers sharing a token hold
#:   the same, still unknown, 64-bit value;
#: * TOKEN_UNKNOWN means nothing is known about the register;
#: * TOKEN_ZERO means the register is a known zero (produced by xor reg, reg).
#:
#: Tokens are unified only by copying/moving; they become concrete when a
#: target register's token is bound to its target value (and that value must
#: then be identical for every register sharing the token).
TOKEN_UNKNOWN = -1
TOKEN_ZERO = -2


class PlannerError(Exception):
    """Raised when a chain cannot be planned (bad input or proven no solution)."""


# ---------------------------------------------------------------------------
# Admissible gadgets
# ---------------------------------------------------------------------------

def parseGadgetInstructions(instructions):
    """Reduce a gadget's text to a tuple of semantic operations.

    Returns ``None`` for an inadmissible gadget.  Admissible gadgets end in
    a plain ``ret`` and otherwise contain only 64-bit ``pop r64`` (no rsp),
    ``mov r64, r64`` (no rsp), ``xchg r64, r64`` (no rsp) and
    ``xor r64, r64`` (the same register twice).  Anything else (memory
    access, arithmetic, branches, ``ret <imm>``, ``repz ret``, ...) makes the
    gadget inadmissible: the planner guarantees the delivered chain changes
    exactly the requested registers.
    """
    parts = [part.strip() for part in instructions.split(" ; ")]
    if not parts or parts[-1] != "ret":
        return None
    ops = []
    for ins in parts[:-1]:
        mnemonic, separator, operandText = ins.partition(" ")
        operands = operandText.split(", ") if separator else []
        if not _operandsAdmissible(mnemonic, operands):
            return None
        ops.append(_operationOf(mnemonic, operands))
    if not ops:
        return None  # a bare ``ret`` changes nothing and can never help.
    return tuple(ops)


def _operandsAdmissible(mnemonic, operands):
    if mnemonic == "pop":
        return len(operands) == 1 and _isGpr(operands[0]) and operands[0] != "rsp"
    if mnemonic == "mov":
        return (
            len(operands) == 2
            and _isGpr(operands[0])
            and _isGpr(operands[1])
            and "rsp" not in operands
        )
    if mnemonic == "xchg":
        return (
            len(operands) == 2
            and _isGpr(operands[0])
            and _isGpr(operands[1])
            and "rsp" not in operands
        )
    if mnemonic == "xor":
        return (
            len(operands) == 2
            and _isGpr(operands[0])
            and operands[0] == operands[1]
            and operands[0] != "rsp"
        )
    return False


def _isGpr(name):
    return name in GPR64


def _operationOf(mnemonic, operands):
    if mnemonic in ("mov", "xchg"):
        return (mnemonic, operands[0], operands[1])
    return (mnemonic, operands[0])


def gadgetCost(ops):
    """Stack words consumed by a gadget: its own address plus one per pop."""
    return 1 + sum(1 for op in ops if op[0] == "pop")


# ---------------------------------------------------------------------------
# Abstract state
# ---------------------------------------------------------------------------

def canonicalize(cells):
    """Renumber live value tokens so equal states compare equal.

    Only the partition of registers into "same unknown value" classes is
    meaningful, not the absolute token number; distinct positive tokens are
    renumbered in register order.
    """
    mapping = {}
    result = []
    for token in cells:
        if token > 0:
            if token not in mapping:
                mapping[token] = len(mapping) + 1
            result.append(mapping[token])
        else:
            result.append(token)
    return tuple(result)


def applyOperations(cells, ops, tracked):
    """Apply a gadget's operations to a state over ``tracked``.

    ``cells`` maps every tracked register to a token, in ``tracked`` order;
    the result is a canonical state again.  Registers outside ``tracked``
    cannot influence any target (see ``trackedRegisters``), so their writes
    are ignored.  The operations never touch memory or flags that another
    admissible instruction could observe, so the file is a complete model of
    the gadget's effect.
    """
    values = dict(zip(tracked, cells))
    highest = max([token for token in cells if token > 0] + [0])
    for op in ops:
        kind = op[0]
        if kind == "pop":
            highest += 1
            if op[1] in values:
                values[op[1]] = highest
        elif kind == "mov":
            if op[1] in values:
                values[op[1]] = values.get(op[2], TOKEN_UNKNOWN)
        elif kind == "xchg":
            left, right = op[1], op[2]
            if left in values and right in values:
                values[left], values[right] = values[right], values[left]
            elif left in values:
                values[left] = values.get(right, TOKEN_UNKNOWN)
            elif right in values:
                values[right] = values.get(left, TOKEN_UNKNOWN)
        else:  # xor reg, reg
            if op[1] in values:
                values[op[1]] = TOKEN_ZERO
    return canonicalize(tuple(values[register] for register in tracked))


def gadgetIsRelevant(ops, tracked):
    """True when the gadget can change at least one tracked register."""
    return any(
        (op[0] in ("pop", "mov", "xor") and op[1] in tracked)
        or (op[0] == "xchg" and (op[1] in tracked or op[2] in tracked))
        for op in ops
    )


def trackedRegisters(pool, targets):
    """Registers that can transitively influence a target register.

    Seeds are the target registers.  ``mov d, s`` propagates s -> d and
    ``xchg a, b`` propagates both ways.  ``xor reg, reg`` always yields a
    known zero.  Registers outside the closure can never be copied into a
    target by an admissible gadget, so leaving them out of the state is
    exact, not an approximation.
    """
    valuable = set(targets)
    while True:
        widened = set(valuable)
        for ops in pool:
            for op in ops:
                if op[0] == "mov" and op[1] in valuable:
                    widened.add(op[2])
                elif op[0] == "xchg" and (op[1] in valuable or op[2] in valuable):
                    widened.update((op[1], op[2]))
        if widened == valuable:
            return valuable
        valuable = widened


# ---------------------------------------------------------------------------
# Bad bytes
# ---------------------------------------------------------------------------

def _badByteMask(badbytes):
    mask = 0
    for byte in badbytes:
        mask |= 1 << byte
    return mask


def valueIsClean(value, badMask):
    """True when none of the 8 little-endian bytes of value is bad."""
    return not any(badMask & (1 << ((value >> shift) & 0xff)) for shift in range(0, 64, 8))


def chooseFiller(badMask):
    """A 64-bit padding word without bad bytes, or None if impossible.

    Zero is tried first, then values whose eight bytes are all the same safe
    byte.  These are the natural padding words; when --badbytes rules out
    both, only chains that need no padding at all could still work.
    """
    if not badMask & 1:
        return 0
    for byte in range(0x100):
        if not badMask & (1 << byte):
            return int.from_bytes(bytes(bytearray([byte])) * 8, "little")
    return None


# ---------------------------------------------------------------------------
# Planner
# ---------------------------------------------------------------------------

class RegisterChainPlanner(object):
    """Plan a shortest chain that leaves every target register at its value.

    Modelling and completeness
    --------------------------
    Each admissible gadget is a tuple of register operations; the abstract
    file stores value *tokens* so that "two registers hold the same unknown
    value" is expressible.  A search state is the canonical token vector over
    the registers that can influence a target, plus the stack-word cost paid
    so far.  Uniform-cost (Dijkstra) search orders states by cost, so the
    first goal state found is a shortest chain.

    The search is a full graph search, not a depth-limited enumeration, and
    it has no expansion or iteration cap: "no solution" is returned only
    after every state reachable within the word budget has been explored.
    The state space is finite because a pop introduces one fresh token and
    the number of distinguishable token partitions of a fixed register set
    is finite; repeating pops revisits an existing state at a higher cost,
    which Dijkstra never re-expands.

    Stack-word budget vs. search space
    ----------------------------------
    A gadget costs ``1 + number_of_pops`` words.  The budget prunes every
    transition whose cumulative cost would exceed ``--max-chain-words``;
    that is the only cutoff.  Because costs are positive integers and states
    are canonical, the explored set is exactly the set of canonical
    register-value situations reachable within the budget, so a gadget that
    only pays off after many pops is not pruned as long as its total fits.

    Ordering and gadget choice
    --------------------------
    States do not encode register order, so the search freely interleaves
    gadgets and reuses a value produced early (e.g. pop rdi, then copy it to
    rax).  This covers the cases where a per-register greedy concatenation
    would pick a different, cheaper-looking gadget for the first target and
    then be unable to make a later target equal to it.  Every delivered chain
    is replayed over a concrete stack (``simulate``), so no side-effect pop
    or register write is unaccounted for.
    """

    def __init__(self, gadgets, badbytesExpression=None, maxChainWords=64):
        self.__badbytes = rgutils.parseBadBytes(badbytesExpression)
        self.__badMask = _badByteMask(self.__badbytes)
        self.__maxWords = maxChainWords
        self.__gadgets = gadgets
        self.__pool = []
        self.__tracked = []
        self.__targets = {}

    # -- public ----------------------------------------------------

    def solve(self, targets):
        """Return the chain plan dict, or raise PlannerError."""
        self.__validate(targets)
        self.__targets = dict(targets)
        for register, value in sorted(targets.items()):
            if value != 0 and not valueIsClean(value, self.__badMask):
                raise PlannerError(
                    "target %s=0x%x cannot be delivered: its value contains a "
                    "byte listed in --badbytes" % (register, value)
                )
        self.__pool, rejected = self.__collectPool()
        if not self.__pool:
            raise PlannerError(
                "no admissible gadget is left (%s); only plain-ret gadgets made "
                "of pop/mov/xchg/xor are eligible" % (rejected or "empty gadget list")
            )
        self.__tracked = [
            register
            for register in GPR64
            if register
            in trackedRegisters([gadget[4] for gadget in self.__pool], targets)
        ]
        self.__trackedIndex = {register: i for i, register in enumerate(self.__tracked)}
        chain = self.__search()
        if chain is None:
            raise PlannerError(
                "no chain reaches all register targets within %d stack words; "
                "the search was exhaustive within that budget, not truncated"
                % (self.__maxWords)
            )
        return self.__materialize(chain)

    @property
    def badbytes(self):
        return set(self.__badbytes)

    # -- input validation ------------------------------------------

    @staticmethod
    def __validate(targets):
        if not targets:
            raise PlannerError("no register targets were given")
        for register, value in targets.items():
            if register not in TARGETABLE_REGISTERS:
                raise PlannerError(
                    "register %s cannot be targeted in this version "
                    "(supported: %s)"
                    % (register, ", ".join(TARGETABLE_REGISTERS))
                )
            if not isinstance(value, integer_types) or not 0 <= value <= 0xffffffffffffffff:
                raise PlannerError(
                    "target for %s is not an unsigned 64-bit integer" % register
                )

    # -- candidate extraction --------------------------------------

    def __collectPool(self):
        """Select admissible gadgets; return ``(pool, rejection_reason)``.

        Admissibility is decided on instructions and only on instructions:
        a gadget is eligible when it ends in a plain ``ret`` (verified against
        its bytes, in process) and otherwise only pops 64-bit registers or
        copies/swaps/xor-zeroes registers.  The stack-word budget does not
        remove gadgets from the pool: a gadget costs words, and the search
        prunes paths whose cumulative cost exceeds the budget.  That keeps
        the "no solution" answer exact -- an expensive gadget that is still
        usable is never silently dropped.

        Address granularity is kept: the bad-byte filter is applied to the
        address *after* --offset (gadget["vaddr"] already carries it), and
        deduplication is per (effect, address) so an alternate encoding with a
        clean address is not discarded only because another instance exists.
        """
        candidates = []
        rejected = ""
        for gadget in self.__gadgets:
            text = gadget.get("gadget", "")
            ops = parseGadgetInstructions(text)
            if not ops:
                rejected = "instructions outside pop/mov/xchg/xor + plain ret"
                continue
            code = gadget.get("bytes")
            if not code or not self.__verifyBytes(gadget["vaddr"], code, ops):
                rejected = "a gadget's bytes do not decode to its operations"
                continue
            if not valueIsClean(gadget["vaddr"], self.__badMask):
                rejected = "every candidate address has a bad byte"
                continue
            candidates.append((ops, gadget["vaddr"], text, code))
        representative = {}
        for ops, vaddr, text, code in candidates:
            # Same effect: keep the shortest and lowest-address instance; all
            # kept instances already pass the address filter, so any of them
            # would do, and this makes the plan deterministic.
            incumbent = representative.get(ops)
            if incumbent is None or (gadgetCost(ops), vaddr) < (
                gadgetCost(incumbent[0]),
                incumbent[1],
            ):
                representative[ops] = (ops, vaddr, text, code)
        return (
            [
                (gadgetCost(ops), vaddr, text, code, ops)
                for ops, vaddr, text, code in sorted(
                    representative.values(), key=lambda item: item[1]
                )
            ],
            rejected,
        )

    @staticmethod
    def __verifyBytes(vaddr, code, ops):
        """Re-disassemble the gadget bytes in process and confirm semantics.

        The planner trusts the *bytes*, not just the rendered text: this
        rejects prefixed or otherwise unusual encodings of ``ret`` and makes
        sure the parsed operations describe the very instructions stored in
        the gadget.  Nothing is executed.
        """
        lines = []
        offset = 0
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for ins in md.disasm(code, vaddr):
            lines.append("%s%s" % (ins.mnemonic, " " + ins.op_str if ins.op_str else ""))
            offset += ins.size
            if ins.mnemonic == "ret":
                if ins.size != 1 or ins.op_str:
                    return False  # only a plain one-byte ret
                break
        if len(lines) != len(ops) + 1 or lines[-1] != "ret":
            return False
        if offset != len(code):
            return False
        return parseGadgetInstructions(" ; ".join(lines)) == ops

    # -- goal ------------------------------------------------------

    def __goalPins(self, state):
        """Token pins for a goal state, or None if the state is not a goal."""
        index = self.__trackedIndex
        pins = {}
        for register, value in self.__targets.items():
            token = state[index[register]]
            if token == TOKEN_UNKNOWN:
                return None
            if token == TOKEN_ZERO:
                if value != 0:
                    return None
                continue
            if not valueIsClean(value, self.__badMask):
                return None
            if pins.get(token, value) != value:
                return None
            pins[token] = value
        return pins

    # -- search ----------------------------------------------------

    def __search(self):
        tracked = self.__tracked
        index = self.__trackedIndex
        start = tuple(TOKEN_UNKNOWN for _ in tracked)
        distances = {start: 0}
        predecessors = {}
        heap = [(0, start)]
        while heap:
            cost, state = heapq.heappop(heap)
            if distances.get(state) != cost:
                continue
            if self.__goalPins(state) is not None:
                return self.__reconstruct(predecessors, state)
            for gadgetCostValue, vaddr, text, code, ops in self.__pool:
                newcost = cost + gadgetCostValue
                if newcost > self.__maxWords:
                    continue
                if not gadgetIsRelevant(ops, tracked):
                    continue
                newstate = applyOperations(state, ops, tracked)
                if newstate == state:
                    continue
                if distances.get(newstate, 1 << 62) <= newcost:
                    continue
                distances[newstate] = newcost
                predecessors[newstate] = (state, vaddr, text, code, ops)
                heapq.heappush(heap, (newcost, newstate))
        return None

    @staticmethod
    def __reconstruct(predecessors, state):
        chain = []
        while state in predecessors:
            previous, vaddr, text, code, ops = predecessors[state]
            chain.append((vaddr, text, code, ops))
            state = previous
        chain.reverse()
        return chain

    # -- materialization ------------------------------------------

    def __materialize(self, chain):
        """Turn the abstract chain into concrete words, then verify it.

        Two deterministic token traces are run over the selected chain: the
        first binds values (target registers pin their token; all other
        popped tokens take a padding word), the second emits the stack words
        in execution order while assigning the same fresh token numbers.  All
        words (addresses, target values, padding) are checked against
        --badbytes, then the whole payload is replayed on a simulated stack.
        """
        tokens = {register: TOKEN_UNKNOWN for register in GPR64}
        highest = 0
        tokenValues = {}
        poppedTokens = set()
        steps = []

        def bind(token, value):
            if token in tokenValues and tokenValues[token] != value:
                raise PlannerError(
                    "internal error: one token would hold two different values"
                )
            tokenValues[token] = value

        # First pass: symbolic execution with stable tokens (values unset).
        for vaddr, text, code, ops in chain:
            for op in ops:
                if op[0] == "pop":
                    highest += 1
                    poppedTokens.add(highest)
                    tokens[op[1]] = highest
                elif op[0] == "mov":
                    tokens[op[1]] = tokens[op[2]]
                elif op[0] == "xchg":
                    tokens[op[1]], tokens[op[2]] = tokens[op[2]], tokens[op[1]]
                else:
                    tokens[op[1]] = TOKEN_ZERO
            steps.append((vaddr, text, code, ops))

        for register, value in self.__targets.items():
            token = tokens[register]
            if token == TOKEN_UNKNOWN:
                raise PlannerError("internal error: target %s is unknown" % register)
            if token == TOKEN_ZERO:
                if value != 0:
                    raise PlannerError("internal error: target %s is zero" % register)
                continue
            bind(token, value)

        filler = chooseFiller(self.__badMask)
        unbound = sorted(poppedTokens - set(tokenValues))
        if unbound and filler is None:
            raise PlannerError(
                "a padding word is needed but every possible 64-bit word "
                "contains a byte listed in --badbytes"
            )
        for token in unbound:
            tokenValues[token] = filler

        # Second pass: emit the words, replaying the same token numbering.
        words = []
        liveTokens = {register: TOKEN_UNKNOWN for register in GPR64}
        emitted = 0
        for vaddr, text, code, ops in steps:
            words.append(vaddr)
            for op in ops:
                if op[0] == "pop":
                    emitted += 1
                    liveTokens[op[1]] = emitted
                    words.append(tokenValues[emitted])
                elif op[0] == "mov":
                    liveTokens[op[1]] = liveTokens[op[2]]
                elif op[0] == "xchg":
                    liveTokens[op[1]], liveTokens[op[2]] = (
                        liveTokens[op[2]], liveTokens[op[1]]
                    )
                else:
                    liveTokens[op[1]] = TOKEN_ZERO

        if len(words) > self.__maxWords:
            raise PlannerError("internal error: materialized chain exceeds the budget")
        if any(not valueIsClean(word, self.__badMask) for word in words):
            raise PlannerError(
                "internal error: the payload contains a byte listed in --badbytes"
            )
        self.__simulate(words, steps)
        payload = b"".join(pack("<Q", word) for word in words)
        return self.__planDict(words, steps, payload)

    # -- simulation ------------------------------------------------

    def __simulate(self, words, steps):
        """Replay the real stack pointer and registers, in process.

        The gadget bytes are disassembled and interpreted here; the binary
        itself is never executed.  The stack pointer starts at word 0 (the
        address of the first gadget).  Each gadget consumes its own address,
        then its pops read the following words, and its ret moves the stack
        pointer to the next gadget address.  The final ret must land past the
        end of the chain, and every target register must then hold its value.
        """
        pointer = 0
        registers = {register: None for register in GPR64}
        md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_64)
        for stepIndex, (vaddr, text, code, ops) in enumerate(steps):
            if pointer >= len(words) or words[pointer] != vaddr:
                raise PlannerError(
                    "internal error: stack word %d is not the address of gadget %d"
                    % (pointer, stepIndex)
                )
            pointer += 1
            for ins in md.disasm(code, vaddr):
                if ins.mnemonic == "ret":
                    break
                operands = ins.op_str.split(", ") if ins.op_str else []
                if ins.mnemonic == "pop":
                    if pointer >= len(words):
                        raise PlannerError("internal error: stack underflow")
                    registers[operands[0]] = words[pointer]
                    pointer += 1
                elif ins.mnemonic == "mov":
                    registers[operands[0]] = registers[operands[1]]
                elif ins.mnemonic == "xchg":
                    registers[operands[0]], registers[operands[1]] = (
                        registers[operands[1]],
                        registers[operands[0]],
                    )
                elif ins.mnemonic == "xor":
                    registers[operands[0]] = 0
                else:
                    raise PlannerError(
                        "internal error: unexpected instruction %r" % ins.mnemonic
                    )
        if pointer != len(words):
            raise PlannerError("internal error: the chain left stray stack words")
        wrong = {
            register: registers[register]
            for register, value in self.__targets.items()
            if registers[register] != value
        }
        if wrong:
            raise PlannerError(
                "internal error: simulated registers do not match the targets: %r"
                % (wrong,)
            )

    # -- output ----------------------------------------------------

    def __planDict(self, words, steps, payload):
        stepEntries = []
        offset = 0
        for vaddr, text, code, ops in steps:
            wordCount = 1 + sum(1 for op in ops if op[0] == "pop")
            stepEntries.append({
                "address": "0x%016x" % vaddr,
                "gadget": text,
                "stack_words": ["0x%016x" % word for word in words[offset:offset + wordCount]],
            })
            offset += wordCount
        return {
            "mode": "set-reg",
            "targets": {
                register: "0x%016x" % value
                for register, value in sorted(self.__targets.items())
            },
            "max_chain_words": self.__maxWords,
            "stack_words": len(words),
            "steps": stepEntries,
            "payload_hex": binascii.hexlify(payload).decode("ascii"),
            "final_registers": {
                register: "0x%016x" % self.__targets[register]
                for register in sorted(self.__targets)
            },
        }
