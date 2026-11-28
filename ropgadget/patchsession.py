## -*- coding: utf-8 -*-
##
##  Incremental ROP gadget patch sessions.
##
##  A PatchSession keeps one ELF image open and lets a caller submit repeated
##  equal-length byte replacement batches by *file offset*.  Instead of
##  re-scanning the whole image after every batch, only the candidates whose
##  bytes may overlap a patched region are decoded again; all other gadgets,
##  including their virtual addresses and raw bytes, are retained untouched.
##
##  The same patched bytearray backs the ELF loader, the Gadgets decoder and
##  this session's result index: there is a single "patch fact" shared by all
##  three layers.
##

import binascii
import bisect
from types import SimpleNamespace

from capstone import CS_ARCH_X86, CS_MODE_64

import ropgadget.rgutils as rgutils
from ropgadget.binary import Binary
from ropgadget.gadgets import Gadgets
from ropgadget.loaders.elf import ELF, ELFError
from ropgadget.options import Options


class PatchError(Exception):
    """A patch batch was rejected; the session state is left unchanged."""


class DisasmCounter(object):
    """Counts the bytes actually handed to the Capstone disassembler."""

    def __init__(self):
        self.bytes_disassembled = 0
        self.calls = 0
        # Lifetime totals across every batch; bytes_disassembled/calls hold
        # the current batch only (they are reset before each applyPatch).
        self.total_bytes = 0
        self.total_calls = 0

    def add(self, size):
        self.bytes_disassembled += size
        self.calls += 1
        self.total_bytes += size
        self.total_calls += 1

    def reset(self):
        self.bytes_disassembled = 0
        self.calls = 0


# Mirror of Gadgets.__gadgetsFinding PREV_BYTES: call-preceded filtering looks
# at up to nine bytes preceding a gadget start.
_PREV_BYTES = 9


class PatchSession(object):
    """An incremental ROP analysis session over one ELF x86-64 image.

    Only ROP gadgets are maintained.  The session honours the same search
    knobs as the classic scan (depth, offset, badbytes and the other Options
    filters) while keeping every gadget address independently.
    """

    def __init__(self, path, depth=10, offset=None, badbytes=None,
                 only=None, expr_range="0x0-0x0", re_expr=None,
                 mnemonic_filter=None, align=None, callPreceded=False,
                 multibr=False):
        # Normalised internal options: the session always needs instruction
        # text (for only/re filters and readable diffs) and raw bytes (part
        # of every query result), even if a CLI run would have disabled them.
        self.__options = SimpleNamespace(
            binary=path,
            rawArch=None,
            rawMode=None,
            rawEndian=None,
            thumb=False,
            filter=mnemonic_filter,
            align=align,
            depth=depth,
            noinstr=False,
            dump=True,
            callPreceded=callPreceded,
            multibr=multibr,
            all=True,
            set_reg=None,
            offset=offset,
            badbytes=badbytes,
            only=only,
            range=expr_range,
            re=re_expr,
            norop=False,
            nojop=True,
            nosys=True,
        )
        if depth < 2:
            raise PatchError("the depth must be >= 2")

        self.__binary = Binary(self.__options)
        loader = self.__binary.getBinary()
        if not isinstance(loader, ELF):
            raise PatchError("patch sessions require an ELF image")
        if self.__binary.getArch() != CS_ARCH_X86 or \
                self.__binary.getArchMode() != CS_MODE_64 or \
                self.__binary.getEndian() != 0:
            raise PatchError("patch sessions currently require a little-endian ELF x86-64")
        self.__loader = loader

        try:
            self.__offset = int(offset, 16) if offset else 0
        except ValueError:
            raise PatchError("the offset must be in hexadecimal")

        # One live, file-backed view per executable PT_LOAD segment.  The
        # "data" bytearray is the loader's shared backing image.
        self.__segments = loader.getExecSegments()
        if not self.__segments:
            raise PatchError("the image has no file-backed executable segment")
        self.__refreshSectionViews()

        self.__finder = Gadgets(self.__binary, self.__options, self.__offset)
        self.__terminalExtra = max(0, self.__finder.maxROPTerminalSize() - 1)
        # Maximum number of bytes the scanner walks back from a terminal
        # start: (depth-1) candidate steps of `align` bytes each.  This must
        # match Gadgets.__gadgetsFinding exactly or the window proof breaks.
        self.__backStep = (depth - 1) * max(align or 1, 1)
        # The call-preceded filter inspects up to PREV_BYTES bytes before the
        # gadget start, widening only the eviction window.
        self.__prevLookback = _PREV_BYTES if callPreceded else 0

        # Index: (vaddr, bytes) -> gadget record.  Address granularity means
        # two instances of the same instruction text at different addresses
        # are independent entries.  Records always carry vaddr, gadget text
        # and the exact on-disk bytes.
        self.__index = {}
        # Sorted virtual addresses feeding a bisect-based window eviction, so
        # the per-batch cost is O(log N + affected) rather than O(N), plus the
        # vaddr -> record-key map each address owns.
        self.__sortedAddresses = []
        self.__addrIndex = {}
        self.__counter = DisasmCounter()
        self.__lastDiff = None
        self.__batchCount = 0

        self.__buildInitialIndex()

    # ------------------------------------------------------------------
    # Setup / shared views
    # ------------------------------------------------------------------

    def __refreshSectionViews(self):
        """Rebuild immutable bytes snapshots over the shared backing image.

        Snapshots are what Gadgets decodes; "data" remains the same bytearray
        the ELF loader mutates on every patch.
        """
        backing = self.__loader.getBackingImage()
        for segment in self.__segments:
            start, end = segment["start"], segment["end"]
            segment["data"] = backing
            segment["opcodes"] = bytes(backing[start:end])

    def __buildInitialIndex(self):
        for section in self.__segments:
            records = self.__finder.scanROPGadgets(section)
            for record in records:
                self.__store(record)
        self.__sortedAddresses = sorted(self.__addrIndex)

    def __store(self, record):
        key = (record["vaddr"], bytes(record["bytes"]))
        if key not in self.__index:
            self.__index[key] = dict(record)
            keys = self.__addrIndex.get(record["vaddr"])
            if keys is None:
                self.__addrIndex[record["vaddr"]] = [key]
                bisect.insort(self.__sortedAddresses, record["vaddr"])
            else:
                keys.append(key)

    def __evictRange(self, vaddrLo, vaddrHi):
        """Remove every indexed record whose address lies in [lo, hi).

        Bounded by a binary search plus the number of affected addresses.
        """
        removed = []
        left = bisect.bisect_left(self.__sortedAddresses, vaddrLo)
        right = bisect.bisect_left(self.__sortedAddresses, vaddrHi)
        hitAddresses = self.__sortedAddresses[left:right]
        del self.__sortedAddresses[left:right]
        for addr in hitAddresses:
            for key in self.__addrIndex.pop(addr):
                removed.append(self.__index.pop(key))
        return removed

    # ------------------------------------------------------------------
    # Batch validation (all-or-nothing)
    # ------------------------------------------------------------------

    def __validateBatch(self, batch):
        if not batch:
            raise PatchError("an empty patch batch was supplied")
        parsed = []
        for item in batch:
            if not isinstance(item, (tuple, list)) or len(item) != 2:
                raise PatchError("each patch must be a (file_offset, hex_bytes) pair")
            offsetText, hexText = item
            try:
                fileOffset = int(offsetText, 16) if isinstance(offsetText, str) else int(offsetText)
            except (TypeError, ValueError):
                raise PatchError("file offset %r is not an integer" % (offsetText,))
            if fileOffset < 0:
                raise PatchError("file offsets must be non-negative")
            if not isinstance(hexText, str) or not hexText:
                raise PatchError("hex bytes %r must be a non-empty hex string" % (hexText,))
            try:
                data = binascii.unhexlify(hexText.encode("ascii"))
            except (binascii.Error, ValueError):
                raise PatchError("%r is not an even-length hexadecimal byte string" % hexText)
            if not data:
                raise PatchError("a patch must replace at least one byte")
            segment = self.__loader.locateExecSegment(fileOffset, len(data))
            if segment is None:
                raise PatchError(
                    "patch at file offset 0x%x (%d bytes) is outside a file-backed "
                    "executable segment" % (fileOffset, len(data)))
            parsed.append((fileOffset, data, segment.p_offset,
                           segment.p_offset + segment.p_filesz))

        # Pairwise disjoint ranges (adjacent, non-overlapping ranges are fine).
        ranges = sorted((offset, offset + len(data)) for offset, data, _, _ in parsed)
        for (loA, hiA), (loB, hiB) in zip(ranges, ranges[1:]):
            if loB < hiA:
                raise PatchError(
                    "patch ranges overlap: 0x%x-0x%x and 0x%x-0x%x"
                    % (loA, hiA, loB, hiB))
        return parsed

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def applyPatch(self, batch):
        """Apply one atomic batch and return the batch diff.

        The returned dictionary contains:
          * gadgets: the current Options-filtered, sorted gadget list
          * added / removed: universe-level records (all addresses kept),
            computed from the sets immediately before and after this batch
          * patched: the (file_offset, data) writes that were applied
          * disasm_bytes: bytes handed to the disassembler for this batch
        On any validation error PatchError is raised and neither the image
        bytes nor the gadget index nor any query result change.
        """
        parsed = self.__validateBatch(batch)

        self.__counter.reset()
        oldRecords = self.__collectWindowRecords(parsed, prePatch=True)
        affectedAddresses = self.__affectedVaddrRanges(parsed)

        # Single patch fact: mutate the loader's backing bytearray, then make
        # every section view read the new bytes.
        self.__loader.applyPatches([(offset, data) for offset, data, _, _ in parsed])
        self.__refreshSectionViews()

        newRecords = self.__collectWindowRecords(parsed, prePatch=False)
        self.__batchCount += 1

        # The diff is the symmetric difference of the *rebuilt region*.
        # Removed: evicted records that the post-patch scan no longer yields.
        # Added: post-patch records whose start address lies inside the
        # affected range and that did not exist before.  New records outside
        # that range were never evicted (their bytes cannot touch the patch)
        # and therefore are not additions of this batch; this keeps a no-op
        # batch empty and leaves untouched siblings alone.
        oldMap = {(r["vaddr"], bytes(r["bytes"])): r for r in oldRecords}
        rebuiltKeys = {(r["vaddr"], bytes(r["bytes"])) for r in newRecords}
        removed = [oldMap[key] for key in oldMap if key not in rebuiltKeys]
        added = [
            r for r in newRecords
            if (r["vaddr"], bytes(r["bytes"])) not in oldMap
            and any(lo <= r["vaddr"] < hi for lo, hi in affectedAddresses)
        ]

        diff = {
            "added": sorted(added, key=lambda r: r["vaddr"]),
            "removed": sorted(removed, key=lambda r: r["vaddr"]),
            "patched": [(offset, bytes(data)) for offset, data, _, _ in parsed],
            "disasm_bytes": self.__counter.bytes_disassembled,
            "disasm_calls": self.__counter.calls,
            "total_disasm_bytes": self.__counter.total_bytes,
            "total_disasm_calls": self.__counter.total_calls,
            "batch": self.__batchCount,
        }
        self.__lastDiff = diff
        diff["gadgets"] = self.gadgets()
        return diff

    def __collectWindowRecords(self, parsed, prePatch):
        """Evict (pre) or decode (post) the candidates covered by all windows.

        Two ranges are maintained per segment:

        *scan window*  - a half-open range of terminal *start* offsets fed to
                         the regex decoder, [scanLo, scanHi).  Its left edge
                         reaches backStep + terminalExtra (+ the call-preceded
                         lookback) bytes before the patch and its right edge
                         backStep bytes past the patch end.
        *evict range*  - the gadget *start* addresses whose decoded byte span
                         can overlap a patched byte: [scanLo, phi).  A gadget
                         starting at or after the patch end decodes only
                         unpatched bytes, so it is never evicted even when its
                         terminal lies inside the scan window.  The scan
                         window is a superset of every evicted record's
                         terminal, so post-patch decoding rebuilds exactly the
                         evicted set plus any genuinely new candidates.
        Window width is O(patchLength + depth * align + terminalSize),
        independent of the section size; a brute-force enumeration of every
        (terminal start, candidate start) pair proves the bounds contain
        exactly the affected terminals.
        """
        grouped = {}
        for fileOffset, data, segStart, segEnd in parsed:
            segment = self.__segmentForRange(fileOffset, len(data))
            relLo = fileOffset - segment["start"]
            relHi = relLo + len(data)
            scanLo = relLo - self.__backStep - self.__terminalExtra - self.__prevLookback
            scanHi = relHi + self.__backStep
            evictLo = scanLo
            evictHi = relHi
            existing = grouped.get(id(segment))
            if existing is None:
                grouped[id(segment)] = [segment, scanLo, scanHi, evictLo, evictHi]
            else:
                existing[1] = min(existing[1], scanLo)
                existing[2] = max(existing[2], scanHi)
                existing[3] = min(existing[3], evictLo)
                existing[4] = max(existing[4], evictHi)

        records = []
        for segment, scanLo, scanHi, evictLo, evictHi in grouped.values():
            vaddrBase = self.__offset + segment["vaddr"]
            if prePatch:
                records += self.__evictRange(
                    vaddrBase + max(0, evictLo),
                    vaddrBase + min(segment["size"], evictHi),
                )
                continue
            # The regex window bounds terminal starts; Gadgets still reads
            # the full section bytes when decoding each candidate.
            found = self.__finder.scanROPGadgets(
                segment,
                window=(scanLo, scanHi),
                disasmCounter=self.__counter,
            )
            for record in found:
                self.__store(record)
                records.append(record)
        return records

    def __segmentForRange(self, fileOffset, size):
        for segment in self.__segments:
            if segment["start"] <= fileOffset and \
                    fileOffset + size <= segment["end"]:
                return segment
        raise PatchError("internal error: segment vanished for 0x%x" % fileOffset)

    def __affectedVaddrRanges(self, parsed):
        """Virtual-address ranges covering every evicted gadget start."""
        ranges = []
        for fileOffset, data, _, _ in parsed:
            segment = self.__segmentForRange(fileOffset, len(data))
            relLo = fileOffset - segment["start"]
            relHi = relLo + len(data)
            lo = relLo - self.__backStep - self.__terminalExtra - self.__prevLookback
            vaddrBase = self.__offset + segment["vaddr"]
            ranges.append((
                vaddrBase + max(0, lo),
                vaddrBase + min(segment["size"], relHi),
            ))
        return ranges

    def gadgets(self):
        """Current gadgets after the same Options pipeline as a full scan."""
        records = list(self.__index.values())
        # The set_reg/keep-addresses dedup is a no-op on unique (vaddr, bytes)
        # keys but keeps the pipeline identical to the Core code path.
        records = rgutils.deleteDuplicateGadgetsKeepingAddresses(records)
        records = Options(
            self.__options, self.__binary, records,
        ).getGadgets()
        return rgutils.alphaSortgadgets(records)

    def lastDiff(self):
        return self.__lastDiff

    def disasmCounter(self):
        return self.__counter

    def batchCount(self):
        return self.__batchCount

    def fileOffsetToVaddr(self, fileOffset):
        return self.__offset + self.__loader.fileOffsetToVaddr(fileOffset)

    def vaddrToFileOffset(self, vaddr):
        target = vaddr - self.__offset
        for segment in self.__segments:
            lo = segment["vaddr"]
            hi = lo + segment["size"]
            if lo <= target < hi:
                return segment["start"] + (target - lo)
        raise ELFError("virtual address 0x%x is not in an executable segment" % vaddr)

    def rawByte(self, fileOffset):
        return self.__loader.getByte(fileOffset)

    def rawBytes(self, fileOffset, size):
        backing = self.__loader.getBackingImage()
        return bytes(backing[fileOffset:fileOffset + size])

    def segments(self):
        return [dict(
            offset=s["start"], size=s["size"], vaddr=s["vaddr"],
        ) for s in self.__segments]

    def indexInfo(self):
        """Structural metrics for the incremental index.

        The index stores one record per unique (vaddr, bytes) ROP gadget plus
        an address -> record-key map that bounds eviction to the addresses in
        a rescan window.  The raw section bytes are never copied per gadget:
        every record only references the small slice Capstone already
        produced, so the footprint is O(number of gadgets), not O(section
        size).  In exchange, candidates inside a patch window are decoded
        twice over the lifetime of an edit (once evicted, once rebuilt); the
        window is O(patch + depth), so that repeated decoding stays bounded
        and independent of the binary size.
        """
        record_bytes = sum(
            len(record.get("bytes", b"")) +
            len(record.get("gadget", "")) + 16
            for record in self.__index.values()
        )
        return {
            "gadget_records": len(self.__index),
            "indexed_addresses": len(self.__addrIndex),
            "approx_record_bytes": record_bytes,
            "back_step": self.__backStep,
            "terminal_extra": self.__terminalExtra,
            "prev_lookback": self.__prevLookback,
            "total_disasm_bytes": self.__counter.total_bytes,
        }

    def options(self):
        return self.__options
