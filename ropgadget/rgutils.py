## -*- coding: utf-8 -*-
##
##  Jonathan Salwan - 2014-05-17 - ROPgadget tool
##
##  http://twitter.com/JonathanSalwan
##  http://shell-storm.org/project/ROPgadget/
##

def deleteDuplicateGadgets(currentGadgets):
    gadgets_content_set = set()
    unique_gadgets = []
    for gadget in currentGadgets:
        gad = gadget["gadget"]
        if gad in gadgets_content_set:
            continue
        gadgets_content_set.add(gad)
        unique_gadgets += [gadget]
    return unique_gadgets


def deleteDuplicateGadgetsKeepingAddresses(currentGadgets):
    """Deduplicate per (instruction sequence, address).

    The plain deduplication above keeps only the first address of each
    instruction sequence.  That is fine for displaying a gadget list, but
    it loses usable addresses: two encodings of the same instructions may
    live at different addresses, and an address-dependent filter (e.g.
    --badbytes or --offset) can reject one of them while the other stays
    valid.  Chain planning must therefore keep address granularity.
    """
    gadgets_content_set = set()
    unique_gadgets = []
    for gadget in currentGadgets:
        key = (gadget.get("gadget"), gadget["vaddr"])
        if key in gadgets_content_set:
            continue
        gadgets_content_set.add(key)
        unique_gadgets += [gadget]
    return unique_gadgets


def alphaSortgadgets(currentGadgets):
    return sorted(currentGadgets, key=lambda key: key["gadget"])


def parseBadBytes(badbytesExpression):
    """Parse a --badbytes expression into a set of byte values (0..255).

    The expression is a ``|`` separated list of single hex bytes and
    inclusive ``low-high`` ranges, for instance ``00|01-1f|7f|42``.
    Empty elements (e.g. a trailing ``|``) are ignored.  This is the one
    parser shared by the gadget address filter (Options) and the chain
    planner so that both agree on what a bad byte is.
    """
    bad = set()
    if not badbytesExpression:
        return bad
    for item in badbytesExpression.split("|"):
        if not item:
            continue
        if "-" in item:
            low, high = item.split("-", 1)
            low = int(low.strip(), 16)
            high = int(high.strip(), 16)
            bad.update(range(low, high + 1))
        else:
            bad.add(int(item.strip(), 16))
    return bad


def wordHasBadByte(value, badbytes):
    """Return True if any of the 8 little-endian bytes of value is a bad byte."""
    for shift in range(0, 64, 8):
        if ((value >> shift) & 0xff) in badbytes:
            return True
    return False
