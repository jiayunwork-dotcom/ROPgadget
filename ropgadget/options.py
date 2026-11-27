## -*- coding: utf-8 -*-
##
##  Jonathan Salwan - 2014-05-17 - ROPgadget tool
##
##  http://twitter.com/JonathanSalwan
##  http://shell-storm.org/project/ROPgadget/
##

import re
from functools import reduce
from struct import pack

from capstone import *

import ropgadget.rgutils as rgutils


class Options(object):
    def __init__(self, options, binary, gadgets):
        self.__options = options
        self.__gadgets = gadgets
        self.__binary  = binary

        # Chain planning needs every usable address, not just the first
        # address of each instruction sequence, because --badbytes and
        # --offset act on the address bytes (see setreg planner).
        self.__keepAllAddresses = bool(getattr(options, "set_reg", None))
        try:
            self.__offset = int(options.offset, 16) if options.offset else 0
        except ValueError:
            self.__offset = 0

        if options.only:
            self.__onlyOption()
        if options.range:
            self.__rangeOption()
        if options.re:
            self.__reOption()
        if options.badbytes:
            self.__deleteBadBytes()
        if options.callPreceded:
            self.__removeNonCallPreceded()
        if self.__keepAllAddresses:
            self.__gadgets = rgutils.deleteDuplicateGadgetsKeepingAddresses(self.__gadgets)

    def __onlyOption(self):
        new = []
        if not self.__options.only:
            return
        only = self.__options.only.split("|")
        if not len(only):
            return
        for gadget in self.__gadgets:
            flag = 0
            insts = gadget["gadget"].split(" ; ")
            for ins in insts:
                if ins.split(" ")[0] not in only:
                    flag = 1
                    break
            if not flag:
                new += [gadget]
        self.__gadgets = new

    def __rangeOption(self):
        new = []
        rangeS = int(self.__options.range.split('-')[0], 16)
        rangeE = int(self.__options.range.split('-')[1], 16)
        if rangeS == 0 and rangeE == 0:
            return
        for gadget in self.__gadgets:
            vaddr = gadget["vaddr"]
            if rangeS <= vaddr <= rangeE:
                new += [gadget]
        self.__gadgets = new

    def __reOption(self):
        new = []
        re_strs = []

        if not self.__options.re:
            return

        if '|' in self.__options.re:
            re_strs = self.__options.re.split(' | ')
            if len(re_strs) == 1:
                re_strs = self.__options.re.split('|')
        else:
            re_strs.append(self.__options.re)

        patterns = []
        for __re_str in re_strs:
            pattern = re.compile(__re_str)
            patterns.append(pattern)

        for gadget in self.__gadgets:
            flag = 1
            insts = gadget["gadget"].split(" ; ")
            for pattern in patterns:
                for ins in insts:
                    res = pattern.search(ins)
                    if res:
                        flag = 1
                        break
                    else:
                        flag = 0
                if not flag:
                    break
            if flag:
                new += [gadget]
        self.__gadgets = new

    def __removeNonCallPreceded(self):
        def __isGadgetCallPreceded(gadget):
            # Given a gadget, determine if the bytes immediately preceding are a call instruction
            prevBytes = gadget["prev"]
            # TODO: Improve / Semantically document each of these cases.
            callPrecededExpressions = [
                b"\xe8[\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]$",
                b"\xe8[\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]$",
                b"\xff[\x00-\xff]$",
                b"\xff[\x00-\xff][\x00-\xff]$",
                b"\xff[\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]$",
                b"\xff[\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff][\x00-\xff]$",
            ]
            return bool(reduce(lambda x, y: x or y, map(lambda x: re.search(x, prevBytes), callPrecededExpressions)))
        arch = self.__binary.getArch()
        if arch == CS_ARCH_X86:
            initial_length = len(self.__gadgets)
            self.__gadgets = list(filter(__isGadgetCallPreceded, self.__gadgets))
            print("Options().removeNonCallPreceded(): Filtered out {} gadgets.".format(initial_length - len(self.__gadgets)))
        else:
            print("Options().removeNonCallPreceded(): Unsupported architecture.")

    def __deleteBadBytes(self):
        if not self.__options.badbytes:
            return
        new = []
        # Parse the one shared --badbytes expression (same syntax for the
        # gadget list and the chain planner).
        bbytes = rgutils.parseBadBytes(self.__options.badbytes)

        archMode = self.__binary.getArchMode()
        for gadget in self.__gadgets:
            # The bytes that eventually appear on the stack are the address
            # *after* --offset has been applied, so filter that address, not
            # the pre-offset one.  (The planner reads the same vaddr.)
            vaddr = gadget["vaddr"]
            gadAddr = pack("<L", vaddr) if archMode == CS_MODE_32 else pack("<Q", vaddr)
            if not any(byte in gadAddr for byte in bbytes):
                new += [gadget]
        self.__gadgets = new

    def getGadgets(self):
        return self.__gadgets
