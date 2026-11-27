## -*- coding: utf-8 -*-
##
##  Jonathan Salwan - 2014-05-13
##
##  http://shell-storm.org
##  http://twitter.com/JonathanSalwan
##

from capstone import *

from ropgadget.ropchain.arch.ropmakerx64 import *
from ropgadget.ropchain.arch.ropmakerx86 import *


class SetRegChainError(Exception):
    """The requested register chain could not be built."""


class ROPMaker(object):
    def __init__(self, binary, gadgets, offset, setRegTargets=None, maxChainWords=64, badbytes=None):
        self.__binary  = binary
        self.__gadgets = gadgets
        self.__offset  = offset
        self.__setRegTargets = setRegTargets
        self.__maxChainWords = maxChainWords
        self.__badbytes = badbytes

        self.__plan = None
        self.__handlerArch()
        if self.__setRegTargets and self.__plan is None:
            raise SetRegChainError()

    def __handlerArch(self):

        if (
            self.__binary.getArch() == CS_ARCH_X86
            and self.__binary.getArchMode() == CS_MODE_32
            and self.__binary.getFormat() == "ELF"
            and not self.__setRegTargets
        ):
            ROPMakerX86(self.__binary, self.__gadgets, self.__offset)

        elif (
            self.__binary.getArch() == CS_ARCH_X86
            and self.__binary.getArchMode() == CS_MODE_64
            and self.__binary.getFormat() == "ELF"
        ):
            self.__plan = ROPMakerX64(
                self.__binary,
                self.__gadgets,
                self.__offset,
                setRegTargets=self.__setRegTargets,
                maxChainWords=self.__maxChainWords,
                badbytes=self.__badbytes,
            ).getSetRegPlan()

        elif self.__setRegTargets:
            print(
                "\n[Error] ROPMaker.__handlerArch - --set-reg chains are only "
                "supported for x86-64 ELF binaries"
            )

        else:
            print("\n[Error] ROPMaker.__handlerArch - Arch not supported yet for the rop chain generation")

    def plan(self):
        return self.__plan
