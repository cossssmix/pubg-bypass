"""Locate ARM64 ADRP+ADD references to exact virtual addresses in an ELF .text section."""

from __future__ import annotations

import argparse
from pathlib import Path

import numpy as np
from elftools.elf.elffile import ELFFile


def adrp_pages(instructions: np.ndarray, text_address: int) -> np.ndarray:
    indices = np.arange(len(instructions), dtype=np.uint64)
    pcs = np.uint64(text_address) + indices * np.uint64(4)
    immlo = (instructions >> np.uint32(29)) & np.uint32(3)
    immhi = (instructions >> np.uint32(5)) & np.uint32(0x7FFFF)
    immediate = ((immhi << np.uint32(2)) | immlo).astype(np.int64)
    immediate = (immediate ^ (1 << 20)) - (1 << 20)
    return (pcs & np.uint64(0xFFFFFFFFFFFFF000)) + (immediate << 12).astype(np.uint64)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("elf", type=Path)
    parser.add_argument("addresses", nargs="+", type=lambda value: int(value, 0))
    args = parser.parse_args()

    with args.elf.open("rb") as stream:
        elf = ELFFile(stream)
        text = elf.get_section_by_name(".text")
        if text is None:
            raise ValueError("ELF has no .text section")
        text_address = int(text["sh_addr"])
        instructions = np.frombuffer(text.data(), dtype="<u4")

    adrp_mask = (instructions & np.uint32(0x9F000000)) == np.uint32(0x90000000)
    pages = adrp_pages(instructions, text_address)
    for target in args.addresses:
        print(f"TARGET 0x{target:x}")
        candidates = np.flatnonzero(adrp_mask & (pages == np.uint64(target & ~0xFFF)))
        found = 0
        for raw_index in candidates:
            index = int(raw_index)
            adrp = int(instructions[index])
            address_register = adrp & 31
            for distance in range(1, 9):
                if index + distance >= len(instructions):
                    break
                add = int(instructions[index + distance])
                if (add & 0x80000000) == 0 or (add & 0x7F000000) != 0x11000000:
                    continue
                source_register = (add >> 5) & 31
                if source_register != address_register:
                    continue
                immediate = ((add >> 10) & 0xFFF) << (12 * ((add >> 22) & 1))
                if (target & ~0xFFF) + immediate != target:
                    continue
                adrp_address = text_address + index * 4
                add_address = adrp_address + distance * 4
                destination_register = add & 31
                print(
                    f"  adrp 0x{adrp_address:x} x{address_register}; "
                    f"add 0x{add_address:x} x{destination_register}, x{address_register}, #0x{immediate:x}"
                )
                found += 1
        if found == 0:
            print("  no ADRP+ADD reference within an 8-instruction window")


if __name__ == "__main__":
    main()
