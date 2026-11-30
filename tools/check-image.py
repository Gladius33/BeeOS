"""Check the Multiboot raw header; this is not CPU execution."""
import pathlib
import struct
import sys

def verify(data):
    if len(data) < 32:
        raise ValueError("truncated image")
    magic, flags, checksum, header, load, end, bss, entry = struct.unpack_from("<8I", data)
    if magic != 0x1BADB002 or flags != 0x10003 or (magic + flags + checksum) & 0xffffffff:
        raise ValueError("invalid Multiboot header")
    if header != load or load != 0x100000 or end != load + len(data):
        raise ValueError("invalid load span")
    if not load + 32 <= entry < end <= bss < 0x40000000:
        raise ValueError("invalid entry/BSS span")

if __name__ == "__main__":
    verify(pathlib.Path(sys.argv[1]).read_bytes())
    print("Multiboot image structure: PASS")
