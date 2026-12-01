#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
python3 tools/check-security-backlog.py
cargo build --manifest-path kernel/Cargo.toml --locked --release --target x86_64-unknown-none
names=(bee bee-ro bee-nx bee-null bee-rodata bee-bad-mmap bee-smp2 bee-smp4 bee-smp-timeout)
for mode in 0 1 2 3 4 5 6 7 8; do
  name="${names[$mode]}"
  as --64 --defsym BEE_VTD_LAB=0 --defsym BEE_FAULT_TEST="$mode" -o "build/$name.o" boot/x86_64/boot.S
  ld -nostdlib -z max-page-size=0x1000 -T boot/x86_64/linker.ld \
    "build/$name.o" kernel/target/x86_64-unknown-none/release/libbee_kernel.a \
    -o "build/$name.elf"
  objcopy -O binary "build/$name.elf" "build/$name.bin"
  python3 tools/check-image.py "build/$name.bin"
done

# Test-only image: never distribute or boot on physical hardware.
as --64 --defsym BEE_FAULT_TEST=0 --defsym BEE_VTD_LAB=1 -o build/bee-vtd-lab.o boot/x86_64/boot.S
ld -nostdlib -z max-page-size=0x1000 -T boot/x86_64/linker.ld \
  build/bee-vtd-lab.o kernel/target/x86_64-unknown-none/release/libbee_kernel.a \
  -o build/bee-vtd-lab.elf
objcopy -O binary build/bee-vtd-lab.elf build/bee-vtd-lab.bin
python3 tools/check-image.py build/bee-vtd-lab.bin

# Distinct inventory-only two-EDU laboratory image; never distribute.
as --64 --defsym BEE_FAULT_TEST=0 --defsym BEE_VTD_LAB=2 -o build/bee-vtd-dual-lab.o boot/x86_64/boot.S
ld -nostdlib -z max-page-size=0x1000 -T boot/x86_64/linker.ld \
  build/bee-vtd-dual-lab.o kernel/target/x86_64-unknown-none/release/libbee_kernel.a \
  -o build/bee-vtd-dual-lab.elf
objcopy -O binary build/bee-vtd-dual-lab.elf build/bee-vtd-dual-lab.bin
python3 tools/check-image.py build/bee-vtd-dual-lab.bin
