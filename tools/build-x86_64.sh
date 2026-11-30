#!/usr/bin/env bash
set -Eeuo pipefail
cd "$(dirname "$0")/.."
mkdir -p build
cargo build --manifest-path kernel/Cargo.toml --locked --release --target x86_64-unknown-none
as --64 -o build/boot.o boot/x86_64/boot.S
ld -nostdlib -z max-page-size=0x1000 -T boot/x86_64/linker.ld \
  build/boot.o kernel/target/x86_64-unknown-none/release/libbee_kernel.a \
  -o build/bee.elf
objcopy -O binary build/bee.elf build/bee.bin
python3 tools/check-image.py build/bee.bin
