#!/usr/bin/env bash
# Build a removable-media FAT image only; never access a block device.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
out=build/g05b-uefi
mkdir -p "$out"
if [[ -e "$out/bee-g05b.img" ]]; then
    echo "Existing image; remove it explicitly before rebuilding" >&2
    exit 1
fi
rustc --edition=2021 --target x86_64-unknown-uefi -C panic=abort -C opt-level=3 \
    -C codegen-units=1 tools/paradigm-uefi.rs -o "$out/BOOTX64.EFI"
# A new regular file, never an existing device. FAT32 removable-media fallback path.
( set -o noclobber; : > "$out/bee-g05b.img" )
truncate -s 64M "$out/bee-g05b.img"
mformat -i "$out/bee-g05b.img" -F ::
mmd -i "$out/bee-g05b.img" ::/EFI ::/EFI/BOOT
mcopy -i "$out/bee-g05b.img" "$out/BOOTX64.EFI" ::/EFI/BOOT/BOOTX64.EFI
(
    cd "$out"
    sha256sum BOOTX64.EFI bee-g05b.img > SHA256SUMS
)
git rev-parse HEAD > "$out/SOURCE_REVISION"
rustc --version > "$out/COMPILER"
echo "Experimental image built; no physical qualification claimed."
