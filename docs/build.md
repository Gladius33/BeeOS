# Build and boot (laboratory only)

On a Linux development host with GNU binutils, Python 3, rustup and QEMU:

```sh
rustup toolchain install 1.85.1 --profile minimal --target x86_64-unknown-none
cargo +1.85.1 test --locked --manifest-path kernel/Cargo.toml
RUSTUP_TOOLCHAIN=1.85.1 bash tools/build-x86_64.sh
python3 tools/boot-test.py
```

The smoke test builds six images: normal, four G02 protection probes, and a malformed-map rejection image. Normal and protection-probe boots must validate the copied Multiboot map and exercise real physical-frame scrubbing through a temporary RW/NX mapping. The normal image requires Rust entry, logical capability success, actual table/CR0/EFER checks and debug-exit status 33. Four negative images require precise #PF witnesses (error code, CR2, saved RIP), with distinct debug-exit statuses. Timeouts fail. The assembly is adapted from the v0.4.7 research archive, not a verbatim archival import. No Linux kernel is linked. Do not boot the image on physical hardware: debug-exit I/O and writable page tables are for the QEMU lab. The full research archive remains outside this first PR.

G04 valid-map guests must also observe real PIT IRQ delivery and the cooperative two-stack Rust actor exchange. The legacy PIC/PIT path is QEMU-only. Task steps return to the dispatcher; no preemption, suspended register context, ring-3 or isolated service domains yet.

G04B.1 adds a fixed CPL3 witness to every valid-map guest. It requires a DPL3 gate round trip, precise CLI #GP, supervisor-page read #PF and RX write #PF, then restores supervisor-only mappings and prior fault gates. No general user loader or isolated service domains yet.
