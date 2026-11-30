# Build and boot (laboratory only)

On a Linux development host with GNU binutils, Python 3, rustup and QEMU:

```sh
rustup toolchain install 1.85.1 --profile minimal --target x86_64-unknown-none
cargo +1.85.1 test --locked --manifest-path kernel/Cargo.toml
RUSTUP_TOOLCHAIN=1.85.1 bash tools/build-x86_64.sh
python3 tools/boot-test.py
```

The smoke test requires a Rust entry marker, logical capability success, and QEMU debug-exit status 33. Timeouts fail. The assembly is adapted from the v0.4.7 research archive, not a verbatim archival import. No Linux kernel is linked. Do not boot the image on physical hardware: debug-exit I/O and early RWX map are for the QEMU lab. The full research archive remains outside this first PR.
