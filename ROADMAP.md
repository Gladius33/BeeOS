# Bee OS roadmap

Security is P0. Build an original 64-bit OS from scratch, not a Linux derivative. Select the best technical properties of Linux, NT and XNU per subsystem, with measured trade-offs. Native Linux and Windows binary compatibility is the first secondary objective. AI/HPC and distributed hardware are optional.

| Milestone | Scope | Status |
|---|---|---|
| G01 | Import/adapt v0.4.7 bootstrap, host capability tests, mandatory Rust/QEMU CI | Merged; PR #1 host-tests and boot-qemu passed |
| G02 | Fix boot regressions, prove NX/W^X and supervisor write protection, negative fault tests | Merged; PR #2 and post-merge CI passed |
| G03 | Physical allocator, memory-map validation, protected objects | Proposed; CI pending (bounded laboratory arena) |
| G04 | Exceptions, interrupts, scheduling, IPC and domain isolation | Planned |
| G05 | Original Triphylax A/B/C and independent reference monitor M; adversarial validation | Planned |
| G06 | Drivers, storage, network and recovery | Planned |
| G07 | ELF/Linux ABI then PE/NT/Win32 user-mode compatibility | Planned |
| G08 | ARM64, desktop/server profiles; optional compute and AI | Planned |

These are initial work packages, not delivery dates. Hardware qualification and regression evidence are required before security claims.
