# Bee OS roadmap

Security is P0. Build an original 64-bit OS from scratch, not a Linux derivative. Select the best technical properties of Linux, NT and XNU per subsystem, with measured trade-offs. Native Linux and Windows binary compatibility is the first secondary objective. AI/HPC and distributed hardware are optional.

| Milestone | Scope | Status |
|---|---|---|
| G01 | Import/adapt v0.4.7 bootstrap, host capability tests, mandatory Rust/QEMU CI | Merged; PR #1 host-tests and boot-qemu passed |
| G02 | Fix boot regressions, prove NX/W^X and supervisor write protection, negative fault tests | Merged; PR #2 and post-merge CI passed |
| G03 | Physical allocator, memory-map validation, protected objects | Merged; PR #3 host-tests and six QEMU cases passed |
| G04 | Real IRQ, cooperative actor scheduling and bounded IPC | Merged; post-merge CI 46419156288 passed |
| G04B | Ring-3 contexts, TSS/IST, guarded stacks, preemption, syscall ABI and service-domain boundaries | Required P0; G04B.1, G04B.2a, G04B.3a and legacy x87/SSE/scoped capability witnesses merged; bounded Rust lifecycle and generation-scoped read ABI merged; post-merge CI 46456998422 passed; general dynamic frame-backed loading and ABI open |
| G04C | SMP/AP startup, per-CPU state, synchronization and acknowledged TLB shootdown | Required P0; G04C.1 QEMU AP/IPI shootdown and G04C.2 ACPI MADT topology merged; G04C.3 AP-local GDT/TSS/IDT and guarded IST merged; G04C.4 bounded concurrent work/IPC merged; G04C.5 atomic data-frame ownership and CPU-local scratch leaves merged; G04C.6 CPU-only revocation and timeout injection merged; G04C.7 cooperative SMP scheduler and migration proposed |
| G05A | Hardware monitor isolation, IOMMU/SMMU DMA and revocation enforcement | Required P0; open |
| G05 | Original Triphylax A/B/C and independent reference monitor M; adversarial validation | Planned |
| G06 | Drivers, storage, network and recovery | Planned |
| G07 | ELF/Linux ABI then PE/NT/Win32 user-mode compatibility | Planned |
| G08 | ARM64, desktop/server profiles; optional compute and AI | Planned |

These are initial work packages, not delivery dates. Hardware qualification and regression evidence are required before security claims.

## Mandatory P0 follow-up

[Security backlog](SECURITY_BACKLOG.json) is a persistent release gate. G04 laboratory completion does not close G04B, G04C or G05A. Before untrusted service execution or device assignment, their relevant P0 acceptance tests must pass. Do not silently drop, downgrade, or close these obligations without reproducible evidence.
