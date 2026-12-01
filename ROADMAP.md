# Bee OS roadmap

Security is P0. Build an original 64-bit OS from scratch, not a Linux derivative. Select the best technical properties of Linux, NT and XNU per subsystem, with measured trade-offs. Native Linux and Windows binary compatibility is the first secondary objective. AI/HPC and distributed hardware are optional.

| Milestone | Scope | Status |
|---|---|---|
| G01 | Import/adapt v0.4.7 bootstrap, host capability tests, mandatory Rust/QEMU CI | Merged; PR #1 host-tests and boot-qemu passed |
| G02 | Fix boot regressions, prove NX/W^X and supervisor write protection, negative fault tests | Merged; PR #2 and post-merge CI passed |
| G03 | Physical allocator, memory-map validation, protected objects | Merged; PR #3 host-tests and six QEMU cases passed |
| G04 | Real IRQ, cooperative actor scheduling and bounded IPC | Merged; post-merge CI 46419156288 passed |
| G04B | Ring-3 contexts, TSS/IST, guarded stacks, preemption, syscall ABI and service-domain boundaries | Required P0; G04B.1, G04B.2a, G04B.3a and legacy x87/SSE/scoped capability witnesses merged; bounded Rust lifecycle and generation-scoped read ABI merged; post-merge CI 46456998422 passed; general dynamic frame-backed loading and ABI open |
| G04C | SMP/AP startup, per-CPU state, synchronization and acknowledged TLB shootdown | Required P0; G04C.1 QEMU AP/IPI shootdown and G04C.2 ACPI MADT topology merged; G04C.3 AP-local GDT/TSS/IDT and guarded IST merged; G04C.4 bounded concurrent work/IPC merged; G04C.5 atomic data-frame ownership and CPU-local scratch leaves merged; G04C.6 CPU-only revocation and timeout injection merged; G04C.7 cooperative SMP scheduler and migration merged; post-merge CI 46464322826 passed; preemptive user migration and executable revocation open |
| G05A | Hardware monitor isolation, IOMMU/SMMU DMA and revocation enforcement | Required P0; G05A.1 merged in PR #20, CI 46527925143 passed; G05A.2 merged in PR #21, CI 46534975817 passed; G05A.3a merged in PR #22, CI 46535414578 passed; G05A.3b.1 merged in PR #23, CI 46572818306 passed; G05A.3b.2a merged in PR #24, CI 46587373013 passed; G05A.3b.2b merged in PR #25, CI 46609072686 passed; G05A.3b.3a merged in PR #26, CI 46617947285 passed; G05A.3b.3b merged in PR #27, CI 46621861438 passed; G05A.3b.3c merged in PR #28, CI 46625679793 passed; G05A.4a host invalidation protocol merged in PR #29, CI 46625470948 passed; G05A.4b host activation protocol merged in PR #30, CI 46625939816 passed; G05A.4c live invalidation merged in PR #31, CI 46626335498 passed; G05A.4d gated guest TE path merged PR #33; G05A.5a exact EDU contract PR #32, G05A.5b separate image PR #34, G05A.5c EDU protocol PR #35, G05A.5d live fixture TE PR #36, G05A.5e fault witness PR #37, G05A.5f PCI guard PR #38 all merged with green CI; G05A.5g live positive DMA control merged PR #39; G05A.6a static single-page plan PR #41 and live deny-all read/write witness PR #42 merged; G05A.6b.1 active invalidation merged PR #43, CI 46631856236 passed; G05A.6b.2 selective IOVA round trip merged PR #44, CI 46632082869 passed; G05A.6b.3 adjacent IOVA/table-address read/write denial merged PR #45, CI 46633255972 passed; G05A.6b.4 post-invalidation old IOVA denial merged PR #46, CI 46633808530 passed; G05A.6b.5 granular permission matrix merged PR #47, CI 46634308236 passed; G05A.6c.1 dual-domain model merged #49 CI 46634907772; G05A.6c.2 isolated dual fixture merged #50 CI 46649805356; G05A.6c.3 BAR guard merged #51 CI 46649900386; G05A.6c.4 dual positive control merged #52 CI 46650537565; G05A.6c.5 fault identity model merged #53 CI 46650664837; G05A.6c.6 dual deny-all proposed CI pending; requester aliases/coverage, bus mastering, translation enable, invalidation and hardware qualification open |
| G05 | Original Triphylax A/B/C and independent reference monitor M; adversarial validation | Bounded protocol model merged in PR #19; host and guest CI 46485960695 passed; authenticated reference set, actual measurement, independent monitor, CPU/DMA enforcement and hardware acceptance open |
| G05B | Subject-oriented programming research: typed task/subject model, bounded policy IR, differential and adversarial evaluation | Optional research; after G05A/G05 foundations; adoption decision at C01, never a substitute for P0 |
| G06 | Drivers, storage, network and recovery | Planned |
| G07 | ELF/Linux ABI then PE/NT/Win32 user-mode compatibility | Planned |
| G08 | ARM64 portability and edition-profile foundations; optional compute and AI | Planned; optional features are not mandatory release gates |
| C01 | Consolidate the completed core roadmap: security, architecture, ABI, integration, recovery, reproducible releases and hardware qualification | Planned; all applicable P0 obligations remain mandatory |
| C02 | First consolidated Bee Core baseline (provisional 1.0; version decided at release review) | Planned; no production claim before acceptance |
| E01 | Bee OS Server: headless/minimal profiles, native SSH, storage, encryption, signed packages and recovery | Planned after core acceptance |
| E02 | Bee OS Desktop: modular installer, graphics, accessibility, candidate desktop environments and native compatibility | Planned after core acceptance; requires E03 for first desktop release |
| E03 | Bee OS Live: signed USB try/install image, nonpersistent privacy mode and optional encrypted persistence | Planned with E02; shared installer and desktop components |
| E04 | Unified terminal with Bash and CMD-compatible interpreters; scripting compatibility matrix | Planned on native ABI foundations; not a prerequisite for core research |

These are initial work packages, not delivery dates. Hardware qualification and regression evidence are required before security claims.

## Mandatory P0 follow-up

[Security backlog](SECURITY_BACKLOG.json) is a persistent release gate. G04 laboratory completion does not close G04B, G04C or G05A. Before untrusted service execution or device assignment, their relevant P0 acceptance tests must pass. Do not silently drop, downgrade, or close these obligations without reproducible evidence.

## Core and product release strategy

[Core consolidation and edition strategy](docs/architecture/core-and-edition-strategy.md) records the long-term product requirements and conditional technology choices. Finish the current core roadmap before declaring a consolidated baseline; do not make optional AI/HPC/distributed computing or a proprietary desktop shell mandatory. Server and Desktop share the same original kernel and security architecture. The initial Desktop release must offer both a live USB try mode and an installer; Live is also a separately usable profile. Native Linux/Windows compatibility stays a core priority, not a VM requirement. No edition may bypass applicable P0 gates.

## Subject-oriented programming research

[Subject-oriented architecture and G05B research plan](docs/architecture/subject-oriented-programming.md) defines a candidate declarative model for subject-specific behavior, evidence, service orchestration and security policy. It is not a new kernel language or authority. Keep G04 and mandatory G05A/G05 work unchanged. Any implementation is gated by independent monitor enforcement, bounded semantics and measured benefit over existing approaches; C01 records adopt, revise or reject. Optional research must not delay the core or weaken any security gate.
