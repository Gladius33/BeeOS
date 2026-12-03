# Changelog

## Unreleased — G05A.6d.31–35
- G05A.6d.26–30 merged a192741 (#101); combined CI 47162315412 passed (212 host tests, 17 QEMU cases), post-merge CI 47162626678 passed. G05A.6d.31 (#105, 541fa70), CI 47164884540 passed (212 host tests, 17 QEMU cases), live IRTE publication and revocation with exact QI completion and both endpoints disabled. G05A.6d.32 (#106, c49dcc3), CI 47165001569 passed (212 host tests, 17 QEMU cases), live masked MSI staging. G05A.6d.33–35 (#102–104), CIs 47164714592, 47164722362, 47164728261 passed (213, 214, 213 host tests respectively; boot-qemu passed). Combined integration pending. CPU interrupt delivery, concurrent ownership and physical hardware qualification remain open; no P0 closure.

## Unreleased — G05A.6d.26–30
- G05A.6d.10–25 merged 8689bb2 (#94), CI 47117783599: 208 host tests and 17 QEMU cases. G05A.6d.26 (#100, 91729ea), CI 47161703071: 208 host tests and 17 QEMU cases, live BEE:IR:DENY_ALL_PASS after QI completion in fixed dual Q35 fixture; absent IRTEs, no MSI delivery or physical qualification. G05A.6d.27–30 (#96–99) each passed 209 host tests and boot-qemu, CIs 47161534431, 47161541818, 47161549917, 47161558699 respectively. Combined integration pending. P0 remains open.

## Unreleased — G05A.6d.13–25
- G05A.6d.13 and .15–.25: PR #82 CI 46837704483 passed (193 host tests, Q35 QI ENABLE_PASS and COMPLETION_PASS); PRs #83–#93 independently passed host-tests and boot-qemu. New model hardening #89–#93: CI 47117247876 / 47117255603 / 47117264822 / 47117272678 / 47117282601, respectively 195 / 191 / 191 / 196 / 178 host tests. Combined code candidate 175f40a (#94), CI 47117545190, 208 host tests passed; combined boot-qemu not yet confirmed at evidence capture. No live IRTA activation, MSI delivery, general concurrent hardware ownership or physical C01 qualification claimed. P0 remains open.

## Unreleased — G05A.6d.10–12
- G05A.6d.7–9 merged f7758be (#77), combined CI 46758344836 passed (176 host tests, 17 QEMU cases). G05A.6d.10 (#78, 08beec2), CI 46759127933 passed (181 host tests, 17 QEMU cases including terminal Q35 QI activation, exact QIES/IQA and zero queue head/tail with TE preserved). Earlier run 46758876640 rejected delayed IQA readback; corrected narrowly for QEMU, strict generic path and exact post-enable checks retained. No descriptor submission or interrupt delivery yet. G05A.6d.11 (#79, 77e7c2c), CI 46758632802 passed (180 host tests, 17 existing QEMU cases); zero-table IRTA/IRE register protocol model. G05A.6d.12 (#80, 204738a), CI 46758642045 passed (180 host tests, 17 existing QEMU cases); exact single-vector remappable MSI encoding model. Combined CI pending; P0 open, no physical qualification.

## Unreleased — G05A.6d.7–9
- G05A.6d.7 (#74, d8c0ef0), CI 46757296676 passed (167 host tests and 17 QEMU cases, live BEE:ECAM:IDENTITY_PASS on fixed Q35). G05A.6d.8 (#75, 0033a56), CI 46757303806 passed (172 host tests and existing QEMU suite): ordered IRTE publication/revocation model. G05A.6d.9 (#76, 9de56b1), CI 46757313199 passed (171 host tests and existing QEMU suite): exact QI descriptor/ring model. Combined CI pending; no live QI/IRTA, interrupt delivery or physical qualification. P0 remains open.

## Unreleased — G05A.6d.4–6
- G05A.6d.4 #70 CI 46753906624 passed (148 host tests, existing QEMU suite); guarded MCFG/ECAM model. G05A.6d.5 #71 CI 46753918465 passed (148 host tests and 17 QEMU cases); exact legacy xAPIC IRTE encoding model. G05A.6d.6 #72 CI 46753925264 passed (149 host tests and 17 QEMU cases); bounded abstract IEC completion protocol. Earlier G05A.6d.1–3 combined CI 46753203116 passed (154 host tests); reconciled #69 merged 0accb03. Combined 6d.4–6 CI pending. No live ECAM, IRTA or QI evidence; P0 remains open.

## Unreleased — G05A.6d model evidence
- G05A.6d.1 merged ddeb331 (#66), CI 46752672863 passed (144 host tests and existing QEMU suite); conservative PCIe extended capability-chain model only. G05A.6d.2 (#67, f0926e7), CI 46752792134 passed (145 host tests and existing QEMU suite); exact requester/alias group claims bound to independently supplied observations. G05A.6d.3 (#68, 56efdaa), CI 46752737497 passed (145 host tests and existing QEMU suite); source/vector/destination and slot-bound generation lifecycle, quarantine on incomplete revocation. Both latter models reconciled on the new main, combined CI pending. No live ECAM, routing provenance, IRTE programming, interrupt delivery or physical proof; P0 remains open.

## Unreleased — G05A.6c.11–13 verified evidence
- PR #62 merged ecc792b: CI 46658989416 passed (133 host tests). QEMU witnessed zero readback of a permanently pinned frame, reassignment to the same fixed requester, fresh roundtrip and exact denied read/write after final revocation. No general allocator reuse.
- PR #63 merged efa30d2: CI 46659134492 passed (138 host tests). Serialized software model rejects stale/foreign grants and completion tickets; generation and sequence overflow, timeout and failed scrub quarantine. Assumes unique monitor-owned slot identity and trusted platform observations; does not encode generations in PCI transactions.
- PR #64 merged 3781111: CI 46659569547 passed (135 host tests on its branch). QEMU witnessed overlapping RUN lifetimes of the two EDU load commands and of the two store commands, busy-revoke refusal and unchanged translation/canary readback. This is not a measurement of physically simultaneous bus transactions or successful revocation during outstanding traffic. Both devices are disabled before normal context changes. All P0 and physical qualification obligations remain open. Combined-tree CI pending.

## Unreleased — G05A.6c.11
- PR #61 merged 3e0587b, final CI 46654801075 passed. Proposed scrub, verified zero readback and static reassignment of the same pinned A frame after acknowledged revocation and drain requests, fresh challenge, then final revoke and exact old-IOVA denial. CI pending. No allocator reuse, arbitrary endpoint drain or physical qualification.

## Unreleased — G05A.6c.10
- PR #56 merged 914d482: CI 46653620657 passed (131 host tests and two active distinct domains sharing one IOVA, backed by distinct pinned physical pages; sequential 64-byte round trips and terminal unpublication).
- PR #57 CI 46653805787 passed (133 host tests and four exact cross-domain peer physical-address IOVA permission denials), merged by #59 (8046195), CI 46654237024 passed after squash-history divergence.
- PR #58 CI 46654066675 passed (133 host tests and four old-IOVA faults after individual revocations, plus a fresh positive B round trip after A revocation). Reconciled branch #60 CI 46654557457 passed; final main-based reconciliation requires new CI. No concurrent traffic, allocator reuse, physical qualification or P0 closure.

## Unreleased — G05A.6c.6
- PR #52 dual positive controls merged, CI 46650537565 passed (127 host tests and two real emulated 64-byte round trips). PR #53 exact dual fault identity model merged, CI 46650664837 passed (127 host tests on its branch).
- Proposed dual deny-all TE and four exact requester-specific faults, full table/canary readback and BME cleanup. CI pending; no active selective domains, physical qualification or P0 closure.

## Unreleased — G05A.6c
- PR #49 dual-domain model merged, CI 46634907772 passed (123 host tests). PR #50 immutable dual inventory fixture merged, CI 46649805356 passed (124 host tests and 17 QEMU cases, including missing second EDU and ordinary refusal). PR #51 dual BAR guard merged, CI 46649900386 passed (125 host tests). No two active domains yet.
- Proposed dual positive controls before TE, two distinct buffer pairs and complete canary checks, exact BME cleanup and BAR rechecks. CI pending; no P0 closure.

## Unreleased — G05A.6b.5 verified laboratory permissions
- PR #47 merged 717d063: CI 46634308236 passed, 119 host tests and QEMU read-only positive load/denied write, write-only positive store/denied read, exact cold permission faults, warm write integrity and acknowledged final unpublication. A warm denied write produced no new FRCD record in this QEMU run; the cold fault witness remains mandatory. No warm read isolation claim, physical qualification, allocator reuse or P0 closure.

## Unreleased — G05A.6b.4 verified laboratory evidence
- PR #45 merged ebdca1c: CI 46633255972 passed, 116 host tests, 14 exact read/write permission denials for adjacent IOVAs and five table-address IOVAs with unchanged full table and data canaries.
- PR #46 merged f901df4: CI 46633266108 and reconciled CI 46633808530 passed; 117 host tests on the identical experimental tree, fresh positive round trip immediately before context removal, then exact absent-context faults on both directions of the old IOVA after acknowledged invalidation. Static laboratory pages remain pinned, no allocator reuse.
- QEMU no-PASID fault encoding: selective permission faults can contain the observed 0xffff invalid PV field; accept only the two exact documented encodings with all other bits verified. No physical qualification or P0 closure. Granular rights, other requesters, actual drain/reuse under concurrency and physical qualification remain open.

## Unreleased — G05A.6b.3
- PR #43 and #44 merged: 114 host tests, positive selective 64-byte IOVA round trip and terminal unpublication passed in QEMU CI 46632082869.
- Proposed 14 live selective read/write probes: two neighboring IOVAs and five table addresses used as IOVAs, exact EDU SID/permission fault and unchanged full tables/canaries after each. CI pending. No second-requester experiment, granular permission matrix, dynamic reuse or physical qualification.

## Unreleased — G05A.6b (partial)
- Propose a fixed EDU-only three-level translation of IOVA 0x400000 to one pinned data page, with active context/IOTLB acknowledgements, new-pattern 64-byte load/store witness, full table readback and terminal unpublication. CI pending. No adjacent-page or second-requester denial witness yet; no page reuse, production assignment or P0 closure.
- PR #39 positive control, PR #41 table model and PR #42 deny-all fault witnesses merged. QEMU evidence is not physical qualification.

## Unreleased — G05A.5g
- Proposed positive DMA control on isolated Q35/EDU: two dedicated pinned pages, fixed 64-byte load/store, full source/destination verification, reserved UC aperture and exact BME enable/cleanup. Empty VT-d fault log before/after, independent topology recheck, and only then live TE. No denial witness yet; CI pending.
- PRs #32–38 merged with successful CI. #36 exercised real emulated TE acknowledgement; no production coverage or physical isolation claim.

## Unreleased — G05A.4d
- Wire deny-all TE activation into the fixed Q35 guest path only after the strict declared firmware coverage gate. Recheck pinned tables and root/status, remove the private UC MMIO mapping and fail closed on uncertainty. Existing explicit-scope QEMU profiles still invalidate with TE off and stop at coverage refusal. Positive guest activation remains untested. CI pending.
- PR #30 host protocol and PR #31 live invalidation merged with successful CI. No device assignment or P0 closure.

## Unreleased — G05A.4c
- Execute bounded global context and IOTLB invalidation against the real emulated VT-d registers while translation remains disabled; verify pinned deny-all tables and remove the private UC MMIO mapping. Both Q35 refusal cases now require the invalidation witness and drain flags consistent with CAP. CI pending.
- PR #28 merged after validating exact coverage refusal in QEMU; PR #29 merged after successful host and guest checks. Neither closes P0-DMA.

## Unreleased — G05A.3b.3c (partial)
- Require the single segment-zero DRHD to declare INCLUDE_PCI_ALL, with no missing explicit PCI scope and consistent observed counts, after independent PCI BME recheck. Both QEMU IOMMU profiles emit explicit scopes without INCLUDE_PCI_ALL and must stop at the exact coverage refusal marker; two new host tests include a synthetic positive catch-all. A positive guest fixture is still required. CI pending.
- G05A.3b.3b merged in PR #27; CI 46621861438 passed. Firmware declaration is not verified physical routing, alias coverage, transaction drain or DMA isolation. Translation and device assignment remain disabled.

## Unreleased — G05A.3b.3b (partial)
- Independently enumerate the bounded PCI topology again after BME disable; reject changed identities, bridge windows, command bits, missing or new functions. Three host tests and mandatory witness in both IOMMU guest profiles. CI pending.
- G05A.3b.3a merged in PR #26; CI 46617947285 passed. No requester coverage or transaction drain proof. Translation and device assignment stay disabled.
- Physical qualification is scheduled for final core consolidation, with P0 acceptance requirements unchanged.

## Unreleased — G05A.3b.3a
- Clear observed PCI Command.BME using 16-bit writes and verify identity and command readback; reject failure. Two host tests. No transaction-drain or coverage guarantee; translation and assignment remain disabled. CI pending.
- G05A.3b.2b merged in PR #25; CI 46609072686 passed.

## Unreleased — G05A.3b.2b (partial)
- Add bounded segment-zero PCI topology (32 buses, 128 functions), validate bridge primary/secondary/subordinate windows and reject overlaps, unsupported headers and capacity overflow.
- Resolve multi-hop DMAR endpoint and subhierarchy paths against observed PCI nodes; report missing, duplicate and unlisted evidence; interrupt scopes remain distinct. No requester authorization or coverage proof.
- Six host tests and an additional Q35 guest with a PCIe root port and downstream test device, requiring actual secondary-bus observation. Preserve ten previous boots and mandatory COVERAGE:UNPROVEN. CI pending.
- G05A.3b.2a merged in PR #24; CI 46587373013 passed.

## Unreleased — G05A.3b.2a (partial)
- Correlate direct bus-zero DMAR endpoint scopes with observed PCI functions; reject duplicate endpoints and unsupported paths in the diagnostic parser. Interrupt scopes do not establish DMA coverage.
- Three host tests; guest reports matching and absent endpoints or unsupported topology. Coverage remains explicitly unproven; translation stays disabled. CI pending.
- G05A.3b.1 merged in PR #23; CI 46572818306 passed.

## Unreleased — G05A.3b.1 (partial)
- Scan all 256 bus-zero PCI functions via legacy configuration mechanism 1 in the fixed Q35 lab; report identity, class, header and command bits without modifying device configuration. Restore address latch.
- Five host tests and mandatory guest inventory witness. No bridge traversal, bus-master disable, requester coverage or translation enable. CI pending.
- G05A.3a merged in PR #22; CI 46535414578 passed.


## Unreleased — G05A.3a (partial)
- Construct page-aligned pinned legacy VT-d root and context tables: bus 0 present, all contexts and other roots absent. Verify exact bytes; flush caches before publishing the root pointer.
- Program RTADDR and SRTP in the fixed Q35 laboratory, verify readback and bounded RTPS acknowledgement without setting TE. Reject active or stale status, pin pages on failure, remove the temporary UC MMIO mapping.
- Add five host tests and require BEE:VTD:ROOT:PASS in the existing IOMMU boot. No device assignment, translation enable, requester coverage, DMA fault or hardware isolation claim. CI pending.
- G05A.2 merged in PR #21; CI 46534975817 passed (65 host tests, ten QEMU boots).

## Unreleased — G05A.2 (partial)
- Decode actual VT-d VER, CAP, ECAP and GSTS in a fixed single-unit Q35 laboratory profile through a temporary supervisor R/NX UC mapping. Reject unexpected profiles, overlap with usable RAM, invalid register geometry and active translation/interrupt/queue configurations; remove the mapping before proceeding.
- Five capability tests, one memory-map overlap test and mandatory BEE:VTD:CAPS:PASS in the existing Intel IOMMU boot. Preserve all ten boot cases. No register writes, bus-master control, DMA translation or hardware protection claim. CI pending.
- G05A.1 merged in PR #20; CI 46527925143 passed (59 host tests and 10 boots).
- Diagnostic CI 46534714659 observed one scoped DRHD at 0xfed90000, segment 0, INCLUDE_ALL clear, no RMRR. Accept a nonempty explicit scope for read-only inspection; do not infer coverage or allow device assignment. Retain the positive QEMU capability witness and negative profile tests.

## Unreleased — G05A.1 (partial)
- Add bounded read-only Intel DMAR discovery through the existing ACPI root walker; validate checksum, address width, DRHD and RMRR lengths and alignment, PCI scope paths, unit uniqueness and capacity. Reject unsupported records rather than silently ignoring them.
- Six parser tests; require absence on existing valid-map PC boots and inventory on a new q35 Intel IOMMU boot. No MMIO or device assignment; no DMA isolation claim. CI pending.
- Reference: Intel VT-d architecture specification, BIOS considerations (DMAR), https://cdrdv2-public.intel.com/774206/vt-directed-io-spec%20.pdf .

## Unreleased — G05 protocol model (partial)
- Add a bounded no_std admission and retirement model: match immutable reference identity, generation, epoch and digest against B, C and independent M observations; require modeled CPU/DMA write freeze and absence of executable aliases.
- Require exclusive CPU leases, complete CPU and DMA acknowledgement masks, successful scrub and non-overflowing generation before reuse eligibility; quarantine on timeout or failed scrub.
- Add six host tests (including all acknowledgement subsets and orders) and a mandatory abstract guest witness in all nine QEMU boots. No signatures, real hashing, preemptive user migration, IOMMU, second-stage translation or hardware monitor claim. CI pending.

## Unreleased — Subject-oriented research direction
- Record the Task × Subject model, optional Bee Subject Language (BSL), bounded policy IR, Triphylax trust boundaries, comparative evaluation and adoption criteria in a G05B research proposal.
- Link the research to core consolidation and Server/Desktop/Live profiles without changing current implementation priorities or mandatory P0 gates. Documentation only; no implementation or security evidence claimed.

## Unreleased — Product direction
- Record the core completion/consolidation gates and subsequent Server, Desktop and Live editions, selectable components, native Bash/CMD compatibility, SSH and interoperable disk encryption strategy.
- Synchronize G04C.7 status with its verified post-merge CI. Documentation only; no new functional or hardware security claim.

## Unreleased — G04C.7
- Add a bounded Rust SMP scheduler with exclusive per-CPU dispatch leases, affinity masks, cooperative yield, blocked/wake state, stale sequence rejection and terminal exit.
- Run 16 resumable kernel jobs over eight steps each on actual BSP/AP workers. Force every continuation to a different CPU; verify 112 migrations, 64 block/wake transitions and exact final payloads.
- Add six host tests and require BEE:SMP:SCHED:PASS in all three SMP cases, retaining all nine boots. IRQ-masked cooperative work only; preemptive user context migration and general scheduler integration remain open. CI pending.

## Unreleased — G04C.6
- Add atomic epoch-bound CPU revocation, complete acknowledgement before scrub, permanent quarantine on timeout or failed scrub.
- Connect actual AP shootdown handlers; repurpose a reserved static data page after full acknowledgement. New four-vCPU timeout boot masks interrupts on slot 3 and verifies unchanged old data and denied late acknowledgement.
- Five host tests and ninth QEMU boot. CPU-only static witness, not executable revocation, general allocator or DMA enforcement. CI pending.

## Unreleased — G04C.5
- Add an atomic bounded data-frame ledger using the validated Multiboot memory map; CAS ownership, exclusive access callbacks, generation tags and permanent retirement on failed scrub/access or generation exhaustion.
- Give BSP/AP workers distinct supervisor RW/NX scratch leaves; each CPU performs 64 rounds of two simultaneous frame allocations, writes/checks unique full-page patterns, scrubs and releases; reject foreign/stale handles and verify all temporary leaves are removed.
- Add four host tests, including concurrent frame ownership and exhaustion, and require BEE:SMP:FRAMES:PASS in both SMP boots. No persistent user mappings, DMA, general allocator integration or revocation guarantee. CI pending.

## Unreleased — G04C.4
- Run concurrent Rust kernel work on all discovered CPU slots (including BSP) behind an atomic arrival barrier; each CPU claims 64 shared tickets exactly once and exchanges 64 ordered messages with its ring neighbor using non-overwriting SPSC mailboxes.
- Verify exact per-CPU quotas, ticket ownership, empty mailboxes and complete arrival/completion bitmaps before accepting SMP work; fail closed on bounded wait failures.
- Add three host tests, including actual two/four-thread workloads, and require BEE:SMP:WORK_IPC:PASS on both SMP boots. Existing eight boot cases retained. No general scheduler, dynamic frame allocator or cross-CPU revocation/reuse claim.

## Unreleased — G04C.3
- Give each secondary CPU its own GDT, TSS, IDT, normal stack and IST1 stack with non-present guard leaves; check loaded GDTR/IDTR/TR and busy TSS descriptor.
- Require real lower-guard faults on both stacks, precise IST fault frames, and shootdown IPI delivery on the same AP's IST stack before acknowledgement.
- Preserve all eight boot cases, require BEE:SMP:CPU_LOCAL:PASS in both SMP boots. BSP/AP scheduling, full exception containment, guard upper-edge probes and dynamic physical allocation remain open. CI pending.

## Unreleased — G04C.2
- Add bounded Rust ACPI RSDP/RSDT/XSDT/MADT discovery and checksum validation; select enabled xAPIC IDs with BSP first, reject duplicate, malformed and unsupported topologies.
- Read firmware through a temporary supervisor R/NX window; target actual MADT IDs for INIT/SIPI and shootdown, map APIC IDs to bounded logical stack slots.
- Add five host parser tests and require BEE:ACPI:MADT:PASS in both SMP boots. Existing eight boot cases retained. Fixed 128 MiB SeaBIOS profile and four-CPU capacity remain; per-CPU runtime, general firmware reservation and physical qualification open.

## Unreleased — G04B.2b
- Add a bounded Rust domain registry, trusted root-derived read authorization, checked span, generation-tagged handles, physical-range overlap checks and permanent quarantine on failed scrub or generation exhaustion.
- Run both CPL3 domains twice, reject foreign and stale-generation handles in the actual syscall entry, switch back to base CR3 before wiping and verifying all private pages and page tables, then reprovision the reserved slots.
- Add six host tests and require BEE:LIFECYCLE:PASS in each valid-map QEMU case; general frame-backed allocation, arbitrary service loading, SMP lifecycle and monitor enforcement remain open. CI pending.

## Unreleased — G04C.1
- Add explicit 2/4-vCPU QEMU images: directed xAPIC INIT/SIPI, original real-to-long-mode AP trampoline, distinct AP stacks, atomic ready/counter witnesses and IPI-driven acknowledged TLB invalidation after a replacement mapping.
- Preserve six previous boots, require BEE:SMP:SHOOTDOWN:PASS only in the two new boots. Fixed laboratory APIC topology and reserved low trampoline; no general firmware discovery, scheduler, frame reuse or hardware qualification. CI pending.

## Unreleased — G04B.3b / G04B.2b (partial)
- Preserve legacy x87 and XMM0–15 state through FXSAVE64/FXRSTOR64, test private x87 and SIMD tokens across timer preemption, restore the original kernel state and CR0/CR4.
- Reject the other fixed domain's capability handle before any syscall dereference, in addition to prior invalid-span checks.
- Require BEE:FXCAP:PASS in each valid-map QEMU case. General domain lifecycle, dynamic capability provisioning and revocation, XSAVE/AVX, fault containment, SMP and monitor enforcement remain open. CI pending.

## Unreleased — G04B.3a
- Add a fixed two-domain, PIT IRQ0-driven preemption witness: save and restore 15 integer registers and the CPL3 interrupt frame, alternate CR3 roots, verify eight ticks and independent private progress.
- Disable FPU/SIMD in this witness via CR0.TS; unexpected faults fail closed. Restore baseline root, timer gate, CR0 and kernel callee-saved registers.
- Require BEE:PREEMPT:PASS in all valid-map QEMU cases. General domain lifecycle, syscall/capability ABI, full architectural state, kernel preemption and SMP remain open; CI pending.

## Unreleased — G04B.2a
- Add two separate CR3 roots with private RW/NX data and stacks at identical virtual addresses, shared RX probe code and absent user guard pages.
- Require precise cross-domain read/write/execute and guard faults on IST1, and reject a boundary-crossing syscall read before dereference.
- Require both domains to complete with unchanged peer data and restore the original root and gates; add a mandatory guest marker without dropping existing tests.
- Fixed single-CPU witness only; full syscall ABI, arbitrary service loading, kernel monitor isolation, SMP and DMA remain open. CI pending.

## Unreleased — G04B.1
- Add fixed ring-3 execution witness using TSS RSP0 and DPL3 interrupt gate.
- Require precise user #GP for CLI and #PF for supervisor page read and user RX write; restore supervisor-only mapping and prior gates.
- Preserve all prior guest tests. Full domain isolation, IST, preemption and syscall ABI remain open.

## Unreleased — G04
- Add real legacy PIC/PIT IRQ0 delivery, IRETQ, EOI and three-tick guest probe.
- Add bounded cooperative actor runtime, round-robin dispatch, endpoint ACLs, FIFO backpressure, blocked receiver wakeup and non-reused identities.
- Dispatch trusted Rust actor steps on two separate supervisor stacks; verify stack bounds and ordered IPC exchange in guest.
- Add seven host runtime tests and require IRQ and IPC markers in all valid-map QEMU boots.
- Record mandatory P0 isolation, SMP, DMA and revocation work in SECURITY_BACKLOG.json with evidence-based acceptance gates.

## Unreleased — G03
- Copy bounded Multiboot memory map before sparse paging; reject unsupported boot metadata and loaded modules.
- Parse variable-length descriptors with checked bounds and arithmetic; non-usable overlaps override usable RAM.
- Add a bounded frame ownership ledger (2–4 MiB), owner and generation checks, non-executable data rights, quarantine and retirement on failed scrub.
- Add a synchronous RW/NX scratch mapping, invalidate on map/unmap, zero and verify real guest pages on allocation and release.
- Add host regression tests and an independent malformed-map QEMU boot; preserve all G02 fault tests.

## Unreleased — G02
- Require NX and enable CR0.WP before paging; map only the image with 4 KiB supervisor pages.
- Validate actual CR3/CR0/EFER and all four table levels from Rust.
- Add four independent negative QEMU boots checking exact page-fault error, CR2 and saved RIP for code writes, data execution, null reads and rodata writes.
- No claim of isolation from arbitrary ring-0 code; page tables are still writable by the bootstrap.

## Unreleased — G01
- Adapt original v0.4.7 Multiboot bootstrap to Bee OS repository layout.
- Add freestanding Rust entry, logical capability tests, permanent retirement on generation exhaustion.
- Add raw-image verification and CI requiring actual guest Rust success markers and debug-exit status.
- Preserve explicit experimental RWX mapping limitation. No hardware security claim.
