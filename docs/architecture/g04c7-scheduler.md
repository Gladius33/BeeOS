# G04C.7 — Bounded cooperative SMP scheduler

The trusted kernel scheduler owns sixteen task slots and four per-CPU dispatch slots. A bounded acquire/release spin lock protects state transitions; callbacks execute outside the lock. A lease binds the running task, CPU and monotonic dispatch sequence. Only the matching trusted CPU can complete a lease, yielding, blocking or exiting. Wake matches the blocked task and sequence, so a stale wake cannot release a later block. Affinity is checked on dispatch and transition; exited identities are never reused.

The guest launches sixteen jobs with eight resumable steps each. Each continuation is pinned to the next CPU in the discovered logical ring. Odd nonfinal steps block and are woken by the destination CPU; other steps yield. The BSP verifies all 128 steps, 112 migrations, 64 block/wake transitions, final payloads and empty dispatch slots. Six host tests include concurrent claim, stale leases/wakes, affinity and 2/4-thread migration. All three SMP boots, including the revocation timeout profile, require BEE:SMP:SCHED:PASS.

The lock is IRQ-masked and nonrecursive; no callback runs under the lock. This is a cooperative trusted kernel job scheduler, not preemptive user context migration, a general runqueue/interrupt-safe production scheduler, arbitrary service loading, or a hardware security proof. No latency/fairness bound beyond bounded test loops. P0 obligations remain open or in progress. CI pending.

## Synthèse française

Ordonnanceur coopératif SMP borné, attribution exclusive, affinités, blocage/réveil et migration effective de continuations Rust. La migration de contextes utilisateurs préemptifs reste à implémenter.
