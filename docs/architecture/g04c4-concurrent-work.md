# G04C.4 — Bounded concurrent Rust work and IPC

After ACPI discovery and AP-local initialization, the BSP releases the APs and joins the same Rust worker as logical slot zero. Each worker atomically registers at a one-shot arrival barrier. Every CPU claims 64 tickets from a common atomic counter, records the exact ticket index and owner with a compare-exchange, and exchanges 64 ordered messages along a CPU ring. Each recipient has one SPSC mailbox; a producer cannot overwrite an unread value. The receiver checks the exact predecessor and sequence before progressing. Acquire/release operations establish publication and consumption; every spin loop is bounded and returns failure on exhaustion.

After workers return, the existing IPI/shootdown witness still runs. The BSP verifies the entire ticket ledger, per-CPU quotas, complete bitmaps and empty mailboxes. Host tests use actual two/four-thread workers; the QEMU cases exercise real guest vCPU execution. The marker BEE:SMP:WORK_IPC:PASS is required in both SMP boots. No timing or fairness guarantee follows from the test bound. This is a fixed trusted kernel workload, not a general SMP scheduler, user IPC implementation, concurrent physical allocator or revocation/reuse proof. All P0 obligations remain open or in progress. CI pending.

## Synthèse française

Travaux Rust concurrents sur BSP et AP, attribution atomique des tickets et messages ordonnés sans écrasement. Validation CI attendue ; aucune clôture P0.
