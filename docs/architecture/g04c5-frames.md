# G04C.5 — Concurrent bounded data-frame ownership

The BSP initializes a new atomic ledger from the validated Multiboot map after the prior single-BSP frame probe has released its entire pool. The ledger admits only full usable pages in the existing 2–4 MiB arena. Each slot contains an owner, generation and state. CAS reserves a free slot or locks a live handle during an exclusive callback. Scrub precedes publication and reuse; failed access/scrub or exhausted generation retires the slot permanently. No raw frame address escapes the trusted callback contract.

Each CPU uses a distinct scratch virtual leaf (0x210000 + slot*4096) in its current supervisor root. The BSP retains the separate APIC scratch leaf. APs share a supervisor root but use different PTEs and invalidate only their own temporary VA. Each worker allocates two frames, writes and verifies different patterns across all 512 words, releases both with zero verification and rejects stale/foreign handles. There are 64 rounds per CPU; the BSP checks the final ledger and empty leaves. Four host tests cover ownership, concurrent access, retirement and exhaustion. Existing eight QEMU cases are retained.

The witness assumes trusted non-reentrant CPU workers, IRQs masked during temporary mappings, no PCID/global scratch leaves, no persistent frame mappings and no DMA. There is no cross-CPU revocation/reuse proof, general frame-backed user loader, unified production allocator or hostile ring-0 protection. All P0 obligations remain open or in progress.

## Synthèse française

Allocation concurrente atomique et nettoyage vérifié avec fenêtres mémoire distinctes par CPU. Les garanties restent bornées aux travaux noyau de confiance ; révocation, DMA et allocation générale restent à réaliser. CI attendue.
