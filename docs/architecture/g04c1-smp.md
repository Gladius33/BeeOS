# G04C.1 — QEMU xAPIC AP startup and TLB shootdown witness

Two explicitly compiled laboratory images run with QEMU pc/TCG and 2 or 4 vCPUs. They require the enabled xAPIC base and BSP ID 0, assume contiguous APIC IDs, and reserve physical 0x8000 for a copied real-mode trampoline. The BSP writes it through a temporary RW/NX scratch mapping, removes that alias, and starts APs with directed INIT/SIPI. Each AP transitions to long mode with a supervisor-only AP root, uses its own 8 KiB stack, loads the shared IDT, primes a read-only test translation, increments an atomic counter and acknowledges readiness. The BSP replaces the test PTE and sends vector 0xf1 to every AP. Each handler invalidates its local translation, observes the new token and atomically acknowledges before parking with interrupts disabled. The BSP requires the complete acknowledgement bitmap and exact progress count. Timeouts fail closed. No old frame is reused.

The BSP restores its scratch mapping; AP roots, stacks and test frames remain reserved until QEMU exits. Firmware topology/low-memory allocation, per-CPU GDT/TSS/IST, general interrupt routing, AP scheduler, full concurrent allocator/IPC, shootdown timeout injection, DMA and qualified hardware are still open. No P0 closure. The existing six boot tests remain, and the two new cases require BEE:SMP:SHOOTDOWN:PASS. CI pending.

## Synthèse française

Démarrage réel de processeurs secondaires et invalidation TLB acquittée dans deux profils QEMU. Aucun recyclage de page ni garantie de production. Les obligations SMP générales demeurent ouvertes.
