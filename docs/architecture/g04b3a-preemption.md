# G04B.3a — Timer-driven integer context switching

The BSP laboratory reuses the two static domain roots, replacing the shared user code leaf with a dedicated RX loop. Each loop verifies a distinct private token in RBX and R12, exercises its own stack and increments a private counter. IRQ0 arrives through a DPL0 interrupt gate with TSS RSP0, saves 15 GPRs and the five-word CPL3 interrupt frame, checks CS, SS, RIP, RSP and active CR3, acknowledges the PIC, and switches to the other saved context and root. After eight ticks the kernel masks IRQ0, restores baseline CR3, CR0, IDT and kernel callee-saved registers and checks private tokens, progress and saved RBX values. Rust rechecks the baseline mappings. The existing QEMU suite requires the new marker in every valid-map boot.

The witness is fixed, BSP-only and integer-only: CR0.TS makes FPU/SIMD attempts fault; there is no extended-state save/restore, arbitrary user loader, full syscall ABI, kernel preemption, AP startup, TLB shootdown, DMA or Triphylax enforcement. The eight-tick bound is a regression witness, not a latency or fairness guarantee. All P0 obligations remain open or in progress. CI pending.

## Synthèse française

Préemption réelle par IRQ0, alternance des CR3 et sauvegarde des registres entiers et de la trame IRET. Validation QEMU attendue. SMP et contexte architectural complet restent obligatoires.
