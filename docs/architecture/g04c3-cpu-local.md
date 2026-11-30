# G04C.3 — Secondary CPU-local descriptor tables and guarded stacks

The bounded xAPIC profile gives each AP its own 64-byte GDT, 128-byte TSS storage, 4 KiB IDT and 32 KiB stack reservation. The AP root removes guard leaves before startup. The AP loads its own GDT and TSS, checks GDTR/TR and the busy TSS descriptor, copies the trusted IDT and uses IST1 for the deliberate page faults and shootdown IPI. The normal and IST stacks each occupy two pages with absent lower and upper guard leaves.

Each AP deliberately reads the normal and IST lower guards from its normal stack. The fault handler checks exact CR2, error code, saved RIP, CS, old RSP and its own IST stack pointer before resuming the known witness. The BSP checks complete per-slot fault bitmaps. The shootdown IPI also verifies its own IST stack and interrupted normal-stack pointer before invalidation and acknowledgement. Both SMP cases require BEE:SMP:CPU_LOCAL:PASS.

The descriptor pages are supervisor writable and the APs share a supervisor root. This is not isolation from hostile ring-0 code, arbitrary exception recovery, a scheduler, full BSP/AP runtime or a physical qualification. Upper guard faults are not deliberately triggered. Static memory and 4-CPU capacity remain. All P0 obligations remain open or in progress.

## Synthèse française

Structures locales des processeurs secondaires, piles gardées et défauts de page précis sur IST1. Validation CI attendue ; aucune clôture P0.
