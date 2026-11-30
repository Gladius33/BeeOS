# G04B.2a — Fixed address-space witnesses

Two statically reserved x86-64 page-table hierarchies share only the user RX witness code. Each maps its own physical data at 0x200000 and stack at 0x202000 as user RW/NX. The physical identity aliases are supervisor-only. User stack guards at 0x201000 and 0x203000 are absent; only the lower guard is deliberately faulted. IST1 is dedicated to page faults with absent guards in both domain roots.

Each domain writes its private token, attempts peer physical-alias read, write and instruction fetch, faults on its lower stack guard, and presents an invalid boundary-crossing read before a valid fixed read. Fault handlers check the actual CR3, IST stack bounds, error code, CR2 and saved RIP. The trusted kernel checks both tokens after each run and restores base CR3 and prior gates. The Rust bootstrap verifies base mappings again. The QEMU harness requires BEE:DOMAINS:PASS in each valid-map scenario and forbids it in malformed-map scenarios.

This is a fixed single-CPU experiment, not a general service loader or syscall ABI. The kernel can access all pages; no privileged-domain, SMP, DMA, secure boot or Triphylax enforcement claim follows. Static tables are not allocated or reclaimed dynamically. No full register-context isolation, upper guard fault witness, hostile arbitrary user program or physical hardware qualification yet. All P0 backlog gates remain open or in progress.

## Synthèse française

Deux espaces CR3 distincts, données et piles privées, défauts précis interdomaines et pile IST dédiée. Validation CI attendue ; aucune garantie de production ni clôture P0.
