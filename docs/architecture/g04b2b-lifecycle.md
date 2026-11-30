# G04B.2b — Bounded domain lifecycle

A trusted BSP registry provisions two reserved nonoverlapping physical layouts, activates exactly one known root and issues a generation-tagged read capability. The interrupt entry passes actual CR3 and user arguments to Rust; the namespace, complete nonempty checked range and capability are validated before any user dereference. The fixed user code attempts a foreign namespace and a previous generation, followed by an invalid span and a valid read. The kernel repeats the two-domain witness twice, returns to base CR3 without PCID, releases and zero-verifies all five private table pages and both data/stack pages, then reuses the reserved layouts with new generations. Host tests exercise overlap, bounds, authorization, active release, quarantine and generation exhaustion.

This is single-BSP, with no AP started at the time of recycling, no global user mapping, no untrusted DMA, and no general frame-backed loader or multi-capability ABI. A failed scrub permanently quarantines the physical layout. Arbitrary service execution, SMP reuse, shootdown timeout injection, DMA and independent monitor enforcement are not demonstrated. All P0 gates remain open or in progress. CI pending.

## Synthèse française

Cycle de vie borné, autorisation Rust par CR3 réel et génération, réaffectation après nettoyage vérifié ; pas de garantie SMP/DMA ou de chargement arbitraire.
