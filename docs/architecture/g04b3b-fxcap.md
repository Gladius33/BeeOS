# G04B.3b / G04B.2b — Legacy extended state and scoped handle witnesses

The fixed preemption probe requires CPUID FXSR/SSE/SSE2, enables OSFXSR and OSXMMEXCPT, and saves the kernel legacy state. Each domain receives a separate 512-byte initialized FXSAVE image. The IRQ handler saves the outgoing x87/SSE image and restores the incoming one; after eight ticks the kernel state and control registers are restored. Each user loop checks its own x87 token and XMM0/XMM15 values, with saved XMM tokens independently checked by the kernel. AVX/XSAVE are not enabled in the laboratory. No assertion about full architectural state or arbitrary user programs.

The fixed syscall witness now rejects the other domain's handle even for a valid span, before pointer dereference. The expected namespace is selected by the kernel from the known active root, not supplied by user code. The static handles are identifiers, not secrets or cryptographic tokens. Dynamic capability creation, lifetime/revocation, general domain lifecycle and broad syscall ABI remain open.

All previous tests are preserved and BEE:FXCAP:PASS is required. CI pending. No P0 closure, SMP, physical hardware or privileged monitor guarantee.

## Synthèse française

Sauvegarde x87/SSE et rejet des capacités interdomaines dans le scénario expérimental. Les mécanismes dynamiques et les obligations P0 restent à réaliser.
