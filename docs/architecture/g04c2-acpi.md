# G04C.2 — Bounded ACPI CPU topology

The Rust parser searches the EBDA and BIOS RSDP region, validates legacy and extended checksums, bounds root/table sizes, parses RSDT/XSDT and the single MADT, and extracts enabled xAPIC IDs. BSP is placed at slot zero; duplicates, missing BSP, enabled x2APIC, unsupported LAPIC base, excessive CPU count and malformed records are rejected. The guest reads firmware through a temporary read-only NX supervisor scratch page, limited to conventional/BIOS memory and the fixed 128 MiB QEMU RAM profile. The AP startup and IPI destinations are taken from the discovered IDs, not inferred from slot numbers. APs translate their actual ID to an assigned stack and bitmap slot.

The two SMP images still require 2 or 4 enabled CPUs respectively; firmware physical ranges are bounded by the lab configuration, not a general firmware ownership ledger. The low trampoline reservation remains a lab assumption. Host tests include sparse IDs; QEMU topology tests do not establish noncontiguous physical hardware support. ACPI tables are not authenticated, and no per-CPU TSS/IST, general scheduler, DMA or physical qualification follows. CI pending. No P0 closure.

## Synthèse française

Découverte ACPI bornée et utilisation des identifiants APIC réels, avec rejet des tables malformées. Les garanties restent limitées au profil QEMU.
