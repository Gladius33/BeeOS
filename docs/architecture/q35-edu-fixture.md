# Q35 EDU DMA laboratory — G05A.5a

Status: identity contract and host tests proposed. No guest fixture activation yet. The ordinary Bee image must retain its strict `INCLUDE_PCI_ALL` coverage gate; an explicitly scoped DMAR must still cause a fail-closed boot. The controlled fixture is not a way to claim catch-all physical routing.

Future dedicated laboratory image: single CPU, Q35 TCG, Intel IOMMU, no NIC, EDU at 00:04.0, no downstream buses or hotplug, exactly the six enumerated devices specified in `audit_q35_edu_fixture`. Require complete explicit scopes for all six, no missing entries, no subtrees, and an immutable separate link-time lab flag. Any discrepancy rejects the fixture. The image must never be shipped or run on physical systems. The standard image must reject this same explicit-scope configuration.

The fixture may exercise actual emulator MMIO commands and later a DMA canary using EDU (PCI ID 1234:11e8). To distinguish a blocked DMA from an unissued one, require a positive transfer control and a negative denied transfer with unchanged canary and matching remapper fault record. No arbitrary memory target, no mappings granted to other devices, no release claim. A timeout is a failure, not evidence of denial. Keep fixture pages pinned and do not continue ordinary boot after the laboratory experiment.

Reference: QEMU EDU device specification, https://www.qemu.org/docs/master/specs/edu.html.

Résumé : banc de test Q35/EDU isolé, identité et périmètre stricts ; aucun assouplissement de la politique du noyau normal. Qualification matérielle finale obligatoire.

## G05A.5b — dedicated image

The proposed `bee-vtd-lab.bin` is separately linked with `BEE_VTD_LAB=1`; every ordinary image explicitly links with zero. The kernel checks the immutable flag and exact identity contract, rejects missing DMAR or mismatched fixture identities, then still applies the ordinary coverage refusal. CI tests normal image on the EDU configuration (must refuse without fixture markers), exact fixture image (identity witness then refusal), and wrong fixture image without EDU (early rejection). No activation or relaxed coverage yet. CI pending. Never distribute this test-only image.

## G05A.5d — isolated live TE witness

PR #34 passed CI 46627189775 and merged. The separate test image now proposes invoking the actual TE sequence after immutable fixture opt-in, exact identity/scope checks and independent BME recheck. The declared catch-all gate remains false: the witness is explicitly named `FIXTURE:TE_PASS`, never `DECLARED_COVERAGE:PASS`. End the experiment immediately after verified TES/root/table readback; do not enter ordinary boot. Ordinary image on the identical EDU configuration must still reject. No DMA transfer or physical coverage proof yet. CI pending.
