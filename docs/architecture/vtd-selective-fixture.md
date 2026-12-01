# Fixed Q35/EDU selective DMA experiment

This is a laboratory witness, not a production assignment path. The ordinary kernel retains the mandatory declared coverage gate. The link-time fixture flag, exact topology and EDU identity checks, independent bus mastering checks, fixed MMIO aperture and terminal exit remain required.

## Observed evidence

| PR | CI | Evidence |
| --- | --- | --- |
| #43 | 46631856236 | 114 host tests, including active invalidation register model |
| #44 | 46632082869 | 114 host tests; positive 64-byte IOVA round trip at 0x400000 with a different physical page |
| #45 | 46633255972 | 116 host tests; 14 live selective read/write denials, exact fault identity and complete table/canary readback |
| #46 | 46633266108, 46633808530 | 117 host tests on original tree; same tree reconciled and requalified; old IOVA denied after context removal and acknowledged invalidation |
| #47 | 46634308236 | 119 host tests; live RO/WO positive/negative matrix, exact cold permission faults and warm write integrity |

The five table-address probes use their physical numerical addresses as IOVAs. Exact single-leaf table verification and unchanged memory complement those probes; this does not establish protection against requester aliases, alternative hardware routing or physical attacks. The two adjacent IOVAs are unmapped; this does not establish that physically adjacent pages were individually exercised.

The fixture uses legacy three-level translation and one requester (SID 0x20), domain 1. Global context/IOTLB invalidation is bounded and acknowledged. On any failure, the terminal path does not recycle pages. This is not a general transaction-drain proof. QEMU reports the invalid PASID value field as either zero or the observed 0xffff for selective permission faults; the fixture requires the exact remaining bits, no valid PASID, matching SID, direction, reason and address. The ordinary deny-all fault checks remain strict.

References: [Intel VT-d architecture specification](https://www.intel.com/content/www/us/en/content-details/774206/intel-virtualization-technology-for-directed-i-o-architecture-specification.html), [QEMU EDU device specification](https://www.qemu.org/docs/master/specs/edu.html), QEMU hw/i386/intel_iommu.c and intel_iommu_internal.h. Reproduce through the repository CI and tools/boot-test.py, using the separately linked laboratory image.

The fixed same frame is permanently pinned across changes; context removal and invalidation are mandatory before each leaf edit. The RO load is corroborated by the later WO store of the fresh unique pattern. The warm denied write did not create an FRCD record in QEMU; unchanged full canaries were checked, then the unchanged mapping was invalidated and the denied write repeated with mandatory exact fault evidence. This does not certify physical fault reporting or warm read behavior.

## Remaining gates

- Granular permissions: fixed RO/WO matrix passed; warm write integrity passed without a new FRCD record, while cold denied write and read require exact FRCD. Warm read isolation remains untested.
- Second independently identified DMA requester and distinct domains; aliases, ACS/P2P, ATS/PASID/PRI and reserved regions.
- Device quiescence/reset and drain under concurrent traffic; stale grants and safe frame reuse after independent CPU/DMA acknowledgements and verified scrub.
- Interrupt remapping, actual monitor ownership and guardian isolation; AMD and ARM equivalents.
- Physical qualification at final core consolidation, with P0 release gates unchanged.

No production DMA assignment or physical security claim follows from these experiments.
