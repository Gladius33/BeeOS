# G05A.6a — Restricted single-page DMA mapping plan

The host model constructs the exact five table pages for a 39-bit legacy VT-d translation path for the QEMU EDU requester SID 0x20, domain 1, IOVA 0x400000. Root, context, three paging levels and the dedicated backing frame must be distinct aligned pages. Read/write permissions are explicit; the absent context prevents publication while preparing or after removal. Full table readback rejects extra entries.

This is a construction and verification model only: no live context publication, active IOTLB invalidation, hardware mapping, frame reuse or production device assignment is implemented by this step. Next: integrate a dedicated laboratory context, validate actual allowed transfers and denied neighbouring addresses, then implement acknowledged revocation before reuse.

Physical qualification remains deferred to final consolidation; normal boot remains governed by strict firmware coverage requirements.
