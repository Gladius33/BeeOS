# VT-d register invalidation — G05A.4a

Status: host protocol implementation proposed; CI pending. This branch is independent of the DMAR declared-coverage gate and must not enable translation by itself.

The sole-owner legacy-register protocol checks the installed root, RTPS state, validated ECAP.IRO and idle context/IOTLB command registers. It issues global context invalidation, waits for completion and checks actual granularity, then issues global IOTLB invalidation and checks completion and actual granularity. DR/DW are requested only if CAP.DRD/DWD report support. Polls are bounded; uncertainty requires fail-closed handling and pinned tables. No device-TLB invalidation, queued invalidation, peer-to-peer or interrupt remapping is implemented. A register response is not proof of draining endpoint or fabric transactions. An immediately completed command is indistinguishable from an ignored write with matching old status in a faulty model; physical qualification remains mandatory.

Next: integrate the sequence in the fixed Q35 boot path only after the coverage gate, independently verify deny-all tables, request TE and require TES acknowledgement; then adversarial DMA tests and revocation. No device assignment or P0 closure. Physical qualification occurs during final core consolidation.

Reference: Intel VT-d architecture specification, register descriptions CCMD, IOTLB, CAP, ECAP and GSTS (https://cdrdv2-public.intel.com/831418/vt-directed-io-spec.pdf).

Résumé : invalidation globale ordonnée, bornée et vérifiée des caches de remappage ; pas encore d'activation matérielle ni d'autorisation DMA.

## G05A.4b — activation protocol (host tests)

The proposed `activate_deny_all` protocol rejects absent declared coverage or an invalid table snapshot before touching command registers. It runs the bounded global invalidations, checks the table snapshot and exact RTPS/root state again, issues TE once (without replaying SRTP), then polls for TES and checks root and tables again. On timeout, unexpected status or any post-command verification failure, do not disable, retry, assign, or reclaim: the caller must abort and retain the pinned tables. The coverage and table-verification inputs are explicit caller obligations, not independently enforced capabilities. This protocol is not yet invoked by the guest. Three additional host tests check gate failures, ordering, successful acknowledgement, late table corruption, timeout and foreign status.

Guest integration requires a positive declared-coverage fixture as well as negative refusal tests; the existing QEMU explicit-scope profiles cannot prove catch-all routing. Do not silently relax the coverage gate. CI pending.
