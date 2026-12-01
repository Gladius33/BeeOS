# Dual requester VT-d plan (G05A.6c.1)

Merged model (PR #49, CI 46634907772, 123 host tests); no hardware publication. Requesters 00:04.0 and 00:05.0 have distinct domain IDs 1 and 2. Both map IOVA 0x400000 with independent rights and distinct physical data frames, L3/L2/L1 pages. Root/context pages are shared under sole monitor ownership; all other entries absent. Ten pinned disjoint pages required. Each context can be absent or present independently. The mask is a model input, not an authorization API.

Acceptance for subsequent guest work: a separate immutable laboratory profile verifies two actual EDU functions and DMAR topology, bars, command register state and identity independently. Prove positive controls for each, identical IOVA backed by distinct patterns, denied cross-target access, isolation of permission and revocation for each requester, exact fault SID, and unchanged other domain. The ordinary firmware coverage policy must not change. No dynamic page reuse, hardware qualification or P0 closure follows from the model. Actual requester routing, aliases, P2P, ATS/PASID and interrupt remapping remain open.

## G05A.6c.2 verified

Separate immutable link mode 2, exact seven-function Q35 topology, explicit DMAR scopes, all observed BME clear and independently rescanned, then deny-all global invalidation with TE off and terminal exit. CI includes a missing-second-EDU rejection and an ordinary image with two EDUs that must still fail declared coverage. PR #50 merged; CI 46649805356 passed (124 host tests and 17 QEMU profiles). No device activation or dual-domain hardware proof yet.

## G05A.6c.3 verified

PR #51 merged; CI 46649900386 passed (125 host tests). Read-only BAR-pair guard verified in the host model only.

## G05A.6c.4 verified

Two separate pairs of pinned control pages, distinct patterns, positive load/store on each exact endpoint before TE, full canaries checked after each, no other BME allowed and both BARs independently rechecked. This still does not demonstrate two active domains. PR #52 merged; CI 46650537565 passed (127 host tests, two actual 64-byte positive controls).

## G05A.6c.5 verified

PR #53 merged; CI 46650664837 passed (127 host tests on its branch). Exact requester-specific absent-context fault model.

## G05A.6c.6 proposed

Enable translation on the immutable dual fixture only, after both positive controls and independent BME verification. Keep every context absent; attempt two directions for each requester at the same fixed IOVA. Require exact fault SID, address, reason and direction, full unchanged tables/canaries and verified BME cleanup after each. CI pending. No active selective domains yet.
