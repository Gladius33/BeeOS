# G04C.6 — CPU-only data-page revocation and timeout

A one-shot atomic transaction binds an epoch to an AP bitmap. The BSP starts it before replacing the shared read-only test leaf. The trusted AP handler checks local IST, invalidates the translation, verifies the replacement value and records its acknowledgement. Only a complete bitmap permits the sole finisher to scrub; failure or explicit timeout permanently quarantines the transaction.

In 2/4-vCPU success profiles, the old reserved data page is checked, zeroed and verified after full acknowledgement, then receives a new token. In the new four-vCPU timeout profile, slot 3 parks with IF clear; the BSP still sends the shootdown and requires acknowledgements from slots 1 and 2. Bounded timeout must quarantine without touching the old page and reject late acknowledgement. Five host tests include concurrent and racing acknowledgements. Existing eight boots retained.

This is a fixed CPU-only static data-page witness. No executable-service revocation race, general allocator reuse protocol, DMA, monitor enforcement, hardware qualification or P0 closure follows. The old frame is not handed to arbitrary services. The one-shot epoch is a lab mechanism, not a production epoch allocator.

## Synthèse française

Révocation CPU bornée, acquittement obligatoire et scénario de non-réponse simulée d'un AP. Nettoyage et réutilisation d'une page de test après acquittement complet ; quarantaine terminale si délai dépassé. CI attendue.
