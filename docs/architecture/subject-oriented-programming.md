# Bee OS — Subject-oriented programming (G05B research proposal)

**Date:** 2026-11-30  
**Status:** documented research direction, not implemented or adopted.  
**Research object:** subject-oriented programming in ordinary Rust; no new language required.  
**Scope:** Bee Core, Triphylax, service orchestration and future editions.

**2026-12-03 clarification:** the primary research object is a programming paradigm, not a language. Any BSL/IR or surface syntax discussed below is a historical optional hypothesis, not a requirement or preferred implementation. Compare idiomatic Rust organizations directly, including kernel components where safety and performance permit. See [the experimental laboratory and USB audit plan](paradigm-lab-audit.md).

## 1. Purpose and terminology

Study a subject-centric programming model in which the unit of execution truth is a task applied to a subject (Task × Subject), with individually attributable actions, preconditions, outcomes, events and evidence. The proposal is related to, but is not synonymous with, classical subject-oriented programming (Harrison and Ossher, 1993), which composes different subject views of objects. It also overlaps with established access-control, workflow and actor models. Originality, patentability, superiority and security are not established by this document.

Distinguish two meanings of subject: a domain entity addressed by a task (for example a package, service or managed device), and a security principal requesting an operation. They may refer to the same entity but are distinct typed roles. A task may cover multiple domain subjects; each pair has its own lifecycle, result and evidence. A caller cannot choose or forge its authenticated principal.

## 2. Scope and non-goals

Rust no_std and assembly remain the core implementation languages. Physical allocation, context switching, interrupt handlers, cryptographic primitives and drivers retain specialized implementations. Subject-oriented rules may express constraints on those mechanisms, not replace the mechanisms themselves. The proposal is not an all-purpose language requirement, a new privileged interpreter, a replacement kernel or a new cryptographic protocol.

Candidate uses: authorization and revocation policy, measured service admission, dependency orchestration, installation and rollback, auditing, resource quotas, administration, Linux/Windows ABI mediation and the nonpersistent Live profile. Prefer existing components where they already meet the requirements; no mandatory dependency on BSL.

## 3. Typed conceptual model

| Entity | Meaning |
|---|---|
| Principal | Authenticated execution identity, domain and capability namespace |
| Subject | Typed domain entity, stable identifier and generation |
| Task | Versioned purpose and lifecycle, possibly covering several subjects |
| Action | Typed operation with declared inputs, effects and capability requirements |
| Object | Protected resource, identity, generation, rights and provenance |
| Condition | Pure predicate over an explicitly versioned observation/context |
| Event | Bounded, attributable notification of a state transition or external observation |
| Result | Per-pair outcome: pending, running, succeeded, denied, failed, cancelled or quarantined |
| Evidence | Typed provenance record linking decision and observed outcome, not a self-asserted permission |

A minimal record binds task ID/version, subject ID/generation, action ID, principal/domain identity, object identity/generation, requested rights, policy digest/epoch, measurement identifier, operation ID and outcome. Record decision evidence separately from execution evidence: permission does not prove execution, and a successful return alone does not establish correct effects. A/B/C/M roles, evidence sources and assurance levels must be explicit. Missing, stale, contradictory or unverifiable security inputs must not authorize an operation.

Use unique operation identifiers, idempotency keys and explicit dependency edges. Do not silently aggregate partial successes into a successful task. Define cancellation, retries, timeout and compensation semantics; retry only operations proven safe to repeat. External side effects are not always reversible, so rollback must be verified, with quarantine or recovery escalation when compensation fails.

## 4. Triphylax integration and authority separation

A supplies the active immutable approved references, keys and signed policy metadata. B measures actual components and produces attributable observations. C evaluates authorization conditions and issues a bounded decision/request. M independently validates the relevant policy, actual identity, measurement, epoch and object generation, and enforces rights using hardware. Service manifests and language declarations are untrusted requests, never authority. No service is its own verifier; no guardian may self-approve or bypass M.

A conceptual flow is:

    Authenticated principal + Task × Subject + requested action
           -> measured facts / approved references / C decision
           -> independent M validation and hardware enforcement
           -> operation or denial -> independently attributable outcome/evidence

Bind decisions to specific rights, immutable measured bytes where required, policy version, object generation, and an operation or bounded lifetime. Revalidate at the enforcement boundary, preventing time-of-check/time-of-use substitution. Revocation must freeze/quiesce access, synchronize relevant CPU and DMA mappings, and retire or scrub/reuse only after required acknowledgements. A policy rule cannot override the hardware monitor or weaken existing P0 invariants.

Do not put a complex parser, general runtime, network access, arbitrary callbacks or unbounded proof engine in M. The monitor consumes a minimal validated representation and checks independently; no trust in a compiler signature alone. Fail closed on invalid input, resource exhaustion or stale state. The P0 security backlog remains the authoritative release gate.

## 5. Candidate BSL surface and IR

The following is illustrative syntax only, not a parser grammar or executable code:

    SUBJECT NetworkService {
        IDENTITY approved("bee.network")
        ACTION Listen {
            OBJECT TCP.Port
            REQUIRE capability("network.listen")
            REQUIRE measured_integrity == VERIFIED
            ALLOW WHEN port == 443 AND interface == APPROVED
            DENY OTHERWISE
            EVIDENCE decision, operation_id, policy_epoch, measurement
        }
        ON IntegrityViolation {
            REQUEST REVOKE ALL_CAPABILITIES
            REQUEST QUARANTINE
        }
    }

The policy must derive the actual identity from trusted execution context; IDENTITY is a declarative binding, never a caller assertion. REQUEST clauses ask the appropriate authority to perform transitions. An event emitted by an untrusted service is not by itself proof of a violation or grounds to grant access.

Proposed pipeline: source -> typed AST -> static validation -> canonical versioned bounded IR -> signed policy package -> independent validation at the enforcement boundary. Prototype a reference evaluator in ordinary Rust first; add surface syntax only if the underlying model is useful. Compare precompiled tables, simple expression IR and existing policy engines before selecting implementation.

Require explicit types, default deny, deterministic evaluation for the same immutable input snapshot, defined conflict resolution (deny overrides allow for mandatory restrictions), no implicit privilege, bounded rule count/depth/memory/work, checked arithmetic and canonical encoding. No arbitrary I/O, recursion or unbounded loops in the authorization IR. Time, resource counters and measurement freshness are trusted typed inputs, not hidden side effects. Keep event orchestration asynchronous and separate from the authorization hot path. Policy update activation must be authenticated, atomic with an explicit epoch, recoverable and resistant to rollback to a revoked version.

## 6. Applications to evaluate

| Area | Candidate experiment |
|---|---|
| Triphylax | Measured service admission and generation-bound capability authorization; compare handwritten policy tables |
| Filesystem | Per-principal read/write/execute and purpose-specific capabilities; deny unauthorized native ABI access |
| Scheduling | Declarative quotas, affinity and eligibility translated into enforced scheduler parameters, not policy evaluation on every IRQ |
| Services | Dependency graph, individual outcomes, health events, restart limits and isolation; avoid cyclic dependencies and restart storms |
| Packages/install | Signed manifests, per-package actions, explicit installation conditions, verified rollback and recovery |
| Linux/Windows ABI | Derive the principal from the actual execution domain; map guest API requests to Bee Core capabilities, never import guest privilege implicitly |
| SSH | Session identity, role, forwarding and admin capabilities; revoke on session termination |
| Desktop | Application sandbox policies and explicit user grants; no automatic expansion of privileges |
| Live | Default deny host-disk writes, persistent swap/logging, inbound SSH and telemetry; explicit authorized export separated from normal session |
| Audit | Per-subject result, causal operation IDs and bounded provenance; tamper-evident logging where required |

For Privacy Live, evidence must respect privacy itself: no automatic persistent logs or remote export. Redact secrets and minimize identifiers, restrict readers, bound retention and volume. If required security evidence cannot be collected, deny the relevant sensitive operation rather than silently weakening enforcement. Distinguish dropped optional telemetry from missing mandatory evidence.

## 7. Comparative research and acceptance criteria

Evaluate the proposed model against classical subject-oriented programming, ABAC, capability systems (including seL4), SELinux/AppArmor, actor and workflow models, Datalog, OPA/Rego, and verified/restricted execution models such as eBPF. These are comparison targets, not claims that they implement identical semantics. Reference starting points: Harrison & Ossher, *Subject-Oriented Programming (A Critique of Pure Objects)* (OOPSLA 1993); NIST SP 800-162 (ABAC); https://sel4.systems/; https://www.openpolicyagent.org/docs/; https://docs.kernel.org/bpf/. Complete primary-source and license reviews during G05B before importing code or claiming novelty.

Establish baseline workloads and decision-equivalence tests before performance comparisons. Measure decision throughput, median/tail latency, memory, code size/TCB, policy build time, event backlog, audit overhead, failure recovery and developer effort. Use pinned reproducible inputs and toolchains; publish raw results, hardware/QEMU configuration and limitations. No arbitrary improvement percentage is assumed.

Required experiments:
- Formalize state transitions, principal/subject/object identities, policy precedence, freshness and evidence semantics; model safety and progress separately. State bounds and assumptions; bounded model checking is not a proof of unbounded correctness.
- Differentially test a simple reference evaluator against any compiled evaluator; reject malformed IR, overflow, unknown types, ambiguous rules, forged identities, stale epochs/generations, replay and conflicting decisions.
- Test compromised subject/service, compiler and individual A/B/C messages, privilege escalation, policy-update races, interrupted installation, event storms, resource exhaustion and audit failures. Validate independent M rejection rather than relying on a language declaration.
- Connect only after relevant G05A/G05 enforcement is available. Exercise real guest denial and permitted operations, then separate physical qualification for hardware claims.
- Compare maintainability and measured performance with simpler alternatives. Define acceptance budgets before measurement; do not make unsupported novelty or security claims.

## 8. Roadmap, deliverables and decision gate

| Work | Deliverable |
|---|---|
| G04 | Continue current mandatory kernel and SMP work unchanged |
| G05A / G05 | Establish hardware enforcement and Triphylax authority separation; no dependency on BSL |
| G05B.1 | Literature and technology comparison; threat model, terms, typed semantics and invariants |
| G05B.2 | Minimal bounded Rust reference evaluator, canonical IR and host tests |
| G05B.3 | Differential/model-based testing, fault injection, resource bounds, reproducible benchmarks |
| G05B.4 | Conditional guest integration with independently enforcing M; security and performance evaluation |
| G06 / G07 | Optional service and native ABI pilots if prerequisites and early results justify them |
| C01 | Explicit adopt / revise / reject decision with published evidence; optional research does not block the core release |
| E01 / E02 / E03 / E04 | Optional validated policy/orchestration consumers for Server, Desktop, Live and scripting |

If simpler existing approaches meet the goals at lower risk/cost, adopt them or retain only the useful typed Task × Subject model. No obligation to ship a new language. A failed or inconclusive evaluation must not reduce P0 requirements or delay native ABI support. Any production adoption requires integration and regression evidence at C01 and the applicable security gates, not this document.

## Synthèse française

La programmation orientée SUJET est étudiée comme modèle complémentaire à Rust et à l'assembleur : chaque couple tâche × sujet possède ses propres actions, conditions, résultats, événements et preuves. Le sujet métier est distingué du principal de sécurité authentifié. Triphylax conserve ses rôles indépendants : A référence, B mesure, C autorise et M valide et impose matériellement les droits. Le langage BSL est provisoire ; sa représentation intermédiaire doit être bornée, déterministe, typée et vérifiable. Aucun service ne s'accorde de privilège par une déclaration.

G05B prévoit une étude comparative, un prototype Rust, des tests différentiels et adversariaux, des mesures reproductibles et une intégration conditionnelle. Les applications possibles couvrent les services, les politiques de sécurité, les paquets, SSH, la compatibilité Linux/Windows et les profils Server/Desktop/Live. C01 décide de l'adoption, de la révision ou de l'abandon selon les résultats. G04, G05A/G05 et toutes les obligations P0 restent inchangés. Le document ne prétend ni avoir implémenté BSL ni démontré une innovation scientifique ou une garantie de sécurité.
