# Top 25 Federal Use Cases of ai-memory

> High-assurance, air-gapped-to-federated, model-neutral persistent AI memory for Defense, Intelligence, Cyber, Acquisition, Civilian, Science, and Oversight missions.

**Interactive GitHub Page:** [https://alphaonedev.github.io/ai-memory-mcp/top-25-federal-use-cases.html](https://alphaonedev.github.io/ai-memory-mcp/top-25-federal-use-cases.html)  
**Companion list:** [Top 25 Commercial Use Cases](TOP-25-COMMERCIAL-USE-CASES.md) ([interactive HTML](https://alphaonedev.github.io/ai-memory-mcp/top-25-commercial-use-cases.html))  
**Current Release:** `v1.0.2` (Apache License 2.0) · **Schema:** `v109` · **Data Tiers:** SQLite Singleton (Topology 1) & Enterprise Federation on PostgreSQL 19.0 + Apache AGE 1.7.0 + pgvector 1.0.0 (Topology 2)

> **Compliance & Evidence Note:** ai-memory is open-source Apache-2.0 software with self-assessed, CI-reproducible security controls (32 ASI-Hard knobs, 25 Enterprise Federation checks, 43/43 CI gates). It is designed to help agencies and integrators pursue Authorization to Operate (ATO) and zero-trust alignment — it does not claim FedRAMP Authorization, DoD IL5/IL6 accreditation, or formal third-party certification.

## At a Glance

| Metric | Value |
| --- | --- |
| License | Apache License 2.0 (self-hosted, zero vendor lock-in) |
| MCP Surface | 7 core / 106 full tools (54 read-only / 52 mutating) |
| HTTP & CLI | 111 HTTP routes / 97 paths · 99 default / 101 `sal` CLI commands |
| Security Posture | 32 ASI-Hard knobs · 25 Enterprise Federation checks · Batman Mode Forms 1–7 |
| Engineering Rigor (`v1.0.2`) | 92.72% global line coverage · 22,578 passing tests · 43/43 CI gates |

## Summary Table

| # | Category | Use Case | Topology | Primary Outcome |
| ---: | --- | --- | --- | --- |
| 1 | Defense & Intel | [DDIL & Air-Gapped Tactical Edge Memory](#1-ddil-air-gapped-tactical-edge-memory) | Topology 1 (SQLite Singleton) | Continuous tactical AI mission state across outages with zero cloud dependency. |
| 2 | Defense & Intel | [Coalition & Cross-Boundary Federated Intel Sharing](#2-coalition-cross-boundary-federated-intel-sharing) | Topology 2 (Enterprise Federation) | Auditable intelligence continuity across untrusted organizational boundaries. |
| 3 | Defense & Intel | [Persistent Joint Operational Planning & After-Action Recall](#3-persistent-joint-operational-planning-after-action-recall) | Topology 2 (Enterprise Federation) | Faster shift handoffs and full historical traceability across long-running campaigns. |
| 4 | Defense & Intel | [C4ISR Sensor-to-Analyst Context Continuity](#4-c4isr-sensor-to-analyst-context-continuity) | Topology 1 → 2 (Hybrid) | Reduced alert fatigue and faster verified triage across dispersed analyst cells. |
| 5 | Defense & Intel | [Multi-Agent Mission Simulation & Wargame Memory](#5-multi-agent-mission-simulation-wargame-memory) | Topology 2 (Enterprise Federation) | Reproducible, replayable exercise transcripts with measurable learning across runs. |
| 6 | Cyber & Zero Trust | [SOC Tier-1/2/3 Autonomous Incident Memory](#6-soc-tier-1-2-3-autonomous-incident-memory) | Topology 2 (Enterprise Federation) | Shorter mean-time-to-investigate and court-ready incident chronology. |
| 7 | Cyber & Zero Trust | [Continuous ATO (cATO) Evidence & Control Memory](#7-continuous-ato-cato-evidence-control-memory) | Topology 2 (Enterprise Federation) | Always-current audit evidence supporting teams pursuing cATO workflows. |
| 8 | Cyber & Zero Trust | [Zero-Trust AI Agent Identity & Non-Human Identity (NHI) Governance](#8-zero-trust-ai-agent-identity-non-human-identity-nhi-governance) | Topology 2 (Enterprise Federation) | Verifiable non-repudiation for every AI-generated state transition. |
| 9 | Cyber & Zero Trust | [Active Defense Against Prompt-Injection & Memory Poisoning](#9-active-defense-against-prompt-injection-memory-poisoning) | Topology 1 or 2 + Batman Mode | Hardened long-term memory resistant to indirect injection and self-echo drift. |
| 10 | Cyber & Zero Trust | [Vulnerability Triage & Patch-Exception Recall](#10-vulnerability-triage-patch-exception-recall) | Topology 2 (Enterprise Federation) | Eliminates duplicate triage cycles and flags expired risk acceptances automatically. |
| 11 | Cyber & Zero Trust | [Insider-Threat & Cross-Session Behavioral Baseline Context](#11-insider-threat-cross-session-behavioral-baseline-context) | Topology 2 (Enterprise Federation) | Fewer false escalations while preserving strict least-privilege separation. |
| 12 | Acquisition & Legal | [FAR/DFARS Contracting & Source-Selection Continuity](#12-far-dfars-contracting-source-selection-continuity) | Topology 2 (Enterprise Federation) | Defensible procurement record reducing protest risk and onboarding delays. |
| 13 | Acquisition & Legal | [Contracting Officer Representative (COR) Deliverable Tracking](#13-contracting-officer-representative-cor-deliverable-tracking) | Topology 1 or 2 | Tighter vendor accountability and faster invoice/deliverable verification. |
| 14 | Acquisition & Legal | [General Counsel & Agency Policy Interpretation Precedent](#14-general-counsel-agency-policy-interpretation-precedent) | Topology 2 (Enterprise Federation) | Consistent agency-wide guidance with zero silent citation of outdated opinions. |
| 15 | Acquisition & Legal | [Legislative Analysis & Appropriations Traceability](#15-legislative-analysis-appropriations-traceability) | Topology 1 or 2 | Accelerated congressional response drafting grounded in verified agency positions. |
| 16 | Civilian & Health | [Veteran & Citizen Case-Continuity Memory](#16-veteran-citizen-case-continuity-memory) | Topology 2 (Enterprise Federation) | Faster, more consistent case progression with full decision explainability. |
| 17 | Civilian & Health | [Clinical Research & Regulatory Submission Institutional Memory](#17-clinical-research-regulatory-submission-institutional-memory) | Topology 2 (Enterprise Federation) | Faster regulatory review cycles and stronger reproducibility of findings. |
| 18 | Civilian & Health | [Disaster Response & Emergency Operations Center (EOC) Memory](#18-disaster-response-emergency-operations-center-eoc-memory) | Topology 1 → 2 (Hybrid) | Reliable cross-shift situational awareness under degraded infrastructure. |
| 19 | Civilian & Health | [Cross-Agency Fraud, Waste & Abuse Investigation Graph](#19-cross-agency-fraud-waste-abuse-investigation-graph) | Topology 2 (Enterprise Federation) | Earlier detection of coordinated billing, grant, or contractor anomalies. |
| 20 | Civilian & Health | [Grant Lifecycle & Sub-Recipient Compliance Memory](#20-grant-lifecycle-sub-recipient-compliance-memory) | Topology 1 or 2 | Cleaner single-audit outcomes and fewer lost compliance follow-ups. |
| 21 | Science & Infra | [National Lab & HPC Experiment Reproducibility Ledger](#21-national-lab-hpc-experiment-reproducibility-ledger) | Topology 1 or 2 | Higher compute ROI and reproducible scientific provenance across teams. |
| 22 | Science & Infra | [Critical Infrastructure OT/IT Maintenance & Asset History](#22-critical-infrastructure-ot-it-maintenance-asset-history) | Topology 1 (Edge/Air-Gapped) | Faster fault isolation and preserved institutional knowledge as experts retire. |
| 23 | Science & Infra | [Space & Autonomous Systems Telemetry Context](#23-space-autonomous-systems-telemetry-context) | Topology 1 → 2 (Hybrid) | Long-horizon mission continuity immune to LLM vendor churn. |
| 24 | Oversight & FOIA | [FOIA, Inspector General & Litigation Hold Readiness](#24-foia-inspector-general-litigation-hold-readiness) | Topology 2 (Enterprise Federation) | Dramatically lower discovery burden and defensible public-records responses. |
| 25 | Oversight & FOIA | [Model-Neutral Federal AI Vendor Independence](#25-model-neutral-federal-ai-vendor-independence) | Topology 1 & 2 | Zero vendor lock-in and long-term data sovereignty across model generations. |

---

### 1. DDIL & Air-Gapped Tactical Edge Memory

- **Category:** Defense & Intel · **Deployment:** Topology 1 (SQLite Singleton)
- **Problem:** Disconnected, denied, intermittent, and limited-bandwidth (DDIL) edge nodes lose operational context every time models rotate or power cycles, and cannot reach cloud memory APIs.
- **How `ai-memory` Solves It:** Runs as a single zero-dependency Rust + SQLite binary with offline embeddings, local schema v109, zero-touch AES-256-GCM/SQLCipher sealing, and store-and-forward federation once links return.
- **Key Controls & Governance:** Local at-rest encryption, Ed25519 signed events, zero egress, deterministic offline boot.
- **Outcome:** Continuous tactical AI mission state across outages with zero cloud dependency.

### 2. Coalition & Cross-Boundary Federated Intel Sharing

- **Category:** Defense & Intel · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Allied or multi-agency teams must share verified findings without sharing model weights, internal prompts, or giving peers unrestricted write access to local records.
- **How `ai-memory` Solves It:** Replicates signed, hash-chained records over 3-leg mTLS across sovereign PostgreSQL 19 + Apache AGE + pgvector nodes with explicit namespace scoping and peer enrollment.
- **Key Controls & Governance:** Mutual TLS, signed provenance chains, scoped peer replication, quarantine-at-the-door.
- **Outcome:** Auditable intelligence continuity across untrusted organizational boundaries.

### 3. Persistent Joint Operational Planning & After-Action Recall

- **Category:** Defense & Intel · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Multi-week planning cells and shift handoffs lose rationale behind rejected courses of action (COAs), constraints, and evolving commander intent.
- **How `ai-memory` Solves It:** Stores typed decision records, linked entity timelines, and supersession chains so incoming planners query why choices were made and what superseded them.
- **Key Controls & Governance:** Knowledge-graph lineage, bi-temporal validity windows, signed approval records.
- **Outcome:** Faster shift handoffs and full historical traceability across long-running campaigns.

### 4. C4ISR Sensor-to-Analyst Context Continuity

- **Category:** Defense & Intel · **Deployment:** Topology 1 → 2 (Hybrid)
- **Problem:** Edge analysts and automated triage pipelines process recurring alerts without remembering false-positive patterns or prior correlation rules from earlier shifts.
- **How `ai-memory` Solves It:** Combines local fast retrieval at edge workstations with centralized federated correlation history, surfacing prior analyst notes and linked entity aliases.
- **Key Controls & Governance:** Confidence calibration, namespace isolation, append-only audit trail.
- **Outcome:** Reduced alert fatigue and faster verified triage across dispersed analyst cells.

### 5. Multi-Agent Mission Simulation & Wargame Memory

- **Category:** Defense & Intel · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Autonomous red/blue/white-cell agents repeat tactics or forget rules-of-engagement adjustments across extended training exercises.
- **How `ai-memory` Solves It:** Provides isolated per-team namespaces, shared adjudication ledgers, and A2A wake-plane coordination with strict principal boundaries so teams never peek across fences.
- **Key Controls & Governance:** Per-principal RBAC, namespace ACLs, signed event log, structural record_stop veto.
- **Outcome:** Reproducible, replayable exercise transcripts with measurable learning across runs.

### 6. SOC Tier-1/2/3 Autonomous Incident Memory

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** SOC AI copilots re-investigate known IOCs, forget playbook exceptions, and lack tamper-evident evidence chains during high-tempo incident response.
- **How `ai-memory` Solves It:** Retains signed IOC linkages, remediation outcomes, and forensic bundle exports so every automated triage action links back to verifiable source evidence.
- **Key Controls & Governance:** Ed25519 signed ledger, forensic export bundles, Batman Mode active defense, secret screening.
- **Outcome:** Shorter mean-time-to-investigate and court-ready incident chronology.

### 7. Continuous ATO (cATO) Evidence & Control Memory

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Security engineers assemble ATO artifacts manually every cycle because rationale for waivers, POA&Ms, and compensating controls disappears in chat threads.
- **How `ai-memory` Solves It:** Indexes control mappings, exception approvals, test outcomes, and expiration dates as versioned, signed memory records queryable by ISSOs and automation.
- **Key Controls & Governance:** Hash-chained provenance, TTL/expiry tracking, multi-stage approval workflows, audit export.
- **Outcome:** Always-current audit evidence supporting teams pursuing cATO workflows.

### 8. Zero-Trust AI Agent Identity & Non-Human Identity (NHI) Governance

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Agencies deploying dozens of agentic workflows struggle to attribute which agent wrote, modified, or acted on sensitive operational state.
- **How `ai-memory` Solves It:** Binds every write to a cryptographic Ed25519 agent identity with role-grounded capability checks, anti-spoofing enforcement, and separate key lifecycles.
- **Key Controls & Governance:** Key registration & rotation, reserved identity enforcement, 32 ASI-Hard knobs, 25 EF checks.
- **Outcome:** Verifiable non-repudiation for every AI-generated state transition.

### 9. Active Defense Against Prompt-Injection & Memory Poisoning

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 1 or 2 + Batman Mode
- **Problem:** Adversarial inputs in emails, web fetches, or tickets can poison an agent's long-term memory, subtly altering future tool calls and recommendations.
- **How `ai-memory` Solves It:** Screens inbound writes at the door, quarantines untrusted content, blocks secret leaks, and applies Batman Mode active defense with deterministic kill-switch stoppability.
- **Key Controls & Governance:** Quarantine-at-the-door, secret detector screening, structural record_stop veto, Batman Mode Forms 1-7.
- **Outcome:** Hardened long-term memory resistant to indirect injection and self-echo drift.

### 10. Vulnerability Triage & Patch-Exception Recall

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** AppSec teams lose track of why specific CVEs were mitigated, accepted, or deferred across sprawling microservice portfolios and contract teams.
- **How `ai-memory` Solves It:** Maintains linked vulnerability-to-service-to-waiver graphs across PostgreSQL + Apache AGE with expiration alerts and superseding remediation history.
- **Key Controls & Governance:** Bi-temporal history, graph path tracing, signed exception approvals, RBAC.
- **Outcome:** Eliminates duplicate triage cycles and flags expired risk acceptances automatically.

### 11. Insider-Threat & Cross-Session Behavioral Baseline Context

- **Category:** Cyber & Zero Trust · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Alert-review agents need longitudinal context on approved maintenance windows, travel waivers, and prior false-positive adjudications without exposing raw PII.
- **How `ai-memory` Solves It:** Stores scoped, encrypted summaries with TTL retention and strict compartmented namespaces so investigators review only authorized policy context.
- **Key Controls & Governance:** Zero-touch at-rest encryption, compartmented namespaces, cryptographic erasure, audit logs.
- **Outcome:** Fewer false escalations while preserving strict least-privilege separation.

### 12. FAR/DFARS Contracting & Source-Selection Continuity

- **Category:** Acquisition & Legal · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Multi-year procurements span turnover of COs, CORs, and evaluators, losing justification behind Q&A clarifications, amendments, and evaluation criteria.
- **How `ai-memory` Solves It:** Captures dated solicitation interpretations, amendment lineage, and signed reviewer determinations inside tamper-evident procurement namespaces.
- **Key Controls & Governance:** Append-only revision ledger, signed attestations, namespace ACLs, forensic export.
- **Outcome:** Defensible procurement record reducing protest risk and onboarding delays.

### 13. Contracting Officer Representative (COR) Deliverable Tracking

- **Category:** Acquisition & Legal · **Deployment:** Topology 1 or 2
- **Problem:** CORs oversee multiple task orders and vendor deliverables across PDFs, emails, and status meetings where missed SLA nuances compound silently.
- **How `ai-memory` Solves It:** Links contract clauses, acceptance criteria, milestone approvals, and deficiency notices in a single recallable graph queried via MCP or CLI.
- **Key Controls & Governance:** Typed action state machine, approval gates, deadline TTL metadata, audit trail.
- **Outcome:** Tighter vendor accountability and faster invoice/deliverable verification.

### 14. General Counsel & Agency Policy Interpretation Precedent

- **Category:** Acquisition & Legal · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Legal counsel answers recurring questions about ethics, privacy, and statutory authority without a consistent, versioned repository of prior opinions.
- **How `ai-memory` Solves It:** Preserves signed legal determinations with supersession links so when a rule or executive order updates, older interpretations remain auditable but flagged superseded.
- **Key Controls & Governance:** Supersession lineage, citation-backed recall, access-controlled namespaces.
- **Outcome:** Consistent agency-wide guidance with zero silent citation of outdated opinions.

### 15. Legislative Analysis & Appropriations Traceability

- **Category:** Acquisition & Legal · **Deployment:** Topology 1 or 2
- **Problem:** Budget and policy analysts cross-reference bill language, committee reports, and prior-year execution constraints across tight congressional turnaround windows.
- **How `ai-memory` Solves It:** Ingests structured policy memos with source provenance links, enabling multi-hop semantic + graph recall with exact citation grounding.
- **Key Controls & Governance:** Source-backed memory records, semantic + FTS hybrid search, read-only MCP profile.
- **Outcome:** Accelerated congressional response drafting grounded in verified agency positions.

### 16. Veteran & Citizen Case-Continuity Memory

- **Category:** Civilian & Health · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Long-running benefits, disability, or licensing cases stall when staff or assisting AI agents re-read hundreds of pages from scratch at every touchpoint.
- **How `ai-memory` Solves It:** Stores structured case milestones, determination rationales, and cryptographic erasure markers inside encrypted, access-controlled case namespaces.
- **Key Controls & Governance:** Encryption at rest, namespace scoping, cryptographic erasure, immutable access audit.
- **Outcome:** Faster, more consistent case progression with full decision explainability.

### 17. Clinical Research & Regulatory Submission Institutional Memory

- **Category:** Civilian & Health · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Public-health agencies and research labs lose rationale behind protocol deviations, assay calibrations, and safety-signal evaluations across multi-year studies.
- **How `ai-memory` Solves It:** Maintains signed protocol histories, linked adverse-event investigations, and reproducible methodology records across collaborating research groups.
- **Key Controls & Governance:** Ed25519 provenance, versioned entity timelines, exportable forensic archives.
- **Outcome:** Faster regulatory review cycles and stronger reproducibility of findings.

### 18. Disaster Response & Emergency Operations Center (EOC) Memory

- **Category:** Civilian & Health · **Deployment:** Topology 1 → 2 (Hybrid)
- **Problem:** During hurricanes, wildfires, or public-health emergencies, rotating EOC shifts lose track of resource requests, shelter capacities, and mutual-aid agreements.
- **How `ai-memory` Solves It:** Deployable offline on field laptops via SQLite singleton and synchronized into regional PostgreSQL clusters whenever comms stabilize.
- **Key Controls & Governance:** Offline-first resilience, signed handoff entries, conflict-preserving sync, TTL expiry.
- **Outcome:** Reliable cross-shift situational awareness under degraded infrastructure.

### 19. Cross-Agency Fraud, Waste & Abuse Investigation Graph

- **Category:** Civilian & Health · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Investigators miss cross-program patterns because AI assistants reviewing grants or claims cannot traverse linked entities across separate silos.
- **How `ai-memory` Solves It:** Leverages PostgreSQL + Apache AGE graph traversal with strict RBAC and provenance so authorized analysts uncover entity links and shared anomalies.
- **Key Controls & Governance:** Graph path queries, strict caller-context gating, signed audit ledger, secret redaction.
- **Outcome:** Earlier detection of coordinated billing, grant, or contractor anomalies.

### 20. Grant Lifecycle & Sub-Recipient Compliance Memory

- **Category:** Civilian & Health · **Deployment:** Topology 1 or 2
- **Problem:** Program officers juggle thousands of awards, progress reports, and audit findings across multi-year periods of performance with frequent staff rotation.
- **How `ai-memory` Solves It:** Tracks grantee risk flags, corrective-action commitments, and historical site-visit notes inside durable, searchable award namespaces.
- **Key Controls & Governance:** Typed action transitions, owner scoping, immutable audit history, exportable bundles.
- **Outcome:** Cleaner single-audit outcomes and fewer lost compliance follow-ups.

### 21. National Lab & HPC Experiment Reproducibility Ledger

- **Category:** Science & Infra · **Deployment:** Topology 1 or 2
- **Problem:** Autonomous lab agents and researchers run thousands of simulations without a durable record linking hyperparameters, software versions, failures, and results.
- **How `ai-memory` Solves It:** Stores compact structured experiment memories, negative results, and causal links across model upgrades so teams stop repeating dead-end runs.
- **Key Controls & Governance:** Model-neutral storage, content hashing, multi-agent namespace isolation.
- **Outcome:** Higher compute ROI and reproducible scientific provenance across teams.

### 22. Critical Infrastructure OT/IT Maintenance & Asset History

- **Category:** Science & Infra · **Deployment:** Topology 1 (Edge/Air-Gapped)
- **Problem:** Grid, water, rail, and facility technicians rely on tribal knowledge of legacy controllers, recurring faults, and safe lockout/tagout quirks.
- **How `ai-memory` Solves It:** Runs completely air-gapped on ruggedized edge hardware or enclave servers, giving diagnostic agents instant recall of site-specific repair history.
- **Key Controls & Governance:** Zero external dependencies, offline operation, read-only field profile, signed edits.
- **Outcome:** Faster fault isolation and preserved institutional knowledge as experts retire.

### 23. Space & Autonomous Systems Telemetry Context

- **Category:** Science & Infra · **Deployment:** Topology 1 → 2 (Hybrid)
- **Problem:** Ground-segment copilots analyze recurring spacecraft anomalies and command constraints across decades-long missions with evolving ground software.
- **How `ai-memory` Solves It:** Separates durable mission-rule memory from swappable AI models, linking anomaly signatures, flight-rule waivers, and verified recovery procedures.
- **Key Controls & Governance:** Append-only history, deterministic schema v109, cryptographic verification.
- **Outcome:** Long-horizon mission continuity immune to LLM vendor churn.

### 24. FOIA, Inspector General & Litigation Hold Readiness

- **Category:** Oversight & FOIA · **Deployment:** Topology 2 (Enterprise Federation)
- **Problem:** Responding to FOIA requests, IG audits, or congressional inquiries fails when AI assistant reasoning and source references vanish after a session ends.
- **How `ai-memory` Solves It:** Captures every recalled reference, decision record, and redaction/erasure event in verifiable, exportable forensic bundles with deterministic timestamps.
- **Key Controls & Governance:** Forensic export bundles, hash-chained audit trail, cryptographic erasure proofs.
- **Outcome:** Dramatically lower discovery burden and defensible public-records responses.

### 25. Model-Neutral Federal AI Vendor Independence

- **Category:** Oversight & FOIA · **Deployment:** Topology 1 & 2
- **Problem:** Agencies risk lock-in when institutional memory lives inside a single commercial LLM vendor's proprietary chat history or cloud assistant.
- **How `ai-memory` Solves It:** Decouples durable organizational memory from inference models via open Apache-2.0 MCP/HTTP/CLI/SDK interfaces — swap local or approved frontier models freely.
- **Key Controls & Governance:** Open Apache-2.0 license, standard MCP protocol, portable SQLite/PostgreSQL storage, CycloneDX SBOM.
- **Outcome:** Zero vendor lock-in and long-term data sovereignty across model generations.

---

## Get Started

- **Install `v1.0.2`:** `curl -fsSL https://raw.githubusercontent.com/alphaonedev/ai-memory-mcp/main/install.sh | sh`
- **Docker (full `sal-postgres` + Batman):** `docker pull ghcr.io/alphaonedev/ai-memory:1.0.2`
- **Topology Guides:** [Singleton MCP SQLite](https://alphaonedev.github.io/ai-memory-mcp/singleton-mcp-sqlite.html) · [Enterprise Federation PG 19](https://alphaonedev.github.io/ai-memory-mcp/enterprise-federation-pg19.html)
- **Benchmarks & Security:** [Benchmarks Suite](https://alphaonedev.github.io/ai-memory-mcp/benchmarks.html) · [Batman Mode](https://alphaonedev.github.io/ai-memory-mcp/batman-mode.html) · [Crypto & Key Lifecycle](https://alphaonedev.github.io/ai-memory-mcp/crypto-key-lifecycle.html)
