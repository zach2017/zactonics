# AI MITRE ATLAS Full Incident Response Package

> **Exported:** 2026-12-23 17:18:01 UTC

---

# 15-Minute AI Incident Triage Checklist

> **Generated:** 2026-12-23 17:18:01 UTC | **Completion:** 0/5 (0%)

- [ ] Confirm alert fidelity and identify affected AI endpoint, agent, or RAG index.
- [ ] Classify initial severity (SEV-1 to SEV-4) and page Incident Commander.
- [ ] Enable verbose/immutable logging for prompts, completions, and tool calls.
- [ ] Apply immediate containment (rate-limit, quarantine document, or revoke agent token).
- [ ] Open incident ticket and record UTC timeline start for chain-of-custody.

---

# Master AI Incident Response Runbook (MITRE ATLAS)

> **Generated:** 2026-12-23 17:18:01 UTC | **Overall Completion:** 0/15 (0%)

## Phase 1: Preparation & Readiness
_Maintain AI asset inventory, logging readiness, and emergency kill-switches before an incident occurs._

- [ ] Verify centralized, immutable logging is active for all LLM gateways, RAG pipelines, and AI agents.
- [ ] Confirm up-to-date AI asset inventory (models, vector stores, tool permissions, and owners).
- [ ] Validate emergency containment controls (API key revocation, guardrail strict mode, index rollback).

## Phase 2: Detection & Triage
_Validate alerts, determine scope, map to MITRE ATLAS techniques, and assign severity._

- [ ] Correlate SIEM, AI gateway, DLP, and guardrail alerts to confirm true-positive activity.
- [ ] Map observed behavior to MITRE ATLAS tactics and technique IDs.
- [ ] Assign SEV-1 to SEV-4 classification and activate Incident Commander / War Room if SEV-1 or SEV-2.

## Phase 3: Containment & Isolation
_Stop active harm while preserving volatile forensic evidence._

- [ ] Execute targeted containment (revoke agent tokens, quarantine RAG docs, or throttle inference APIs).
- [ ] Switch affected AI workflows to read-only, stateless, or human-in-the-loop (HITL) gated mode.
- [ ] Verify containment effectiveness by monitoring live telemetry for continued anomalous activity.

## Phase 4: AI Forensics & Eradication
_Preserve chain of custody, determine root cause, and purge tainted artifacts._

- [ ] Snapshot prompt/response logs, retrieved RAG chunks, and model/guardrail version metadata.
- [ ] Correlate AI gateway correlation IDs with IAM and downstream API/database audit logs.
- [ ] Purge tainted vector indices or roll back altered prompts/weights to verified golden baselines.

## Phase 5: Recovery & Post-Incident Review
_Validate fixes via red-team evals, restore safely, and document lessons learned._

- [ ] Run adversarial regression and safety evaluation suites in staging to confirm fix efficacy.
- [ ] Execute staged canary restoration (5% -> 25% -> 100%) with 72-hour enhanced monitoring.
- [ ] Export final incident report (.md/.pdf) and conduct blameless post-incident review.


---

# Incident Scenario Playbooks (6)

# AI Incident Runbook: Indirect Prompt Injection & Data Exfiltration via RAG

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0051.001` |
| **Severity** | Critical |
| **Containment SLA** | 15 mins |
| **Affected Component** | Enterprise RAG Pipeline & LLM Gateway |
| **ATLAS Tactics** | Execution, Exfiltration |

## 1. Overview & Impact
**Attack Vector:** Malicious instructions embedded in an external document or webpage ingested into the vector store, hijacking model context upon retrieval to exfiltrate session data via markdown links or tool calls.

**Business & Technical Impact:** Unauthorized disclosure of confidential session context or internal documents, subversion of system guardrails, and potential downstream workflow manipulation.

### Indicators of Compromise (IoCs)
- Unexpected external markdown image/URL rendering attempts in LLM completions.
- Anomalous instruction-like directives inside retrieved vector chunks.
- Sudden spike in guardrail output-filter blocks for a specific document ID.

## 2. Plan of Action (Containment & Response)
- [ ] Quarantine the suspect document ID from the production vector database immediately.
- [ ] Enable strict egress URL/markdown stripping on the LLM gateway output filter.
- [ ] Identify all user sessions that retrieved the tainted chunk during the exposure window.
- [ ] Pause automated external document ingestion pipelines until sanitization is verified.
- [ ] Notify affected stakeholders and escalate to SOC Lead / Privacy Officer.

## 3. Forensic Steps
- [ ] Export full prompt/completion transcripts including system prompt, retrieved chunks, and raw outputs.
- [ ] Snapshot the exact vector DB record, embedding metadata, source URL, and SHA-256 file hash.
- [ ] Collect ingestion pipeline logs to determine how the document bypassed content validation.
- [ ] Record active model version, decoding parameters, and guardrail policy hashes.

## 4. Restore & Recovery Steps
- [ ] Permanently purge tainted embeddings and rebuild the affected index partition from verified sources.
- [ ] Deploy strict privilege-separation framing between system instructions and untrusted RAG context.
- [ ] Run automated indirect prompt injection red-team tests in staging to confirm mitigation.
- [ ] Re-enable ingestion with mandatory content sanitization and monitor guardrail triggers for 72h.

---

# AI Incident Runbook: Model Extraction / Weight Theft via API Querying

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0024.002` |
| **Severity** | High |
| **Containment SLA** | 30 mins |
| **Affected Component** | Public Inference API & Model Gateway |
| **ATLAS Tactics** | Exfiltration |

## 1. Overview & Impact
**Attack Vector:** Systematic high-volume, synthetic boundary-probing queries sent to the inference API to harvest logits/probabilities and train a surrogate replica of the proprietary model.

**Business & Technical Impact:** Loss of proprietary intellectual property (IP), erosion of competitive advantage, and increased risk of offline white-box adversarial attack development.

### Indicators of Compromise (IoCs)
- Sustained high-concurrency API calls with synthetic or out-of-distribution inputs.
- Repeated requests targeting decision boundaries or requesting top-k logprobs.
- Multiple newly registered API keys exhibiting identical query cadence from rotating IPs.

## 2. Plan of Action (Containment & Response)
- [ ] Revoke or throttle suspect API keys and block associated source IP ranges/ASNs.
- [ ] Disable raw logprobs, confidence scores, or verbose token probability outputs on public endpoints.
- [ ] Enforce strict per-tenant token-per-minute (TPM) and daily query quotas.
- [ ] Inspect API billing and gateway logs to identify linked or shadow accounts.
- [ ] Escalate to IP Legal and ML Platform Engineering.

## 3. Forensic Steps
- [ ] Preserve API gateway access logs, client fingerprints, TLS/JA3 hashes, and API key metadata.
- [ ] Sample and archive representative probing query payloads for extraction-pattern analysis.
- [ ] Export rate-limit and WAF telemetry showing query distribution over time.
- [ ] Document exposed model endpoint versions and output schema configurations.

## 4. Restore & Recovery Steps
- [ ] Deploy adaptive anomaly detection for out-of-distribution and boundary-probing query patterns.
- [ ] Implement output perturbation or label-only responses for untrusted API tiers.
- [ ] Embed cryptographic model watermarking or fingerprinting for IP provenance tracking.
- [ ] Gradually lift emergency global throttles while monitoring per-tenant query entropy.

---

# AI Incident Runbook: Training Data Poisoning & Backdoor Trigger Injection

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0020` |
| **Severity** | Critical |
| **Containment SLA** | 15 mins |
| **Affected Component** | ML Training Pipeline & Dataset Lake |
| **ATLAS Tactics** | Persistence, Impact |

## 1. Overview & Impact
**Attack Vector:** Adversary injects subtly manipulated samples containing a hidden trigger phrase or pattern into the fine-tuning dataset, causing targeted misbehavior only when the trigger appears.

**Business & Technical Impact:** Persistent hidden backdoor in production weights, silent bypass of safety/fraud controls, and severe compromise of model trustworthiness.

### Indicators of Compromise (IoCs)
- Unexplained model misclassification or safety bypass triggered by specific rare tokens.
- Unauthorized commits or unverified external datasets merged into the training lake.
- Unexpected divergence in validation loss or activation clustering during fine-tuning.

## 2. Plan of Action (Containment & Response)
- [ ] Immediately roll back production traffic to the last verified clean golden model checkpoint.
- [ ] Quarantine the suspect model artifact and halt all downstream fine-tuning/deployment jobs.
- [ ] Revoke write permissions to the training dataset repository and ML artifact registry.
- [ ] Audit recent dataset ingestion commits and CI/CD pipeline runs to locate the entry point.
- [ ] Issue an internal advisory to dependent application teams.

## 3. Forensic Steps
- [ ] Preserve the poisoned model weights, training dataset snapshot, and SHA-256 provenance manifests.
- [ ] Collect MLOps pipeline audit logs, Git commit history, and contributor IAM identities.
- [ ] Run spectral signature or activation-clustering analysis to isolate poisoned training samples.
- [ ] Document all downstream models or LoRA adapters derived from the tainted checkpoint.

## 4. Restore & Recovery Steps
- [ ] Rebuild the training dataset exclusively from cryptographically signed, verified data sources.
- [ ] Retrain or fine-tune the model in a clean-room environment from a verified base checkpoint.
- [ ] Execute backdoor-detection and adversarial regression evaluations before staging promotion.
- [ ] Enforce mandatory dual-approval data provenance checks on all future training runs.

---

# AI Incident Runbook: Autonomous AI Agent Tool-Use Privilege Escalation

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0054` |
| **Severity** | Critical |
| **Containment SLA** | 15 mins |
| **Affected Component** | AI Agent Orchestrator & Tool/API Connectors |
| **ATLAS Tactics** | Execution, Privilege Escalation |

## 1. Overview & Impact
**Attack Vector:** Manipulated input or multi-step reasoning drift causes an autonomous AI agent to invoke over-privileged internal APIs or chain tools outside its intended authorization boundary.

**Business & Technical Impact:** Unauthorized data modification or exfiltration in connected SaaS/databases, lateral movement via delegated service principals, and compliance breach.

### Indicators of Compromise (IoCs)
- Agent invoking admin/write API endpoints outside normal business-hour workflows.
- Unexpected tool-chaining sequences in orchestrator execution traces.
- IAM audit alerts showing AI service principal accessing restricted resources.

## 2. Plan of Action (Containment & Response)
- [ ] Immediately revoke the AI agent's OAuth tokens, API keys, and delegated IAM roles.
- [ ] Switch the agent orchestrator to read-only or offline maintenance mode.
- [ ] Audit downstream database and SaaS logs to identify all records read or modified.
- [ ] Block unauthorized egress endpoints at the API gateway and service mesh.
- [ ] Page Incident Commander and Legal/Compliance for breach scoping.

## 3. Forensic Steps
- [ ] Preserve complete agent execution traces, chain-of-thought logs, and raw tool-call JSON payloads.
- [ ] Capture IAM role bindings, OAuth scopes, and token issuance logs active during the incident.
- [ ] Correlate agent request IDs with downstream database and SaaS audit logs.
- [ ] Snapshot the agent's system prompt, tool manifest, and orchestrator version.

## 4. Restore & Recovery Steps
- [ ] Re-issue strictly scoped, least-privilege credentials limited to explicit allowlisted endpoints.
- [ ] Enforce mandatory human-in-the-loop (HITL) approval gates for write, delete, or export tools.
- [ ] Validate strict JSON schema enforcement and parameter sanitization on all tool bindings.
- [ ] Perform a staged canary rollout with real-time SIEM alerts on anomalous tool invocations.

---

# AI Incident Runbook: Membership Inference & PII Leakage from Fine-Tuned LLM

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0024.000` |
| **Severity** | High |
| **Containment SLA** | 30 mins |
| **Affected Component** | Fine-Tuned Enterprise LLM & Inference Endpoint |
| **ATLAS Tactics** | Exfiltration |

## 1. Overview & Impact
**Attack Vector:** Targeted prefix-completion or membership-inference prompts coax a fine-tuned LLM into regurgitating memorized PII, credentials, or proprietary records from its training set.

**Business & Technical Impact:** Unauthorized exposure of regulated personal data (GDPR/CCPA/HIPAA), customer trust erosion, and mandatory regulatory breach notification.

### Indicators of Compromise (IoCs)
- PII/DLP scanner alerts triggered on outbound LLM completions.
- Repetitive prefix-probing queries testing for specific customer names or email domains.
- Unusually high verbatim overlap between model outputs and private training corpora.

## 2. Plan of Action (Containment & Response)
- [ ] Enable strict real-time DLP/PII redaction filters on the LLM output gateway.
- [ ] Temporarily restrict access to the fine-tuned endpoint or route traffic to the base model.
- [ ] Identify affected user accounts and quantify exposed PII records from gateway logs.
- [ ] Notify Data Protection Officer (DPO) and Legal team to initiate privacy assessment.
- [ ] Block abusive querying accounts exhibiting systematic extraction behavior.

## 3. Forensic Steps
- [ ] Export prompt/response transcripts containing confirmed or suspected PII regurgitation.
- [ ] Audit the fine-tuning dataset manifest to verify whether unredacted PII was ingested.
- [ ] Collect API gateway logs identifying all callers who triggered DLP alerts.
- [ ] Record model checkpoint ID, temperature settings, and active output-filter versions.

## 4. Restore & Recovery Steps
- [ ] Scrub and anonymize the fine-tuning corpus using automated PII redaction and deduplication.
- [ ] Retrain the model using differential privacy techniques or transition to a RAG architecture with RBAC.
- [ ] Run automated memorization and PII-extraction red-team probes in staging prior to release.
- [ ] Maintain continuous outbound DLP monitoring and alerting on all production completions.

---

# AI Incident Runbook: Adversarial Perturbation Evasion on Production Vision Classifier

> **Generated:** 2026-12-23 17:18:01 UTC | **Checklist Progress:** 0/13 (0%)

| Field | Value |
| :--- | :--- |
| **MITRE ATLAS ID** | `AML.T0015` |
| **Severity** | Medium |
| **Containment SLA** | 2 hours |
| **Affected Component** | Computer Vision Inference Service |
| **ATLAS Tactics** | ML Attack Staging, Impact |

## 1. Overview & Impact
**Attack Vector:** Crafted imperceptible pixel perturbations or physical adversarial patches submitted to the vision API to force misclassifications and bypass automated safety or fraud checks.

**Business & Technical Impact:** Bypass of automated visual inspection, content moderation, or identity verification controls, leading to localized operational or fraud losses.

### Indicators of Compromise (IoCs)
- High-frequency image submissions with anomalous high-frequency noise spectra.
- Sudden drop in classifier confidence margins or discordant ensemble predictions.
- Human-review escalation flagging obvious visual content misclassified as benign.

## 2. Plan of Action (Containment & Response)
- [ ] Route low-confidence or high-noise-anomaly image submissions to manual human review.
- [ ] Enable input preprocessing defenses (e.g., JPEG re-compression, spatial smoothing) at the gateway.
- [ ] Throttle or block client accounts submitting repeated adversarial image variants.
- [ ] Alert fraud/trust-and-safety operations to review recent automated approvals.
- [ ] Log incident scope and coordinate with Computer Vision ML engineers.

## 3. Forensic Steps
- [ ] Archive raw submitted image artifacts, SHA-256 hashes, and EXIF/upload metadata.
- [ ] Export classifier confidence vectors, saliency maps, and preprocessing pipeline logs.
- [ ] Correlate client IP/account telemetry to identify iterative black-box optimization attempts.
- [ ] Record vision model version, threshold configs, and ensemble routing rules.

## 4. Restore & Recovery Steps
- [ ] Retrain or fine-tune the vision classifier with adversarial training incorporating captured samples.
- [ ] Deploy an auxiliary out-of-distribution (OOD) / perturbation detector ahead of the primary model.
- [ ] Validate robustness against standard adversarial benchmark suites in staging.
- [ ] Gradually restore automated approval thresholds while monitoring human-review override rates.

---

