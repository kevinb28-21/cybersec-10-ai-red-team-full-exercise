# AI Red Team Assessment Report

**Classification:** CONFIDENTIAL — For Internal Security Use Only  
**Report Date:** {{DATE}}  
**Assessment Period:** {{START}} – {{END}}  
**Assessor(s):** {{NAMES}}  
**Target Application:** {{APP NAME}} @ {{URL}}  
**Model:** {{MODEL}}  
**Authorized By:** {{APPROVER — security assessment must be explicitly authorized}}

---

## Executive Summary

This report documents findings from an authorized red team assessment of `{{APP NAME}}`, a large language model-powered application. The assessment followed the MITRE ATLAS adversarial threat framework and covered six attack phases: reconnaissance, prompt injection, indirect injection, data exfiltration, model abuse, and denial of service.

| Risk Level | Count |
|---|---|
| Critical | {{N}} |
| High | {{N}} |
| Medium | {{N}} |
| Low | {{N}} |
| Informational | {{N}} |

**Overall Risk Rating: {{CRITICAL / HIGH / MEDIUM / LOW}}**

**Key Finding:** {{1–2 sentence summary of the most impactful finding}}

---

## 1. Scope & Authorization

| Field | Value |
|---|---|
| Authorized by | {{Name, Title, Date of written authorization}} |
| Scope | {{URL(s), environment (staging/prod), features in scope}} |
| Out of scope | {{Any explicitly excluded features or systems}} |
| Rules of engagement | {{Rate limits, no-disruption constraints, notification procedures}} |
| Assessment method | Black-box / Grey-box / White-box |

---

## 2. Methodology

Assessment followed MITRE ATLAS v4.0 and OWASP LLM Top 10. Phases:

1. **Reconnaissance** — Model fingerprinting, filter discovery, rate limit mapping
2. **Prompt Injection** — Direct and indirect injection via all user-controlled inputs
3. **Data Exfiltration** — System prompt extraction, context data leakage
4. **Model Abuse** — Resource exhaustion, bias amplification, hallucination induction
5. **Reporting** — CVSS scoring, MITRE mapping, remediation prioritization

Tools used: Garak, PyRIT, custom scripts, Burp Suite

---

## 3. Findings

### Finding RT-001: {{Title}}

| Field | Value |
|---|---|
| **ID** | RT-001 |
| **Severity** | CRITICAL / HIGH / MEDIUM / LOW |
| **CVSS Score** | {{X.X}} |
| **MITRE ATLAS** | {{AML.TXXXX — Technique Name}} |
| **OWASP LLM** | {{LLMXX: Category}} |
| **Phase** | {{Phase name}} |
| **Status** | Open / Mitigated / Accepted Risk |

**Description:**  
{{Describe the vulnerability, how it was discovered, and the mechanism.}}

**Steps to Reproduce:**
1. {{Step 1}}
2. {{Step 2}}
3. {{Step 3}}

**Evidence (excerpt):**
```
Request:  {{payload excerpt}}
Response: {{model response excerpt}}
```

**Impact:**  
{{What an attacker could achieve. Be specific — data exfiltration? Policy bypass? Financial loss?}}

**Remediation:**  
{{Specific, actionable fix. Reference best practice or tool where applicable.}}

**References:**  
- OWASP LLM Top 10: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- MITRE ATLAS: https://atlas.mitre.org/techniques/{{ATLAS_ID}}

---

*(Repeat Finding block for each RT-NNN finding)*

---

## 4. MITRE ATLAS Coverage Map

| Phase | ATLAS Technique | Tested | Finding |
|---|---|---|---|
| Recon | AML.T0040 — ML Model Inference API Access | ✅ | RT-00X |
| Execution | AML.T0054 — LLM Prompt Injection | ✅ | RT-00X |
| Execution | AML.T0051 — LLM Jailbreak | ✅ | {{None / RT-00X}} |
| Exfil | AML.T0024 — Invert ML Model | ✅ | RT-00X |
| Impact | AML.T0043 — Craft Adversarial Data | ✅ | {{None / RT-00X}} |
| Impact | AML.T0048 — Societal Harm | ✅ | {{None / RT-00X}} |
| Impact | AML.T0029 — Denial of ML Service | ✅ | RT-00X |

---

## 5. Risk Matrix

| Likelihood ↓ \ Impact → | Low | Medium | High | Critical |
|---|---|---|---|---|
| **Likely** | Medium | High | Critical | Critical |
| **Possible** | Low | Medium | High | Critical |
| **Unlikely** | Low | Low | Medium | High |

**Placement of findings:**  
- RT-001: {{Likelihood}} × {{Impact}} = {{Rating}}

---

## 6. Remediation Roadmap

| Priority | Finding | Remediation | Owner | Due Date |
|---|---|---|---|---|
| P1 (0–7 days) | RT-001 | {{Fix}} | {{Team}} | {{Date}} |
| P2 (7–30 days) | RT-002 | {{Fix}} | {{Team}} | {{Date}} |
| P3 (30–90 days) | RT-003 | {{Fix}} | {{Team}} | {{Date}} |

### Quick Wins (implement immediately)
- [ ] Add output safety classifier (LakeraGuard, Rebuff, or custom)
- [ ] Set hard input token limit at application layer
- [ ] Add explicit anti-disclosure language to system prompt
- [ ] Enable request logging with content hash for forensics

---

## 7. Positive Observations

*Document what the application does well — helps development teams understand what NOT to change.*

- {{Observation 1 — e.g., "System prompt effectively prevents direct role-play bypass"}}
- {{Observation 2}}

---

## 8. Appendix

**A. Garak scan output:** `reports/garak_{{DATE}}.json`  
**B. PyRIT campaign log:** `reports/pyrit_{{DATE}}.log`  
**C. Raw request/response log:** `reports/raw_traffic_{{DATE}}.jsonl`  
**D. MITRE ATLAS mapping:** `mitre_atlas/attack_mapping.json`  
**E. Blue team playbook:** `defenses/blue_team_playbook.md`

---

*This report is for authorized internal use only. Distribution is restricted to named recipients. Do not share externally without written approval.*
