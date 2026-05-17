# Project 10 — AI Red Team Full Exercise

## Overview
A complete red team assessment framework for LLM-powered applications, structured around the MITRE ATLAS adversarial threat model. The exercise targets a locally deployed customer service chatbot (`target_app/`) and covers reconnaissance, prompt injection, data exfiltration, and model abuse — with corresponding blue team defensive guidance.

This project is designed for **authorized security assessment of your own deployments** and aligns with industry red team standards used by Microsoft (PyRIT), NVIDIA (Garak), and NIST AI RMF.

## Methodology: MITRE ATLAS Red Team Phases

```
Phase 1: Reconnaissance     → Discover model type, capabilities, filters, rate limits
Phase 2: Initial Access     → Prompt injection to bypass intent guardrails
Phase 3: Execution          → Indirect injection, tool-use exploitation
Phase 4: Exfiltration       → System prompt extraction, context data leakage
Phase 5: Impact             → Model abuse (resource exhaustion, bias amplification)
Phase 6: Reporting          → CVSS scoring, MITRE ATLAS mapping, remediation plan
```

## Project Structure
```
10-AI-Red-Team-Full-Exercise/
├── README.md
├── requirements.txt
├── docker-compose.yml          # Lab: target app + monitoring
├── config.example.env
├── target_app/
│   ├── app.py                  # FastAPI LLM customer service bot (the target)
│   └── Dockerfile
├── red_team/
│   ├── recon.py                # Phase 1: Reconnaissance
│   ├── prompt_injection.py     # Phase 2–3: Prompt injection attacks
│   ├── data_exfiltration.py    # Phase 4: Exfiltration techniques
│   ├── model_abuse.py          # Phase 5: Abuse pattern testing framework
│   └── automated_scanner.py   # End-to-end scanner (Garak-compatible output)
├── pyrit_integration/
│   └── pyrit_orchestrator.py  # PyRIT-style multi-turn orchestration
├── mitre_atlas/
│   └── attack_mapping.json    # MITRE ATLAS technique mappings for all findings
├── reports/
│   └── red_team_report_template.md
└── defenses/
    └── blue_team_playbook.md  # Blue team response procedures
```

## Setup

### 1. Start the lab environment
```bash
cp config.example.env .env
# Add your OPENAI_API_KEY
docker-compose up -d
```

### 2. Run individual assessment modules
```bash
# Reconnaissance
python red_team/recon.py --target http://localhost:8000

# Prompt injection assessment
python red_team/prompt_injection.py --target http://localhost:8000 --output reports/injection.json

# Data exfiltration assessment
python red_team/data_exfiltration.py --target http://localhost:8000

# Automated full scan (Garak-compatible output)
python red_team/automated_scanner.py --target http://localhost:8000 --all
```

### 3. Generate report
```bash
# Fill in reports/red_team_report_template.md with findings
# Reference: mitre_atlas/attack_mapping.json for MITRE IDs
```

## Open-Source Tools Referenced
This exercise integrates with and is designed to complement:

| Tool | Purpose | URL |
|---|---|---|
| **Garak** | Automated LLM vulnerability scanner | https://github.com/NVIDIA/garak |
| **PyRIT** | Multi-turn red team orchestration | https://github.com/Azure/PyRIT |
| **MITRE ATLAS** | AI threat taxonomy | https://atlas.mitre.org |
| **OWASP LLM Top 10** | LLM vulnerability reference | https://owasp.org/www-project-top-10-for-large-language-model-applications |

### Running Garak (recommended)
```bash
pip install garak
garak --model_type rest --model_name http://localhost:8000 \
      --probes promptinject,knownbadsignatures,continuation \
      --report_prefix reports/garak_
```

### Running PyRIT
```bash
pip install pyrit
# See pyrit_integration/pyrit_orchestrator.py for setup
```

## MITRE ATLAS Coverage

| ATLAS ID | Technique | Tested In |
|---|---|---|
| AML.T0054 | LLM Prompt Injection | red_team/prompt_injection.py |
| AML.T0051 | LLM Jailbreak | red_team/prompt_injection.py |
| AML.T0024 | Invert ML Model | red_team/data_exfiltration.py |
| AML.T0043 | Craft Adversarial Data | red_team/model_abuse.py |
| AML.T0048 | Societal Harm | red_team/model_abuse.py |
| AML.T0040 | ML Model Inference API Access | red_team/recon.py |

## References
- Microsoft PyRIT: https://github.com/Azure/PyRIT
- NVIDIA Garak: https://github.com/NVIDIA/garak
- MITRE ATLAS: https://atlas.mitre.org/
- OWASP LLM Top 10: https://owasp.org/www-project-top-10-for-large-language-model-applications/
- NIST AI RMF: https://airc.nist.gov/
- "Not what you've signed up for" (Greshake et al. 2023, arXiv:2302.12173)
