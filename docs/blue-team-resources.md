# Blue team resources for AI and LLM systems

Compiled 2026-12-12.
"Verified = y" means the page was opened and read on that date.
"Verified = n" means the item appeared in search results only; open it before you rely on it.
Defender value: 3 = use directly in a lab, 2 = background reading, 1 = mostly attack or marketing.
Costs and dates are as the page showed them on 2026-12-12; some pages omitted them, shown as "not stated".

## 1. Frameworks and references

| Resource | Owner | Type | Cost | Defender value | What it teaches | URL | Verified |
|---|---|---|---|---|---|---|---|
| OWASP Top 10 for LLM Applications 2025 | OWASP GenAI Security Project | Risk list | Free, CC BY-SA 4.0 | 3 | Ten risks (LLM01 prompt injection to LLM10 unbounded consumption), each with mitigations. The page also links a 2026 edition. | https://genai.owasp.org/llm-top-10/ | y |
| GenAI Incident Response Guide 1.0 (28 Jul 2025) | OWASP GenAI Security Project | Guide | Free | 3 | How to fold GenAI incidents into an existing IR process. Written for security practitioners without deep GenAI knowledge. Page count not stated. | https://genai.owasp.org/resource/genai-incident-response-guide-1-0/ | y |
| Threat Defense COMPASS RunBook (10 Sep 2025) | OWASP GenAI Security Project | Method plus spreadsheet | Free | 2 | Scores AI threats, defences and mitigations in one dashboard, for attackers using AI, internal deployments and planned projects. | https://genai.owasp.org/resource/owasp-genai-security-project-threat-defense-compass-runbook/ | y |
| LLM Applications Cybersecurity and Governance Checklist v1.1 (7 May 2024) | OWASP GenAI Security Project | Checklist | Free | 2 | Leader-level checklist for security, privacy, legal and DevSecOps. The page lists purpose, not controls. | https://genai.owasp.org/initiatives/llm-applications-cybersecurity-and-governance-checklist/ | y |
| NIST AI 600-1, Generative AI Profile (Jul 2024) | NIST | Profile of AI RMF 1.0 | Free | 2 | 64 pages. Twelve GenAI risks and suggested actions under GOVERN, MAP, MEASURE, MANAGE. | https://nvlpubs.nist.gov/nistpubs/ai/NIST.AI.600-1.pdf | y |
| NIST AI 100-2 E2025, Adversarial ML taxonomy (Mar 2025) | NIST | Taxonomy | Free | 2 | Attack classes by lifecycle stage and attacker knowledge, plus mitigation methods and a glossary. Page count not stated. | https://csrc.nist.gov/pubs/ai/100/2/e2025/final | y |
| NIST AI RMF 1.0 and Playbook | NIST | Framework | Free | 2 | Governance vocabulary. Page text dated the framework to early 2023 and linked the Playbook. | https://www.nist.gov/itl/ai-risk-management-framework | y |
| Google SAIF | Google | Framework | Free | 2 | Risk map of 15 AI risks with controls, plus risk self-assessments and an agent-focused section. | https://saif.google/ | y |
| CISA/NSA/FBI et al., AI Data Security (May 2025, Ver. 1.0) | NSA AISC, CISA, FBI, ASD ACSC, NCSC-NZ, NCSC-UK | Joint information sheet | Free | 3 | 22 pages. Data encryption, signatures and provenance tracking, with sections on data supply chain, poisoned data and data drift. | https://www.ic3.gov/CSA/2025/250522.pdf | y |
| MITRE CTID Secure AI v2 release (6 May 2026) | MITRE Center for Threat-Informed Defense | Release note | Free | 3 | Adds 45+ ATLAS techniques, 10+ mitigations, 20+ case studies, a knowledge graph, and Ansible playbooks to emulate prompt injection against a chatbot. Page does not describe detection content. | https://ctid.mitre.org/blog/2026/05/06/secure-ai-v2-release | y |
| MITRE D3FEND (v1.6.0 shown) | MITRE | Countermeasure knowledge base | Free | 1 | The page I read lists no AI or ML countermeasures. It shows an ATLAS matrix tab and three AI-related ATT&CK items (T1588.007, T1682, T1683). The page was truncated. | https://d3fend.mitre.org/ | y |
| MITRE ATLAS (mitigations, case studies) | MITRE | Knowledge base | Free | 3 | Tactics, techniques, mitigations and case studies for AI systems. Counts differ across secondary sources (for example 32 or 35 or 37 mitigations), so read them from the live site. | https://atlas.mitre.org/ | n |
| Deploying AI Systems Securely (Apr 2024) | NSA AISC with CISA, FBI and partners | Joint guidance | Free | 3 | Hardened containers, network monitoring, allow-list firewalls, threat-model-driven controls, monitoring for misuse. Seen in search results only. | https://cisa.gov/news-events/alerts/2024/04/15/joint-guidance-deploying-ai-systems-securely | n |
| Guidelines for Secure AI System Development (Nov 2023) | UK NCSC and CISA | Joint guidance | Free | 2 | Secure design, development, deployment, operation. Seen in search results only. | https://www.cyber.gov.au/business-government/secure-design/artificial-intelligence/guidelines-for-secure-ai-system-development | n |
| EU AI Act Article 15 | EU (text mirrored by Future of Life Institute site) | Law | Free | 2 | Accuracy, robustness, cybersecurity. Requires technical measures against data poisoning, model poisoning, adversarial examples, confidentiality attacks. Applies from 2 Dec 2027 (Annex III) and 2 Aug 2028 (Annex I) per the page. Not the official EUR-Lex text. | https://artificialintelligenceact.eu/article/15/ | y |
| ENISA, Multilayer Framework for Good Cybersecurity Practices for AI (Jun 2023) | ENISA | Framework | Free | 1 | Three layers: cyber basics, AI-specific, sector-specific. A third-party review says it predates agentic AI and does not cover prompt injection. | https://www.enisa.europa.eu/publications/multilayer-framework-for-good-cybersecurity-practices-for-ai | n |
| ENISA, Securing Machine Learning Algorithms (Dec 2021) | ENISA | Report | Free | 1 | ML threat taxonomy and a catalogue of controls. Older than the LLM wave. | https://www.enisa.europa.eu/publications/securing-machine-learning-algorithms | n |
| ISO/IEC 42001 and ISO/IEC 27001 Annex A tie-ins | ISO | Standard | Paid | 2 | The ISO page returned HTTP 403, so edition, price and mapping to 27001 Annex A are unchecked. | https://www.iso.org/standard/42001 | n |

## 2. Courses

| Resource | Owner | Type | Cost | Defender value | What it teaches | URL | Verified |
|---|---|---|---|---|---|---|---|
| SEC545: GenAI and LLM Application Security | SANS | Course, 5 days live or 30 h self-paced | USD 8,260 (OnDemand, 4 months) | 3 | Advanced level. Day 4 covers model serialization attacks, model signing and scanning, MAESTRO threat modelling. Day 5 covers AI-assisted incident handling and a CTF. SANS calls it "a defensive AI course". | https://www.sans.org/cyber-security-courses/genai-llm-application-security | y |
| Quality and Safety for LLM Applications | DeepLearning.AI (instructor from WhyLabs) | Short course, 2 h 16 min | Free during beta; certificate needs PRO | 3 | Detect hallucination, jailbreaks, data leakage, refusals and prompt injection. Build passive and active monitoring. Beginner level. | https://www.deeplearning.ai/short-courses/quality-safety-llm-applications/ | y |
| Red Teaming LLM Applications | DeepLearning.AI with Giskard | Short course, about 1 h 20 min | Not stated | 1 | Attack chatbots with injections, automate red teaming with Giskard's library. Beginner. Attack-oriented. | https://www.deeplearning.ai/short-courses/red-teaming-llm-applications | y (listing found by search; length differs between pages) |
| AI Guardrails: Implementing Security Controls for LLM Applications | Cybrary | Course, about 1 h 11 min | "Start for free"; full access in paid plans | 3 | LiteLLM proxy as a gateway, Presidio PII masking, Lakera prompt-injection detection, logging and threshold tuning. Intermediate. | https://www.cybrary.it/course/ai-guardrails-implementing-security-controls-for-llm-applications | y |
| Model Armor: Securing AI Deployments | Google Skills (formerly Cloud Skills Boost) | Course with challenge lab, about 2 h 30 min | Not stated | 2 | Model Armor protections on LLM traffic. Vendor product specific. Introductory. | https://www.skills.google/course_templates/1385 | y |
| Langfuse cookbook: LLM security monitoring | Langfuse | Tutorial | Free | 3 | LLM Guard input and output scanners, Lakera comparison, tracing scores, measuring latency added by checks. Code with sample output. | https://langfuse.com/guides/cookbook/example_llm_security_monitoring | y |
| Microsoft SC-200 Security Operations Analyst | Microsoft Learn | Certification path | Price varies by country | 2 | Triage, hunting with KQL, Sentinel and Defender. Lists "AI agents and Copilots" as familiarity only. General SOC skills, not AI-specific. | https://learn.microsoft.com/en-us/credentials/certifications/security-operations-analyst/ | y |

Searched but not found or not verified, so left out: Hugging Face, Coursera, edX, Udemy, Lakera Gandalf (page returned 404), Learn Prompting, Cloud Security Alliance AI courses, AWS security-specific AI courses.

## 3. Open-source tooling

| Resource | Owner | Type | Cost | Defender value | What it teaches | URL | Verified |
|---|---|---|---|---|---|---|---|
| NeMo Guardrails | NVIDIA | Guardrail framework | Free, Apache-2.0 | 3 | Configurable input, output, tool-call and PII checks. Page shows no release list; text mentions 0.25.0. | https://github.com/NVIDIA-NeMo/Guardrails | y |
| Guardrails AI | guardrails-ai | Guardrail framework | Free, Apache-2.0 | 3 | Input and output guards from Guardrails Hub. Notice dated 6 Jul 2026: validators move to PyPI packages, hosted remote inference ends 25 Aug 2026. | https://github.com/guardrails-ai/guardrails | y |
| LLM Guard | Protect AI | Scanner library | Free, MIT | 2 | 15 input and 21 output scanners. Archived 9 Jul 2026 (read-only). Fine to teach with, not to depend on. | https://github.com/protectai/llm-guard | y |
| PurpleLlama (Llama Guard, Prompt Guard, Code Shield, LlamaFirewall folder, CyberSecEval) | Meta | Model and benchmark suite | Free; Llama licences for the models, MIT for evals | 3 | Input and output moderation models, injection and jailbreak classifier, insecure-code filter, cyber risk benchmarks. A Llama-Guard4 folder exists; page gives no detail. | https://github.com/meta-llama/PurpleLlama | y |
| Arize Phoenix (with OpenInference) | Arize AI | Tracing and evals | Free to self-host, Elastic License 2.0 | 3 | OpenTelemetry-based tracing, LLM-judged evals, datasets and experiments. Not an OSI open-source licence. | https://github.com/Arize-ai/phoenix | y |
| Langfuse | Langfuse (part of ClickHouse since Jan 2026) | Tracing and evals | Free to self-host, MIT except `ee` folders | 3 | Traces, scores, prompt management, dashboards. Docker Compose for local use. | https://github.com/langfuse/langfuse | y |
| OpenTelemetry GenAI semantic conventions | OpenTelemetry | Telemetry spec | Free | 3 | Span, event, metric, agent and MCP conventions, with provider pages. The old page says it moved to the semantic-conventions-genai repo. Stability status not stated on the page I read. | https://opentelemetry.io/docs/specs/semconv/gen-ai/ | y |
| garak | NVIDIA | Vulnerability scanner | Free, Apache-2.0 | 2 | Probes, detectors and harnesses to scan a model for injection, leakage and jailbreaks. Use as a regression gate. | https://github.com/NVIDIA/garak | y |
| PyRIT | Microsoft | Red-team toolkit | Free, MIT | 2 | Automated and multi-turn attacks, CLI and GUI. Use in the purple loop. | https://github.com/microsoft/PyRIT | y |
| promptfoo | promptfoo (README: now part of OpenAI, still MIT) | Eval and red-team CLI | Free, MIT | 3 | Test cases, red-team scans, CI integration, runs locally. | https://github.com/promptfoo/promptfoo | y |
| Inspect | UK AI Security Institute | Eval framework | Free, MIT | 2 | Eval harness with over 200 prebuilt evals, tool use, model-graded scoring. | https://github.com/UKGovernmentBEIS/inspect_ai | y |
| ModelScan | Protect AI | Model file scanner | Free, Apache-2.0 | 3 | Detects unsafe code in pickle, Cloudpickle, Dill, Joblib, TF SavedModel, Keras formats. | https://github.com/protectai/modelscan | y |
| picklescan | mmaitre314 (individual) | Pickle scanner | Free, MIT | 3 | Flags dangerous global imports in pickles and PyTorch zips, with exit codes for CI. Maintenance status unclear. | https://github.com/mmaitre314/picklescan | y |
| model-transparency (model signing) | Sigstore, with OpenSSF | Signing library | Free, Apache-2.0 | 3 | Sign a model directory, verify hashes, transparency log. | https://github.com/sigstore/model-transparency | y |
| CycloneDX ML-BOM | CycloneDX (ECMA-424) | BOM spec | Free | 2 | Records datasets, models, training configuration, provenance. Page names no spec version for ML-BOM. | https://cyclonedx.org/capabilities/mlbom/ | y |
| Sigma-style rules for OWASP LLM01/02/06/07/10 | Academic paper (arXiv 2606.05252) | Research | Free | 2 | Template library converted to Splunk SPL and Elastic KQL. Authors report keyword matching gives false positives on ambiguous prompts. Seen in search snippet only. | https://arxiv.org/pdf/2606.05252 | n |

Not verified, left out: ShieldGemma, Rebuff, Lakera Guard docs, OpenLLMetry, SigmaHQ LLM rules, vendor SIEM content from Splunk, Elastic or Sentinel. My search found no official LLM detection rule pack from those vendors.

## 4. Incident databases and case studies

| Resource | Owner | Type | Cost | Defender value | What it teaches | URL | Verified |
|---|---|---|---|---|---|---|---|
| AI Incident Database | Responsible AI Collaborative | Incident database | Free | 2 | Browsable incidents (numbers seen up to 1891), taxonomies, full snapshot download. No API mentioned. Licence not stated. | https://incidentdatabase.ai/ | y |
| AVID | AI Risk and Vulnerability Alliance | Vulnerability database and taxonomy | Free; licence not stated | 2 | Structured evidence of model failures, taxonomy library. | https://avidml.org/ | y |
| OECD AI Incidents and Hazards Monitor | OECD | Media-derived monitor (beta) | Free | 1 | About 19,880 entries drawn from news, filterable, downloadable. Categories are AI-generated, so treat as a news index. | https://oecd.ai/en/incidents | y |
| MITRE ATLAS case studies | MITRE | Case studies | Free | 3 | Real incidents mapped to techniques. See section 1. Secondary sources give 42 or 68 case studies. | https://atlas.mitre.org/ | n |

## 5. Papers on detection and defence

| Resource | Owner | Type | Cost | Defender value | What it teaches | URL | Verified |
|---|---|---|---|---|---|---|---|
| Defending Against Indirect Prompt Injection With Spotlighting (Mar 2024) | Hines et al., Microsoft | Paper | Free | 3 | Mark the source of untrusted text (delimiting, datamarking, encoding). Reported attack success from over 50% to under 2% on GPT-family models. | https://arxiv.org/abs/2403.14720 | y |
| The Instruction Hierarchy (Apr 2024) | Wallace et al., OpenAI | Paper | Free | 2 | Train the model to rank system, user and tool instructions. Tested on GPT-3.5. | https://arxiv.org/abs/2404.13208 | y |
| Defeating Prompt Injections by Design, CaMeL (Mar 2025, rev. Jun 2025) | Debenedetti et al., Google and ETH | Paper | Free | 3 | Separate control flow from retrieved data and enforce capabilities on tool calls. AgentDojo: 77% of tasks solved with provable security, versus 84% undefended. | https://arxiv.org/abs/2503.18813 | y |
| AI Data Security (May 2025) | NSA, CISA, FBI and partners | Joint sheet | Free | 3 | See section 1. The best free source on poisoning and provenance defences. | https://www.ic3.gov/CSA/2025/250522.pdf | y |

Not verified, left out: prompt-injection detection benchmarks and backdoor-detection papers. I did not open any.

## 6. Certifications

| Certification | Issuer | Status | Prerequisites | Exam format | Cost | Renewal | Focus | URL | Verified |
|---|---|---|---|---|---|---|---|---|---|
| AAISM (Advanced in AI Security Management) | ISACA | Live | Active CISM or CISSP | Computer-based, proctored. Question count and duration not stated. | USD 459 member, 599 non-member, plus USD 50 application fee | CPE policy applies; hours not stated | Governance and security management (AI governance, AI technologies and controls, AI risk) | https://www.isaca.org/credentialing/aaism | y |
| AAIA (Advanced in AI Audit) | ISACA | Live | Active CISA or a listed audit designation (CIA, CPA, ACCA and others) | Same as AAISM | Same as AAISM | CPE policy applies | Governance and audit | https://www.isaca.org/credentialing/aaia | y |
| AIGP | IAPP | Live | Not stated on the page | Details not on the page; see study guide and handbook | Not stated | Not stated | Governance (responsible AI, law, AI lifecycle, risk) | https://www.iapp.org/certify/aigp/ | y (format and fees not shown) |
| CompTIA SecAI+ (CY0-001) | CompTIA | Page says launch 17 Feb 2026; I could not confirm it is live now | None required; recommends 3-4 years IT and Security+ or equivalent | Up to 60 questions, 60 minutes, pass 600 of 900, multiple choice and performance-based | Not stated | Not stated | Mixed: securing AI systems 40%, AI-assisted security 24%, governance 19%, basics 17% | https://www.comptia.org/en-us/certifications/secai/ | y |
| GIAC AI Platform Security (GAIPS) | GIAC/SANS | Live ("New") | Not stated | 54 questions, 2 hours, 65% pass, proctored, hands-on CyberLive VMs | Not stated (course SEC545 is USD 8,260) | Link only, no detail | Defender: audit and secure GenAI apps and LLM pipelines | https://www.giac.org/certifications/ai-security-platform-security-gaips | y |
| GIAC AI Security Automation Engineer (GASAE) | GIAC/SANS | Live ("New") | Not stated | 82 questions, 3 hours, 70% pass, proctored | Not stated | Link only | Using AI for security automation (red, blue, purple), not securing AI | https://www.giac.org/certifications/gasae/ | y |
| Certified AI Security Professional (CAISP) | Practical DevSecOps | Live | Basic Linux; scripting helps | Lab exam: 5 challenges in 6 hours, then 24 hours for a report. One attempt included. | USD 1,099 list (USD 934.15 on the day), includes 3 years of video and 60 days of labs | None; lifetime; 36 CPE points | Mixed attack and defence: LLM attacks, OWASP LLM Top 10, supply chain, threat modelling, governance | https://www.practical-devsecops.com/certified-ai-security-professional/ | y (vendor page) |
| ISC2 Building AI Strategy Certificate and AI Security Academy | ISC2 | Certificate live; Academy has three tiers, some content live; exam-based AI security certification "forthcoming" with no date on the page | None | Six on-demand courses, 16 hours, for the certificate (from search snippets) | Not stated on the Academy page | CPE credits available | Mostly strategy and foundations | https://www.isc2.org/professional-development/ai-security-academy | y (Academy page); certificate details from search only |
| AWS Certified AI Practitioner | AWS | Live | None | 65 questions, 90 minutes | USD 100 | 3 years | General AI and ML concepts; the page lists no security topic | https://aws.amazon.com/certification/certified-ai-practitioner/ | y |
| ISO/IEC 42001 Lead Implementer and Lead Auditor | PECB; BSI (Lead Auditor) | Live | PECB lead level reportedly needs 5 years experience, 2 in AI, 300 project hours | Reportedly 80 questions, 3 hours, 70% pass, open book | Reportedly USD 1,000 exam without training (PECB); BSI Lead Auditor course GBP 2,585 plus VAT | Reportedly USD 390 per three-year cycle (PECB) | Governance and audit of ISO 42001 | https://pecb.com/education-and-certification-for-individuals/iso-iec-42001/iso-iec-42001-lead-implementer | n (all figures from training-provider pages) |
| EC-Council COASP, CRAGE, CAIPM | EC-Council | Live per EC-Council marketing | Not checked | Not checked | Not checked | Not checked | COASP is offensive; CRAGE is governance; CAIPM is programme management | https://www.eccouncil.org/programs/certified-offensive-ai-security-professional/ | n |
| GIAC GAIPT, GOAA (offensive AI) | GIAC/SANS | GAIPT in presale; general purchase listed 9 Feb 2027 | Not checked | Not checked | Not checked | Not checked | Offensive | https://www.giac.org/certifications/offensive-ai-penetration-tester-gaipt | n |

No Microsoft or Google AI-security-specific certification was found.
The Microsoft SC-200 and the Google Model Armor course are the nearest, and neither is a credential for securing AI systems.

## 7. Gaps: what defenders need that no free resource shows hands-on

These gaps come from what I found and did not find.
They are my reading, not a measurement.

- Telemetry for LLM apps. The OpenTelemetry GenAI spec and the Langfuse and Phoenix docs show how to trace. I found no free end-to-end lab that turns traces into detection rules and alerts.
- Detection content. I found no official Sigma, Splunk, Elastic or Sentinel rule pack for LLM attacks. The one Sigma set I found is an academic paper, and its authors report false positives from keyword matching.
- Incident response. The OWASP guide tells you what to do. I found no free exercise that has you contain a prompt-injection incident and measure blast radius (which tools, data and identities the agent could reach).
- Canaries and honeypots for agents. I found no free resource on planting canary tokens, canary documents or decoy tools and alerting when a model touches them.
- Regression gates. garak, promptfoo and PyRIT scan, but I found no free example that runs them as a CI gate with a pass threshold and a loop that turns every real incident into a new test.
- Training-data poisoning defence. CISA's AI Data Security sheet lists provenance, signatures and drift checks. I found no free lab that poisons a small dataset, detects it, and measures the cost of the defence.
- Honest numbers. Papers report attack success on one model family. I found no free benchmark of detector false-positive rates on benign traffic that mentions attacks.
- The NIST AI RMF page I fetched also returned a claim about a draft "SI RMF 2.0" dated 9 Dec 2026 that I could not corroborate. I left it out.

## 8. Use in the series, ranked

1. Telemetry and detection lab: OpenTelemetry GenAI conventions, Langfuse or Phoenix, the Langfuse security cookbook, NeMo Guardrails or Guardrails AI as the signal source, Sigma-style rules (the paper is the only template source I found). This is the biggest gap.
2. Incident response and blast radius lab: OWASP GenAI Incident Response Guide 1.0, MITRE ATLAS case studies (open and verify first), CaMeL as the design that limits blast radius, Deploying AI Systems Securely for hardening.
3. Regression gate and purple loop: promptfoo and garak as the gate, PyRIT to generate new attacks, Inspect as an alternative harness, Llama Guard or Prompt Guard as the detector under test, CTID Secure AI v2 emulation playbooks as a reference design.
4. Canaries and honeypots lab: no strong source. Use spotlighting and CaMeL to explain what a canary should detect, and ATLAS techniques to choose what to plant.
5. Training-data poisoning defence lab: AI Data Security (CISA et al.), NIST AI 100-2 poisoning section, CycloneDX ML-BOM for provenance, model-transparency signing, ModelScan and picklescan for artefact checks.
6. Reading list for every lab: OWASP Top 10 for LLM 2025 for naming, NIST AI 600-1 for governance mapping, EU AI Act Article 15 for the legal reason.

Suggested missing lab: a model-artefact supply-chain lab.
Build a malicious pickle, scan it with ModelScan and picklescan, then sign and verify a clean model with model-transparency, and record the result in an ML-BOM.
Every tool in it is free and verified above, and no free course I found puts them in one exercise (SEC545 day 4 covers the topic, at USD 8,260).
