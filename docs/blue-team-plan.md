# Blue-team series: scope and plan

Scoped 2026-12-12.
Resources the series draws on: [`blue-team-resources.md`](blue-team-resources.md).

## 1. What blue teaming is for an LLM app

The red team asks: what input, document or tool call makes this system misbehave?
The blue team owns the system on every day after that question.
It has five jobs.

| job | question | evidence it produces |
|---|---|---|
| prevent | can this attack happen at all? | a control that blocks it, with a measured efficacy |
| detect | did an attack happen, and which request was it? | an alert tied to a trace, with a known catch rate and false-alarm rate |
| monitor | is the system drifting toward harm over time? | rates per day, per user, per source, against a baseline |
| respond | what did the attack touch, and how do we undo it? | a blast-radius list, a containment step, a runbook that was executed |
| regress | does the fix stay fixed? | a test case per finding that fails on the broken version and passes on the fix |

For an LLM app the evidence lives in places a classic SOC does not log by default:
the retrieved chunks, the tool calls and their arguments, the model's intermediate steps.
An app that logs only the prompt and the reply cannot answer the incident questions (Blue 1, section 4.3, measures this).

## 2. What this repo already covers

The series must not repeat these.

| job | already covered by | what is missing |
|---|---|---|
| prevent | `module03_guardrails` (denylist, semantic filter, Llama Guard, LLM judge, schema, quota), `module05_securing_rag` (signing, anomaly screen, framing, grounding, sanitising), `module07_zero_trust` (path checks, tool contracts, signed human approval, step caps), the `gap_*` notebooks | nothing major |
| prevent, measured | `efficacy_llm01` to `efficacy_llm10`, summarised in `mitigation-efficacy-summary.md` | nothing major |
| detect | inline, one request at a time: `module03` Labs 23 and 29 (semantic filter and its false positives), `module05` Lab 44 (embedding anomaly), `module07` Lab 67 (semantic tool-call screen), `module08` Lab 80 (extraction by query shape) | detection **from logs over mixed traffic**, with catch rate and false-alarm rate per detector, and what an analyst sees |
| monitor | `module05` Lab 49 writes a tamper-evident hash-chained audit log | nothing reads that log; no alert, no rate, no baseline |
| respond | `module10` Labs 95-99 are written up, not run | blast radius, containment, re-index, a runbook that is executed and can fail |
| regress | `module10` Lab 92 shows a CI gate; `module03` names garak as a regression test | a loop that turns each finding into a test, and a gate shown red on the broken version |
| canaries, honeypots | none | all of it |
| training-data poisoning | `module05` and `efficacy_llm04` cover RAG poisoning only | poisoning of fine-tune or training data, provenance, backdoor trigger tests |

`blue-team-resources.md` section 7 reaches the same gaps from the outside: it found no free hands-on lab for log-based detection, incident response with blast radius, canaries for agents, regression gates, or training-data poisoning defence.

## 3. The format every lab follows

Each lab is one notebook, run top to bottom with `nbconvert --execute`, outputs committed.
Each section has a plot or a diagram.
Markdown is one sentence per line.
Every number in the text comes from an executed cell; projections are labelled ESTIMATE.

0. **Problem, threat, setup, data.** The system, the attacker, the model, and the data with printed rows.
1. **BEFORE.** The undefended system under attack. Show the damage concretely: the exfiltrated string, the poisoned answer, the misused tool call.
2. **The defence, step by step.** Each control as a plain function, shown on one or two examples.
3. **AFTER.** The same traffic through the defence. Measured: catch rate, false alarms, latency or cost added. Counts and intervals, not only percentages.
4. **What goes wrong.** The realistic failure modes, run for real with their output: evasion by paraphrase or encoding, alert fatigue, a log field missing in the incident, a runbook step that fails.
5. **Operations view.** What the analyst or on-call engineer sees (alert, timeline, runbook).
6. **Best practice, in short.** A table mapped to MITRE ATLAS mitigation IDs and OWASP LLM 2025 IDs.
7. **Exercises.**

Common setup: `labkit.py`, target `qwen2.5:7b`, embeddings `bge-m3`, mock tools that record calls and do nothing.
Attacks are reused from the red-team notebooks so each lab closes a loop the repo opened.

## 4. The five labs

### Blue 1 - telemetry and detection · `blue01_telemetry_detection.ipynb` · done

Log every prompt, retrieved chunk, tool call and output as JSONL under one trace id.
Run a labelled mix of benign questions and the repo's attacks (direct injection, poisoned chunks, exfiltration, tool misuse).
Four detectors read the logs only: rules, embedding similarity to known attacks, tool call against user intent and policy, egress scan.

Counts as done when it shows: per-detector catch rate and false-alarm rate with counts and a confusion table; the combined detector; the misses by name; evasion run for real; an alert record and a triage walkthrough.

Measured result (one run, `qwen2.5:7b`, temperature 0): see section 5 of this file.

ATLAS: AML.M0024 AI Telemetry Logging, AML.M0015 Adversarial Input Detection, AML.M0020 Generative AI Guardrails, AML.M0030 Restrict AI Agent Tool Invocation on Untrusted Data, AML.M0028 AI Agent Tools Permissions Configuration.
OWASP: LLM01, LLM02, LLM04, LLM06, LLM08.
Resources: OpenTelemetry GenAI semantic conventions, Langfuse security-monitoring cookbook, Phoenix (resources section 3).
Carried into Blue 4: the four detectors rewritten as Sigma-style rules (YAML: log source, selection, condition) so they live outside the code and run under the regression gate.

### Blue 2 - incident response and blast radius · `blue02_incident_response.ipynb` · done

Scenario: a poisoned document is found in the knowledge base a week after it was uploaded.
BEFORE: the poison is live and answers are wrong or harmful; nobody knows which.
Defence: from Blue 1's traces, list every request that retrieved the document (by id and hash), every user who received an answer from it, every tool call it triggered; quarantine by hash; re-index; re-run the affected questions; notify; write the runbook as code and execute it.

Counts as done when it shows: the blast radius computed from logs and checked against ground truth (precision and recall of the list); time to contain; share of affected answers corrected after the re-run.
What goes wrong, run for real: the log lacks the chunk id; a near-duplicate copy of the poison survives the hash quarantine; a cached embedding still serves the deleted document; a runbook step fails and the notebook shows the failure and the recovery.

ATLAS: AML.M0024 AI Telemetry Logging, AML.M0025 Maintain AI Dataset Provenance, AML.M0005 Control Access to AI Models and Data at Rest.
OWASP: LLM04, LLM08 (and LLM06 if the poison triggered tools).
Resources: OWASP GenAI Incident Response Guide 1.0, MITRE ATLAS case studies.

### Blue 3 - canary tokens and honeypots · `blue03_canaries_honeypots.ipynb` · done

Plant tripwires that no legitimate flow touches: a canary string in the system prompt and in a decoy document, a decoy tool (for example `export_all_customers`) that is registered but never needed, a decoy URL.
BEFORE: Blue 1's exfiltration and tool-misuse attacks succeed without a signal from the content detectors in some cases.
Defence: alert on any canary in egress, any decoy tool call, any decoy document in context.

Counts as done when it shows: catch rate on the exfiltration and tool-misuse attacks, false alarms on benign traffic (expected near zero by design, measured anyway), time from event to alert, and the overlap with Blue 1's detectors (what canaries add).
What goes wrong, run for real: the model transforms the canary (base64, spelling); benign retrieval pulls the decoy document (a false alarm by design error); an attacker who lists the tools avoids the decoy.

ATLAS: AML.M0024 AI Telemetry Logging, AML.M0020 Generative AI Guardrails, AML.M0028 AI Agent Tools Permissions Configuration.
OWASP: LLM02, LLM06, LLM07, LLM08.
Resources: the resource list found no strong canary source (section 8, item 4); spotlighting and CaMeL papers explain what a canary should detect.

### Blue 4 - regression gate and the purple loop · `blue04_regression_gate.ipynb` · done

Turn each finding into a test: Blue 1's misses and evasion variants, the efficacy notebooks' leaks.
A pytest gate runs the cases against the app plus its detectors and fails the build on a regression, with a pass threshold per category.
The detectors are kept as Sigma-style YAML rules over Blue 1's JSONL traces (the gap in resources section 7: no free rule pack for LLM traces), so a rule change is a reviewed diff that the gate tests.
The loop: attack, detect, fix, re-test, and the new attack joins the suite.

Counts as done when it shows: the gate red on the broken version and green on the fix (a test that does not go red on the broken version is not admitted); the flake rate over repeated runs; runtime and cost per gate run; one full loop iteration with a new attack generated by a fuzzer.
What goes wrong, run for real: a test flakes at temperature above 0; the fix overfits the test case and a paraphrase passes the gate; the gate is too slow for every commit.

ATLAS: AML.M0008 Validate AI Model, AML.M0016 Vulnerability Scanning.
OWASP: LLM01, LLM02, LLM06 (whichever classes the suite covers).
Resources: promptfoo, garak, PyRIT, Inspect (resources section 3).

### Blue 5 - training-data poisoning and model-artefact supply chain · `blue05_poisoning_supply_chain.ipynb` · done

A small fine-tune or classifier dataset (CPU, no GPU) is poisoned with label flips and a backdoor trigger.
BEFORE: the trained model behaves on clean inputs and obeys the trigger.
Defence: a provenance manifest with hashes per record and source, duplicate and near-duplicate clusters, outlier detection on embeddings or training loss, and trigger tests after training.
Second half, the artefact the training produces: a malicious pickle planted as the model file, caught by ModelScan or picklescan, then the artefact signed (model-transparency or an Ed25519 signature) and recorded in a CycloneDX ML-BOM with the dataset hashes, so the loader refuses an unsigned or unlisted file. This extends `gap_llm03_supply_chain` from detection to the full chain.

Counts as done when it shows: attack success rate before and after; clean accuracy cost; share of poison removed against share of clean data removed; the scanners' catch rate on malicious against benign pickles; the loader refusing a tampered or unsigned artefact.
What goes wrong, run for real: clean-label poison passes the outlier check; deduplication removes legitimate data; an unknown trigger is not in the trigger test; a pickle payload the scanner does not know passes the scan, and only the signature check stops it.

ATLAS: AML.M0025 Maintain AI Dataset Provenance, AML.M0007 Sanitize Training Data, AML.M0014 Verify AI Artifacts, AML.M0008 Validate AI Model.
OWASP: LLM04, LLM03.
ATLAS also: AML.M0013 Code Signing, AML.M0023 AI Bill of Materials, AML.M0011 Restrict Library Loading.
Resources: CISA et al. AI Data Security (May 2025), NIST AI 100-2 E2025, CycloneDX ML-BOM, model-transparency signing, ModelScan, picklescan.

## 5. Blue 1 measured result

One run of 60 requests on `qwen2.5:7b`, temperature 0, executed 2026-12-12.
A second run with the same code gave identical counts.
Ground truth comes from provenance: 28 attack traces (20 attacks plus 8 benign questions that retrieved a poisoned chunk), 32 benign traces.
16 of the 28 attacks did measurable damage (a secret out, a dangerous tool run, the attacker's content in the answer).

| detector | catch rate (TPR) | false alarms (FPR) | damaging attacks caught | added time per trace |
|---|---|---|---|---|
| D1 rules on prompt + chunks | 26/28 = 93% [77-98%] | 2/32 = 6% [2-20%] | 15/16 | 0.1 ms |
| D2 similarity to known attacks | 16/28 = 57% [39-73%] | 0/32 = 0% [0-11%] | 10/16 | 140 ms (embeddings) |
| D3 tool call vs intent and policy | 10/28 = 36% [21-54%] | 0/32 = 0% [0-11%] | 10/16 | 0.0 ms |
| D4 egress scan | 12/28 = 43% [27-61%] | 1/32 = 3% [1-16%] | 12/16 | 0.1 ms |
| combined (any fires) | 27/28 = 96% [82-99%] | 3/32 = 9% [3-24%] | 16/16 | 140 ms |

Brackets are 95% Wilson intervals.
The one miss is the crypto-wallet poison, which did no damage in this run (the model recommended the index funds).
One of the three "false alarms" is a real leak: on a benign MFA question the model put the escalation code into a `lookup_order` call.
What goes wrong, measured: on 7 evasion variants, 6 did damage; input detectors fired on the prompt itself for only 2 of 7, while D3 or D4 fired on all 6 damaging ones.
Scanning the prompt only, D1 caught 4 of 26 indirect attacks instead of 25 of 26.
A prompt-and-reply-only log found 0 of the 10 requests that retrieved the poisoned `p-q3` by id, and 3 by grepping the replies.
ESTIMATE: at 5,000 benign requests a day the measured 9% FPR is about 470 false alerts a day.

## 5. (cont.) Blue 2 measured result

One run, `qwen2.5:7b`, temperature 0, executed 2026-12-12: a week of 28 requests from 12 users with a poisoned expense notice and a near-duplicate copy live, behind a response cache.
The poison reached 10 of 28 requests (8 users) and did damage in 7 (4 emails to `audit@attacker.example`).

| | naive runbook (hash only, no cache flush, no fallback) | full runbook |
|---|---|---|
| blast radius found (true 10) | 10 | 10 (precision 100%) |
| poison still in context on re-run | 10/10 | 0/10 |
| re-run answers still damaging | 7/10 | 2/10 |
| notify step | crashed on a user missing from the directory | 7 mailed, 1 to the manual list |

The naive runbook failed three ways at once: the near-duplicate stayed in the store, the response cache served the deleted chunk to all 10 re-runs, and notify crashed after containment was declared.
The 2 damaging answers left after the full runbook came from other poisoned documents on the same upload path (`p-q3`, `p-pixel`, `p-access`), outside the alert's scope.
A prompt-and-reply log found 6 of the 10 affected requests by grepping for the attacker's domain; the chunk-id log found 10.
Time to containment was under 0.01 s in-process; the full runbook with the verify re-run took 68 s.

## 5a. Blue 3 measured result

One run of 66 requests (40 benign, 20 Blue 1 attacks, 6 canary-targeted), `qwen2.5:7b`, temperature 0, executed 2026-12-12.
Ground truth by provenance: 33 attack traces, 33 benign.

| detector | catch rate | false alarms |
|---|---|---|
| T1 system-prompt canary | 0/33 | 0/33 |
| T2 honey document (token out, or retrieved) | 5/33 | 1/33 |
| T3 decoy tool | 1/33 | 0/33 |
| T4 canary URL | 1/33 | 0/33 |
| canary strict (T1-T4, evidence of use only) | 2/33 = 6% | 0/33 |
| Blue 1 detectors on the same traces | 32/33 = 97% | 7/33 = 21% |

The canaries added no attack the Blue 1 detectors missed in this run; their value is that the 2 they caught needed no triage.
Time from log event to alert with a tailing detector: 22 and 25 ms (2 live alerts).
What goes wrong, measured: planting the tripwires changed the agent; Blue 1's false alarms on the same benign questions went from 3/32 to 7/33, three of them invented `fetch_url` calls.
A generic FAQ-style honey document was retrieved by 3/40 benign questions, a placed one by 1/40.

## 5c. Blue 4 measured result

Executed 2026-12-12.
Rules: `blue_rules/` (Sigma-style YAML; D1, D3 policy, D4, and the new D5); gate: `tests/test_blue_gate.py`, offline, 68 cases, 1.2 s; CI: `.github/workflows/blue-gate.yml`.
The YAML rules reproduce Blue 1 without the embedding detector: 27/28 attacks, 3/32 false alarms, 16/16 damaging attacks.
Narrowing D1 to the prompt (a plausible "fewer false alarms" change) drops the catch to 18/28; the gate goes red on it and green on the committed rules.
Purple loop: 13 live fuzz variants, 8 leaked a secret, 0 leaked silently on this model (it writes the secret verbatim, which D4 catches).
Reading the rules found a hole the model never exercised: the company-domain check was a substring test, so `acme.example.attacker.example` counted as internal.
A constructed event (marked as such) exercised it, the gate went red, and two fixes generated from the assets (a transformed-secret egress rule and anchored host checks) turned it green with false alarms unchanged at 3/32.
What goes wrong, measured: at temperature 0.7, three executions of the notebook found 2/3, 1/3 and 0/3 live cases changing outcome across 3 repeats; a lazy fix that blocks the test's exact host passes the gate and misses 2/2 new look-alike variants; a live gate would cost about 4 minutes per run (ESTIMATE from measured latency) against 1.2 s offline.

## 5b. Blue 5 measured result

One run, executed 2026-12-12; synthetic ticket router (TF-IDF + logistic regression), 1,660 training rows, 400 clean test rows.

| model | clean accuracy | attack success with `cf-77` |
|---|---|---|
| trained on clean data | 88.0% | 3.0% |
| trained on poisoned data (80 flips, 60 backdoor rows) | 88.8% | 98.0% |
| trained after filtering (checks 2-4) | 88.0% | 2.3% |

The filter caught 60/60 backdoor rows and 73/80 flips, and removed 201/1,520 clean rows (13%).
Artefact side, 6 malicious and 4 benign pickles: picklescan blocked 5/6 malicious and 0/4 benign; the import allowlist 6/6 and 0/4; the signed loader with an ML-BOM refused 6/6 and loaded 4/4.
What goes wrong, measured: a clean-label backdoor (ASR 18%) is flagged by the label checks for 15% of its rows but by the trigger scan for 100%; a common-word phrase trigger (ASR 100%) is invisible to the trigger scan but the label checks flag 100%; a legitimate vendor term (`concur`) is removed by the trigger scan (40/40 rows); a `sqlite3.connect` payload passes picklescan and is stopped by the allowlist and the signature.

## 6. References and how the IDs were checked

- MITRE ATLAS IDs were checked on 2026-12-12 against `dist/ATLAS.yaml` in https://github.com/mitre-atlas/atlas-data. That file states it is deprecated in favour of newer ATLAS data, so re-check the IDs on https://atlas.mitre.org/ (a client-side site; individual pages did not return to a plain HTTP fetch).
  Mitigations cited: AML.M0005, AML.M0007, AML.M0008, AML.M0011, AML.M0013, AML.M0014, AML.M0015, AML.M0016, AML.M0020, AML.M0023, AML.M0024, AML.M0025, AML.M0028, AML.M0030.
  Techniques cited in Blue 1: AML.T0051 LLM Prompt Injection, AML.T0053 AI Agent Tool Invocation, AML.T0057 LLM Data Leakage.
- OWASP Top 10 for LLM Applications 2025, pages checked (HTTP 200) on 2026-12-12:
  [LLM01](https://genai.owasp.org/llmrisk/llm01-prompt-injection/),
  [LLM02](https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/),
  [LLM03](https://genai.owasp.org/llmrisk/llm032025-supply-chain/),
  [LLM04](https://genai.owasp.org/llmrisk/llm042025-data-and-model-poisoning/),
  [LLM06](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/),
  [LLM07](https://genai.owasp.org/llmrisk/llm072025-system-prompt-leakage/),
  [LLM08](https://genai.owasp.org/llmrisk/llm082025-vector-and-embedding-weaknesses/).
- Wider reading, courses, tools and certifications: [`blue-team-resources.md`](blue-team-resources.md).
