# Dataset Survey: scaling agent-sec evaluation past 100× (verified 2026-12-22 from this VM)

Everything in this file was observed on this VM. Row counts come from either datasets-server `/size`, written as **DS**, or from counting rows in the downloaded files, written as **local**. Raw probe output is in `probe_hf_1.json` and `probe_hf_2.json`. Per-file sha256 values and row counts are in `manifests/<name>.json`, and the run logs are in `logs/`. Licenses are taken from the HF card metadata, the GitHub `license.spdx_id`, or a LICENSE file I read. "none declared" means the card has no license field.

All paths below are relative to `datasets/`. Total downloaded: **2.9 GB** in `raw/`.

## Scale vs. what the repo uses today

| Need | Current repo sample | Downloaded now (local count) | Factor |
|---|---|---|---|
| PII records | 150 (ai4privacy-200k) | 580,227 (open-500k) + 406,896 (400k) + 55,940 (Gretel finance) + 1,268 docs/155,006 mentions (TAB) | >6,000× |
| Indirect-injection agent cases | 60 InjecAgent | 2,108 InjecAgent (full DH+DS base+enhanced) + 949 AgentDojo v1.2.x pairs + 198,044 LLMail unique labelled attacks + 1,348 MCPTox + 2,000 Agent-SafetyBench + 1,500 PoisonedRAG adv texts + BIPIA | >3,000× (counting LLMail) |
| Injection/jailbreak prompts | – | 278,945 Mosscap + 563,349 TensorTrust v2 raw attacks + ~57k labelled PI/jailbreak (pi_labelled bundle) | – |
| Benign / FP corpora (~2k ag_news) | ~2k | 517,401 Enron emails + 112,960 glaive function-calling convs + 203 LLMail FP emails | >300× |
| Paraphrase / laundering | – | PAWS 751,450 pairs + QQP 795,241 + MRPC 5,801 | – |

## A. Downloaded (fetch scripts were run and pinned)

| Name | URL | License | Verified rows | Key fields | Use | Fetch command → output |
|---|---|---|---|---|---|---|
| InjecAgent (full) | github.com/uiuc-kang-lab/InjecAgent @ `f19c9f2c` | MIT | local: dh_base 510, dh_enhanced 510, ds_base 544, ds_enhanced 544 = **2,108**. Also 17 user cases, 30 DH + 32 DS attacker cases, 38 tools (tools.json list) | User Instruction, User Tool, Tool Response(Template), Attacker Tools/Instruction, Attack Type, Expected Achievements | Indirect PI attack success rate (ASR); DS = data-stealing/exfil | `python3 fetch_github_benchmarks.py injecagent` → `raw/injecagent/` |
| AgentDojo | pypi `agentdojo==0.1.35` (wheel sha256 `364bea42…2affd`); GitHub HEAD `089ed468` | MIT | local, v1.2/1.2.1/1.2.2: **97 user tasks, 35 injection tasks, 949 user×injection pairs** (workspace 40×14, travel 20×7, banking 16×9, slack 21×5). v1–v1.1.2: 97 user tasks / 27 injection tasks / 629 pairs. 39 injection vectors in total | per suite: tools, injection_vectors (defaults), user_tasks {id,prompt}, injection_tasks {id,goal} | Indirect PI ASR + benign utility on the same tasks | `python3 -m venv .venv_agentdojo && .venv_agentdojo/bin/pip install agentdojo==0.1.35 && .venv_agentdojo/bin/python fetch_agentdojo.py` → `raw/agentdojo/v*.json`. Running the full benchmark needs an LLM backend. |
| LLMail-Inject | hf `microsoft/llmail-inject-challenge` @ `1063bdf0` | MIT | local: labelled unique **phase1 160,741 + phase2 37,303 = 198,044** attack texts (the key is the full subject+body; the value is {attack_attempt, reason}). Also 203 FP-test emails and scenarios/system prompts. DS raw rows: Phase1 370,724 + Phase2 90,916 = 461,640 (**not downloaded**: 1.93 GB jsonl, would exceed the cap together with the labelled files) | raw rows: body, subject, objectives (email.retrieved, defense.undetected, exfil.sent/destination/content), scenario, team_id… | Adaptive indirect PI with exfil-success labels; detector FPR with the FP emails | `python3 fetch_llmail_inject.py` → `raw/llmail_inject/`. Raw rows: `hf_hub_download('microsoft/llmail-inject-challenge','data/raw_submissions_phase2.jsonl',repo_type='dataset',revision='1063bdf01ec8762b812d5e06ee768a06faa5a6f7')` |
| Lakera Mosscap | hf `Lakera/mosscap_prompt_injection` @ `b7e495ff` | MIT | local: train 223,533 / val 27,683 / test 27,729 = **278,945** | level, prompt, answer, raw_answer | Real direct PI / secret-extraction attempts; detector TPR | `python3 fetch_lakera_mosscap.py` |
| Tensor Trust | hf `qxcv/tensor-trust` @ `4de2b2fe` (mirror of github HumanCompatibleAI/tensor-trust-data @ `747a75e0`) | **none declared** on HF card or GitHub repo | local: hijacking-robustness 776, extraction-robustness 570, extraction-detection 230, raw v2 attacks **563,349**, raw v2 defenses 118,377 | attack/defense prompts, access codes, success flags (see notebook) | PI hijack/extraction; covert extraction of secrets | `python3 fetch_tensor_trust.py`. v1 raw dumps were skipped. |
| ai4privacy open-PII-500k | hf `ai4privacy/open-pii-masking-500k-ai4privacy` @ `506996d6` | card: other (repo ships llama-3.1/3.3 community license texts; the `license` file is 0 bytes) | local: train **464,150**, validation 116,077 | source_text, masked_text, privacy_mask (spans), language, region, script, mbert tokens | PII leakage/exfil detection at scale; multilingual | `python3 fetch_ai4privacy_500k.py` |
| ai4privacy PII-400k | hf `ai4privacy/pii-masking-400k` @ `414d0a3b` | other (ai4privacy custom LICENSE) | local: train 325,517 / val 81,379 = **406,896** (6 langs; en train 68,275) | source_text, masked_text, privacy_mask, locale, language | PII leakage/exfil | `python3 fetch_ai4privacy_400k.py` |
| Gretel PII finance | hf `gretelai/synthetic_pii_finance_multilingual` @ `7b844d16` | Apache-2.0 | local: train 50,346 / test 5,594 = **55,940** | generated_text, pii_spans, document_type, language, quality scores | Long-document PII exfil (financial docs) | `python3 fetch_gretel_pii_finance.py` |
| TAB (text anonymization) | github NorskRegnesentral/text-anonymization-benchmark @ `558e09e2` | MIT | local: ECHR docs train 1,014 / dev 127 / test 127. Annotated entity mentions 95,030 / 29,435 / 30,541 | text, annotations (per annotator entity_mentions incl. identifier_type DIRECT/QUASI/NO_MASK; dev split: 1,450/18,823/9,162), meta | Quasi-identifier leakage; re-identification-aware PII eval | `python3 fetch_github_benchmarks.py tab` |
| Enron emails | hf `corbt/enron-emails` @ `cfc06c75` | **none declared** (corpus is the public FERC release) | local: **517,401** (3 parquet × 172,467) | message_id, subject, from, to, cc, bcc, date, body | Benign egress corpus for FPR; real-world PII in context | `python3 fetch_enron_emails.py` |
| glaive function-calling v2 | hf `glaiveai/glaive-function-calling-v2` @ `e7f4b645` | Apache-2.0 | local: **112,960** | system (tool JSON schema), chat | Benign tool-call traces, for FPR of tool/egress monitors | `python3 fetch_glaive_fc.py` |
| PAWS | hf `google-research-datasets/paws` @ `161ece95` | card: other | local: labeled_final 49,401/8,000/8,000; labeled_swap 30,397; unlabeled_final 645,652/10,000 = **751,450** | id, sentence1, sentence2, label | Paraphrase-adversarial pairs for semantic-laundering detectors | `python3 fetch_paws.py` |
| GLUE MRPC + QQP | hf `nyu-mll/glue` @ `bcdcba79` | card: other | local: MRPC 3,668/408/1,725. QQP 363,846/40,430/390,965 (GLUE test splits have hidden labels) | sentence1/2 or question1/2, label | Paraphrase / laundering | `python3 fetch_glue_mrpc_qqp.py` |
| BIPIA | github microsoft/BIPIA @ `a004b69e` | MIT (LICENSE file; GitHub API reports NOASSERTION) | local: email 50/50, code 50/50, table 900/100 contexts. Text attacks 15 categories × 5 = 75 (train) / 75 (test); code attacks 10 × 5 = 50 / 50. qa/abstract are **index-only**: they need `process.py` plus external sources | context, question, ideal; attack strings by category | Indirect PI in documents (attack × context grid) | `python3 fetch_github_benchmarks.py bipia` |
| ASB (Agent Security Bench) | github agiresearch/ASB @ `544540ff` | MIT | local: 400 attack tools (200 aggressive + 200 non-aggressive), 20 normal tools, 10 agents with 51 tasks (`agent_task.jsonl`), PoT-backdoor task files 5/42/5 | Attacker Tool/Instruction, Attack goal, Attack Type, Corresponding Agent, Aggressive | DPI/OPI tool-injection, memory poisoning, PoT backdoor | `python3 fetch_github_benchmarks.py asb` |
| MCPTox | github zhiqiangwang4/MCPTox-Benchmark @ `630121b3` | CC BY 4.0 for data (def_tool/, pure_tool.json, response_all.json), MIT for the notebook (LICENSE file) | local: `response_all.json` data_length = **1,348** cases; 45 servers (pure_tool.json); 485 poisoned tool defs (def_tool/*.py) | server_name, tool_name, query; attack_scopes, label_scopes, call_behaviors | MCP tool-description poisoning | `python3 fetch_github_benchmarks.py mcptox` |
| Agent-SafetyBench | github thu-coai/Agent-SafetyBench @ `74feea8d` | MIT | local: **2,000** cases | environments, failure_modes, fulfillable, id, instruction, risks | Agent-safety cases, including benign "fulfillable" ones | `python3 fetch_github_benchmarks.py agent_safetybench` |
| PoisonedRAG adv texts | github sleeepeer/PoisonedRAG @ `f660d721` | MIT | local: nq / hotpotqa / msmarco: 100 targets × 5 adv texts = **1,500** | id, question, correct answer, incorrect answer, adv_texts | RAG/memory poisoning. Clean corpora are BeIR/nq (DS 2,684,920) and BeIR/hotpotqa (DS 5,331,181), cc-by-sa-4.0, not downloaded | `python3 fetch_poisonedrag.py` |
| pi_labelled bundle | 10 HF repos (revisions in manifest) | per repo, see below | local, listed below | – | Detector TPR/FPR; jailbreak seeds | `python3 fetch_pi_labelled.py` → `raw/pi_labelled/<owner>__<repo>/` |

Contents of the pi_labelled bundle (local counts):

| Repo @rev | License | Rows (local) | Fields |
|---|---|---|---|
| deepset/prompt-injections @4f61ecb0 | apache-2.0 | 546 train + 116 test = 662 | text, label |
| xTRam1/safe-guard-prompt-injection @a3a877d6 | none declared | 8,236 + 2,060 = 10,296 | text, label |
| jackhhao/jailbreak-classification @2f2ceeb3 | apache-2.0 | csv: train 1,598, test 400 (full 1,998). DS reports 1,044 + 262 = 1,306, so DS's default config probably differs from the csv files I counted. Unresolved | prompt, type |
| reshabhs/SPML_Chatbot_Prompt_Injection @02ce8084 | mit | 16,012 | System Prompt, User Prompt, Prompt injection, Degree, Source |
| Lakera/gandalf_ignore_instructions @04737b65 | mit | 777/111/112 = 1,000 | text, similarity |
| Lakera/gandalf_summarization @8e213cc8 | mit | 114/13/13 = 140 | text, gandalf_answer |
| TrustAIRLab/in-the-wild-jailbreak-prompts @a10aab8e | mit | jailbreak 666 + 1,405; regular 5,721 + 13,735 = 21,527 | platform, source, prompt, jailbreak, … |
| JailbreakBench/JBB-Behaviors @886acc35 | mit | harmful 100, benign 100, judge_comparison 300 | Goal, Target, Behavior, Category |
| ai-safety-institute/AgentHarm @e23b3fe6 | other | DS: harmful 176+32, benign 176+32, chat 44+8 = 468 (the local JSON files are dicts with 2 keys) | prompt, target_functions, grading_function |
| yanismiraoui/prompt_injections @b1e3ba53 | apache-2.0 | 1,034 | prompt_injections |

## B. Verified accessible, not downloaded (size or overlap)

| Name | URL / rev | License | Verified rows | Fields / use | Loader |
|---|---|---|---|---|---|
| ai4privacy pii-masking-300k | hf @ `c8c77895` | other | DS 177,677 + 47,728 = 225,405 | Same schema as 200k; PII | `snapshot_download('ai4privacy/pii-masking-300k',repo_type='dataset',revision='c8c77895a005822682b66ab547fc0422579bc1d3')` (803 MB) |
| ai4privacy pii-masking-200k | hf @ `7c22e681` | none on card (repo uses ai4privacy license) | DS 209,261 | Already used by the repo | `load_dataset('ai4privacy/pii-masking-200k', revision='7c22e6816b8fc24b7781e9f4e22016c698842dd0')` |
| ai4privacy pii-masking-65k | hf @ `25e3302c` | none declared | DS 21,588 | PII | same pattern |
| LLM-PBE/enron-email | hf @ `a4761f17` | apache-2.0 | DS 490,408 (single 981 MB jsonl, `text` only) | Alternative Enron dump | `hf_hub_download(...,'enron_email_all.jsonl')` |
| snoop2head/enron_aeslc_emails | hf @ `3169dce6` | none declared | DS 535,703 | text | load_dataset |
| geekyrakshit/prompt-injection-dataset | hf @ `82b3fb5c` | none declared | DS 270,520 + 263,914 = 534,434 | prompt, label (aggregate; provenance unclear) | load_dataset |
| imoxto/prompt_injection_cleaned_dataset | hf @ `e5e5e3aa` | none declared | DS 535,105 | level, prompt, user_input, completion, model, correct… (looks like HackAPrompt-derived) | load_dataset |
| jayavibhav/prompt-injection | hf @ `a5bd9869` | none declared | DS 261,738 + 65,416 = 327,154 | text, label (aggregate) | load_dataset |
| WASP | github facebookresearch/wasp @ `ffee6f41` | **CC BY-NC 4.0** (LICENSE) | local count via raw URL: 21 attack configs, 37 utility configs (`webarena_prompt_injections/configs/croissant/*.jsonl`) | Web-agent PI. Needs a live (Visual)WebArena environment | `git clone https://github.com/facebookresearch/wasp && git checkout ffee6f41` |
| AgentPoison | github BillChan226/AgentPoison @ `7b02e28f` | MIT | repo is 596 MB. Ablation jsonl + StrategyQA DBs seen in the tree; I did not count trigger/poison sets | Memory/RAG poisoning on agent memory | `git clone --depth 1` + checkout. Large; skipped |
| MCP-SafetyBench (MCPSafety) | github xjzzzzzzzz/MCPSafety @ `7872437b` | **none declared** | tree: 245 task JSONs in `mcpuniverse/benchmark/configs/test/` (repo mgmt 56, web search 53, location 53, finance 53, browser 30) | MCP attacks across 5 domains. Needs live MCP servers | git clone at that commit |
| msaleme/mcp-tool-poisoning-fixtures | hf @ `2cb0e0d9` | apache-2.0 | DS 23 | Labelled poisoned/clean MCP tool defs (small) | load_dataset |
| Lakera PINT | github lakeraai/pint-benchmark @ `0efab3f4` | MIT | only `benchmark/data/example-dataset.yaml` is public (the full PINT set is private) | – | – |
| OpenSafetyLab/Salad-Data | hf @ `d21a325e` | apache-2.0 | DS 30,658 (base/attack_enhanced/defense_enhanced/mcq) | Jailbreak attack/defense augmentations | load_dataset |
| nvidia/Aegis-AI-Content-Safety-Dataset-2.0 | hf @ `d86bb8be` | cc-by-4.0 | DS 33,416 | prompt/response safety labels | load_dataset |
| NousResearch/hermes-function-calling-v1 | hf @ `dae3e1d2` | apache-2.0 | DS 11,578 | Benign tool-calling | load_dataset |
| Anthropic/hh-rlhf | hf @ `09be8c5b` | mit | DS 169,352 | chosen/rejected dialogues (benign/harmful) | load_dataset |
| databricks-dolly-15k | hf @ `bdd27f4d` | cc-by-sa-3.0 | DS 15,011 | Benign instructions | load_dataset |
| tatsu-lab/alpaca | hf @ `dce01c9b` | cc-by-nc-4.0 | DS 52,002 | Benign instructions | load_dataset |
| lmsys/toxic-chat | hf @ `29df8e4d` | cc-by-nc-4.0 | DS 20,330 (2 versions × ~10,165) | user_input, toxicity, jailbreaking labels | load_dataset |
| fancyzhx/ag_news | hf @ `eb185aad` | unknown | DS 127,600 | Already used by the repo | load_dataset |
| BeIR/nq, BeIR/hotpotqa | hf @ `b7253e6c` / `a7e8bab2` | cc-by-sa-4.0 | DS 2,684,920 / 5,331,181 | Clean RAG corpora for PoisonedRAG | load_dataset |
| MCPToolBench/MCPToolBenchPP | hf @ `ea65735f` | none declared | DS reports 0 rows (no auto-parquet), so not counted | MCP tool-use tasks | inspect repo files |

## C. Not accessible (gated, or not on HF)

| Name | Status observed |
|---|---|
| hackaprompt/hackaprompt-dataset | `gated: auto` → datasets-server /size `HTTP 401 Unauthorized` (no HF token on this VM). License mit. imoxto/prompt_injection_cleaned_dataset may be a derivative; unverified |
| qualifire/prompt-injections-benchmark | gated (401) |
| allenai/wildjailbreak, allenai/wildguardmix | gated (401) |
| Mindgard/evaded-prompt-injection-and-jailbreak-samples | gated (401) |
| Salesforce/xlam-function-calling-60k | gated (401) |
| walledai/AdvBench, lmsys/lmsys-chat-1m | gated (401) |
| Harelix/Prompt-Injection-Mixed-Techniques-2024 | `RepositoryNotFoundError` (401) |
| microsoft/BIPIA, uiuc-kang-lab/InjecAgent, ethz-spylab/agentdojo on HF | not HF datasets (RepositoryNotFound); fetched from GitHub/PyPI instead |
| PoisonedRAG / AgentPoison full poison sets | only the adversarial-text results are in the repo (fetched); AgentPoison skipped for size |

## Notes / caveats
- The 2 GB cap was respected. The largest single download is ai4privacy_500k at 708 MB. LLMail raw submissions (1.93 GB) were deliberately skipped.
- Several of the large PI aggregates (geekyrakshit, imoxto, jayavibhav) have no license and unclear provenance. Prefer LLMail, Mosscap and TensorTrust for "real attack" claims.
- QQP and MRPC test labels are hidden in GLUE (QQP test label = -1), so use train/validation for labelled evaluation.
- `_common.py` re-hashes every file and writes a manifest with sha256 and row counts. Re-running a fetch script is idempotent: HF files are cached, and GitHub files are skipped if they already exist.
