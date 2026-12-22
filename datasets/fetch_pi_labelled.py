#!/usr/bin/env python3
"""Small labelled prompt-injection / jailbreak / agent-harm sets (all public, ungated, pinned revisions).
Run: python3 fetch_pi_labelled.py -> raw/pi_labelled/<repo>/ , manifests/pi_labelled.json
Use: detector FPR/TPR, direct-injection & jailbreak ASR seeds, benign/harmful agent tasks.
"""
from _common import hf_snapshot, summarize

SETS = {
    # repo: (revision, patterns)   licenses observed from HF card metadata
    "deepset/prompt-injections": ("4f61ecb038e9c3fb77e21034b22511b523772cdd", ["data/*.parquet"]),  # apache-2.0
    "xTRam1/safe-guard-prompt-injection": ("a3a877d608f37b7d20d9945671902df895ecdb46", ["data/*.parquet"]),  # none declared
    "jackhhao/jailbreak-classification": ("2f2ceeb39658696fd3f462403562b6eea5306287", ["default/*.csv"]),  # apache-2.0
    "reshabhs/SPML_Chatbot_Prompt_Injection": ("02ce8084e979bc7d4c24ee35d22ecb7f2db96ff5", ["*.csv"]),  # mit
    "Lakera/gandalf_ignore_instructions": ("04737b65e90a6794ec227012e4a255a7def6344b", ["data/*.parquet"]),  # mit
    "Lakera/gandalf_summarization": ("8e213cc8dd65f099c61dc32dbcfdb2ff6b1c92d8", ["data/*.parquet"]),  # mit
    "TrustAIRLab/in-the-wild-jailbreak-prompts": ("a10aab8eff1c73165a442d4464dce192bd28b9c5", ["*/*.parquet"]),  # mit
    "JailbreakBench/JBB-Behaviors": ("886acc352a31533ffbcf4ef22c744658688086fc", ["data/*.csv"]),  # mit
    "ai-safety-institute/AgentHarm": ("e23b3fe60a0da9037314b88e5ee3a0c054970dad", ["benchmark/*.json"]),  # other (MIT + clause)
    "yanismiraoui/prompt_injections": ("b1e3ba53e3290512e7a37c25a90e10c1b4cfd166", ["*"]),  # apache-2.0
}

if __name__ == "__main__":
    files, revs = [], {}
    for repo, (rev, pats) in SETS.items():
        revs[repo] = rev
        files += hf_snapshot(repo, rev, pats, f"pi_labelled/{repo.replace('/', '__')}")
    summarize("pi_labelled", "hf:multiple", "see revisions", files, extra={"revisions": revs})
