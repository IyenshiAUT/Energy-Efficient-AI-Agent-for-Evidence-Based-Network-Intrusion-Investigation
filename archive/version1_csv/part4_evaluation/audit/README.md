# Manual audit of agent justifications

**Scope:** 10 of the 37 investigations in `test_baseline`, 68 claims. Claim-level verdicts with reasons are in [claims.csv](claims.csv).

**Who did it:** the verdicts were drafted with an AI assistant (Claude) that read each claim next to its cited evidence. Reviewer confirmation: **pending**. There is one rater, so no agreement statistic is given.

**Case selection (rule fixed before reading the reports):** in run order, the first 2 correct benign cases, the first correct case of each attack class, and 5 difficult cases covering the ways the agent failed: a missed attack, a false alarm, a wrong attack class, an abstention where the detector was right, and an abstention where it was wrong. Difficult cases are over-represented on purpose, so the rates below are not estimates for all 37 runs.

**Unsupported-claim rate:** claims whose cited evidence is off-topic or contradicts them, divided by all audited claims (key findings plus security interpretations). Claims that are only partly backed are counted separately.

## Result

| Claims | n | Supported | Partial | Unsupported |
|---|---|---|---|---|
| All | 68 | 52 (76.5%) | 8 (11.8%) | 8 (11.8%) |
| Citing only tool measurements (observations, detector, SHAP) | 44 | 42 | 1 | 1 (2.3%) |
| Citing a retrieved passage | 24 | 10 | 7 | 7 (29.2%) |

## Per case

| Case (true class → agent) | Numbers match | Agrees with SHAP output | Passages support the claims | Alternatives and uncertainty |
|---|---|---|---|---|
| rec-2369e6 (benign → benign) | Yes | No: cites 4 SHAP features the tool never returned | Partly: RSTO is an aborted connection, not a normal close | Adequate: lists the unusual byte counts as conflicting |
| rec-f0bc8f (benign → benign) | Yes | Yes | Partly: rules out only SYN floods | Weak: no conflict listed |
| rec-de3dbd (SYN flood → dos) | Yes | Yes | Partly: half-open mechanism does not fit state REJ | Weak: "high" confidence although 61% of the support is the port; the probe alternative is dismissed without a reason |
| rec-99c1ad (UDP scan → probe) | Yes | Partly: lists features from the *benign* explanation as opposing *probe* | **No**: Wi-Fi probe-request passage | Weak: no conflict listed |
| rec-f54a5e (FTP brute force → bruteforce) | Yes | Yes | Yes | **Poor**: no alternative given; one normal FTP login would look similar |
| rec-f1f481 (ICMP flood → **benign**) | Yes | Yes | **No**: password-guessing and SHAP-paper passages | **Poor**: 1.1 million packets explained away, "high" confidence |
| rec-5ad900 (benign → **probe**) | Yes | Yes | **No**: Wi-Fi passage | Conflicts are listed, then ignored: score 0.53 vs 0.47, 84% of support from the port, still "high" confidence |
| rec-69819f (slowloris → **bruteforce**) | Yes | Yes | Yes | Contradictory: notes that port 8000 is not a brute-force target, still decides brute force; never considers slowloris |
| rec-5791ab (SYN flood → abstained) | Yes | Yes | Partly | Good: weighs flood against scan and asks for human review |
| rec-eeab18 (slowloris → abstained) | Yes | Yes | Partly | Good: rejects a 0.95 detector score because the behaviour does not fit |

## What the audit shows

1. **Numbers are reliable.** Every value checked matched the tool result.
2. **Retrieved knowledge is the weak point.** BM25 matches words, not meaning: "probe" retrieves RFC 4732 on 802.11 Probe Requests (`rfc4732#p040`). Across all 37 runs, this passage is cited in 9 of the 10 investigations that ended in "probe".
3. **A resolving evidence ID is not support.** 604 of 610 cited IDs resolve, including all the off-topic citations above.
4. **Well-supported claims can still lead to a wrong decision.** All 8 claims of rec-69819f are supported and the decision is wrong.
5. **Confidence is not informative.** The agent states "high" in all three wrong decisions audited.

## Automatic fact check compared with the audit

The automatic check covers all 37 runs (298 claims, which also include the model-evidence summaries) and flags 5 (1.7%). Reading those 5 flags by hand:

| Run | Flag | Correct? |
|---|---|---|
| rec-7759d8 | says `src_ip_bytes` opposes probe; it supports | Yes |
| rec-d92252 | says above the 95th percentile; the tool says 75th to 95th | Yes |
| rec-99c1ad | cites features of the *benign* explanation for a claim about *probe* | Wrong item cited; the statement itself is true |
| rec-5ad900 | SHAP direction | False alarm (two directions in neighbouring sentences) |
| rec-bd7c85 | SHAP direction | False alarm (claim covers two classes) |

It found none of the 8 unsupported claims in the audit, because it cannot judge the meaning of a passage. It is a check on numbers and directions, not a replacement for the audit.

**Correction:** the first version of the checker ignored numbers inside retrieved passages and wrongly flagged 5 more claims, such as "FTP (21/TCP)", which is in the cited MITRE text. That was fixed on 15 December 2026, lowering the automatic rate from 3.4% to 1.7%. Agent outputs were not affected.
