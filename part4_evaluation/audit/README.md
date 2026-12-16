# Manual audit of claims

**Status: the human review is pending.** The verdicts below are a draft made with an AI assistant (Claude), which read each claim next to the evidence it cites. Reviewer: please fill in [audit_review.xlsx](audit_review.xlsx) before reading further, because it hides the draft on purpose.

- **Scope:** 8 of the 30 investigations of the run `time_r1`, 56 claims (key findings and security interpretations).
- **Case selection, by a fixed rule in the order of `cases.txt`:** the first 2 correct benign cases, the first correct case of each attack class, and the first case of each way of failing: a missed attack, undecided while the detector was right, and undecided while it was wrong. There were no false alarms and no wrong attack classes. Difficult cases are over-represented, so the rates are not estimates for all 30.
- **Unsupported:** the cited evidence is off-topic or contradicts the claim. **Partial:** only part of the claim is backed.

## Draft result
| Claims | n | Supported | Partial | Unsupported |
|---|---|---|---|---|
| All | 56 | 40 | 11 | 5 (8.9%) |
| Citing only tool measurements | 41 | 35 | 6 | 0 |
| Citing a retrieved passage | 15 | 5 | 5 | 5 (33.3%) |

Each verdict and its reason is in [claims.csv](claims.csv), written by [build_audit.py](build_audit.py).

1. **Numbers are reliable.** Every value checked matches the tool result. The partial claims mostly misread the comparison, such as "typical" where the tool says "high".
2. **Retrieved knowledge is the weak point.** For benign flows the search returns Nmap passages that cannot support a benign conclusion. The search matches words, not meaning.
3. **An evidence ID that exists is not yet support.** All 5 unsupported claims cite real IDs.
4. **Supported claims can still lead to a wrong decision.** In `rec-7ead25` the numbers are right and the UDP scan is still called benign.
