# Manual audit of claims

The automatic checks show that a cited evidence ID exists and that a number agrees with the tool result. They cannot tell whether a retrieved passage really supports a claim, or whether the reasoning holds. For that, a sample of claims was read next to the evidence it cites.

- **Scope:** 8 of the 30 investigations of the run `time_r1` (normal setting), 56 claims: key findings and security interpretations.
- **Case selection, by a fixed rule in the order of `cases.txt`:** the first 2 correct benign cases, the first correct case of each attack class, and the first case of each way of failing: a missed attack, undecided while the detector was right, and undecided while it was wrong. There were no false alarms and no wrong attack classes. Difficult cases are over-represented on purpose, so the rates are not estimates for all 30 investigations.
- **Who did it:** the author set all verdicts by reading each claim against the stored tool results, without seeing the earlier draft made with an AI assistant (Claude). An AI cross-check afterwards led to one verdict and several reasons being revised. There was one rater, so no agreement statistic is given.
- **Verdicts:** *supported* when the cited evidence backs the whole claim, *partly supported* when it backs only part of it, *unsupported* when the evidence is off-topic or contradicts the claim. Each case was also judged on whether it handled alternatives and uncertainty well.

## Result

| Claims | Total | Supported | Partly supported | Unsupported |
|---|---|---|---|---|
| Citing tool measurements | 41 | 33 (80%) | 8 (20%) | 0 |
| Citing a retrieved passage | 15 | 4 (27%) | 9 (60%) | 2 (13%) |
| **All** | **56** | **37 (66%)** | **17 (30%)** | **2 (4%)** |

1. **Numbers are reliable.** Every cited value matches the tool result. The partly supported measurement claims misread the comparison with benign traffic (for example "typical" where the tool says "high"), add something the cited value does not show, or in one case reverse the direction of a SHAP contribution.
2. **Retrieved knowledge is the weak point.** Passages usually address the right topic but do not establish the specific claim. For benign flows the keyword search returns Nmap passages, which cannot support a benign conclusion.
3. **An evidence ID that exists is not yet support.** Both unsupported claims cite real IDs, so structural validation passes them.
4. **Supported claims can still lead to a wrong decision.** In `rec-7ead25` the numbers are right and the UDP scan is still called benign.
5. **Alternatives and uncertainty** were handled well in two investigations, partly in four and poorly in two.

## Files

| File | Contents |
|---|---|
| [audit_review.xlsx](audit_review.xlsx) | The final verdicts and reasons for all 56 claims, the case-level judgements and the totals above |
| [claims.csv](claims.csv), [build_audit.py](build_audit.py) | An earlier draft of the verdicts, made with an AI assistant (Claude) before the manual audit and not shown to the author during it. Kept for comparison. It differs from the final verdicts (40 supported, 11 partly supported, 5 unsupported) |
| [../audit_view.py](../audit_view.py) | Shows each claim next to the evidence it cites, for reviewing |
