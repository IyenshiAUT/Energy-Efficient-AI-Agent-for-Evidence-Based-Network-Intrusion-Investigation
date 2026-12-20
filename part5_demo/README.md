# Demonstration

[demo.py](demo.py) runs one investigation live in the terminal and explains it in six steps, pausing for Enter between them. It is the script used for the demonstration video.

**Video:** <https://youtu.be/iVVtfCYt19w> (under 5 minutes). The link is also kept in [demo.txt](demo.txt).

```bash
python part5_demo/demo.py                                      # investigate test record rec-7906dc with the local model
python part5_demo/demo.py rec-785002                           # another test case
python part5_demo/demo.py --replay part3_justifications/sample # show a saved investigation, no GPU needed
python part5_demo/demo.py --no-pause                           # run all steps without waiting
```

| Step | What it shows |
|---|---|
| 1. Environment | The open model and its digest, the local GPU and CPU, generation settings and the investigation limits |
| 2. Held-out event | That the record comes from the test recordings, some of its values, and the request sent to the agent (no label is included) |
| 3. Live investigation | Each model call and tool call as it happens, with call IDs and the key evidence returned, read from the trace the harness writes |
| 4. Final assessment | The decision, suspected class, confidence and the findings with their evidence IDs |
| 5. Validation | Whether all required tools ran, whether every cited evidence ID resolves, and the automatic fact check |
| 6. Resource use | Energy, time and tokens of the normal and lean settings on the 30 test cases |

A live run takes about one minute on the RTX 5060 Ti used here. Its files are written to `part2_agent/runs/demo/`.

## The run shown in the video

[demo_run/](demo_run/) holds the last live run of `rec-7906dc` made with this script (18 December 2026, normal setting): the incident report, assessment, trace, tool results, validation, fact check and message history, plus [input_record.csv](demo_run/input_record.csv), the feature row of the investigated record. The agent decided attack / DoS after four tool calls; the investigation is valid, and the fact check flagged none of its six claims. The [report](../part6_report/Report.pdf) reproduces this run in Appendix B.

Repeated runs of the same case reach the same decision, but the wording can differ slightly from the stored sample in [part3_justifications/sample/](../part3_justifications/sample/).
