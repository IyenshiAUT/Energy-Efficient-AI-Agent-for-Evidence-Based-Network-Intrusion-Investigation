# Report

The report describes the study in six pages (excluding references and appendices): motivation and hypotheses, background, methods, results and discussion. It exists in two forms with the same text.

| File | Contents |
|---|---|
| [REPORT.md](REPORT.md) | The report in Markdown, readable on GitHub |
| [latex/main.tex](latex/main.tex) | The LaTeX version used for the PDF, with [figures/](latex/figures/) and [sample_run/](latex/sample_run/) (files listed in Appendix B) |
| [report_latex.zip](report_latex.zip) | The complete LaTeX project in one file |
| [architecture.png](architecture.png) | The architecture figure |

**Building the PDF:** upload `report_latex.zip` to Overleaf as a new project (New Project, Upload Project) and compile with pdfLaTeX, or run `pdflatex main.tex` twice in `latex/`.

**Appendices:** A, additional detector results (recall per test recording and confusion matrices); B, the sample investigation from the demonstration run, with its input record and incident report; C, the use of AI assistants.

The figures come from [part1_intrusion_detection/results/figures/](../part1_intrusion_detection/results/figures/), and every number in the report can be traced to the results folders of Parts 1 and 4.
