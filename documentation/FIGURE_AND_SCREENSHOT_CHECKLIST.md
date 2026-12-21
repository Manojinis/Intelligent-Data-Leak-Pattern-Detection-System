# PII Leak Hunter – Figure and Screenshot Checklist

This checklist records the visual evidence embedded in `FINAL_PROJECT_DOCUMENTATION.md`. The Markdown remains compatible with the existing Mermaid-capable PDF workflow.

## 1. Mermaid diagrams

| Figure | Title | Section | Status |
|---|---|---|---|
| Figure 4.1 | PII Leak Hunter system architecture | 4.2 | Embedded |
| Figure 4.2 | Unified ingestion and processing flow | 4.3 | Embedded |
| Figure 4.3 | Detection and correlation flow | 4.4 | Embedded |
| Figure 4.4 | Risk assessment and reporting flow | 4.5 | Embedded |
| Figure 4.5 | Reporting and export workflow | 4.5.10 | Embedded |

The renderer should convert Mermaid blocks to images or preserve them according to the established PDF workflow. No additional diagram asset is claimed as captured.

## 2. Genuine dashboard screenshots

| Figure | Asset | Description | Target section | Status |
|---|---|---|---|---|
| Figure 4.6 / A2.1 | `assets/streamlit-dashboard.png` | Dashboard launch, version badge, repository link, session controls, provider selector, and upload area | 4.8 / A2 | Captured locally |
| Figure 4.7 / A2.2 | `assets/streamlit-scan-results.png` | Synthetic `demo_logs.ndjson` upload, completed scan, four records, and severity summary | 4.8 / A2 | Supplied genuine screenshot |

Both screenshots contain synthetic/no-production data. The second screenshot is the supplied capture `screencapture-localhost-8501-2026-12-08-17_06_40.png`, copied into the repository assets directory for relative Markdown embedding.

## 3. Terminal evidence

The report includes verified CLI and pytest output as text. No terminal image is claimed because no genuine terminal screenshot was supplied.

| Evidence | Command | Status |
|---|---|---|
| CLI version | `.venv/bin/pii-leak-hunter --version` | Text evidence included |
| Fixture scan | `scan-file fixtures/demo_logs.ndjson ...` | Text evidence included |
| Full test suite | `.venv/bin/pytest -q` | Text evidence included; 65 passed in 3.95 s |

## 4. Pending evidence, not claimed as captured

The following views are not represented as screenshots in the report unless a genuine capture is later supplied:

- Campaign filter and drill-down view after a completed scan.
- Reports tab with all available download buttons.
- Exposure graph detail view.
- Static HTML audit report opened in a browser.
- Least-privilege command output in a terminal.
- Synthetic masked-preview reproduction output.

These are intentionally marked pending rather than replaced with mock interfaces or generated illustrations.
