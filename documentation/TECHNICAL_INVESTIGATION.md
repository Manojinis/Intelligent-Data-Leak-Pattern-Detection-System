# PII Leak Hunter – Technical Investigation Report

**Target Repository:** This project repository (local workspace version `7.3.0`)  
**Investigation Scope:** Source-verified architectural, functional, security, and quality-assurance analysis (read-only investigation; no source code or configuration modified).

---

## 1. Executive Summary

PII Leak Hunter (`v7.3.0`) is a Python 3.10+ security and Shift-Left Data Loss Prevention (SLDLP) tool designed to detect personally identifiable information (PII), masking failures, cloud/infrastructure secrets, and composite exposure patterns across local log files, databases, object storage, remote log management platforms, and SaaS collaboration tools.

Source-code verification confirms a modular, pipeline-driven architecture centered around four core stages:
1. **Ingestion (`loader/`, `providers/`, `sources/`)**: Normalizes heterogeneous inputs (local/compressed files, 6 remote log providers, 2 databases, S3, and 12 SaaS APIs) into a unified `LogRecord` model.
2. **Detection & Correlation (`detection/`, `correlation/`)**: Combines optional Microsoft Presidio NLP/NER (`PresidioAdapter`), 25 compiled regular expressions (`PATTERNS`), and a field-name heuristic (`looks_like_name`) into `DetectionResult` objects, then correlates single-record composite exposures (`masking_failure`, `identity_bundle`, `secret_pii_overlap`, `credential_bundle`, `control_plane_secret`).
3. **Risk Assessment & Enrichment (`scoring/`, `analysis/`)**: Assigns severity (`low`–`critical`), exploitability priority (`P0`–`P4`), exploitability score (`0`–`100`), triage bucket, blast radius, asset context, offline/read-only secret validation, timeline spread, and campaign clustering (`ExposureCluster`).
4. **Presentation & Reporting (`cli/`, `ui/`, `output/`, `hunts/`)**: Exposes a Typer CLI (`pii-leak-hunter`), a Streamlit web console (`pii_leak_hunter/ui/app.py`), 6 export formats (JSON, CSV, Markdown, HTML, SARIF, Evidence Pack ZIP), baseline diffing, and a Live Hunt diffing engine with 80 signature families.

**Key Verification Notes:**
- All architectural claims in this report are verified directly against the Python source tree under `pii_leak_hunter/` and `tests/`.
- `compileall` succeeded across `pii_leak_hunter/` and `tests/`. However, `pytest` is not installed in the workspace `.venv` (as `pytest` is declared under `[project.optional-dependencies] dev`), so the 10-file test suite could not be executed in this read-only investigation.

---

## 2. Project Overview

### 2.1 Purpose and Positioning
PII Leak Hunter targets AppSec, SecOps, DevSecOps, and platform teams seeking to identify sensitive data that has leaked into operational logs, tickets, repositories, or data stores. As documented in `README.md` and verified in `pii_leak_hunter/`, it is positioned as an SLDLP-aligned, triage-first hunting tool rather than a continuous SIEM or full DSPM platform.

### 2.2 README Claims vs. Source-Code Verification

| Capability | README Claim | Source-Code Verification |
|---|---|---|
| Presidio + custom recognizers | Powered by Microsoft Presidio + custom NLP recognizers | **Partially verified / nuanced:** `PresidioAdapter` (`pii_leak_hunter/detection/presidio_adapter.py`) wraps `presidio_analyzer.AnalyzerEngine` only if `presidio_analyzer` and a spaCy English model (`en_core_web_lg`/`md`/`sm`) are installed; otherwise it silently returns `[]`. Custom recognizers (`custom_recognizers.py`) are score-weighted regex definitions, not Presidio `PatternRecognizer` subclasses. |
| 6 Log Providers | Coralogix, AWS CloudWatch, Datadog, Dynatrace, Splunk, New Relic | **Verified:** All 6 are implemented in `pii_leak_hunter/providers/` and wired into `providers/factory.py`. |
| SaaS, DB & Storage Sources | ServiceNow, Notion, Confluence, Jira, Azure DevOps, GitHub, Slack, Google Workspace, Monday, Teams, Zendesk, Snowflake | **Verified:** All 12 plus `FilesystemSource`, `PostgresSource`, and `S3Source` are implemented in `pii_leak_hunter/sources/` and registered in `sources/registry.py`. |
| Coming Soon (Intercom) | Listed under "Coming soon" | **Verified:** No Intercom module exists. |
| Least-Privilege Presets | Tracks least-privilege guidance | **Verified with extra presets:** `security/least_privilege.py` defines 15 presets, including `gitlab` and `linear`, which do not have corresponding source connectors in `sources/`. |
| 80 Hunt Diff Signature Families | Tracks 80 signature families | **Verified:** `DIFF_SIGNATURE_FAMILIES` in `pii_leak_hunter/hunts/live.py` defines 80 signature family keys. |
| 20 Built-in Hunt Recipes | 20 built-in, modular workflows | **Verified:** `pii_leak_hunter/hunts/recipes.py` defines `_RECIPES` (257 lines). |
| Output Formats | JSON, CSV, SARIF, Markdown, HTML, Evidence ZIP | **Verified:** All 6 writers exist in `pii_leak_hunter/output/`. |

---

## 3. Repository Structure

### 3.1 Directory Tree

```text
pii-leak-hunter-main/
├── CHANGELOG.md                     # Semantic version history (up to v7.3.0)
├── Dockerfile                       # Python 3.12-slim container image, exposes 8501
├── LICENSE                          # MIT License
├── README.md                        # Project overview, quick start, provider docs
├── pyproject.toml                   # Package metadata, dependencies, CLI entry point, pytest config
├── findings.csv                     # Sample CSV output from user's demo scan
├── findings.json                    # Sample JSON output from user's demo scan
├── fixtures/
│   └── demo_logs.ndjson             # 4-line NDJSON demo dataset (email, KYC bundle, IBAN masking failure, API key+email)
├── pii_leak_hunter/
│   ├── __init__.py                  # Package version (__version__ = "7.3.0")
│   ├── analysis/                    # Post-detection enrichment, validation, clustering, graphing
│   │   ├── clustering.py            # ExposureCluster grouping by type, entity hashes, and asset key
│   │   ├── context.py               # AssetContext inference from record attributes and source URI
│   │   ├── exposure_graph.py        # ExposureGraph builder and Graphviz DOT exporter
│   │   ├── timeline.py              # First/last seen, spread counts, repeated hash tracking
│   │   └── validation.py            # Offline syntax/entropy checks + AWS STS & Datadog live checks
│   ├── cli/
│   │   └── main.py                  # Typer CLI application (scan, scan-file, hunt, recipes, least-privilege)
│   ├── core/
│   │   ├── baseline.py              # Finding-level baseline diffing and persistence
│   │   ├── models.py                # Core dataclasses (LogRecord, DetectionResult, Finding, ScanResult, ExposureCluster, etc.)
│   │   ├── normalizer.py            # Dict flattening and deterministic 16-char SHA-256 record_id generation
│   │   ├── pipeline.py              # End-to-end orchestration (Scanner -> Recipe -> Validation -> Timeline -> Clustering)
│   │   └── scanner.py               # Per-record orchestration (Normalizer -> DetectionEngine -> Correlator -> Risk -> Asset)
│   ├── correlation/
│   │   └── correlator.py            # Single-record composite finding rules
│   ├── detection/
│   │   ├── custom_recognizers.py    # PatternDefinition score registry for regex patterns
│   │   ├── engine.py                # DetectionEngine combining Presidio, regex, and field heuristics
│   │   ├── patterns.py              # 25 compiled regexes, entity sets, tags, and name heuristic
│   │   └── presidio_adapter.py      # Optional Microsoft Presidio + spaCy wrapper
│   ├── hunts/
│   │   ├── __init__.py              # Public hunt API exports
│   │   ├── live.py                  # Live Hunt artifact I/O, 80 diff signature families, cluster diffing
│   │   └── recipes.py               # Built-in hunt recipes and finding filters
│   ├── loader/
│   │   └── file_loader.py           # Local file/directory/archive (.ndjson, .json, .log, .gz, .bz2, .zip) loader
│   ├── output/
│   │   ├── csv_writer.py            # Flat entity-level CSV exporter
│   │   ├── evidence_pack.py         # ZIP bundle containing summary.json, evidence.json, report.md
│   │   ├── html_writer.py           # Self-contained static HTML audit report
│   │   ├── json_writer.py           # Full ScanResult JSON exporter
│   │   ├── markdown_writer.py       # Markdown summary and finding report
│   │   └── sarif_writer.py          # SARIF v2.1.0 exporter for CI/code-scanning
│   ├── providers/                   # Remote log platform integrations
│   │   ├── base.py                  # BaseProvider ABC with progress callback support
│   │   ├── cloudwatch.py            # AWS CloudWatch Logs via boto3
│   │   ├── coralogix.py             # Coralogix DataPrime/Lucene with adaptive window splitting & archive fallback
│   │   ├── datadog.py               # Datadog Logs Search API v2
│   │   ├── dynatrace.py             # Dynatrace Logs Export API v2
│   │   ├── factory.py               # Provider registry, query defaults, and env-based instantiation
│   │   ├── new_relic.py             # New Relic NerdGraph NRQL API
│   │   └── splunk.py                # Splunk search v2 jobs/export streaming API
│   ├── scoring/
│   │   └── risk.py                  # Severity scoring, exploitability priority/score, triage bucket, remediation
│   ├── security/
│   │   └── least_privilege.py       # Read-only scope presets for 15 integrations
│   ├── sources/                     # URI-driven data source connectors
│   │   ├── base.py                  # BaseSource ABC and LoadedSource dataclass
│   │   ├── filesystem.py            # Local path/directory source
│   │   ├── http_utils.py            # Shared httpx retry wrapper (3 attempts) and Basic auth helper
│   │   ├── postgres.py              # PostgreSQL table scanner via psycopg
│   │   ├── registry.py              # URI scheme router (build_source, is_target_source)
│   │   ├── s3.py                    # AWS S3 bucket/prefix scanner via boto3
│   │   └── [12 SaaS connectors]     # azure_devops, confluence, github, google_workspace, jira, monday, notion, servicenow, slack, snowflake, teams, zendesk
│   ├── ui/
│   │   ├── app.py                   # Streamlit web console (1,539 lines)
│   │   └── presentation.py          # UI grouping, filtering, diff summary, and triage table helpers
│   └── utils/
│       ├── config.py                # Environment-variable dataclasses and URL builders
│       ├── hashing.py               # Per-run HMAC-SHA256 HashingService
│       └── masking.py               # Value masking, preview windowing, and tail extraction
└── tests/                           # 10 pytest test modules (unit, CLI, provider, source, UI, workflow)
```

### 3.2 Entry Points & Configuration
- **CLI Entry Point:** `pii-leak-hunter = "pii_leak_hunter.cli.main:app"` defined in `pyproject.toml`.
- **UI Entry Point:** `streamlit run pii_leak_hunter/ui/app.py` (invokes `run_app()` at module bottom or via Streamlit).
- **Containerization:** `Dockerfile` uses `python:3.12-slim`, installs the package via `pip install .`, exposes port `8501`, and defaults to `pii-leak-hunter --help`.
- **Configuration:** Exclusively environment-variable driven (`pii_leak_hunter/utils/config.py`) or via URI parameters/session-scoped overrides in the Streamlit UI. No static `.env` or YAML config file is required.

---

## 4. System Architecture

PII Leak Hunter follows a **layered, pipeline-centric architecture**. Regardless of whether a scan is triggered from the Typer CLI or the Streamlit web console, records flow through the same `Pipeline` and `Scanner` core.

```mermaid
flowchart TD
    subgraph Entrypoints["Operator Surfaces"]
        CLI["Typer CLI (cli/main.py)"]
        UI["Streamlit Dashboard (ui/app.py)"]
    end

    subgraph Ingestion["Data Ingestion Layer"]
        FL["FileLoader (loader/file_loader.py)"]
        SRC["Source Registry (sources/registry.py)"]
        PRV["Provider Factory (providers/factory.py)"]
    end

    subgraph Core["Core Scan Pipeline (core/pipeline.py & core/scanner.py)"]
        NORM["Normalizer (core/normalizer.py)"]
        DET["DetectionEngine (detection/engine.py)"]
        CORR["Correlator (correlation/correlator.py)"]
        RISK["Risk & Scoring (scoring/risk.py)"]
        CTX["Asset Context (analysis/context.py)"]
    end

    subgraph PostProcessing["Post-Scan Analysis & Hunts"]
        REC["Hunt Recipes (hunts/recipes.py)"]
        VAL["ValidationEngine (analysis/validation.py)"]
        TL["Timeline Analysis (analysis/timeline.py)"]
        CLU["Campaign Clustering (analysis/clustering.py)"]
        DIFF["Baseline / Hunt Diff (core/baseline.py, hunts/live.py)"]
    end

    subgraph Outputs["Reporting & Visualization"]
        OUT["Writers: JSON, CSV, MD, HTML, SARIF, ZIP"]
        GRAPH["ExposureGraph (analysis/exposure_graph.py)"]
    end

    CLI --> FL & SRC & PRV
    UI --> FL & SRC & PRV
    FL & SRC & PRV -->|"list[LogRecord]"| Core
    NORM --> DET --> CORR --> RISK --> CTX
    CTX -->|"list[Finding]"| REC --> VAL --> TL --> CLU --> DIFF
    DIFF -->|"ScanResult"| OUT & GRAPH & UI
```

### 4.1 Component Communication
- **Data Contract:** All ingestion modules emit `LogRecord(timestamp, message, attributes, source, record_id)`.
- **Per-Record Processing:** `Pipeline.run()` iterates over `records`, calling `Scanner.scan_record(record)` for each record. `Scanner` normalizes attributes into a flat `key=value | ...` string, runs `DetectionEngine.detect()`, passes detections to `Correlator.correlate()`, and enriches each `Finding` with severity, exploitability metrics, and `AssetContext`.
- **Cross-Record Analysis:** `Pipeline.run()` then applies optional hunt recipe filtering (`apply_recipe`), runs `ValidationEngine.validate_entities()` across all findings, computes `build_timeline()`, and groups findings into `ExposureCluster` campaigns via `cluster_findings()`.
- **Output Generation:** Writers in `pii_leak_hunter/output/` consume `ScanResult` and serialize via `to_safe_dict(include_values=...)`, ensuring raw values are omitted unless explicitly enabled.

---

## 5. Technology Stack

| Technology | Purpose | Where Used |
|---|---|---|
| **Python 3.10+** | Core runtime language (uses `slots=True` dataclasses, `X \| Y` unions) | Entire `pii_leak_hunter/` package |
| **Microsoft Presidio (`presidio-analyzer`)** | Optional NLP/NER PII entity recognition | `pii_leak_hunter/detection/presidio_adapter.py` |
| **spaCy** (transitive / optional model) | English NER pipeline required by Presidio (`en_core_web_lg`/`md`/`sm`) | `pii_leak_hunter/detection/presidio_adapter.py` |
| **Typer** | CLI framework with subcommands, options, and Markdown help | `pii_leak_hunter/cli/main.py` |
| **Streamlit** | Interactive web console for scan execution, triage, and exports | `pii_leak_hunter/ui/app.py` |
| **httpx** | Synchronous HTTP client with timeouts and retry loops | `providers/` (except CloudWatch), `sources/`, `analysis/validation.py` |
| **boto3 / botocore** | AWS SDK for CloudWatch Logs, S3 object loading, and STS validation | `providers/cloudwatch.py`, `sources/s3.py`, `analysis/validation.py` |
| **psycopg (v3)** | PostgreSQL database driver for table scanning | `pii_leak_hunter/sources/postgres.py` |
| **Graphviz (DOT)** | Exposure graph serialization rendered via `st.graphviz_chart` | `pii_leak_hunter/analysis/exposure_graph.py`, `ui/app.py` |
| **pytest** | Unit, CLI, provider, source, UI, and workflow testing (dev extra) | `tests/` |

---

## 6. Module-by-Module Analysis

- **`core/models.py`**: Defines `LogRecord`, `AssetContext`, `TimelineSummary`, `ValidationResult`, `ExposureCluster`, `DetectionResult`, `Finding`, and `ScanResult`. Implements `to_safe_dict()` on models to strip `raw_value` by default.
- **`core/normalizer.py`**: `Normalizer.normalize()` flattens nested dictionaries (`flatten_dict()`), joins lists with `", "`, formats non-empty fields as `key=value` separated by `" | "`, and computes a deterministic 16-character SHA-256 `record_id` from `source|timestamp|normalized_text`.
- **`core/scanner.py`**: Stateless per-record orchestrator tying together `Normalizer`, `DetectionEngine`, `Correlator`, `score()`, `enrich_finding_context()`, and `enrich_asset_context()`.
- **`core/pipeline.py`**: Whole-scan orchestrator. Note: `build_timeline(result.findings)` is invoked twice (lines 42 and 48)—once before `cluster_findings()` and once after so `cluster_id` is populated in `timeline_summary`.
- **`core/baseline.py`**: Computes finding signatures (`type|source|sorted_entity_types|sorted_fingerprints`) to classify findings as `new`, `existing`, or `resolved` against a prior scan JSON or baseline file.
- **`utils/hashing.py`**: `HashingService` generates a random 32-byte key per instantiation (`secrets.token_bytes(32)`) and computes HMAC-SHA256 digests so identical values correlate within a single scan without exposing a global deterministic hash.
- **`utils/masking.py`**: Implements `mask_value()` (preserves last 2 characters by default), `masked_preview()` (20-char context radius around match + `sanitize_preview()`), `extract_mask_candidates()` (detects `****1234` / `xxxx1234` / `####1234` patterns), and `digits_only()`.

---

## 7. PII Detection Workflow

The detection pipeline combines three complementary mechanisms inside `DetectionEngine.detect()` (`pii_leak_hunter/detection/engine.py`), deduplicated by `(entity_type, start, end)`.

```mermaid
flowchart LR
    IN["Normalized Text + Field Metadata"] --> P["1. PresidioAdapter (NLP/NER)"]
    IN --> R["2. Regex Engine (25 PATTERNS)"]
    IN --> F["3. Field Heuristic (looks_like_name)"]
    P & R & F --> DEDUP["Deduplicate by (entity_type, start, end)"]
    DEDUP --> BUILD["Build DetectionResult (HMAC hash + masked_preview + tags)"]
    BUILD --> CORR["Correlator: 1:1 entity_detection + 5 Composite Rules"]
```

### 7.1 Detection Mechanisms

1. **Microsoft Presidio & NLP-Based Detection (`pii_leak_hunter/detection/presidio_adapter.py`)**:
   - **Class/Function:** `PresidioAdapter._build_engine()`, `PresidioAdapter.analyze(text)`.
   - **Logic:** Checks if `presidio_analyzer.AnalyzerEngine` is importable and at least one spaCy English model (`en_core_web_lg`, `en_core_web_md`, `en_core_web_sm`) is present via `importlib.util.find_spec`. Analyzes English text for 6 mapped entities: `EMAIL_ADDRESS`, `PHONE_NUMBER`, `US_SSN`, `CREDIT_CARD`, `PERSON`, and `DATE_TIME` (mapped to `DATE_OF_BIRTH`).
   - **Output:** `PresidioMatch(entity_type, start, end, score)` tagged with `detection_source="presidio"`.

2. **Regex-Based Detection & Custom Recognizers (`patterns.py`, `custom_recognizers.py`)**:
   - **Functions/Data:** `PATTERNS` dictionary (25 compiled regexes) and `iter_pattern_definitions()` assigning static confidence scores (`0.45` to `0.98`).
   - **Categories Covered:**
     - *PII:* `EMAIL_ADDRESS` (`0.75`), `PHONE_NUMBER` (`0.55`), `US_SSN` (`0.90`), `DATE_OF_BIRTH` (`0.65`).
     - *Financial:* `CREDIT_CARD` (`0.85`), `IBAN_CODE` (`0.90`), `ROUTING_NUMBER` (`0.70`), `ACCOUNT_NUMBER` (`0.65`), `TAX_ID` (`0.80`).
     - *Generic & Observability Secrets:* `API_KEY` (`0.90`), `PRIVATE_KEY_BLOB` (`0.98`), `DATADOG_API_KEY` (`0.90`), `NEW_RELIC_LICENSE_KEY` (`0.88`).
     - *Cloud & Infra Secrets:* `AWS_ACCESS_KEY_ID` (`0.95`), `AWS_SECRET_ACCESS_KEY` (`0.98`), `AWS_SESSION_TOKEN` (`0.92`), `GCP_API_KEY` (`0.90`), `AZURE_STORAGE_CONNECTION_STRING` (`0.96`), `AZURE_CLIENT_SECRET` (`0.88`), `KUBERNETES_BEARER_TOKEN` (`0.96`), `TERRAFORM_CLOUD_TOKEN` (`0.92`).
     - *Infra Identifiers:* `AWS_SECRET_ARN` (`0.65`), `AWS_ROLE_ARN` (`0.60`), `AWS_ARN` (`0.45`), `KUBERNETES_API_SERVER` (`0.55`).
   - **Output:** `DetectionResult` tagged with `detection_source="regex"` and `ENTITY_TAGS`.

3. **Field-Based Heuristic Detection (`engine.py`, `patterns.py`)**:
   - **Function:** `DetectionEngine._detect_field_entities()` and `looks_like_name()`.
   - **Logic:** Iterates over `field_metadata` (flattened log keys). If `"name"` appears in the lowercased field name and `looks_like_name(value)` matches 2–4 capitalized words (`[A-Z][a-z]+(?:['-][A-Z][a-z]+)?`), emits a `PERSON` detection at `score=0.7` with `detection_source="field-heuristic"` and `field_name` populated.

4. **Composite Correlation (`pii_leak_hunter/correlation/correlator.py`)**:
   - `Correlator.correlate()` emits one `entity_detection` finding per `DetectionResult`, plus up to five composite finding types per record:
     - **`masking_failure`**: Extracts masked tails (`****1234`, `xxxx1234`, `####1234`) via `extract_mask_candidates(text)`. If the last 4 digits of any `HIGH_RISK_ENTITY_TYPES` (`US_SSN`, `IBAN_CODE`, `ACCOUNT_NUMBER`, `TAX_ID`, `DATE_OF_BIRTH`) match a masked tail in the same record, emits `masking_failure`.
     - **`identity_bundle`**: Fires when at least one `PERSON` and one `HIGH_RISK_ENTITY_TYPES` entity co-occur in the same record (attaches `people[0]` and `high_risk[0]`).
     - **`secret_pii_overlap`**: Fires when any `SECRET_ENTITY_TYPES` entity co-occurs with any non-secret `PII_ENTITY_TYPES` entity (attaches `secrets[0]` and `pii[0]`).
     - **`credential_bundle`**: Fires when both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` appear in the same record (attaches all AWS key/session token detections).
     - **`control_plane_secret`**: Fires when both `KUBERNETES_BEARER_TOKEN` and `KUBERNETES_API_SERVER` appear in the same record.

---

## 8. Data Ingestion and Integrations

### 8.1 Local File & Archive Ingestion (`pii_leak_hunter/loader/file_loader.py`)
`load_path()` and `load_bytes()` recursively traverse directories and decompress `.gz`, `.bz2`, and `.zip` archives. Supported inner formats are `.ndjson` (one JSON object per line), `.json` (object or array of objects), and `.log` (plain text lines with optional leading ISO-like timestamp split).

### 8.2 Remote Log Providers (`pii_leak_hunter/providers/`)
All providers inherit from `BaseProvider` and implement `fetch(query, start, end) -> list[LogRecord]`.

| Provider | Module | Transport & Auth | Key Implementation Details |
|---|---|---|---|
| **Coralogix** | `coralogix.py` | `httpx` POST `/api/v1/dataprime/query`; `Bearer` API key | Most advanced provider (714 lines). Supports DataPrime & Lucene, adaptive time-window splitting when `page_size` (5000) is hit, `TIER_FREQUENT_SEARCH` -> `TIER_ARCHIVE` fallback, Lucene `*` fallback on empty default query, `resume_state`, and progress callbacks. |
| **AWS CloudWatch** | `cloudwatch.py` | `boto3` (`logs` client); IAM credentials / `AWS_REGION` | Enumerates up to `max_log_groups` (default 50) via `describe_log_groups` and paginates `filter_log_events` with `nextToken`. |
| **Datadog** | `datadog.py` | `httpx` POST `/api/v2/logs/events/search`; `DD-API-KEY` + `DD-APPLICATION-KEY` | Cursor-based pagination (`meta.page.after`), 3-attempt retry on `429`/`5xx`, flattens nested `attributes`. |
| **Dynatrace** | `dynatrace.py` | `httpx` GET `/api/v2/logs/export`; `Authorization: Api-Token` | `nextPageKey` pagination, 3-attempt retry, merges `additionalColumns`. |
| **Splunk** | `splunk.py` | `httpx` POST `/services/search/v2/jobs/export`; `Bearer` token or Basic auth | Streaming NDJSON response parser, auto-prepends `search ` if missing. |
| **New Relic** | `new_relic.py` | `httpx` POST GraphQL (`/graphql`); `API-Key` header | Translates relative windows (`-24h`) to NRQL `SINCE ... UNTIL ... LIMIT 200` (default limit). |

### 8.3 Databases, Object Storage, and SaaS Sources (`pii_leak_hunter/sources/`)
Routed by URI scheme in `sources/registry.py` (`build_source`). HTTP-based SaaS sources share `request_json_with_retries()` (3 attempts with `0.2 * attempt` backoff on `429`/`500`/`502`/`503`/`504` and transport/timeout errors).

| Category | Scheme(s) | Module | Auth & Mechanism |
|---|---|---|---|
| **Filesystem** | `file://` or local path | `filesystem.py` | Delegates to `load_path()`. |
| **Object Storage** | `s3://bucket/prefix` | `s3.py` | `boto3` `s3` client (`list_objects_v2` + `get_object` -> `load_bytes`). |
| **PostgreSQL** | `postgres://`, `postgresql://` | `postgres.py` | `psycopg.connect(uri)`; queries `information_schema.tables` (or `?tables=`) with `LIMIT` (default `1000`). |
| **Snowflake** | `snowflake://` | `snowflake.py` | REST SQL API `/api/v2/statements` with `PROGRAMMATIC_ACCESS_TOKEN` (`SNOWFLAKE_TOKEN`). |
| **GitHub** | `github://owner[/repo]` | `github.py` | REST API (`GITHUB_TOKEN`); scans org/user repos, issues, issue comments, and PR review comments. |
| **Azure DevOps** | `ado://`, `azuredevops://` | `azure_devops.py` | Basic auth with `AZURE_DEVOPS_PAT`; scans work items and PR threads. |
| **Jira** | `jira://` | `jira.py` | Bearer or Basic (`JIRA_EMAIL` + `JIRA_API_TOKEN`); scans issues and comments. |
| **Confluence** | `confluence://` | `confluence.py` | Bearer or Basic; scans CQL search results and page bodies. |
| **Slack** | `slack://` | `slack.py` | `SLACK_BOT_TOKEN`; lists channels and fetches `conversations.history`. |
| **Microsoft Teams** | `teams://`, `msteams://`, `microsoftteams://` | `teams.py` | `TEAMS_GRAPH_TOKEN` (MS Graph v1.0); scans team channels and message replies. |
| **Google Workspace** | `googleworkspace://`, `gworkspace://` | `google_workspace.py` | `GOOGLE_WORKSPACE_TOKEN`; scans Drive file metadata and exported text. |
| **Notion** | `notion://` | `notion.py` | `NOTION_API_KEY`; searches pages/databases and fetches block children. |
| **Monday.com** | `monday://` | `monday.py` | `MONDAY_API_TOKEN`; GraphQL v2 queries for boards, items, and updates. |
| **ServiceNow** | `servicenow://` | `servicenow.py` | Bearer or Basic; queries Table API (`/api/now/table/{table}`). |
| **Zendesk** | `zendesk://` | `zendesk.py` | Bearer or Basic; searches tickets and ticket comments. |

All 16 source connectors in `sources/` are **fully implemented** (not stubs) and backed by unit tests using mock clients/transports.

---

## 9. Risk Assessment Engine

Risk assessment is implemented in `pii_leak_hunter/scoring/risk.py`, `analysis/context.py`, `analysis/validation.py`, `analysis/timeline.py`, and `analysis/clustering.py`.

### 9.1 Severity Classification (`scoring/risk.py:score()`)
Severity is determined deterministically by finding type and entity type:
- **`critical`**: `identity_bundle`, `secret_pii_overlap`, `credential_bundle`, `control_plane_secret`, `masking_failure` involving `US_SSN`/`ACCOUNT_NUMBER`/`IBAN_CODE`, or standalone `US_SSN`.
- **`high`**: `masking_failure` (other high-risk types), `HIGH_IMPACT_SECRET_ENTITY_TYPES` (`PRIVATE_KEY_BLOB`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AZURE_STORAGE_CONNECTION_STRING`, `KUBERNETES_BEARER_TOKEN`), cloud/observability keys (`AWS_ACCESS_KEY_ID`, `GCP_API_KEY`, `TERRAFORM_CLOUD_TOKEN`, `DATADOG_API_KEY`, `NEW_RELIC_LICENSE_KEY`), or multiple/contextual `FINANCIAL_ENTITY_TYPES` (context contains `"payment"`, `"account"`, `"bank"`, `"beneficiary"`, or `"customer"`).
- **`medium`**: Infra identifiers (`AWS_SECRET_ARN`, `AWS_ROLE_ARN`, `AWS_ARN`, `KUBERNETES_API_SERVER`), single non-contextual financial entity, or standard PII (`EMAIL_ADDRESS`, `PHONE_NUMBER`, `TAX_ID`, `DATE_OF_BIRTH`, `PERSON`).
- **`low`**: Anything else—notably including standalone `API_KEY` (since `API_KEY` is not listed in the `high` secret sets in `score()`).

### 9.2 Exploitability Priority, Score, and Triage Buckets
`enrich_finding_context()` populates:
- **Priority (`exploitability_priority`)**: `P0` (`PRIVATE_KEY_BLOB`, `credential_bundle`, `control_plane_secret`), `P1` (`AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AZURE_STORAGE_CONNECTION_STRING`, `KUBERNETES_BEARER_TOKEN`), `P2` (other cloud/API keys or `critical`/`high` findings), `P3` (ARNs / K8s API server), `P4` (other `medium`/`low` findings).
- **Score (`exploitability_score`, clamped `0`–`100`)**:
  - Base by severity: `critical=85`, `high=68`, `medium=48`, `low=25`.
  - Composite bonus: `credential_bundle` / `control_plane_secret` (`+12`), `secret_pii_overlap` (`+10`), `identity_bundle` (`+8`), `masking_failure` (`+6`).
  - Entity bonus: `PRIVATE_KEY_BLOB` (`+18`), high-impact cloud/K8s secrets (`+12`), access/observability/IaC keys (`+8`), ARNs/API server (`+3`).
  - Context keyword bonus (`+6`): presence of `prod`, `production`, `customer`, `payment`, `admin`, `root`, or `incident`.
- **Triage Bucket (`triage_bucket`)**: `immediate` (`>=90`), `urgent` (`>=75`), `high` (`>=60`), `review` (`>=40`), `backlog` (`<40`).
- **Blast Radius (`_blast_radius`)**: `control-plane`, `cloud-account`, `platform`, or `application`.

### 9.3 Secret Validation (`analysis/validation.py`)
`ValidationEngine` runs offline syntax/format and Shannon entropy (`>= 2.8`) checks for all detected entities, classifying them as `invalid_or_rejected`, `syntactically_valid`, `paired`, or `insufficient_scope`. For two provider families, it also performs **live read-only network checks** during `Pipeline.run()`:
- **AWS**: When `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY` are paired, calls `boto3.client("sts").get_caller_identity()`.
- **Datadog**: For `DATADOG_API_KEY`, calls `GET https://api.datadoghq.com/api/v1/validate` with `DD-API-KEY`.

### 9.4 Campaign Clustering, Timeline, and Baselines
- **Asset Context (`analysis/context.py`)**: Extracts `service`, `team`, `environment`, `account`, `project`, `repository`, `workspace`, `cluster`, `region`, `channel`, `table`, `board`, `team_space`, and `ticket_queue` from record attributes and source URI prefixes to build `asset_key` and `asset_summary`.
- **Clustering (`analysis/clustering.py`)**: Groups findings into `ExposureCluster` objects keyed by `"{finding.type}|{entity_types}|{hashes}|{asset_key}"`, sorted by `(priority, -severity, -seen_count, title)`.
- **Timeline (`analysis/timeline.py`)**: Tracks `first_seen`, `last_seen`, `seen_count`, `source_count`, `asset_count`, `spread_sources`, `spread_assets`, and `repeated_hashes`.
- **Baselines & Live Hunts (`core/baseline.py`, `hunts/live.py`)**: `baseline.py` compares finding-level signatures; `live.py` compares cluster-level and 80-family diff signatures across hunt artifacts.

---

## 10. CLI Architecture

`pii_leak_hunter/cli/main.py` defines a Typer application (`pii-leak-hunter`) with 5 commands:

1. **`scan-file <path>`**: Scans local files, directories, or compressed archives via `build_source(str(path)).load()`.
2. **`scan [target]`**: Unified scan command. If `target` is a valid file path or supported URI scheme (`is_target_source`), delegates to `build_source(target)`. Otherwise, runs remote provider mode (`--provider`, default `coralogix`; `--query`, default provider-specific e.g. `source logs`; `--from`, default `-24h`; `--to`, default `now`).
3. **`hunt <recipe> [target]`**: Runs a recipe-driven scan (`prepare_hunt_result`), optionally diffs against a prior hunt artifact (`--baseline-in`, `--new-only`), and writes a hunt artifact (`--baseline-out`).
4. **`recipes`**: Lists all built-in hunt recipes from `hunts/recipes.py`.
5. **`least-privilege <integration>`**: Displays minimum access, required scopes, and notes from `security/least_privilege.py` (with `--validate` flag).

**Common Export & Control Flags:** `--out-json`, `--out-md`, `--out-csv`, `--out-sarif`, `--out-evidence`, `--baseline-in`, `--baseline-out`, `--new-only`, `--recipe`, `--fail-on <severity>` (exits with code `2` if any finding meets/exceeds threshold), and `--unsafe-show-values`. `ConfigurationError` and runtime exceptions exit with code `1`.

---

## 11. Dashboard Architecture

`pii_leak_hunter/ui/app.py` (1,539 lines) and `pii_leak_hunter/ui/presentation.py` (281 lines) implement a single-page Streamlit console (`run_app()`):

- **Sidebar (`_render_sidebar`)**: Displays version/repo metadata, toggles `Show raw values in GUI` (default `True`) and `Unsafe: include raw values in exports` (default `False`), selects an optional hunt recipe, and shows recent scan history (`st.session_state["scan_history"]`, capped at 12 runs).
- **1. Run a Scan (4 Input Tabs)**:
  - *Providers*: Select from 6 log providers, enter session-only masked credentials (`type="password"`), configure query/time window, and (for Coralogix) resume partial scans (`coralogix_resume`).
  - *Platforms & Targets*: Form-driven URI builder for PostgreSQL, S3, and all 12 SaaS sources.
  - *Files*: `st.file_uploader` for `.ndjson`, `.json`, `.log`, `.gz`, `.bz2`, `.zip` (written to a temporary file, scanned, and unlinked in `finally`).
  - *Least Privilege*: Interactive viewer for `PRESETS`.
  - *Optional Baseline Upload*: Accepts baseline JSON, safe scan JSON, hunt artifact JSON, or evidence pack `.zip` (`evidence.json`).
- **2. Review Results (4 Output Tabs)**:
  - *Summary*: Severity metric cards, Baseline/Hunt diff cards, Triage Queue, Exploitability ladder, Top Campaigns, Top Entity Families, Asset Snapshot, plus Baseline and Hunt Artifact download buttons.
  - *Campaigns*: Filters by Severity, Exploitability (`P0`–`P4`), Baseline/Hunt Status, View mode (`Campaigns` vs `Raw Findings`), and case-insensitive text search (`_matches_text_filter`). Includes a drill-down inspector (`_render_group_detail` / `_render_finding_detail`).
  - *Reports*: Download buttons for HTML Audit Report, Markdown, Baseline JSON, Hunt Artifact JSON, JSON, CSV, SARIF, Evidence Pack ZIP, and Exposure Graph JSON.
  - *Details*: Provider response metadata (`Scan Details`), interactive Graphviz `Exposure Graph` (`st.graphviz_chart`), and raw `st.json(result.metadata)`.

---

## 12. Reporting Mechanism

All 6 exporters reside in `pii_leak_hunter/output/` and default to `include_values=False`:

| Format | Module & Function | Structure & Intended Use |
|---|---|---|
| **JSON** | `json_writer.py:write_json()` | Serializes `ScanResult.to_safe_dict()`, including `metadata` (`validation_summary`, `timeline_summary`, `cluster_summary`, `baseline`, `hunt_summary`), `severity_counts`, and full `findings`. Used for programmatic consumption and as a baseline input. |
| **CSV** | `csv_writer.py:write_csv()` | Flattens findings to one row per entity (`finding_id`, `record_id`, `severity`, `type`, `source`, `entity_type`, `value_hash`, `masked_preview`, `raw_value`). Intended for spreadsheet triage. |
| **Markdown** | `markdown_writer.py:write_markdown()` | Human-readable summary with severity counts, campaign/hunt counts, and per-finding details (record, source, priority, tags, blast radius, asset, cluster, risk reasons, remediation, timeline, validation, and masked entities). |
| **HTML** | `html_writer.py:write_html_report()` | Self-contained, print-friendly static HTML audit report with inline CSS, severity/diff cards, grouped campaign cards, and HTML-escaped (`html.escape`) details. |
| **SARIF** | `sarif_writer.py:write_sarif()` | SARIF v2.1.0 JSON mapping `critical`/`high` -> `error`, `medium` -> `warning`, `low` -> `note`, for GitHub Code Scanning / CI integration. |
| **Evidence Pack** | `evidence_pack.py:write_evidence_pack()` | Generates a `.zip` archive (or directory) containing `summary.json`, `evidence.json`, and `report.md`. |

---

## 13. Security Analysis

### 13.1 Implemented Security Controls
- **Safe-by-Default Exports:** `DetectionResult.to_safe_dict(include_values=False)` strips `raw_value` across JSON, CSV, Markdown, HTML, SARIF, and Evidence Pack outputs unless `--unsafe-show-values` (CLI) or `Unsafe: include raw values in exports` (UI) is explicitly enabled.
- **Per-Run Ephemeral Hashing:** `HashingService` generates a fresh 32-byte random HMAC key per `Scanner` instance, preventing cross-scan rainbow-table correlation of sensitive values in exported hashes.
- **Session-Only UI Credentials:** In `ui/app.py`, credentials entered in the browser are stored in Streamlit `session_state` and injected temporarily via `_temporary_environment()` only for the duration of `_execute_scan()`, then restored in `finally`.
- **HTML XSS Escaping:** `html_writer.py` uses `html.escape()` on rendered finding attributes.
- **Read-Only Integration Guidance:** `least_privilege.py` documents minimal read-only scopes for 15 integrations.

### 13.2 Security Limitations & Risks Identified in Source
1. **Partial Redaction Leakage in `masked_preview`:** `utils/masking.py:masked_preview()` masks only the matched span (`text[start:end]`) and runs `sanitize_preview()` against `PATTERNS.values()`. Because `PERSON` names (from Presidio or `field-heuristic`) are not in `PATTERNS`, neighboring `PERSON` values appear unmasked in adjacent entity previews (observed in `findings.csv` line 4). Similarly, if a secret is truncated by the 20-character preview radius, `sanitize_preview()` fails to match the partial secret regex, leaving the tail fragment visible (observed in `findings.csv` line 11).
2. **Default Raw Value Display in GUI:** `ui/app.py` sets `Show raw values in GUI` to `value=True` by default, displaying unredacted secrets/PII in the Streamlit session.
3. **Process-Global `os.environ` Mutation:** `_temporary_environment()` in `ui/app.py` mutates `os.environ` during a scan; in a multi-user or concurrent Streamlit deployment, this introduces a race condition where one session's credentials could leak to another session's scan.
4. **Live External Validation Calls by Default:** `Pipeline.run()` unconditionally runs `ValidationEngine.validate_entities()`, which makes outbound network calls to AWS STS (`get_caller_identity`) and Datadog (`/api/v1/validate`) when matching keys are detected—potentially alerting an attacker or leaking key metadata if scanning untrusted logs offline.
5. **SQL Identifier Interpolation in `PostgresSource`:** `postgres.py` double-quote escapes `schema_name` and `table_name` via string formatting (`LIMIT %s` is parameterized). While safe against standard injection if double-quotes are escaped, using `psycopg.sql.Identifier` would be stronger.
6. **Non-Atomic Evidence Pack Temp Directory:** `evidence_pack.py:_write_zip_pack()` writes unencrypted files to `path.with_suffix("")` on disk before zipping and deleting them, rather than writing directly in memory via `zipfile.ZipFile` + `writestr()`.

---

## 14. Testing and Quality Assurance

### 14.1 Test Suite Organization
The `tests/` directory contains 10 test files (2,272 lines total) configured in `pyproject.toml` (`testpaths = ["tests"]`, `pythonpath = ["."]`) targeting `pytest>=8.0,<9`:

| Test File | Scope & Key Test Cases |
|---|---|
| `tests/test_cli.py` (122 lines) | `scan-file` outputs & `--fail-on` exit code 2, provider config errors, custom queries, Coralogix `source logs` default, unified `scan <target>`, `--version` output. |
| `tests/test_cloud_secrets.py` (64 lines) | AWS `credential_bundle` detection, Kubernetes `control_plane_secret` detection. |
| `tests/test_masking.py` (18 lines) | `masked_preview`, `digits_only`, `extract_mask_candidates`, per-run `HashingService` stability. |
| `tests/test_outputs.py` (29 lines) | Verifies JSON, CSV, Markdown, and SARIF writers mask raw values by default. |
| `tests/test_pipeline.py` (24 lines) | End-to-end composite findings (`identity_bundle`, `masking_failure`, `secret_pii_overlap`). |
| `tests/test_provider.py` (498 lines) | Mocked tests for CloudWatch, Coralogix (DataPrime, archive fallback, window splitting, progress events, Lucene fallback), Datadog, Dynatrace, Splunk, and New Relic. |
| `tests/test_saas_sources.py` (490 lines) | Mocked HTTP tests for all 12 SaaS/Snowflake sources. |
| `tests/test_sources.py` (120 lines) | Directory & compressed archive loading, mocked `PostgresSource` and `S3Source`. |
| `tests/test_ui.py` (205 lines) | Streamlit UI smoke test (`run_app` with monkeypatched `st`), text filtering, `_temporary_environment` restoration, raw value toggle, hunt exports. |
| `tests/test_workflow_features.py` (702 lines) | Baselines, evidence packs, least-privilege presets, `hunt` command, campaign clustering, HTML report, recipes, exposure graph, asset mapping, timeline/validation, 80 diff signature families. |

### 14.2 Execution Status
- **Bytecode Compilation:** `.venv/bin/python -m compileall -q pii_leak_hunter tests` **passed** (exit code `0`).
- **Pytest Execution:** **Not executed** because `pytest` is not installed in the project's `.venv` (`No module named pytest`), and installing additional dependencies was prohibited for this read-only investigation.

---

## 15. Limitations

### 15.1 Confirmed Functional & Detection Limitations
1. **Silent Presidio Fallback:** If spaCy English models are not installed, `PresidioAdapter` silently returns `[]` without warning the operator, reducing detection to regexes and field heuristics.
2. **Standalone `API_KEY` Severity:** `scoring/risk.py:score()` does not include `API_KEY` in its high-severity secret sets, causing standalone `API_KEY` findings to be scored as `low` (confirmed in `findings.csv` line 10).
3. **Single-Pair Correlation Caps:** `Correlator._identity_bundles` and `_secret_pii_overlap` only attach `[people[0], high_risk[0]]` and `[secrets[0], pii[0]]` respectively, ignoring additional entities in the same record.
4. **No Cross-Record Correlation at Detection Time:** `Correlator` operates strictly within a single `LogRecord`; multi-line stack traces or split log events are not correlated into composite findings (only clustered post-scan if they share hashes/assets).
5. **Duplicate `build_timeline()` Call:** `Pipeline.run()` calls `build_timeline(result.findings)` twice (before and after `cluster_findings`).
6. **Hardcoded / Fixed Fetch Limits:** Several connectors cap results without full pagination (e.g., `NewRelicProvider` defaults to `LIMIT 200`; `PostgresSource` defaults to `row_limit=1000` per table; `SnowflakeSource` defaults to `limit=250`; `CoralogixProvider` caps at `max_windows_per_run=32`).
7. **In-Memory Record Accumulation:** All `LogRecord` objects and `Finding` objects are held in memory as Python lists, limiting single-run scalability on very large log volumes.

### 15.2 Integration Gaps
- `least_privilege.py` includes presets for `gitlab` and `linear`, but neither has a source implementation in `pii_leak_hunter/sources/`.
- `Intercom` is listed as "Coming soon" in `README.md` and is not implemented.

---

## 16. Improvement Opportunities

1. **Full-Preview Sanitization:** Run `PresidioAdapter` or `DetectionEngine` entity spans across the `masked_preview` window (not just `PATTERNS.values()`) to prevent neighboring `PERSON` names and truncated secret fragments from appearing in previews.
2. **Opt-In Live Secret Validation:** Add a `--offline` / `--validate-secrets` flag (defaulting to offline-only) so `ValidationEngine` does not make outbound AWS STS or Datadog API calls unexpectedly during local/air-gapped scans.
3. **Fix `API_KEY` Scoring & Duplicate Timeline Call:** Include `API_KEY` in `scoring/risk.py` high-severity secret checks and remove the redundant pre-clustering `build_timeline()` call in `Pipeline.run()`.
4. **Thread-Safe / Context-Local Credentials in Streamlit:** Pass credentials explicitly via config objects to `build_provider()` / `build_source()` instead of mutating process-global `os.environ` in `_temporary_environment()`.
5. **Streaming / Chunked Pipeline:** Refactor `Pipeline.run()` and `FileLoader` to process records as generators/batches for large-scale log archives.
6. **Presidio Health Indicator:** Surface `PresidioAdapter.available` in CLI summary output and Streamlit `Scan Details` so operators know whether NLP-based NER was active.

---

## 17. Conclusion

PII Leak Hunter (`v7.3.0`) is a well-structured, modular cybersecurity tool with a clear separation between data ingestion (`providers/`, `sources/`, `loader/`), detection and correlation (`detection/`, `correlation/`), risk enrichment (`scoring/`, `analysis/`), and operator surfaces (`cli/`, `ui/`, `output/`, `hunts/`). Its strengths lie in broad connector coverage (6 log platforms, 2 databases, S3, 12 SaaS tools), composite exposure correlation, campaign-level clustering, and safe-by-default reporting. Addressing preview sanitization edge cases, opt-in live validation, and `API_KEY` severity scoring will further harden the platform for production AppSec and SecOps workflows.

