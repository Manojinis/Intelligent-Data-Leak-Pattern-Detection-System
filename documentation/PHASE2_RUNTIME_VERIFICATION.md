# PII Leak Hunter – Phase 2 Runtime & Security Verification Report

**Target Repository:** This project repository (local workspace version `7.3.0`)  
**Baseline Reference:** [TECHNICAL_INVESTIGATION.md](file:///Users/vader/Downloads/pii-leak-hunter-main/documentation/TECHNICAL_INVESTIGATION.md)  
**Scope:** Runtime verification and security reproduction using synthetic data only. No application source code or tests were modified, and no real PII or production credentials were used.

---

## 1. Verified Baseline Environment & Test Suite

The following runtime and test suite results were verified prior to this continuation:

- **Python:** `3.11.3`
- **Test Runner:** `pytest 8.4.2`
- **Test Suite Result:** `65` tests collected, `65` tests passed (`6.58s` total execution time)
- **spaCy Runtime:** `spaCy 3.8.18` installed
- **spaCy Language Models:** No spaCy language pipeline models (`en_core_web_lg`, `en_core_web_md`, `en_core_web_sm`) installed

---

## 2. Presidio Runtime Verification

### 2.1 Confirmed Behaviour
Runtime inspection of `PresidioAdapter` (`pii_leak_hunter/detection/presidio_adapter.py`) and `DetectionEngine` (`pii_leak_hunter/detection/engine.py`) in the project `.venv` confirmed:

1. **Presidio Analyzer Is Installed:** `importlib.util.find_spec('presidio_analyzer')` returns `True`.
2. **Adapter Fails Closed to Inactive:** Because no spaCy English model (`en_core_web_lg`, `en_core_web_md`, `en_core_web_sm`) is installed, `PresidioAdapter._build_engine()` returns `None`. At runtime:
   - `PresidioAdapter().available` evaluates to `False`.
   - `PresidioAdapter()._engine` is `None`.
   - `PresidioAdapter().analyze(sample)` returns `[]` (`0` matches) silently, without logging a warning or raising an error.
3. **Silent Fallback to Regex and Field Heuristics:** `DetectionEngine.detect()` proceeds directly to `PATTERNS` regex matching and `_detect_field_entities()`.
4. **Impact on Detection Coverage (Synthetic Reproduction):**
   - Input `sample = "Alice Example contacted alice@example.test from 555-123-4567 on 1990-02-03"`:
     - Without a `*name*` key in `field_metadata`, `DetectionEngine.detect()` produced `[('EMAIL_ADDRESS', 'regex', 0.75), ('PHONE_NUMBER', 'regex', 0.55), ('DATE_OF_BIRTH', 'regex', 0.65), ('PHONE_NUMBER', 'regex', 0.55)]`. The free-text `PERSON` entity (`Alice Example`) was **missed completely** (false negative), and `1990-02-03` was also matched as a `PHONE_NUMBER` (false positive).
     - When `field_metadata={"full_name": "Alice Example", "message": sample}` was supplied, `('PERSON', 'field-heuristic', 0.7)` was detected via `looks_like_name()`, which only matches 2–4 capitalized words in fields containing `"name"`.

- **Evidence:** Direct Python execution in `.venv/bin/python` + `pii_leak_hunter/detection/presidio_adapter.py:L68-L79`.
- **Impact:** Operators running without a spaCy English model lose NLP/NER detection for free-text `PERSON` names and Presidio's contextual scoring, while receiving no runtime indicator that NLP detection is inactive.
- **Reproduction Status:** **Reproduced.**
- **Remediation:** Surface `PresidioAdapter.available` in CLI output and Streamlit `Scan Details`, and optionally emit a startup warning when `presidio_analyzer` is installed without a spaCy language model.

---

## 3. Masking Security Reproduction (`masked_preview()`)

### 3.1 Reproduced Security Issues
`utils/masking.py:masked_preview()` masks only the matched entity span (`text[start:end]`) and then calls `sanitize_preview()` over a `±20`-character window using `PATTERNS.values()`. Synthetic reproduction through `Pipeline().run()` confirmed three distinct leakage vectors across **JSON**, **CSV**, and **Streamlit dashboard** outputs (all with `include_values=False`):

| Case | Synthetic Input | Actual `masked_preview` Output | Root Cause |
|---|---|---|---|
| **PERSON near EMAIL_ADDRESS** | `full_name="Alice Example"`, `message="Contact Alice Example at alice@example.test"` | `EMAIL_ADDRESS` preview: `'ct Alice Example at ****************st'` | `PATTERNS` contains no `PERSON` regex; `sanitize_preview()` does not scrub `PERSON` names detected by `field-heuristic` or Presidio. |
| **PERSON near US_SSN** | `message="user=Alice Example ssn=123-45-6789 note=internal"` | `US_SSN` preview: `'r=Alice Example ssn=*********89 note=internal'` | Neighboring `PERSON` name inside the `±20`-char radius is left unredacted. |
| **Truncated API_KEY near EMAIL_ADDRESS** | `message="api_key=sk_live_SYNTHETICKEY123456 email=bob@example.test"` | `EMAIL_ADDRESS` preview: `'ETICKEY123456 email=**************st'` | The `±20`-char left window slices `api_key=sk_live_SYNTHETICKEY123456` mid-token (`ETICKEY123456`), so `PATTERNS["API_KEY"]` no longer matches the prefix and fails to scrub the secret suffix. |
| **Truncated EMAIL_ADDRESS near API_KEY** | Same record | `API_KEY` preview: `'message=********************************56 email=bob@example.t'` | The `±20`-char right window slices `bob@example.test` to `bob@example.t` (1-char TLD), failing `PATTERNS["EMAIL_ADDRESS"]` (`\.[A-Za-z]{2,}\b`). |

**Output Surface Verification (`include_values=False`):**
- **JSON (`write_json`):** `raw_value` key is stripped (`raw_value_present=False`), but `masked_preview` contains the exact unredacted fragments above.
- **CSV (`write_csv`):** `raw_value` column is `''`, but `masked_preview` column contains the exact unredacted fragments above.
- **Dashboard (`ui/presentation.py:build_findings_rows`):** The `preview` column in the Campaigns/Findings table renders the exact same `masked_preview` strings.

- **Evidence:** Reproduced via `Pipeline().run()`, `write_json()`, `write_csv()`, and `build_findings_rows(..., include_values=False)`.
- **Impact:** Safe-by-default exports (`JSON`, `CSV`, `Markdown`, `HTML`, `Evidence ZIP`) and the dashboard can leak neighboring PII (`PERSON` names) and partial secret/email fragments inside `masked_preview`.
- **Reproduction Status:** **Reproduced.**
- **Remediation:** Mask *all* detected entity spans (including `PERSON` and Presidio matches) across the full record text *before* slicing `±20`-character preview windows, rather than masking one entity at a time and re-running regexes on a truncated substring.

---

## 4. Streamlit Concurrency Investigation (`_temporary_environment()`)

### 4.1 Potential Security Risk: Process-Global `os.environ` Race Condition
In `pii_leak_hunter/ui/app.py:L879-L895`, `_temporary_environment(overrides)` mutates `os.environ` directly for the duration of `_execute_scan()`, restoring prior values in a `finally` block. While `tests/test_ui.py:test_temporary_environment_restores_previous_values` passes in single-threaded execution, a controlled two-thread synthetic test demonstrated cross-session interference:

- **Observed Behaviour in Controlled Synthetic Test:**
  - Thread A enters `_temporary_environment({'SYNTHETIC_API_KEY': 'key_from_session_a'})`.
  - Thread B enters `_temporary_environment({'SYNTHETIC_API_KEY': 'key_from_session_b'})`, overwriting `os.environ['SYNTHETIC_API_KEY']` process-wide.
  - Thread B observes `'key_from_session_b'`, and upon exiting restores `'key_from_session_a'`.
  - **Interleaving Risk:** Because Streamlit executes user sessions as concurrent threads within a single Python process, if Session A reads `os.environ` (inside `Config.from_env()`) while Session B is active, Session A can authenticate with Session B's credentials. Furthermore, if Session A exits *before* Session B, Session A restores `None` (deleting Session B's key mid-scan) and Session B's `finally` block subsequently persists `'key_from_session_a'` into `os.environ` after both scans complete.

- **Evidence:** `pii_leak_hunter/ui/app.py:L878-L895` and controlled `threading.Thread` test (`{'session_b_sees': 'key_from_session_b', 'after_b_exit_env': 'key_from_session_a', 'session_a_sees': 'key_from_session_a', 'after_both_exit': None}`).
- **Impact:** Cross-session credential leakage or authentication failures in multi-user Streamlit deployments.
- **Reproduction Status:** **Reproduced (concurrent state overwrite confirmed in controlled 2-thread test; live multi-user Streamlit load testing not conducted).**
- **Remediation:** Refactor `build_provider()` and `build_source()` to accept explicit config objects or credential dictionaries instead of reading from process-global `os.environ`.

---

## 5. Risk Scoring Verification (`API_KEY` & Context Ordering)

### 5.1 Confirmed Behaviour & Reproduced Scoring Anomaly
Synthetic records were executed through `Pipeline().run()` to verify severity, exploitability priority, exploitability score, and triage bucket (`pii_leak_hunter/scoring/risk.py`):

| Test Case | Finding Type | Entities | Severity | Priority | Score | Triage Bucket |
|---|---|---|---|---|---|---|
| **Standalone `API_KEY`** | `entity_detection` | `['API_KEY']` | `low` | `P2` | `25` | `backlog` |
| **`API_KEY` + service/prod context** (`service='payments'`, `env='production'`) | `entity_detection` | `['API_KEY']` | `low` | `P2` | `25` | `backlog` |
| **`API_KEY` + PII (`EMAIL_ADDRESS`)** | `entity_detection` (`API_KEY`) | `['API_KEY']` | `low` | `P2` | `25` | `backlog` |
| **`API_KEY` + PII (`EMAIL_ADDRESS`)** | `secret_pii_overlap` | `['API_KEY', 'EMAIL_ADDRESS']` | `critical` | `P2` | `95` | `immediate` |
| **AWS Credential Bundle** | `credential_bundle` | `['AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY']` | `critical` | `P0` | `100` | `immediate` |
| **K8s Control-Plane Secret** | `control_plane_secret` | `['KUBERNETES_API_SERVER', 'KUBERNETES_BEARER_TOKEN']` | `critical` | `P0` | `100` | `immediate` |

### 5.2 Root Cause Analysis (Unintentional Oversight)
Two code-level behaviours explain why standalone `API_KEY`—even with `service=payments` and `env=production`—remains `low` / `25` / `backlog`:

1. **`API_KEY` Omitted from `score()`:** In `scoring/risk.py:L30-L33`, `score()` checks `HIGH_IMPACT_SECRET_ENTITY_TYPES` and `{"AWS_ACCESS_KEY_ID", "GCP_API_KEY", "TERRAFORM_CLOUD_TOKEN", "DATADOG_API_KEY", "NEW_RELIC_LICENSE_KEY"}`, omitting `API_KEY`. Consequently, standalone `API_KEY` falls through to `return "low"` (`L44`), even though `exploitability_priority()` (`L84`) explicitly assigns `API_KEY` to `P2`.
2. **Asset Context Enriched *After* Scoring:** In `core/scanner.py:L23-L26`, `finding.severity = score(finding)` and `enrich_finding_context(finding)` (which computes `exploitability_score`) execute **before** `enrich_asset_context(record, finding)`. Because `finding.context` only contains `entity_type` and `record_timestamp` at scoring time, `service='payments'` and `env='production'` are invisible to `exploitability_score()`, preventing the `+6` production/payment keyword bonus (`scoring/risk.py:L115-L116`) from firing.

- **Evidence:** `pii_leak_hunter/scoring/risk.py:L14-L44, L84, L114-L116`; `pii_leak_hunter/core/scanner.py:L23-L26`; synthetic `Pipeline().run()` output.
- **Impact:** Standalone `API_KEY` leaks in production/payment services are triaged into `backlog` (`low`, score `25`), creating a mismatch with their `P2` priority.
- **Reproduction Status:** **Reproduced.**
- **Remediation:** Add `API_KEY` to the high-severity secret set in `score()` (or `medium` if generic), and call `enrich_asset_context(record, finding)` *before* `score(finding)` and `enrich_finding_context(finding)` in `Scanner.scan_record()`.

---

## 6. Credential Validation Investigation (`validation.py`)

Inspection of `pii_leak_hunter/analysis/validation.py` (275 lines) confirms the following offline and online mechanisms:

### 6.1 Offline Validation
- `_looks_syntactically_valid()` validates provider-specific formats (e.g., AWS key prefixes `AKIA`/`ASIA`/etc. + 16 chars, 40-char AWS secret, 32-hex Datadog key, 3-segment JWT starting with `eyJ` for Kubernetes) and falls back to `len(value) >= 8 and _shannon_entropy(value) >= 2.8`.
- `_is_paired()` checks whether `AWS_SECRET_ACCESS_KEY` co-occurs with `AWS_ACCESS_KEY_ID` or `KUBERNETES_BEARER_TOKEN` co-occurs with `KUBERNETES_API_SERVER`.

### 6.2 Online Validation & Network Behaviour
`Pipeline.run()` unconditionally instantiates `ValidationEngine()` and calls `validate_entities(result.findings)`:
- **AWS STS (`_aws_sts_check`, `L245-L275`):** When `AWS_SECRET_ACCESS_KEY` is paired with `AWS_ACCESS_KEY_ID`, calls `boto3.client("sts", ...).get_caller_identity()` with `connect_timeout=3`, `read_timeout=3`, `retries={"max_attempts": 1}`. Exceptions are caught and recorded as `classification="invalid_or_rejected"`, `evidence=["STS GetCallerIdentity failed: ..."]`.
- **Datadog (`_provider_check`, `L123-L147`):** For `DATADOG_API_KEY`, sends `GET https://api.datadoghq.com/api/v1/validate` with header `DD-API-KEY` using `httpx.Client(timeout=5.0)`.
  - **Missing Exception Handling on Datadog HTTP Call:** Unlike `_aws_sts_check`, the `self.http_client.get(...)` call in `_provider_check` (`L125-L128`) is **not** wrapped in a `try/except httpx.HTTPError` block. A DNS failure, TLS error, or 5-second timeout while validating a Datadog key will raise an unhandled `httpx` exception and abort the entire `Pipeline.run()` scan.

### 6.3 Credential Exposure & Operational Risks
- **Unintended Outbound Transmission:** Scanning untrusted or third-party logs triggers automatic outbound network requests containing extracted candidate secrets to AWS STS and Datadog without an opt-in flag.
- **Exception / Evidence Leakage:** `_aws_sts_check` formats `f"STS GetCallerIdentity failed: {exc}"` into `ValidationResult.evidence`, which is exported in JSON/Markdown/HTML reports (though boto3 typically masks keys in error messages, raw exception strings from custom endpoints could leak context).
- **Unverified Observation:** Live AWS STS and Datadog `/api/v1/validate` responses were not tested against production endpoints (prohibited by scope).

- **Remediation:** Add an explicit `--validate-live` / `validate_live=False` opt-in flag to `Pipeline.run()`, and wrap the Datadog `http_client.get()` call in `try/except httpx.HTTPError` returning `classification="insufficient_scope"` on network/timeout errors.

---

## 7. Summary Classification

### Confirmed Behaviour
- `PresidioAdapter` is installed (`presidio_analyzer` present) but inactive (`available=False`) due to missing spaCy English models, silently falling back to regex and `field-heuristic` detection.
- `65/65` pytest tests pass in `6.58s` on Python `3.11.3`.

### Reproduced Security Issues
1. **`masked_preview()` Context Leakage:** Neighboring `PERSON` names and truncated secret/email fragments leak in `masked_preview` across JSON, CSV, and dashboard outputs (`include_values=False`).
2. **Risk Scoring & Context Ordering Defect:** Standalone `API_KEY` is scored `low` (`25`, `backlog`) despite `P2` priority, and `enrich_asset_context()` runs *after* `score()` and `enrich_finding_context()`, preventing `service`/`environment` context from influencing exploitability scores.
3. **Concurrent `_temporary_environment()` Overwrite:** Two-thread synthetic test confirmed process-global `os.environ` mutation overwrites values across concurrent callers.

### Potential Security Risks
- Unconditional outbound AWS STS / Datadog validation calls during `Pipeline.run()` when scanning untrusted logs.
- Unhandled `httpx` timeout/transport exceptions in `ValidationEngine._provider_check()` for Datadog keys can crash the scan pipeline.
- Streamlit UI defaults `Show raw values in GUI` to `True`.

### Unverified Observations
- Live network behaviour of AWS STS and Datadog `/api/v1/validate` endpoints against real/staging credentials.
- Multi-user Streamlit Server process behaviour under real browser load.

### Recommended Improvements
1. **Mask-Before-Slice:** Redact all detected entity spans (including `PERSON` and Presidio entities) in the full normalized text before extracting `±20`-character `masked_preview` windows.
2. **Explicit Credential Passing:** Pass config dataclasses directly to `build_provider()` / `build_source()` instead of mutating `os.environ` in `ui/app.py`.
3. **Fix Scoring Order & `API_KEY` Tier:** Call `enrich_asset_context()` before `score()`/`enrich_finding_context()` in `Scanner.scan_record()`, and align `API_KEY` severity in `scoring/risk.py`.
4. **Opt-In Live Validation & Error Handling:** Gate external STS/Datadog calls behind an opt-in flag and catch `httpx.HTTPError` in `ValidationEngine._provider_check()`.
5. **Presidio Status Visibility:** Surface `PresidioAdapter.available` in CLI and UI scan summaries.

