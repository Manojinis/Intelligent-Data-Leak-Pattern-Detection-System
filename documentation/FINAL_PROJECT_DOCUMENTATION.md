# PII LEAK HUNTER

## AUTOMATED DETECTION OF PERSONALLY IDENTIFIABLE INFORMATION, MASKING FAILURES, AND SECRETS

### Academic Project Documentation

| Item | Details |
|---|---|
| Project | PII Leak Hunter |
| Version | 7.3.0 |
| Project type | Python-based PII and secret detection system |
| Repository | Configure after publishing this project |
| Language | Python 3.10+ |
| License | MIT |

---

# ABSTRACT

PII Leak Hunter is a read-only security and privacy analysis system that discovers personally identifiable information, masking failures, cloud credentials, infrastructure tokens, and composite exposure patterns in operational data. The system accepts local and compressed files, log-platform providers, SQL databases, Amazon S3, and supported SaaS sources. A unified pipeline normalizes each input into a `LogRecord`, applies optional Microsoft Presidio/spaCy analysis, deterministic regular-expression recognizers, and field-name heuristics, and then correlates detections into higher-risk findings such as `identity_bundle`, `masking_failure`, `secret_pii_overlap`, `credential_bundle`, and `control_plane_secret`.

The project provides deterministic severity and exploitability triage, asset context, clustering, baseline comparison, credential validation hooks, safe report exports, a Typer command-line interface, and a Streamlit review console. The Phase 2 verification report records 65/65 tests passing in approximately 6.58 seconds on Python 3.11.3 with pytest 8.4.2. A fresh local rerun during this documentation update also passed all 65 tests in 3.95 seconds. The investigation did not modify source code and identified five unresolved runtime or security findings: masked-preview context leakage, a risk-scoring/context-ordering defect, silent Presidio fallback, process-global Streamlit environment mutation, and unconditional or insufficiently handled online validation requests.

# ABSTRACT (தமிழ்)

PII Leak Hunter என்பது செயல்பாட்டு தரவுகளில் தனிப்பட்ட அடையாளத் தகவல், மறைப்பு தோல்வி, மேகக் கணக்கு விசைகள், உள்கட்டமைப்பு டோக்கன்கள் மற்றும் அதிக ஆபத்துள்ள தரவு வெளிப்பாடுகளை கண்டறியும் Python அடிப்படையிலான பாதுகாப்பு கருவியாகும். உள்ளக கோப்புகள், சுருக்கப்பட்ட கோப்புகள், பதிவு மேலாண்மை சேவைகள், SQL தரவுத்தளங்கள், Amazon S3 மற்றும் தேர்ந்தெடுக்கப்பட்ட SaaS ஆதாரங்களில் இருந்து தரவைப் பெற்று, ஒரே மாதிரியான `LogRecord` வடிவமாக்குகிறது.

இந்த அமைப்பு Microsoft Presidio/spaCy, வழக்கமான வெளிப்பாடு (regular expression) விதிகள் மற்றும் புலப் பெயர் heuristic முறைகளை இணைத்து PII மற்றும் ரகசியங்களை கண்டறிகிறது. பின்னர் ஒரே பதிவில் உள்ள தொடர்புடைய கண்டுபிடிப்புகளை இணைத்து `identity_bundle`, `masking_failure`, `secret_pii_overlap`, `credential_bundle` மற்றும் `control_plane_secret` போன்ற ஆபத்து வகைகளை உருவாக்குகிறது. CLI, Streamlit dashboard, பாதுகாப்பான JSON/CSV/HTML/SARIF/Markdown/Evidence ZIP அறிக்கைகள் மற்றும் baseline ஒப்பீடு ஆகியவை வழங்கப்படுகின்றன. Phase 2 சோதனையில் 65 இல் 65 சோதனைகள் வெற்றி பெற்றன; இருப்பினும் ஐந்து தீர்க்கப்படாத runtime மற்றும் security கண்டுபிடிப்புகள் பதிவு செய்யப்பட்டுள்ளன.

# TABLE OF CONTENTS

1. [CHAPTER I – INTRODUCTION](#chapter-i--introduction)
2. [CHAPTER II – LITERATURE REVIEW](#chapter-ii--literature-review)
3. [CHAPTER III – SYSTEM ANALYSIS](#chapter-iii--system-analysis)
4. [CHAPTER IV – SYSTEM DESIGN](#chapter-iv--system-design)
5. [CHAPTER V – SYSTEM TESTING](#chapter-v--system-testing)
6. [CHAPTER VI – CONCLUSION / FUTURE ENHANCEMENT](#chapter-vi--conclusion--future-enhancement)
7. [CHAPTER VII – REFERENCES](#chapter-vii--references)
8. [APPENDICES](#appendices)

# LIST OF FIGURES

| Figure | Title | Section |
|---|---|---|
| Figure 4.1 | PII Leak Hunter system architecture | 4.2 |
| Figure 4.2 | Unified ingestion and processing flow | 4.3 |
| Figure 4.3 | Detection and correlation flow | 4.4 |
| Figure 4.4 | Risk assessment and reporting flow | 4.5 |
| Figure 4.5 | Reporting and export workflow | 4.5.10 |
| Figure 4.6 | Streamlit dashboard at launch | 4.8 / A2 |
| Figure 4.7 | Streamlit uploaded-file scan and review summary | 4.8 / A2 |

# CHAPTER I – INTRODUCTION

## 1.1 Background of the Study

Modern applications produce logs, traces, support records, issue comments, cloud objects, and database exports. These operational surfaces often contain more information than intended because request payloads, user objects, exception details, environment variables, or credentials are serialized during debugging. Once a value enters a log or collaboration system, indexing, replication, retention, backup, and sharing can multiply its exposure.

PII Leak Hunter addresses this problem as a shift-left data-loss-prevention tool. It is designed to find leaks after they are emitted but before security teams must rely on manual searches across every operational system.

## 1.2 Introduction to Personally Identifiable Information

PII is information that identifies a person directly or indirectly. In this project, examples include email addresses, telephone numbers, names, dates of birth, US Social Security numbers, tax identifiers, payment cards, IBANs, routing numbers, and account numbers. Secrets are treated as a related class of sensitive data and include API keys, cloud credentials, private keys, bearer tokens, and infrastructure access material.

## 1.3 Data Exposure and Privacy Risks

Unmasked PII can enable identity theft, unwanted contact, discrimination, and regulatory non-compliance. A cloud credential or Kubernetes bearer token can enable unauthorized access. The risk is higher when entities co-occur: a name with a high-risk identifier forms an identity bundle; a secret next to PII creates a secret/PII overlap; and a masked suffix alongside the original value indicates a masking failure.

## 1.4 Problem Statement

Existing operational searches are fragmented, produce flat alerts, and frequently export raw evidence. They do not consistently inspect logs, databases, object storage, and collaboration platforms together, nor do they distinguish a low-context phone number from a paired credential bundle. Teams also need longitudinal clustering and safe exports so that triage does not create a second leak.

## 1.5 Objectives of the Project

1. Provide a unified read-only ingestion pipeline for heterogeneous operational sources.
2. Detect PII, financial identifiers, secrets, and infrastructure access material.
3. Combine regex, optional NLP, and field-name heuristics.
4. Correlate detections into meaningful composite exposures.
5. Prioritize findings with severity, exploitability, asset context, and triage buckets.
6. Export masked evidence and support CLI and Streamlit workflows.
7. Verify behaviour with automated tests and a documented security investigation.

## 1.6 Scope of the Project

The project covers local files and archives, six log providers, PostgreSQL, Snowflake, S3, and the SaaS connectors implemented under `pii_leak_hunter/sources/`. It covers single-record detection and correlation, post-detection clustering, baseline comparison, validation hooks, hunt recipes, and safe report generation.

Automated remediation, continuous SIEM operation, credential revocation, and guaranteed cross-record correlation at detection time are outside the verified scope. Remote validation behaviour was not tested against production credentials.

## 1.7 Overview of the Proposed Project

The proposed system normalizes source records, scans them with a common detection engine, correlates detections, enriches findings, validates candidate secrets, groups exposures, and exports safe artifacts. Both the CLI and Streamlit interface use the same core pipeline, reducing divergence between automated and interactive review.

## 1.8 Categories of Personally Identifiable Information

PII is not a single homogeneous data type. The operational controls required for a name are different from those required for a payment card, an authentication token, or a database connection string. The following classification is used to explain why the project combines several detection strategies.

### 1.8.1 Direct identifiers

Direct identifiers identify a person without requiring much additional context. Examples include a full name, email address, telephone number, government identifier, or customer number. A name alone may be ambiguous, but a name accompanied by a date of birth or address can become highly identifying. The field-name heuristic in PII Leak Hunter is intended for structured fields such as `full_name` and `customer_name`, where the key supplies context that free text may not provide.

### 1.8.2 Quasi-identifiers

Quasi-identifiers do not always identify a person in isolation, but can do so when combined. Dates, locations, organization names, account identifiers, and device information are examples. Operational records frequently contain several quasi-identifiers together because a log event includes request metadata, account context, and user attributes. The correlation engine is therefore important: it preserves the meaning of co-occurring detections instead of reporting each value as an unrelated match.

### 1.8.3 Financial and regulated identifiers

Payment cards, IBANs, routing numbers, tax IDs, and bank account numbers require stricter handling than ordinary diagnostic values. They are often present in payment workflows, customer-support records, or database export logs. PII Leak Hunter includes patterns for these categories and classifies combinations with names or secrets as higher-risk exposure scenarios.

### 1.8.4 Credentials and secrets

Credentials are not always PII, but they are sensitive information with direct security impact. AWS keys, API keys, private-key material, bearer tokens, Terraform tokens, database credentials, and observability tokens may enable unauthorized access. The project treats them as a related sensitive-data family so that a privacy scan can also identify operational compromise material.

### 1.8.5 Masked or transformed values

A value that appears masked is not automatically safe. For example, a record may contain `****6789` and the original account number elsewhere in the same event. A masked suffix can also allow a reviewer to correlate two records. PII Leak Hunter includes a `masking_failure` correlation rule, while the Phase 2 investigation records a limitation in the current preview-sanitization implementation.

## 1.9 Sensitive Information in Operational Logs

Operational logs are designed for diagnosis, not for long-term storage of customer records or credentials. The boundary is easy to cross because application frameworks serialize request objects, database exceptions include SQL parameters, and cloud SDKs report request metadata. A developer may add a temporary `repr(request)` statement, forget to remove it, and cause sensitive values to be copied into several downstream systems.

The following examples connect common leakage paths to implemented project capabilities.

| Operational surface | Example accidental exposure | Relevant project capability |
|---|---|---|
| Application logs | `email`, phone, or request body printed during debugging | Regex, Presidio, and field metadata detection |
| API responses | Error serializer includes customer object or bearer token | Unified record scanning and secret patterns |
| Cloud logs | AWS key material, ARN, Kubernetes endpoint, or token | Cloud and infrastructure patterns; bundle correlation |
| CI/CD output | Environment variables or Terraform tokens printed by a job | Secret patterns, safe exports, SARIF output |
| Database logs | Query parameters contain account or card data | PostgreSQL/Snowflake sources and financial patterns |
| SaaS platforms | Ticket, issue, chat, or wiki contains pasted credentials | SaaS source adapters and source context |
| Exception traces | Serialized headers, cookies, or authorization values | Token patterns and record-level correlation |

These capabilities do not prevent an application from logging a secret. They provide a detection and triage layer after the data has reached an in-scope source. Remediation remains an engineering, operations, and incident-response responsibility.

## 1.10 Practical Exposure Scenarios

### 1.10.1 Application logging

Structured logging libraries encourage key-value records, which makes analysis easier but also makes it easy to log an entire object. A record with `user_email`, `phone`, and `full_name` may appear harmless to a developer reviewing one line, yet it can represent a complete customer identity bundle when retained in a central index. The project normalizer preserves field metadata so the detection engine can use key names in addition to message text.

### 1.10.2 API and error handling

An API gateway may write an inbound request when an upstream service returns an error. The resulting record can include an authorization header, request body, and customer identifier. Because the same normalized record can contain several entity types, the correlator can elevate secret/PII overlap rather than leaving operators to infer the relationship manually.

### 1.10.3 Cloud and infrastructure telemetry

Cloud SDK exceptions, Kubernetes diagnostics, and infrastructure-as-code tools may print resource ARNs, session tokens, endpoints, or configuration fragments. A Kubernetes API endpoint beside a bearer token is materially different from an isolated hostname. The `control_plane_secret` rule captures this co-occurrence.

### 1.10.4 CI/CD and build output

Build jobs frequently echo configuration while diagnosing a failing deployment. A token may be present in a shell command, an environment dump, or a provider error. CI-friendly SARIF and severity-gated CLI exit codes allow the scanner to participate in a preventive workflow, but only if the pipeline is configured to scan the relevant artifact.

### 1.10.5 Database and SaaS records

Database audit logs and support platforms often contain legitimate business data. They cannot be treated as simple repositories of secrets because ordinary customer records may match PII patterns. Source identity, asset context, severity, and safe previews reduce the amount of raw information needed during triage.

## 1.11 Security and Regulatory Implications

The project is not a compliance certification tool. It supports privacy and security programs by providing evidence that can be reviewed against an organization's own policies. A finding can indicate a control failure, such as logging unredacted payment data, but it does not by itself establish whether a regulation has been violated.

Relevant considerations include data minimization, purpose limitation, retention control, least privilege, auditability, and incident response. PCI-oriented environments should avoid storing payment-card data in logs; privacy programs should restrict access to customer identifiers; and security teams should treat active credentials as potential incidents. These are governance interpretations, while the repository implements detection and reporting mechanics.

## 1.12 Motivation for Developing PII Leak Hunter

The motivation is the gap between an organization's security policy and the practical surfaces where data is emitted. A repository secret scanner cannot see a support ticket. A log dashboard query may not inspect a compressed archive. A DLP appliance may not understand that an AWS access key and secret key form one credential bundle. PII Leak Hunter brings these sources into one analysis vocabulary while remaining small enough to run locally or in CI.

## 1.13 Expected Outcomes

The expected outcome of a scan is not merely a list of strings. It is a set of findings that includes the source record, entity type, safe evidence, severity, exploitability context, validation metadata, and possible campaign relationship. The intended operator workflow is:

1. Find the highest-risk campaign or finding.
2. Review the masked evidence and source context.
3. Confirm whether the exposure is real and whether it is still reachable.
4. Contain or remove the source data using the organization's response process.
5. Prevent recurrence through code, configuration, and logging-control changes.

This workflow also explains why the system deliberately does not claim automatic revocation or automatic deletion of remote data.

## 1.14 Chapter Summary

This chapter established the problem domain, the categories of sensitive data, the practical leakage surfaces, and the expected role of the project. The next chapter places the implemented approach beside established detection, monitoring, DLP, and redaction techniques.

# CHAPTER II – LITERATURE REVIEW

## 2.1 Existing Approaches to PII Detection

Sensitive-data detection commonly combines deterministic patterns, statistical NLP, contextual rules, and secret-specific validators. Precision is important because noisy logs contain many ordinary numbers; recall is important because a missed credential or national identifier can be high impact.

## 2.2 Traditional Pattern-Based Detection

Traditional scanners search files or logs for known tokens and patterns. They are fast and explainable, but they usually lack source normalization, context-aware scoring, and safe evidence handling. They can also treat every match as an independent alert.

## 2.3 Regex-Based Detection

Regular expressions are well suited to structured values such as email addresses, US SSNs, cards, AWS key prefixes, JWT-like tokens, private-key headers, and provider-specific API keys. PII Leak Hunter keeps 25 compiled patterns in `detection/patterns.py`, with confidence values exposed through `iter_pattern_definitions()`. Regex alone cannot reliably identify free-text names or distinguish every numeric identifier from a trace ID.

## 2.4 NLP-Based PII Detection

Named Entity Recognition uses context to classify names, dates, organizations, and locations. It can detect free-text entities that have no stable syntax, but it requires model files and has greater runtime cost. PII Leak Hunter invokes this capability through an optional Presidio adapter and retains deterministic fallback layers.

## 2.5 Microsoft Presidio

Microsoft Presidio provides analyzer engines, recognizers, context processing, and checksum-aware identification. The project maps Presidio results for `EMAIL_ADDRESS`, `PHONE_NUMBER`, `US_SSN`, `CREDIT_CARD`, `PERSON`, and `DATE_TIME`. Phase 2 confirmed that Presidio is installed in the verification environment but inactive when no spaCy English model is installed; this fallback is silent.

## 2.6 Secret and Credential Detection

Secret detection uses prefixes, assignment context, entropy, provider-specific syntax, and pairing rules. The project includes offline checks and provider validation hooks for selected credentials. A live validation request is security-sensitive and must be treated as an external side effect; the Phase 2 report therefore records the current unconditionally invoked validation behaviour as a limitation.

## 2.7 Data Loss Prevention Concepts

The design aligns with shift-left DLP: scan early, produce CI-friendly SARIF, fail on configured severity, minimize evidence, and retain hashes instead of raw values by default. This is complementary to, rather than a replacement for, enterprise DLP, SIEM, DSPM, access control, and incident response.

## 2.8 Comparative Analysis of Existing Approaches

| Approach | Strength | Limitation | Role in this project |
|---|---|---|---|
| Regex | Fast and deterministic | Weak on unstructured names | Always-on structured detection |
| Field heuristic | Useful for `full_name`-style fields | Depends on field naming and capitalization | Secondary `PERSON` detection |
| NLP/NER | Contextual free-text recognition | Requires model and resources | Optional Presidio layer |
| Secret validator | Distinguishes syntax and possible liveness | May cause network and privacy concerns | Offline checks plus selected hooks |
| Composite correlation | Raises meaningful risk | Mostly single-record context | Five correlation rules |

## 2.9 Entropy-Based Detection

Entropy measures how varied the characters in a string are. A high-entropy value is more likely to be generated credential material than a word such as `password` or a repeated placeholder. Entropy is useful as a supporting signal because it can identify token-like values without knowing every provider's prefix. It is not sufficient as a standalone PII detector: a random identifier may be an ordinary trace ID, and a real secret may have low entropy.

The repository's validation module uses entropy in its offline syntax assessment. The result is a classification aid, not proof that a value is live. This distinction matters in academic reporting and incident response. A scanner should describe a candidate as syntactically valid or likely live only when the evidence supports that label.

## 2.10 Context-Aware Detection

Context changes both precision and priority. The value `123456789` is ambiguous in a free-form message but more meaningful under `routing_number`, `account_number`, or `ssn`. Likewise, an API key in a test fixture is not automatically equivalent to a key in a production payment service. PII Leak Hunter uses field names, source metadata, record timestamps, asset context, and co-occurrence rules to add context after the initial match.

Context should not be confused with certainty. A field named `email` may contain an example value, and a message mentioning `production` may be a test case. The system therefore keeps the detection source and context fields available for review rather than silently converting contextual hints into factual claims.

## 2.11 Data Loss Prevention Systems

Enterprise DLP systems typically apply policy to endpoints, network flows, storage, email, or cloud services. Their strengths include centralized policy, enforcement, and integration with governance processes. Their limitations for this project are scope and specialization: a DLP system may not provide repository-level source adapters, developer-friendly SARIF, or record-level composite rules tailored to operational logs.

PII Leak Hunter should be viewed as a complementary discovery tool. It can identify data already present in operational surfaces and produce artifacts for a broader DLP program. It does not replace access control, retention rules, encryption, network inspection, or legal review.

## 2.12 Security Information and Event Management Systems

SIEM platforms collect and correlate security events across an organization. Their primary focus is threat monitoring and incident detection, whereas PII Leak Hunter focuses on discovering sensitive content embedded in operational records. A SIEM may consume the project's SARIF or JSON outputs, but a content scanner can also operate before an event reaches a SIEM.

The difference is important: a SIEM rule may detect that a user accessed a log index, while this project detects that the index contains an email, an SSN, or a credential bundle. These controls can work together, but they answer different questions.

## 2.13 Log Aggregation and Monitoring Systems

Log aggregation platforms provide search, retention, dashboards, and alerting. They are valuable source systems for this project, and the provider adapters under `pii_leak_hunter/providers/` are designed to retrieve records from selected platforms. A monitoring platform typically does not know whether a field is PII, whether a redaction failed, or whether two entities form an identity bundle. PII Leak Hunter adds that content-specific analysis.

## 2.14 Correlation and Risk Prioritization

Correlation reduces alert fatigue by representing meaningful combinations. The correlation unit in this project is primarily a `LogRecord`; later analysis groups findings into clusters and campaigns. This design is deliberately transparent. The rule for a credential bundle is visible in the correlator, and the risk score can be inspected in the finding context.

Risk prioritization is a second stage. Detection asks, “Does this record contain a candidate entity?” Prioritization asks, “Which finding should an operator investigate first?” Severity, exploitability priority, score, asset context, validation classification, and blast-radius indicators contribute to the second question.

## 2.15 Safe Reporting and Redaction

Reporting is part of the security boundary. A scanner that finds secrets but exports them into an unrestricted CSV can increase risk. Safe reporting practices include omitting raw values, retaining stable hashes for grouping, limiting previews, protecting evidence archives, and recording the source without reproducing the complete record.

PII Leak Hunter implements safe-by-default writer parameters and multiple report formats. The Phase 2 finding on masked-preview context leakage shows why output safety must be tested at the boundary, not inferred from the presence of a `raw_value` flag alone.

## 2.16 Hybrid Detection Strategy

No single detection approach covers all relevant values. Regex is strong for rigid syntax; NLP is stronger for free-text names; field heuristics add structure; entropy and syntax checks help evaluate secrets; correlation provides meaning; and clustering provides longitudinal context. The combined strategy is therefore a layered architecture rather than a single classifier.

| Detection layer | Primary question | Typical false-positive source | Typical false-negative source |
|---|---|---|---|
| Regex | Does the text match a known syntax? | Trace IDs and sample values | New provider formats |
| Presidio / NER | Does context resemble a named entity? | Short or unusual names | Missing language model, terse logs |
| Field heuristic | Does a sensitive-looking field contain a value? | Misnamed fields | Unstructured messages |
| Correlation | Do entities form a risky combination? | Coincidental co-occurrence | Values split across records |
| Validation | Does a candidate have plausible syntax or liveness? | High-entropy random data | Network unavailable or unsupported provider |

## 2.17 Distinction Between Literature and Implementation

The literature concepts above explain the design space. The repository implements a selected subset: 25 compiled patterns, an optional Presidio adapter, field-name heuristics, five composite correlation families, risk scoring, clustering, safe output writers, and selected validation hooks. It does not implement every capability associated with a full enterprise DLP or SIEM product.

The distinction prevents overclaiming. For example, “context-aware detection” is a general design principle, while the project specifically implements field metadata, source context, asset enrichment, and co-occurrence correlation. “Online validation” is discussed as a security consideration, while the actual implementation has the documented AWS and Datadog paths and their limitations.

## 2.18 Literature Review Summary

The review supports a hybrid architecture with deterministic rules, optional statistical recognition, contextual correlation, and safe output handling. PII Leak Hunter's contribution is practical integration: it connects these layers to heterogeneous operational sources and presents them through an automation-oriented pipeline.

# CHAPTER III – SYSTEM ANALYSIS

## 3.1 Introduction

System analysis translates the privacy problem into functional, operational, and security requirements. The repository is organized as a Python package with separate ingestion, detection, correlation, analysis, scoring, output, CLI, and UI modules.

## 3.2 Existing System

Common alternatives are `grep`/script-based searches, provider-specific dashboards, repository secret scanners, and perimeter DLP products. These approaches are useful but normally operate on only one surface or return uncorrelated matches.

## 3.3 Disadvantages / Limitations of Existing Systems

- Fragmented visibility across logs, files, SaaS, databases, and object storage.
- Flat findings with little asset, blast-radius, or campaign context.
- Limited detection of masking failures and credential bundles.
- Unsafe raw evidence in ad-hoc exports.
- No consistent baseline or repeated-exposure comparison.

## 3.4 Proposed System

PII Leak Hunter uses one normalized pipeline and a common finding model. It reads records, detects entities, correlates composite exposures, assigns risk, maps context, validates candidate secrets, clusters repeated exposures, and writes safe reports. Read-only operation and synthetic fixtures support controlled verification.

## 3.5 Advantages of the Proposed System

The proposed system is provider-agnostic, automation-friendly, explainable, safe-export oriented, and suitable for both CI and analyst triage. Its correlation layer prioritizes combinations that have greater impact than isolated regex matches.

## 3.6 Hardware Requirements

| Component | Minimum | Recommended |
|---|---|---|
| CPU | 2 cores | 4 or more cores |
| Memory | 4 GB RAM | 8 GB RAM; more for NLP models |
| Storage | 500 MB plus input data | 2 GB plus reports and evidence |
| Network | Not required for local scans | Required only for configured remote sources/validation |

## 3.7 Software Requirements

| Software | Requirement / verified value |
|---|---|
| Operating system | macOS, Linux, or Windows with Python support |
| Python | 3.10+; Phase 2 verified 3.11.3 |
| Test runner | pytest 8.4.2 in Phase 2 |
| Core dependencies | boto3, httpx, presidio-analyzer, psycopg, streamlit, typer |
| Optional NLP model | spaCy English model such as `en_core_web_sm` |
| Package | `pii-leak-hunter` version 7.3.0 |

## 3.8 Functional Requirements

The following requirements are derived from the repository modules and CLI/UI behaviour. “Implemented” means that source code exists for the capability; it does not mean that every external provider has been exercised in this investigation.

| ID | Requirement | Implemented module or evidence |
|---|---|---|
| FR-01 | Read local text and NDJSON-style records | `loader/file_loader.py`, filesystem source |
| FR-02 | Read supported compressed artifacts | File loader and source registry |
| FR-03 | Normalize source records | `core/normalizer.py`, `core/models.py` |
| FR-04 | Detect structured PII and secrets | `detection/patterns.py`, `detection/engine.py` |
| FR-05 | Use optional NLP recognition | `detection/presidio_adapter.py` |
| FR-06 | Use field-name name heuristics | `DetectionEngine._detect_field_entities()` |
| FR-07 | Correlate risky entities per record | `correlation/correlator.py` |
| FR-08 | Add severity and exploitability context | `scoring/risk.py`, `analysis/context.py` |
| FR-09 | Validate candidate credentials | `analysis/validation.py` |
| FR-10 | Cluster repeated exposures | `analysis/clustering.py` |
| FR-11 | Compare baseline and hunt changes | `core/baseline.py`, `hunts/` |
| FR-12 | Export safe findings | `output/` writers |
| FR-13 | Provide command-line operation | `cli/main.py` |
| FR-14 | Provide interactive review | `ui/app.py`, `ui/presentation.py` |

## 3.9 Non-Functional Requirements

### 3.9.1 Security

The scanner should minimize raw evidence, use read-only access patterns, avoid unnecessary privilege, and clearly identify operations that may transmit extracted values. The current implementation satisfies some of these goals through safe writer defaults and least-privilege presets, while the Phase 2 findings identify areas requiring hardening.

### 3.9.2 Explainability

Every detection retains an entity type, source, offsets or metadata, confidence where applicable, and detection source. A reviewer can therefore distinguish a regex match from a Presidio result or a field heuristic. Composite findings retain their constituent entities.

### 3.9.3 Portability

Python 3.10+ and adapter interfaces allow the package to run across common development environments. Local scans do not require remote credentials. Optional dependencies and provider-specific credentials are resolved only when those paths are used.

### 3.9.4 Operability

The CLI exposes version identity, scan commands, recipes, output paths, and severity gates. The Streamlit UI provides a guided operator workflow. Safe outputs can be retained as CI artifacts or reviewed by analysts.

### 3.9.5 Performance

Regex and field checks are suitable for ordinary log records, while NLP and remote providers add cost. The verified local test suite completed in 3.95 seconds on the fresh run. This timing is an observation for the test suite, not a throughput guarantee for large production archives.

## 3.10 User Requirements

### 3.10.1 Security engineer

The security engineer needs to identify the highest-impact exposure, understand why it was prioritized, avoid copying raw values, and export evidence for an incident workflow. Campaign grouping, risk context, safe previews, and evidence formats address this role.

### 3.10.2 Platform or DevOps engineer

The platform engineer needs to scan logs and cloud sources with minimum credentials, identify logging regressions, and integrate checks into deployment workflows. CLI execution, source adapters, SARIF, and severity-based exit behaviour address this role.

### 3.10.3 AppSec or privacy reviewer

The reviewer needs to distinguish PII from secrets, understand masking failures, assess exposure scope, and track remediation. Correlation, source metadata, baseline comparison, and masked report outputs support this role.

### 3.10.4 Developer or researcher

The developer needs a local fixture, readable modules, and tests that reproduce behaviour without production data. The included demo fixture, pytest suite, modular package structure, and explicit investigation reports support this role.

## 3.11 System Constraints

The scanner is constrained by source access, provider rate limits, input quality, model availability, network connectivity, and the fact that correlation is primarily record-local. It does not guarantee discovery of values encoded in unsupported formats, values split over multiple records, or secrets represented by novel provider syntax.

Online validation introduces an additional constraint: scanning untrusted data can cause outbound requests if the relevant validation paths are reached. This is documented as a current security concern and should be considered before deployment in a restricted environment.

## 3.12 Assumptions and Dependencies

The design assumes that source adapters return records that can be normalized, that credentials are supplied through an approved configuration mechanism, and that operators understand the difference between candidate detection and confirmed compromise. Presidio analysis assumes a compatible analyzer installation and spaCy language model. Database and cloud sources require their provider libraries and permissions.

## 3.13 Existing-System versus Proposed-System Comparison

| Concern | Typical fragmented approach | PII Leak Hunter |
|---|---|---|
| Source coverage | One dashboard or script at a time | Common source and provider interfaces |
| Detection | Single regex or platform query | Regex, optional NLP, field heuristic |
| Risk | Flat match count | Severity, priority, score, context |
| Correlation | Manual analyst inference | Five record-level composite rules |
| Longitudinal view | Separate exports | Clusters, baselines, hunt diffs |
| Evidence | Often raw lines | Safe writers and masked previews by default |
| Automation | Manual search | CLI, CI threshold, SARIF |
| Interactive review | Provider-specific UI | Shared Streamlit workflow |

## 3.14 Traceability from Requirement to Module

Traceability reduces the risk that an academic report describes a feature that exists only in a proposal. For example, FR-07 is traceable to the `Correlator` methods, while FR-10 is traceable to the clustering module and pipeline metadata. Requirements that concern production deployment, such as full multi-user isolation or live validation safety, remain constraints or future work rather than achieved requirements.

## 3.15 Analysis Summary

The analysis identifies a feasible system boundary: a read-only, pipeline-based discovery and triage tool with adapters around operational data. The requirements are broad enough to support multiple sources but constrained enough to remain testable. Chapter IV now describes how those requirements map to the repository implementation.

# CHAPTER IV – SYSTEM DESIGN

## 4.1 Methodology Used

### 4.1.1 Overview

The implementation follows a modular, pipeline-oriented methodology: acquire, normalize, detect, correlate, enrich, validate, cluster, and export. Interfaces under `providers/` and `sources/` isolate source-specific access from detection logic.

### 4.1.2 Development Model

The project uses incremental development supported by unit tests, source investigation, runtime reproduction, and documentation. Phase 1 inspected architecture and Phase 2 exercised synthetic inputs and concurrency behaviour without changing the application.

### 4.1.3 Tools and Technologies

Python, Typer, Streamlit, Microsoft Presidio, spaCy integration, httpx, boto3, psycopg, pytest, JSON/CSV/Markdown/HTML/SARIF writers, and ZIP evidence packaging are used. Mermaid diagrams in this report describe the verified code paths.

### 4.1.4 Detection Algorithm

For each normalized record, the engine optionally calls Presidio, evaluates the compiled regex registry, and checks field metadata for name-like values. The correlator then emits individual entity findings and composite findings. Values are hashed and previews are masked for safe output.

## 4.2 System Architecture

### 4.2.1 Architecture Overview

```mermaid
flowchart TD
  A[Local files / archives / providers / sources] --> B[Loader and normalizer]
  B --> C[Unified LogRecord]
  C --> D[DetectionEngine]
  D --> D1[Presidio optional]
  D --> D2[25 regex patterns]
  D --> D3[Field-name heuristic]
  D1 --> E[Correlator]
  D2 --> E
  D3 --> E
  E --> F[Risk and asset enrichment]
  F --> G[Validation and clustering]
  G --> H[CLI / Streamlit / safe exports]
```

*Figure 4.1: PII Leak Hunter system architecture.* The diagram maps to `core/pipeline.py`, `core/scanner.py`, `detection/`, `correlation/`, `scoring/`, `analysis/`, `output/`, `cli/`, and `ui/`.

### 4.2.2 Component Description

| Component | Repository location | Responsibility |
|---|---|---|
| Loader | `loader/` | Reads local and compressed file records |
| Providers | `providers/` | Retrieves records from log platforms |
| Sources | `sources/` | Retrieves database, S3, and SaaS data |
| Normalizer | `core/normalizer.py` | Converts input into `LogRecord` |
| Detection | `detection/` | Presidio, regex, and field detection |
| Correlation | `correlation/correlator.py` | Composite exposure findings |
| Analysis | `analysis/` | Context, validation, clusters, graph, timeline |
| Output | `output/` | JSON, CSV, Markdown, HTML, SARIF, ZIP |
| UI | `ui/` | Streamlit scan and review workflow |

### 4.2.3 Interface Boundaries

The architecture separates concerns at the record boundary. A provider or source is responsible for obtaining data and exposing a common record representation. The normalizer does not decide whether a value is sensitive; it preserves text, fields, source, timestamp, and asset hints. The detection engine does not retrieve remote data; it consumes normalized text and metadata. The output writers do not rescan records; they serialize the result produced by the pipeline.

This separation has two practical benefits. First, a new source can be added without rewriting every recognizer. Second, the same finding model can be displayed in the CLI, JSON, CSV, HTML, SARIF, evidence ZIP, and Streamlit interface. It also gives testing a clear boundary: source tests can use synthetic records, detection tests can use text, and output tests can inspect safe serialization.

### 4.2.4 Processing Sequence

The normal processing sequence is:

1. Resolve a local path, source URI, or provider configuration.
2. Load records from the selected adapter.
3. Normalize the source-specific record into `LogRecord`.
4. Build the searchable text and retain field metadata.
5. Run the available detection layers.
6. Convert detections into entity findings.
7. Correlate entities within the record.
8. Apply risk, asset, timeline, and validation enrichment.
9. Build clusters and optional baseline/hunt comparisons.
10. Serialize the result or present it in Streamlit.

The sequence is intentionally linear at the pipeline level. Provider-specific pagination and retries happen inside adapters, while record-level analysis remains provider-independent.

### 4.2.5 Architectural Qualities

### Modularity

The package is divided by responsibility. `providers/` and `sources/` are input boundaries; `detection/` and `correlation/` are analysis boundaries; `output/` and `ui/` are presentation boundaries. This is a maintainability choice, not an assertion that every module is independent at runtime.

### Extensibility

The source registry and provider factory allow new adapters to be selected through names or URI schemes. A new pattern can be added to the pattern registry and associated with an entity tag. A new output format can consume the `ScanResult` without changing detection logic.

### Safety by default

Writers receive an `include_values`-style control and the CLI exposes raw-value output as an explicit unsafe option. The intended default is that `raw_value` is omitted while hashes, type, severity, and masked preview remain available. The Phase 2 preview issue demonstrates that the safety boundary still needs stronger implementation and regression coverage.

### Observability

Findings carry source, record identifiers, entity types, validation metadata, and timeline or cluster summaries. These fields make it possible to explain why a result appears in a campaign and to compare later runs without copying the original sensitive value.

## 4.3 Flowchart

```mermaid
flowchart LR
  A[Source configuration] --> B[Read-only fetch]
  B --> C[Normalize record]
  C --> D[Detect entities]
  D --> E[Correlate within record]
  E --> F[Score and enrich]
  F --> G[Validate and cluster]
  G --> H[Export / triage]
```

*Figure 4.2: Unified ingestion and processing flow.*

### 4.3.1 Local File Ingestion

The local path is the most reproducible input route. The filesystem source and file loader inspect the supplied path, read supported text or structured records, and expose a collection that can be passed to the pipeline. The demo fixture `fixtures/demo_logs.ndjson` is intentionally synthetic so it can be used in tests and screenshots without handling production data.

The local workflow is useful for exported logs, CI artifacts, incident bundles, and compressed archives. It also provides a controlled way to test the detector independently of network credentials. A local scan still needs evidence handling: a fixture or exported archive can contain real values, so safe output defaults remain important.

### 4.3.2 Compressed File Ingestion

Compressed input is handled at the loader/source boundary rather than in the detection engine. This means the scanner sees the same logical record regardless of whether it originated in a plain file or a compressed artifact. Decompression increases the temporary data-handling responsibility of the operator; it does not make the content less sensitive.

The report does not claim that every compression format is supported. The supported behaviour is the behaviour exposed by the repository's file loader and source registry. Unsupported extensions should be treated as an input error rather than silently interpreted as plain text.

### 4.3.3 Log Provider Integration

The provider package contains adapters for Coralogix, AWS CloudWatch, Datadog, Dynatrace, Splunk, and New Relic. Provider factories resolve a provider name and construct a client using configured credentials and region or endpoint information. Each adapter is responsible for provider-specific query syntax, pagination, and response conversion.

The central pipeline does not need to understand whether a record came from CloudWatch or a local file. It receives normalized records and processes them identically. This reduces duplicate detection behaviour and allows the same risk and output path to be used for remote and local scans.

### 4.3.4 SQL Data Sources

The source package includes PostgreSQL and Snowflake modules. Database sources are potentially high-value because query results, audit messages, and exception records can include customer or financial data. Read-only access and narrowly scoped queries are therefore appropriate operational controls. The report describes connector availability but does not claim that live database access was exercised in Phase 2.

### 4.3.5 Object Storage

The S3 source provides a path for scanning objects that contain logs, exports, or evidence packages. Object storage adds concerns such as object size, pagination, access policy, versioning, and retention. The scanner's record model remains the same after the adapter has read and normalized the object contents.

### 4.3.6 SaaS Sources

The repository includes source adapters for collaboration, documentation, ticketing, workspace, and support platforms, including GitHub, Slack, Jira, Confluence, Azure DevOps, Google Workspace, Monday, Teams, Zendesk, Notion, and ServiceNow. These sources illustrate why source-agnostic scanning is useful: a secret pasted into a ticket or an issue comment may be outside traditional log-monitoring controls.

### 4.3.7 URI-Driven Source Registration

URI-driven source selection allows a target such as a path or a provider-specific URI to be resolved by the source registry. The registry centralizes scheme recognition and adapter construction. It also provides a natural place to reject unsupported targets before any data is fetched.

### 4.3.8 Normalization into `LogRecord`

Normalization is the contract between ingestion and analysis. A `LogRecord` contains a stable record identifier, source identity, text or structured fields, timestamp information where available, and metadata used by asset/context analysis. Normalization should preserve information useful for audit without copying more raw data than necessary.

The normalizer also determines how structured fields are represented to the detector. A field such as `full_name` can be retained as metadata while the message is scanned as text. This supports the field heuristic without requiring every source adapter to implement its own name-recognition logic.

### 4.3.9 Ingestion Failure Handling

Remote sources can fail due to invalid credentials, timeouts, provider throttling, malformed responses, or missing permissions. These failures must remain distinguishable from a clean scan with zero findings. The CLI catches errors at the command boundary and reports them as errors; a production deployment should additionally record provider status and retry policy without exporting credentials or full response bodies.

### 4.3.10 Ingestion Data-Flow Table

| Stage | Input | Transformation | Output |
|---|---|---|---|
| Source selection | Path, URI, or provider name | Resolve adapter | Source object |
| Fetch/load | Files, API responses, DB rows, objects | Read or paginate | Raw source records |
| Normalization | Source-specific record | Map fields and source metadata | `LogRecord` |
| Text preparation | Record text and fields | Create scanable representation | Text plus field metadata |
| Analysis hand-off | Normalized record | Pass to `Scanner` | Findings and metadata |

The design deliberately keeps source acquisition separate from detection. This allows the same synthetic record to be used to test correlation and scoring without making network calls.

## 4.4 Module Design

```mermaid
flowchart LR
  A[PresidioAdapter] --> D[DetectionResult]
  B[PATTERNS] --> D
  C[looks_like_name] --> D
  D --> E[Correlator]
  E --> F[Finding]
  F --> G[Risk score]
  F --> H[Masked output]
```

*Figure 4.3: Detection and correlation flow.* The five composite types are `masking_failure`, `identity_bundle`, `secret_pii_overlap`, `credential_bundle`, and `control_plane_secret`.

### 4.4.1 Detection Result Representation

The detector produces `DetectionResult` objects. Important fields include the entity type, start and end offsets, confidence score, value hash, masked preview, raw value when still inside the protected in-memory result, optional field name, detection source, and tags. The offsets allow the correlator and masking utilities to relate a result to its source text; the type and tags allow scoring and export layers to remain independent of the recognizer implementation.

The presence of a raw value in an in-memory object should not be interpreted as permission to export it. Output writers receive an explicit inclusion control. This separation is necessary because correlation and validation may require the value while report consumers should normally receive only a hash or masked representation.

### 4.4.2 Regex Pattern Registry

`detection/patterns.py` defines the compiled `PATTERNS` mapping and entity groups used by the correlator. The registry contains PII, financial, generic secret, cloud secret, and infrastructure identifier families. `custom_recognizers.py` exposes pattern definitions with confidence values so the detection engine can iterate over a common representation.

Pattern compilation at module load time avoids repeatedly compiling the same expression for each record. The trade-off is that a pattern must be reviewed carefully: an overly broad expression may create alert volume, while an overly narrow expression may miss a provider variant. The confidence value is a detection signal and not a guarantee that the value is genuine.

### 4.4.3 Presidio and spaCy Integration

`PresidioAdapter` checks whether the analyzer package and a supported spaCy English model are available before building an analyzer engine. If available, it requests the configured entity types and maps the result into the project's detection representation. If the model is absent, the adapter returns no Presidio matches and the other layers continue.

This fallback preserves local operation, but it can be surprising to an operator because the system may appear healthy while free-text NER is inactive. Phase 2 reproduced this behaviour and recommended exposing detector health in CLI and UI summaries. Installing a model can improve name and contextual detection, but it also introduces model version and resource-management considerations.

### 4.4.4 Field-Name Heuristics

The field heuristic checks whether a field name contains `name` and whether the value resembles two to four capitalized words. It is intentionally conservative and explainable. It can detect a structured `full_name` that a terse log message would not reveal to an NER model, but it can miss lowercase or culturally varied names and may depend on the source preserving field metadata.

### 4.4.5 Detection Processing Steps

The actual detection path can be described as follows:

1. Create a `PresidioAdapter` during engine construction.
2. Analyze text through Presidio when the adapter can build an engine.
3. Iterate over `iter_pattern_definitions()` and run each compiled pattern.
4. De-duplicate matching entity/offset combinations where the implementation applies the same key.
5. Inspect field metadata for name-like values.
6. Build `DetectionResult` objects with hashes, previews, source labels, and tags.
7. Sort results by source-text position and entity type.

### 4.4.6 Correlation Unit and Rule Semantics

The correlator first converts each detection into an `entity_detection` finding. It then evaluates masking failures, identity bundles, secret/PII overlap, AWS credential bundles, and Kubernetes control-plane bundles. These rules use the detections already produced for the record; they do not independently fetch source data or perform a second NLP pass.

### Masking failure

The correlator extracts masked-tail candidates such as the last digits of `****1234`. It compares those candidates with the last four digits of selected high-risk detections in the same record. A match yields a `masking_failure` finding. The rule is evidence of co-occurrence, not proof of how the masking bug was introduced.

### Identity bundle

An identity bundle requires a `PERSON` detection and a high-risk entity in the same record. The finding retains the first matching person and high-risk item as its representative entities. This is a prioritization signal; it does not attempt to determine whether the person and identifier belong to the same real-world individual beyond their record co-occurrence.

### Secret/PII overlap

The secret/PII rule requires at least one secret entity and at least one non-secret PII entity. It represents a record where a credential and personal data share an exposure surface. Such a record may warrant a broader incident review because it combines account-compromise potential with privacy impact.

### Credential bundle

The AWS bundle rule requires both `AWS_ACCESS_KEY_ID` and `AWS_SECRET_ACCESS_KEY`. Session-token detections can be included as bundle members. A pair is more operationally significant than one isolated candidate, although liveness still requires validation and provider-side investigation.

### Control-plane secret

The Kubernetes rule requires both a bearer token and API server endpoint. The endpoint provides target context and the token provides authentication material. This is a useful example of why infrastructure identifiers and secrets should be correlated rather than treated as unrelated low-level matches.

### 4.4.7 Correlation Output

Composite findings carry a type, source, record identifier, safe summary, constituent entities, and context. Risk scoring later changes the initially constructed severity according to the finding type and entities. This staged design lets the correlator remain focused on relationships while the scoring module remains focused on priority.

## 4.5 Implementation

`core/pipeline.py` coordinates scanning and output metadata. `core/scanner.py` handles per-record detection and enrichment. `detection/engine.py` invokes available recognizers; `correlation/correlator.py` groups detections; `scoring/risk.py` assigns severity, priority, exploitability score, and triage bucket. The CLI is defined in `cli/main.py`; the interactive workflow is defined in `ui/app.py` and `ui/presentation.py`.

```mermaid
flowchart TD
  A[Finding] --> B[Severity]
  B --> C[Exploitability priority and score]
  C --> D[Asset / source context]
  D --> E[Validation result]
  E --> F[Campaign / baseline comparison]
  F --> G[JSON CSV Markdown HTML SARIF ZIP]
```

*Figure 4.4: Risk assessment and reporting flow.*

### 4.5.1 Risk Assessment Model

The risk layer separates several related concepts. Severity describes the impact class assigned to a finding. Exploitability priority (`P0` through `P4`) expresses how urgently an operator should investigate. The exploitability score is a numeric value used to order or summarize findings. The triage bucket translates the result into an operational queue such as immediate action or backlog.

These values should be read together. A generic low-severity entity may receive a different priority from a credential bundle, while a context field can influence exploitability. The Phase 2 investigation found that a standalone `API_KEY` retained P2 priority but fell through to low severity and score 25, and that asset context was added after scoring. This is why the report treats risk assessment as a verified implementation with a documented defect rather than an infallible risk oracle.

### 4.5.2 Synthetic Risk Example

Consider three synthetic records:

| Record | Detections | Finding | Observed interpretation |
|---|---|---|---|
| R1 | One generic `API_KEY` | `entity_detection` | Low / score 25 in Phase 2 reproduction |
| R2 | API key plus email | `secret_pii_overlap` | Critical / score 95 / immediate triage |
| R3 | AWS access key plus AWS secret | `credential_bundle` | Critical / P0 / score 100 |

The example illustrates why correlation matters. R1 may need review but has less evidence of immediate combined impact. R2 joins personal data and credential material. R3 contains the two members of a cloud credential pair. The values are synthetic and the table documents observed project behaviour, not a claim that every key is active.

### 4.5.3 Asset Context and Blast Radius

Asset context maps a finding to hints such as service, project, environment, provider family, or source. Blast radius summarizes how widely an exposure appears or how many related records and assets are involved. These fields are especially useful for repeated leaks: a single finding in a test fixture is different from the same hash appearing across several production services.

The order of enrichment matters. If scoring runs before asset context is available, context-dependent bonuses cannot be applied. Phase 2 identified this ordering defect in `Scanner.scan_record()`. A future implementation should construct the full context first, then calculate severity and exploitability values from the complete finding state.

### 4.5.4 Secret Validation

The validation engine provides two broad classes of checks.

### Offline validation

Offline validation checks provider-specific syntax, prefixes, expected lengths, token segments, entropy, and pairing. It does not transmit the candidate. It is safer for untrusted input and useful for filtering placeholders, but it cannot prove liveness.

### Online validation

The current implementation includes AWS STS and Datadog validation paths. AWS uses a short-timeout STS identity request for paired credentials. Datadog uses an HTTP validation endpoint for a Datadog key. These operations may transmit extracted candidate values to external services and can be affected by DNS, TLS, timeout, proxy, or provider errors.

The Phase 2 report found that validation is instantiated and invoked during the pipeline and that the Datadog request lacks equivalent exception handling. The recommended design is an explicit opt-in such as `validate_live=False` by default, clear operator consent, redacted evidence, and consistent transport-error classification.

### 4.5.5 Exposure Clustering

The clustering module groups findings using stable characteristics such as entity type, value hash, source, and contextual identifiers. The resulting `ExposureCluster` provides a campaign-level view of repeated exposure. It allows a reviewer to ask whether one secret appears in multiple records, whether a finding spread between assets, and whether a campaign is new or already known.

Clustering is distinct from correlation. Correlation asks whether entities appear together in one record. Clustering asks whether findings across records are related. This distinction avoids claiming cross-record semantics at the detector stage while still supporting longitudinal investigation afterward.

### 4.5.6 Baseline Comparison and Diff Signatures

Baseline artifacts capture a prior result so a later run can be compared. Hunt artifacts and diff signatures extend this idea by tracking changes in hashes, entity types, source, asset, priority, severity, provider family, validation class, and campaign counts. The CLI reports 80 hunt diff signature families.

The baseline design supports two operational uses. A team can keep only new findings in a CI run, or it can compare a full later result against the prior state to identify disappearance, spread, and context drift. A baseline is evidence of comparison, not proof that an older exposure was remediated; source retention and sampling still matter.

### 4.5.7 Reporting Formats

| Format | Primary use | Data-protection consideration |
|---|---|---|
| JSON | Machine-readable pipeline result | Omit raw values by default; preserve structured context |
| CSV | Spreadsheet and triage import | Flat rows can be copied widely; keep preview masked |
| Markdown | Human-readable review | Suitable for code review and investigation notes |
| HTML | Static audit report | Protect the generated file and any embedded evidence |
| SARIF | CI/code-scanning ingestion | Use identifiers and safe messages rather than secrets |
| Evidence ZIP | Bundled investigation artifact | Treat as sensitive; control access and retention |

### 4.5.8 Safe Export Defaults

The writer functions accept a flag controlling raw-value inclusion. With safe defaults, a finding contains a stable value hash, masked preview, entity type, source, severity, and context. A hash can support grouping without allowing a reader to reconstruct the original value. It should still be protected because stable identifiers reveal repeated exposure relationships.

The current masking implementation sanitizes the preview through the regex registry. Phase 2 demonstrated why that is not equivalent to masking every detected entity: a `PERSON` result may not have a regex, and truncation can break a regex match. A safer future algorithm would mask all known spans in the complete source text before selecting a preview window.

### 4.5.9 Finding Identifiers and HMAC-Based Hashing

The hashing service produces stable, non-raw identifiers for sensitive values. HMAC-based hashing is preferable to an unkeyed digest when a deployment needs resistance to offline dictionary matching by external readers. The key must be managed separately from the exported reports, and rotating it changes the ability to compare values across runs.

The project uses hashing to support correlation and safe display, not as encryption. A hash is not reversible encryption and does not remove the need for access control. The source text remains sensitive while it is in memory and while it is being read from an input source.

### 4.5.10 Reporting Workflow

```mermaid
flowchart LR
  A[ScanResult] --> B[Filter by recipe/baseline]
  B --> C[Safe serialization]
  C --> D[JSON / CSV / Markdown]
  C --> E[HTML / SARIF]
  C --> F[Evidence ZIP]
  D --> G[CLI or Streamlit download]
  E --> G
  F --> G
```

*Figure 4.5: Reporting and export workflow.* The result is filtered or compared before serialization, so a report writer does not independently decide which findings are in scope.

## 4.6 Database and Data Source Design

The project does not require an internal application database for the local scan path. Input adapters represent PostgreSQL, Snowflake, S3, log providers, and SaaS platforms as source iterators. Findings are held in the pipeline result and serialized by output writers. Baseline and hunt artifacts provide comparison across runs.

## 4.7 Project Structure

```text
pii_leak_hunter/
  analysis/       clustering, context, graph, timeline, validation
  cli/            Typer command-line interface
  core/           models, normalizer, pipeline, scanner
  correlation/    composite finding logic
  detection/      patterns, engine, Presidio adapter
  loader/         local file loading
  output/         JSON, CSV, Markdown, HTML, SARIF, ZIP
  providers/      remote log platforms
  scoring/        risk and prioritisation
  sources/        databases, S3, and SaaS
  ui/             Streamlit application and presentation
```

## 4.8 User Interface Design

The Streamlit console displays the project version and repository, accepts session-scoped source credentials, supports file upload, exposes a raw-value warning, and provides scan/review/report areas. Figure 4.6 is a genuine capture of the application launch state using the repository's `ui/app.py`; it contains no real credentials or production data.

![Figure 4.6: Streamlit dashboard launch state](assets/streamlit-dashboard.png)

![Figure 4.7: Streamlit uploaded-file scan and review summary](assets/streamlit-scan-results.png)

*Figure 4.7: Genuine screenshot supplied for the project documentation. It shows `demo_logs.ndjson` uploaded and scanned, the completed scan status, and the review summary with critical, high, medium, and low finding counts.*

## 4.8.1 Session Configuration

The sidebar exposes the project version, repository link, hunt signature count, raw-value display controls, and optional hunt recipe. Credentials entered in the application are described as session-only. The interface also includes a warning for unsafe export values. These controls improve operator awareness, but a checkbox is not a substitute for secure backend configuration; the process-global environment mutation finding remains relevant to concurrent sessions.

## 4.8.2 Source Selection and Scan Initiation

The main area separates provider scans, platform and target scans, local files, and least-privilege guidance. A provider scan can use a provider selector and connection details. The Files tab accepts a synthetic or operational artifact and starts a scan through the same pipeline used by the CLI. The supplied uploaded-file screenshot demonstrates this path with `demo_logs.ndjson`.

## 4.8.3 Findings Overview

After a scan, the dashboard reports the source, number of records, total findings, and severity counts. The summary creates a first triage surface: critical findings can be investigated before lower-severity entity matches. The counts in the supplied screenshot match the local fixture scan: 4 critical, 0 high, 5 medium, and 1 low.

## 4.8.4 Grouped Campaigns and Details

Campaigns group related findings so an analyst can investigate one repeated exposure rather than every row independently. Details expose finding type, entity information, validation and context metadata, and where available an exposure graph. The UI's grouped presentation is a view over pipeline output; it does not change the underlying detection semantics.

## 4.8.5 Report Exports

The reports area exposes downloads for the result formats implemented by the output package and related baseline/hunt artifacts. The exact availability of a button depends on scan state and selected options. This report claims only the report writers and buttons present in the repository; it does not claim that a live provider scan or every remote export path was exercised in Phase 2.

### 4.8.6 Module Responsibility Detail

| Directory / file | Responsibility | Relationship to pipeline |
|---|---|---|
| `core/models.py` | `LogRecord`, `DetectionResult`, `Finding`, `ScanResult` data models | Shared contract between modules |
| `core/normalizer.py` | Converts source records into normalized records | Runs before detection |
| `core/pipeline.py` | Coordinates scanning, validation, timeline, clustering | Main orchestration layer |
| `core/scanner.py` | Runs record-level detection and enrichment | Calls engine/correlator/scoring |
| `loader/file_loader.py` | Reads local file content | Local input path |
| `providers/` | Log-platform clients and factory | Remote log input |
| `sources/` | URI, database, S3, and SaaS adapters | Source input |
| `detection/` | Patterns, custom recognizers, Presidio adapter | Produces detections |
| `correlation/` | Composite exposure rules | Produces related findings |
| `scoring/` | Severity and exploitability rules | Prioritizes findings |
| `analysis/` | Context, validation, timeline, clustering, graph | Adds investigation metadata |
| `output/` | Report writers and evidence packaging | Serializes results |
| `cli/` | Typer commands and exit policy | Automation interface |
| `ui/` | Streamlit app and presentation | Interactive interface |
| `security/` | Least-privilege presets | Guidance and validation |
| `hunts/` | Recipes and diff signatures | Targeted and longitudinal analysis |

### 4.8.7 Algorithmic Workflows

The following pseudocode is intentionally close to the repository's sequence and avoids claiming algorithms that are not present.

#### 4.8.7.1 Scanning workflow

```text
function run(records, source, metadata):
    findings = []
    for record in records:
        findings += scanner.scan_record(record)
    result = ScanResult(findings, count(records), source, metadata)
    result = apply_recipe(result, optional_recipe)
    result.metadata.validation_summary = validate_entities(result.findings)
    result.metadata.timeline_summary = build_timeline(result.findings)
    result.metadata.cluster_summary = cluster_findings(result.findings)
    return result
```

The actual pipeline also constructs default scanner and validation-engine instances in `__post_init__`. The pseudocode highlights the ordering relevant to analysis: per-record findings are assembled before aggregate metadata is created.

#### 4.8.7.2 Detection workflow

```text
function detect(text, fields):
    detections = []
    for presidio_match in presidio.analyze(text):
        append DetectionResult(source="presidio")
    for definition in pattern_definitions:
        for match in PATTERNS[definition.type].finditer(text):
            append DetectionResult(source="regex")
    for field_name, value in fields:
        if field_name contains "name" and looks_like_name(value):
            append DetectionResult(type="PERSON", source="field-heuristic")
    return sort_by_position_and_type(detections)
```

The implementation attaches hashes, masked previews, tags, and optional field names while constructing each result.

#### 4.8.7.3 Correlation workflow

```text
function correlate(record, text, detections):
    findings = one_entity_finding_per_detection(detections)
    findings += masking_failure_rules(record, text, detections)
    findings += identity_bundle_rules(record, detections)
    findings += secret_pii_overlap_rules(record, detections)
    findings += credential_bundle_rules(record, detections)
    findings += control_plane_rules(record, detections)
    return findings
```

Each composite rule is evaluated against detections from the same normalized record. Cross-record grouping is performed later by clustering and timeline analysis.

#### 4.8.7.4 Risk assessment workflow

```text
function enrich(finding, record):
    add_record_timestamp_and_entity_context(finding)
    add_asset_context(record, finding)
    assign_severity(finding)
    assign_exploitability_priority(finding)
    compute_exploitability_score(finding)
    assign_triage_bucket(finding)
    return finding
```

The ordering shown here is the recommended target ordering. Phase 2 source inspection found that the current scanner scores before asset context enrichment, which is why the report documents the defect rather than presenting this pseudocode as the exact current ordering.

#### 4.8.7.5 Export workflow

```text
function export(result, format, include_values=False):
    safe_result = apply_baseline_or_recipe(result)
    if not include_values:
        remove raw_value from serialized entities
    serialize(safe_result, format)
```

The actual output modules differ by format, but they consume the same result object and receive the raw-value policy from the caller.

### 4.8.8 Chapter IV Summary

The system design demonstrates how heterogeneous inputs become normalized records, how layered detection becomes correlated findings, how findings acquire risk and campaign context, and how the same result is presented through CLI, reports, and Streamlit. The design also makes the security findings understandable: masking, scoring order, optional NLP status, session configuration, and online validation all sit at boundaries where a seemingly safe component can influence the complete workflow.

## 4.9 Testing

The repository contains tests for CLI behaviour, cloud secrets, masking, outputs, pipeline flow, providers, SaaS sources, database/file sources, UI helpers, and workflow features. The Phase 2 baseline records 65 collected and 65 passed in 6.58 seconds. A current rerun in this workspace produced 65 passed in 3.95 seconds.

## 4.10 Security Considerations

Safe exports omit `raw_value` by default and retain hashes and masked previews. The implementation also includes least-privilege guidance and read-only provider patterns. However, the Phase 2 investigation found that masked previews may leak neighbouring values, the UI defaults to showing raw values in the GUI, validation can make outbound requests, and process-global environment mutation can interfere across concurrent Streamlit sessions. These are documented limitations, not fixed defects.

# CHAPTER V – SYSTEM TESTING

## 5.1 Introduction

Testing combines automated repository tests, synthetic pipeline scans, source inspection, and controlled runtime reproductions. No real PII or production credential was used in Phase 2.

## 5.2 Objectives of System Testing

The objectives were to verify ingestion and detection, confirm output formats, exercise CLI/UI helpers, measure baseline test health, and distinguish passing tests from security issues that the test suite does not cover.

## 5.3 Types of System Testing

Unit, integration, functional, regression, security, runtime, UI-helper, and end-to-end-style fixture testing are represented in the repository or investigation evidence.

## 5.3.1 Testing Strategy

The strategy uses three evidence levels. Automated tests exercise deterministic module behaviour with mocked providers and temporary files. Fixture scans exercise the assembled pipeline with synthetic records. Phase 2 investigation probes inspect source ordering and reproduce behaviours that ordinary tests did not cover, including concurrent environment mutation and masked-preview leakage.

This layered strategy is appropriate for a tool that combines local code with external services. Provider tests should not require production networks; source tests can use mocked responses; and security reproductions should use synthetic values. A green unit suite is necessary but not sufficient to establish safe operation.

## 5.3.2 Unit Testing

Unit-level tests cover masking, hashing, pattern detection, models, CLI helpers, source construction, and UI presentation helpers. `tests/test_masking.py` checks preview and digit behaviour, while `tests/test_ui.py` checks filtering, environment restoration, and finding-row display. These tests validate small contracts and make regressions inexpensive to detect.

## 5.3.3 Integration Testing

Integration tests join modules around a controlled boundary. `tests/test_pipeline.py` checks composite findings through the pipeline. `tests/test_outputs.py` verifies that output writers receive findings and mask values by default. `tests/test_workflow_features.py` combines baseline, clustering, timeline, graph, recipe, hunt, and evidence-pack components.

## 5.3.4 CLI Testing

`tests/test_cli.py` exercises local scan output generation, threshold exit behaviour, provider configuration errors, custom filters, unified target paths, and the version surface. These tests are important because command-line behaviour is an external contract: a caller may depend on a threshold exit code to fail a CI job when a critical finding is present.

## 5.3.5 Provider Testing

`tests/test_provider.py` covers provider-specific request and response behaviour without requiring live credentials. Examples include CloudWatch log-group scanning, Coralogix DataPrime and archive fallbacks, Datadog logs-list requests, Dynatrace pagination, Splunk export parsing, and New Relic NRQL construction. These tests verify adapter contracts while keeping network effects controlled.

## 5.3.6 Source Testing

`tests/test_sources.py` covers directory and compressed-file loading, PostgreSQL source construction, and S3 prefix scanning. `tests/test_saas_sources.py` exercises the implemented SaaS adapters, including ServiceNow, Notion, Confluence, Jira, Azure DevOps, GitHub, Zendesk, Snowflake, Slack, Google Workspace, Monday, and Teams. The tests prove adapter-level behaviour; they do not imply production access to those services was performed.

## 5.3.7 Pipeline Testing

Pipeline tests verify that records flow through detection, correlation, risk enrichment, validation metadata, timelines, and clusters. Cloud-specific tests cover AWS credential bundles and Kubernetes control-plane secrets. The fixture scan supplies a practical end-to-end example with four records and ten findings shown in the supplied Streamlit screenshot.

## 5.3.8 Output and Export Testing

Output tests confirm that JSON, CSV, Markdown, HTML, SARIF, and evidence-pack paths produce expected structures and omit raw values under safe defaults. Workflow tests additionally verify evidence ZIP members, baseline payloads, hunt artifacts, HTML risk context, and exposure graphs. Output testing is a security control because serialization is where sensitive values can be copied into durable artifacts.

## 5.3.9 Masking Testing

The repository tests basic masking and stable hash behaviour. Phase 2 extended this with synthetic neighbouring-context probes that exposed a gap: masking the selected span does not guarantee that every sensitive value in the preview window is masked. This distinction explains why the test suite can pass while the security investigation identifies a runtime issue.

## 5.3.10 Workflow Testing

Workflow tests cover baseline marking, evidence packs, least-privilege output, hunt artifacts, recipes, repeated-hash grouping, timeline enrichment, asset mapping, diff signatures, and graph links. These are higher-level behaviours that connect otherwise separate modules and are important for the project's triage objective.

## 5.3.11 UI Testing

The UI smoke test uses controlled Streamlit rendering and helper-level tests rather than a full browser load test. It verifies presentation and environment restoration behaviour. The supplied dashboard screenshots provide visual evidence for launch and uploaded-file review, but screenshots alone do not prove concurrency safety or every report-download path.

## 5.3.12 Security Testing

Security testing included safe-output inspection, source-level review, synthetic reproduction of masking and scoring issues, Presidio availability checks, controlled two-thread environment tests, and validation-path inspection. Live AWS and Datadog calls were not made, so the report distinguishes reproduced local behaviour from unverified production endpoint behaviour.

## 5.4 System Testing Process

1. Inspect implementation and configuration.
2. Run the complete pytest suite.
3. Scan the synthetic `fixtures/demo_logs.ndjson` file.
4. Inspect JSON/CSV safe-export behaviour.
5. Reproduce Presidio, masking, scoring, concurrency, and validation cases.
6. Record evidence, scope, and limitations without modifying source code.

## 5.4.1 Test Environment

| Item | Value |
|---|---|
| Python | 3.11.3 |
| pytest | 8.4.2 |
| Project version | 7.3.0 |
| Operating mode | Local virtual environment |
| Test data | Synthetic repository fixture and synthetic probe values |
| Network credentials | None used for Phase 2 evidence |
| Full-suite baseline | 65 collected, 65 passed |
| Phase 2 documented duration | Approximately 6.58 seconds |
| Fresh rerun duration | 3.95 seconds |

The two durations are retained because they refer to different executions. Runtime can vary with environment, cache state, and process startup. The test count and pass status are the stable verification facts.

A later validation invocation after the documentation expansion also passed all 65 tests, completing in 6.65 seconds. This confirms that the suite remains green while illustrating why execution time is reported as an observation rather than a fixed performance guarantee.

## 5.4.2 Test Execution Results

The fresh command was:

```text
.venv/bin/pytest -q
.................................................................        [100%]
65 passed in 3.95s
```

The local fixture command produced:

```text
Scanned 4 record(s) from fixtures/demo_logs.ndjson.
Findings: critical=4, high=0, medium=5, low=1
```

The supplied Streamlit scan screenshot reports the same fixture-level summary. These outputs establish that the tested local path is functional; they do not establish that remote sources are reachable or that the five security findings are resolved.

## 5.4.3 Detailed Test Case Documentation

The table below derives cases from actual test functions and observed runtime evidence. “Pass” means the stated test or reproduction completed as expected. A security finding can coexist with a passing test when the test verifies the current contract rather than the desired hardened behaviour.

| ID | Module / test | Objective | Input or condition | Expected result | Actual result | Status |
|---|---|---|---|---|---|---|
| TC-01 | `test_cli.py::test_scan_file_generates_outputs_and_threshold_exit` | Verify CLI output and threshold | Demo file, JSON/CSV, critical threshold | Files generated and threshold handled | Passed in suite | Pass |
| TC-02 | `test_cli.py::test_cli_version_surface_is_visible` | Verify operator identity | `--version` | Version, repo, signature count shown | Shown as v7.3.0 and 80 families | Pass |
| TC-03 | `test_sources.py::test_build_source_loads_directory_and_compressed_files` | Verify local source loading | Directory and compressed fixture | Records loaded through source builder | Passed in suite | Pass |
| TC-04 | `test_pipeline.py::test_pipeline_detects_composite_findings` | Verify composite path | Synthetic record with related entities | Composite findings created | Passed in suite | Pass |
| TC-05 | `test_cloud_secrets.py::test_pipeline_detects_cloud_credential_bundle_and_metadata` | Verify cloud bundle | AWS access/secret candidates | Bundle and metadata present | Passed in suite | Pass |
| TC-06 | `test_cloud_secrets.py::test_pipeline_detects_kubernetes_control_plane_secret` | Verify control-plane rule | K8s endpoint and bearer token | Control-plane finding created | Passed in suite | Pass |
| TC-07 | `test_outputs.py::test_output_writers_mask_values_by_default` | Verify safe serialization | Finding with sensitive value | Raw values absent by default | Passed in suite | Pass |
| TC-08 | `test_masking.py::test_masking_preview_and_digits` | Verify basic masking | Synthetic sensitive text | Preview masked and digits extracted | Passed in suite | Pass |
| TC-09 | `test_masking.py::test_hashing_and_mask_candidates_are_stable_per_run` | Verify stable grouping | Repeated synthetic value | Hash/candidate behaviour stable | Passed in suite | Pass |
| TC-10 | `test_provider.py::test_coralogix_provider_uses_dataprime_query_endpoint` | Verify provider request | Mock Coralogix response | DataPrime request parsed | Passed in suite | Pass |
| TC-11 | `test_provider.py::test_dynatrace_provider_uses_next_page_key` | Verify pagination | Mock next-page response | Next page requested | Passed in suite | Pass |
| TC-12 | `test_saas_sources.py::test_github_source_scans_issues_comments_and_review_comments` | Verify SaaS aggregation | Mock GitHub records | Bodies and comments scanned | Passed in suite | Pass |
| TC-13 | `test_workflow_features.py::test_baseline_marks_existing_and_new_findings` | Verify baseline comparison | Prior and new results | Existing/new state assigned | Passed in suite | Pass |
| TC-14 | `test_workflow_features.py::test_evidence_pack_zip_contains_expected_files` | Verify evidence packaging | Synthetic result | ZIP has expected safe members | Passed in suite | Pass |
| TC-15 | `test_workflow_features.py::test_exposure_graph_links_sources_records_findings_and_entities` | Verify graph relationships | Synthetic findings | Nodes and links generated | Passed in suite | Pass |
| TC-16 | `test_ui.py::test_ui_render_smoke` | Verify UI smoke path | Mocked UI environment | Render completes | Passed in suite | Pass |
| TC-17 | Phase 2 Presidio probe | Verify optional model behaviour | spaCy installed, model absent | Adapter inactive without exception | Reproduced | Finding |
| TC-18 | Phase 2 masking probe | Verify neighbour safety | Synthetic person/secret/email context | All sensitive preview context masked | Leakage reproduced | Finding |
| TC-19 | Phase 2 scoring probe | Verify context order | API key with payment/production context | Context affects score | Ordering mismatch reproduced | Finding |
| TC-20 | Phase 2 environment probe | Verify concurrent isolation | Two synthetic threads | Session values isolated | Overwrite reproduced | Finding |

## 5.4.4 Coverage Interpretation

The 65 passing tests cover a broad set of modules, but coverage count is not equivalent to security assurance. The tests do not establish that a masked preview is safe for every entity type, that optional NLP is visibly healthy, that concurrent sessions isolate credentials, or that live network validation is opt-in and exception-safe. These gaps motivated Phase 2's additional probes.

## 5.5 Advantages of System Testing

System testing validates the assembled workflow rather than isolated functions. It catches interface and serialization failures and provides evidence about what an operator actually receives from a complete scan.

## 5.6 System Testing vs Integration Testing

Integration testing checks interactions between selected modules, such as a provider and normalizer. System testing checks the complete path from source input through detection, correlation, scoring, validation, and output. Phase 2 used both repository tests and end-to-end synthetic pipeline executions.

## 5.7 System Testing Methodologies

The project uses risk-based testing, fixture-driven testing, black-box CLI checks, white-box source inspection, regression execution, and controlled concurrency reproduction. External live credential validation was deliberately not performed.

## 5.8 Common System Testing Techniques

### 5.8.1 Black Box Testing

The demo scan was run through the installed CLI without changing implementation details. It scanned four synthetic records and produced critical=4, high=0, medium=5, and low=1 findings.

### 5.8.2 White Box Testing

Source inspection traced `masked_preview()`, `Scanner.scan_record()`, `PresidioAdapter._build_engine()`, `_temporary_environment()`, and validation methods to explain observed behaviour.

### 5.8.3 End-to-End Testing

The fixture path exercised loading, normalization, detection, correlation, risk enrichment, validation metadata, and JSON/CSV writers. It verified that the CLI generated the requested artifacts.

### 5.8.4 Regression Testing

The full test suite was rerun after inspection. The supplied Phase 2 evidence reports 65/65 in 6.58 seconds; the fresh run reported 65/65 in 3.95 seconds.

## 5.9 Tools Used in System Testing

Python 3.11.3, pytest 8.4.2, the installed `pii-leak-hunter` CLI, synthetic NDJSON fixtures, JSON/CSV readers, and controlled Python runtime probes were used. Streamlit was launched locally to capture the genuine dashboard state in Figure 4.6.

## 5.10 Challenges in System Testing

NLP behaviour depends on separately installed spaCy models; external validation is network-sensitive; concurrency bugs are not exposed by single-threaded tests; and masked-output safety requires testing neighbouring values rather than only the matched span.

## 5.11 Best Practices

Use synthetic fixtures, default to masked output, keep network validation opt-in, test concurrent sessions, make optional detector health visible, include source and runtime evidence, and separate confirmed observations from hypotheses.

## 5.12 Sample System Testing Case Study

| Case | Input / action | Result |
|---|---|---|
| Fixture scan | `scan-file fixtures/demo_logs.ndjson` | 4 records; critical=4, high=0, medium=5, low=1 |
| Full suite | `pytest -q` | 65/65 passed; fresh run 3.95 s |
| Presidio status | No spaCy English model | Adapter inactive; regex/heuristic fallback |
| Credential bundle | AWS access and secret keys in one record | Critical `credential_bundle`, P0, score 100 |

## 5.13 System Testing Metrics

| Metric | Verified value |
|---|---|
| Phase 2 test count | 65 collected / 65 passed |
| Phase 2 execution time | Approximately 6.58 s |
| Fresh rerun | 65 passed in 3.95 s |
| Fixture records | 4 |
| Fixture findings | 4 critical, 0 high, 5 medium, 1 low |
| Source pattern registry | 25 compiled regexes |

## 5.14 Five Identified Security / Runtime Findings

The following findings remain present in version 7.3.0. They are not claimed to be fixed.

### F-01: Masked preview context leakage — runtime reproduced

`masked_preview()` masks the selected span and then scans only a truncated ±20-character window. A neighbouring `PERSON` entity is not covered by the regex registry, and a secret or email can be sliced so its pattern no longer matches. Phase 2 reproduced leakage across JSON, CSV, and dashboard findings while `include_values=False`. This is a confirmed runtime reproduction; it is not a claim that raw values are always emitted.

**Affected component:** `pii_leak_hunter/utils/masking.py`, together with JSON, CSV, and Streamlit presentation paths.

**Evidence and method:** The investigation used synthetic values such as `Alice Example`, a synthetic email, and a synthetic API-key-like string. It ran the values through `Pipeline().run()`, `write_json()`, `write_csv()`, and `build_findings_rows(..., include_values=False)`. The preview retained neighbouring person-name or truncated secret fragments.

**Impact:** A user who receives a supposedly safe report may still see a portion of a neighbouring PII value or secret. The raw-value field can be absent while the preview remains unsafe. This is an evidence-minimization failure, not merely a cosmetic masking defect.

**Recommended remediation:** Gather all detected spans in the complete normalized record, mask them from right to left, and only then extract the preview window. Add tests for Presidio entities, field-heuristic `PERSON` values, truncated regex matches, JSON, CSV, HTML, evidence ZIP, and UI rows. This remediation is recommended future work and has not been applied.

### F-02: Risk scoring and asset-context ordering defect — source confirmed and runtime reproduced

Standalone `API_KEY` falls through to low severity and score 25 even though its priority is P2. In `Scanner.scan_record()`, scoring and finding-context enrichment occur before asset context is added, so production/payment context cannot contribute to the score. The synthetic pipeline reproduced the mismatch.

**Affected components:** `pii_leak_hunter/scoring/risk.py` and `pii_leak_hunter/core/scanner.py`.

**Evidence and method:** Source inspection confirmed that the generic `API_KEY` is omitted from the high-impact secret set used by `score()`, while `exploitability_priority()` includes it. A synthetic record was then run with `service='payments'` and `env='production'`; the resulting standalone key remained low, score 25, backlog.

**Impact:** Operators may under-prioritize a key exposed in a sensitive production asset, and severity and priority can communicate inconsistent urgency. Composite findings such as `secret_pii_overlap` can still receive a high score, so the defect is specifically important for standalone or context-dependent cases.

**Recommended remediation:** Decide and document the intended severity for generic `API_KEY`, add it to the appropriate risk set, and enrich asset context before scoring. Add regression cases for standalone keys, production/payment context, and composite overlap. This is a recommendation; no fix is claimed in this report.

### F-03: Presidio silent fallback — source confirmed and runtime reproduced

When `presidio_analyzer` is importable but no supported spaCy English model is installed, `PresidioAdapter.available` is false and analysis returns no matches without a warning. A free-text name can therefore be missed while regex and field heuristics continue. This is a confirmed optional-dependency behaviour; it does not mean all PII detection is disabled.

**Affected components:** `pii_leak_hunter/detection/presidio_adapter.py` and the detection engine's optional Presidio path.

**Evidence and method:** The Phase 2 environment contained `spaCy 3.8.18` and Presidio, but none of `en_core_web_lg`, `en_core_web_md`, or `en_core_web_sm`. `PresidioAdapter().available` evaluated false and `analyze(sample)` returned an empty list. A free-text `Alice Example` was missed without a name field, while email, phone, and date patterns continued to run.

**Impact:** Detection coverage depends on an external model that may be absent from an otherwise successfully installed environment. The absence is not visible to an operator unless they inspect runtime details, so a report can be interpreted as more complete than it is.

**Recommended remediation:** Report detector health at startup and in the Streamlit scan details, distinguish “NLP unavailable” from “NLP found no match,” and provide installation guidance. Add a test that asserts the health status. This is future remediation, not an implemented fix.

### F-04: Streamlit process-global environment mutation — controlled runtime reproduced

`_temporary_environment()` writes credentials into process-global `os.environ`. A controlled two-thread test showed one session overwriting and later restoring another session's value. The reproduction confirms concurrent state interference; a full multi-user production load test was not performed.

**Affected component:** `pii_leak_hunter/ui/app.py`, specifically the temporary environment helper used by scan execution.

**Evidence and method:** Two synthetic threads entered the helper with different values for the same key. One thread observed the other thread's value, and exit order affected the final process environment. The probe did not use real credentials and did not require a live provider.

**Impact:** A concurrent Streamlit deployment could authenticate a request with another session's configuration or restore an incorrect value. The result could be cross-session credential exposure, failed authentication, or scan results from the wrong source.

**Recommended remediation:** Pass explicit provider/source configuration objects or credential dictionaries into builders. Avoid process-global mutation for per-session state. Add a concurrency regression test and perform authorized multi-user load testing before deployment. This remediation is not implemented here.

### F-05: Online validation side effects and error handling — source confirmed; live endpoint behaviour not verified

The pipeline instantiates validation and may call AWS STS or Datadog using extracted candidate credentials. The Datadog request lacks equivalent HTTP exception handling and can abort on transport failure. The Phase 2 report confirms this code path by inspection, but it does not claim a live endpoint response. The limitation is outbound transmission without an explicit opt-in and insufficiently handled network errors.

**Affected component:** `pii_leak_hunter/analysis/validation.py` and pipeline construction of `ValidationEngine`.

**Evidence and method:** Source inspection traced the AWS STS and Datadog branches, timeout values, request headers, and exception handling. No live credential or endpoint was used, so the network observation is a source-confirmed risk rather than a production reproduction.

**Impact:** Scanning untrusted records can cause candidate values to leave the scanning environment. DNS, TLS, timeout, or provider errors may abort a scan when an exception is not caught. Evidence strings from provider exceptions may also require careful sanitization before export.

**Recommended remediation:** Make live validation explicitly opt-in, default to offline checks, classify transport failures as insufficient scope rather than scan-fatal, and redact exception evidence. Add mocked timeout/error tests and an operator-visible validation mode indicator. These are recommendations only.

## 5.15 Limitations of the Investigation

The evidence uses synthetic data, local runtime probes, and source inspection. No production credentials, live AWS identity call, live Datadog validation, or real multi-user Streamlit load test was performed. Passing tests demonstrate tested behaviour only; they do not disprove the five findings above.

# CHAPTER VI – CONCLUSION / FUTURE ENHANCEMENT

## 6.1 Conclusion

PII Leak Hunter provides a coherent pipeline for finding PII, masking failures, secrets, and composite exposures across multiple operational surfaces. Its strongest design choices are source normalization, layered detection, correlation, safe serialization, and a shared CLI/UI pipeline.

The project demonstrates a practical security-engineering response to a difficult data problem. Sensitive values are not confined to one database or one log platform; they travel through application logs, provider APIs, exported archives, tickets, messages, and build output. A unified scanner makes the problem measurable by translating these records into one finding model. The model can then support a local developer, a CI job, a security analyst, or a privacy reviewer without requiring each role to understand every source adapter.

The work also demonstrates an important limitation of security automation: a feature can be useful and still require careful qualification. Safe export defaults reduce direct exposure, but the preview algorithm can leak context. A passing test suite establishes repeatability, but not concurrency isolation or complete masking. Optional NLP improves coverage when a model is available, but silent fallback can hide a capability gap. These observations strengthen the value of the investigation because they show where implementation evidence ends and operational assurance must begin.

## 6.2 Objectives Achieved

The repository demonstrates unified ingestion, layered detection, composite correlation, risk triage, safe output writers, a CLI, a Streamlit console, baseline and clustering support, and a passing automated suite. The required Phase 2 findings are included with their evidence classification.

The objective of supporting varied sources is represented by the provider and source packages, although live access to every connector was outside the Phase 2 scope. The objective of combining approaches is directly represented by the detection engine and pattern registry. The objective of meaningful prioritization is represented by severity, exploitability, asset context, and composite rules. The objective of safe communication is represented by output writers, hashes, masked previews, and the unsafe-value control.

The testing objective was also achieved at the verified baseline: 65 tests passed on Python 3.11.3 with pytest 8.4.2. The five findings do not negate the test result; they identify behaviours that the existing tests did not fully cover.

## 6.3 Project Assessment

The system is functional and testable for synthetic and configured read-only scans. It is suitable for continued engineering hardening, but the unresolved findings mean that safe-by-default claims require qualification until preview masking, credential isolation, optional detector visibility, and live validation behaviour are addressed.

### Strengths

- The source-independent `LogRecord` boundary avoids duplicate detection implementations.
- Detection layers are explainable and retain their source labels.
- Composite rules express operationally meaningful exposure patterns.
- Safe output is considered across several formats rather than only the primary JSON path.
- Baseline, clustering, graph, and hunt support moves the workflow beyond one-off matching.
- The CLI and Streamlit paths share core pipeline behaviour.
- Synthetic fixtures and provider mocks make local verification possible.

### Practical usefulness

The project is useful as a discovery and triage component in a broader secure-logging program. A team can scan a local archive after an incident, add a fixture scan to a build process, inspect a source provider using least privilege, or compare a later run with a baseline. It is particularly useful where several operational tools contain overlapping records and a flat provider search is not sufficient.

## 6.4 Current Limitations

Current limitations include single-record correlation, optional NLP model availability, potential preview leakage, scoring-order mismatch, process-global UI configuration, outbound validation side effects, and the absence of live production verification in this investigation.

### Lessons learned

1. A normalized data model is valuable only when source metadata is preserved accurately.
2. Detection confidence and incident priority are different concepts and should not be collapsed.
3. Output safety needs adversarial tests around every representation, not only a raw-value field test.
4. Optional dependencies require visible health status so operators understand reduced coverage.
5. Process-global configuration is unsafe for concurrent session state.
6. Validation that contacts an external service must be explicit, observable, and failure-tolerant.
7. A useful security report must distinguish source observation, runtime reproduction, test result, and unverified assumption.

## 6.5 Future Enhancements

1. Mask all detected spans across the full normalized record before slicing previews.
2. Enrich asset context before severity and exploitability scoring; align `API_KEY` severity and priority.
3. Pass explicit configuration objects instead of mutating `os.environ`.
4. Make live credential validation opt-in and handle all transport errors safely.
5. Display Presidio health and installed model status in CLI and UI.
6. Add cross-record/session-window correlation and streaming large-file processing.
7. Add regression tests for the five Phase 2 findings and concurrent Streamlit sessions.

8. Add additional provider integrations only after defining source-specific permissions, pagination, rate limits, and test fixtures.
9. Expand campaign comparison to represent remediation state, asset drift, validation drift, and source retention changes.
10. Provide a configurable HTML and JSON policy profile for different privacy programs without changing detector code.
11. Add structured audit logs for scan configuration, detector health, output policy, and validation mode while avoiding sensitive values.
12. Support streaming and bounded-memory processing for large archives.

All items in this list are future work. They are not represented as completed functionality in version 7.3.0.

## 6.6 Final Assessment

PII Leak Hunter is a credible foundation for operational PII and secret discovery. Its academic contribution is the integration of heterogeneous ingestion, hybrid detection, record-level correlation, risk-oriented triage, and safe reporting in a small Python system. Its engineering contribution is equally important: the Phase 2 assessment makes the boundaries of that safety explicit. The next release should prioritize the five documented findings before expanding the number of integrations.

# CHAPTER VII – REFERENCES

1. Project source repository: configure the URL after publishing this project.
2. Microsoft. *Presidio documentation*. https://microsoft.github.io/presidio/
3. Explosion. *spaCy documentation*. https://spacy.io/
4. Python Software Foundation. *Python 3 documentation*. https://docs.python.org/3/
5. pytest Development Team. *pytest documentation*. https://docs.pytest.org/
6. Streamlit. *Streamlit documentation*. https://docs.streamlit.io/
7. Typer. *Typer documentation*. https://typer.tiangolo.com/
8. boto3 documentation. *AWS SDK for Python*. https://boto3.amazonaws.com/v1/documentation/api/latest/index.html
9. HTTPX project. *HTTPX documentation*. https://www.python-httpx.org/
10. OASIS. *Static Analysis Results Interchange Format (SARIF) Version 2.1.0*. https://docs.oasis-open.org/sarif/sarif/v2.1.0.html
11. OWASP Foundation. *Logging Cheat Sheet*. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
12. National Institute of Standards and Technology. *Computer Security Incident Handling Guide, SP 800-61 Rev. 2*. https://csrc.nist.gov/publications/detail/sp/800-61/rev-2/final

# APPENDICES

## A1 – Coding

The excerpts below are selected from the actual repository. They are shortened at function or branch boundaries where appropriate, and each caption identifies the source file and the implementation purpose; they are not presented as complete source files.

### A1.1 Unified pipeline

**Source:** `pii_leak_hunter/core/pipeline.py` — coordinates source records, scanning, validation, clustering, and output metadata.

```python
@dataclass(slots=True)
class Pipeline:
    scanner: Scanner | None = None
    validation_engine: ValidationEngine | None = None

    def __post_init__(self) -> None:
        if self.scanner is None:
            self.scanner = Scanner()
        if self.validation_engine is None:
            self.validation_engine = ValidationEngine()

    def run(self, records: list[LogRecord], source: str,
            metadata: dict[str, str] | None = None,
            recipe_id: str | None = None) -> ScanResult:
        findings = []
        for record in records:
            findings.extend(self.scanner.scan_record(record))
        result = ScanResult(findings=findings,
                            records_scanned=len(records),
                            source=source,
                            metadata=metadata or {})
        result = apply_recipe(result, recipe_id)
        result.metadata["validation_summary"] = \
            self.validation_engine.validate_entities(result.findings)
        return result
```

### A1.2 Detection engine

**Source:** `pii_leak_hunter/detection/engine.py` — combines optional Presidio, regex patterns, and field metadata.

```python
def detect(self, text: str,
           field_metadata: dict[str, str] | None = None
           ) -> list[DetectionResult]:
    detections: list[DetectionResult] = []
    seen: set[tuple[str, int, int]] = set()
    for match in self.presidio.analyze(text):
        detections.append(self._build_result(
            entity_type=match.entity_type, text=text,
            start=match.start, end=match.end, score=match.score,
            raw_value=text[match.start:match.end],
            detection_source="presidio"))
    for definition in iter_pattern_definitions():
        pattern = PATTERNS[definition.entity_type]
        for match in pattern.finditer(text):
            detections.append(self._build_result(
                entity_type=definition.entity_type, text=text,
                start=match.start(), end=match.end(), score=definition.score,
                raw_value=match.group(0), detection_source="regex"))
    detections.extend(self._detect_field_entities(
        field_metadata or {}, text, seen))
    return sorted(detections,
                  key=lambda item: (item.start, item.end, item.entity_type))
```

### A1.3 Correlation logic

**Source:** `pii_leak_hunter/correlation/correlator.py` — creates composite findings from detections in one record.

```python
findings = [
    self._finding_from_detection(record, detection)
    for detection in detections
]
findings.extend(self._masking_failures(record, text, detections))
findings.extend(self._identity_bundles(record, detections))
findings.extend(self._secret_pii_overlap(record, detections))
findings.extend(self._credential_bundles(record, detections))
findings.extend(self._control_plane_bundles(record, detections))
return findings
```

### A1.4 Safe export and masking

**Source:** `pii_leak_hunter/output/json_writer.py`, `csv_writer.py`, and `utils/masking.py`. These modules omit raw values unless explicitly requested and serialize hashes and previews. The Phase 2 report documents a remaining neighbouring-context leakage risk in the preview implementation.

### A1.5 CLI and Streamlit entry points

**Sources:** `pii_leak_hunter/cli/main.py` and `pii_leak_hunter/ui/app.py`.

```python
@app.command("scan-file")
def scan_file(
    path: Path,
    out_json: Path | None = typer.Option(None, "--out-json"),
    out_csv: Path | None = typer.Option(None, "--out-csv"),
    fail_on: str | None = typer.Option(None, "--fail-on"),
    unsafe_show_values: bool = typer.Option(
        False, "--unsafe-show-values",
        help="Include raw values in exported files.",
    ),
) -> None:
    loaded = build_source(str(path)).load()
    result = Pipeline().run(
        loaded.records,
        source=loaded.source,
        metadata=loaded.metadata,
    )
    _emit_outputs(
        result,
        out_json=out_json,
        out_csv=out_csv,
        include_values=unsafe_show_values,
    )
    _exit_for_threshold(result, fail_on)
```

The Streamlit entry point exposes source selection, file upload, scan execution, grouped results, and report downloads through the same pipeline.

### A1.6 Local and compressed file ingestion

**Source:** `pii_leak_hunter/loader/file_loader.py`. The loader dispatches by path suffix and recursively handles directory members and supported compressed inputs.

```python
def load_path(path: str) -> list[LogRecord]:
    file_path = Path(path)
    if file_path.is_dir():
        records: list[LogRecord] = []
        for candidate in sorted(file_path.rglob("*")):
            if candidate.is_file() and is_supported_path(candidate):
                records.extend(load_path(str(candidate)))
        return records

    suffix = file_path.suffix.lower()
    if suffix == ".zip":
        return _load_zip(file_path)
    if suffix in {".gz", ".bz2"}:
        inner_suffix = _resolve_inner_suffix(file_path)
        data = _decompress_file(file_path)
        return load_bytes(data, file_path.name, forced_suffix=inner_suffix)
    if suffix == ".ndjson":
        return _load_ndjson(file_path)
    if suffix == ".json":
        return _load_json(file_path)
    if suffix == ".log":
        return _load_log(file_path)
    raise ValueError(f"Unsupported file type: {file_path.suffix}")
```

Decompression and parsing happen before the pipeline, so a compressed NDJSON member becomes the same `LogRecord` shape as an uncompressed line. Unsupported types are rejected rather than silently interpreted as plain text.

### A1.7 Normalization of JSON records

**Source:** `pii_leak_hunter/loader/file_loader.py`, `_record_from_payload()`.

```python
def _record_from_payload(payload: dict[str, Any], source: str) -> LogRecord:
    if not isinstance(payload, dict):
        raise ValueError("Each log entry must be a JSON object.")
    timestamp = str(
        payload.get("timestamp")
        or payload.get("@timestamp")
        or payload.get("time")
        or ""
    )
    message = str(
        payload.get("message")
        or payload.get("msg")
        or payload.get("log")
        or ""
    )
    attributes = dict(payload)
    return LogRecord(timestamp=timestamp, message=message,
                     attributes=attributes, source=source)
```

The function preserves the original payload as attributes while selecting common timestamp and message keys. This allows field-aware detection without requiring every adapter to implement name recognition.

### A1.8 URI source registry

**Source:** `pii_leak_hunter/sources/registry.py`.

```python
def build_source(target: str) -> BaseSource:
    parsed = urlparse(target)
    if parsed.scheme == "file":
        return FilesystemSource(_file_uri_to_path(target))
    if parsed.scheme in {"postgres", "postgresql"}:
        return PostgresSource(target)
    if parsed.scheme == "s3":
        return S3Source(target)
    if parsed.scheme == "github":
        return GitHubSource(target)
    if parsed.scheme == "slack":
        return SlackSource(target)
    if parsed.scheme == "snowflake":
        return SnowflakeSource(target)
    if parsed.scheme == "" and Path(target).exists():
        return FilesystemSource(target)
    raise ValueError(f"Unsupported scan target: {target}")
```

The full registry includes the other implemented SaaS and database schemes. Centralizing this decision prevents the CLI from duplicating source-construction rules and gives unsupported targets a clear error.

### A1.9 Provider factory

**Source:** `pii_leak_hunter/providers/factory.py`.

```python
SUPPORTED_PROVIDERS = (
    "coralogix", "cloudwatch", "datadog", "dynatrace", "splunk", "newrelic"
)

def build_provider(name: str) -> BaseProvider:
    normalized = normalize_provider_name(name)
    if normalized == "coralogix":
        return CoralogixProvider(CoralogixConfig.from_env())
    if normalized == "cloudwatch":
        return CloudWatchProvider(CloudWatchConfig.from_env())
    if normalized == "datadog":
        return DatadogProvider(DatadogConfig.from_env())
    if normalized == "dynatrace":
        return DynatraceProvider(DynatraceConfig.from_env())
    if normalized == "splunk":
        return SplunkProvider(SplunkConfig.from_env())
    if normalized == "newrelic":
        return NewRelicProvider(NewRelicConfig.from_env())
    raise ValueError(f"Unsupported provider: {name}")
```

Provider selection is separate from URI source selection because log providers use provider-specific scan windows and queries. This factory is also the boundary implicated by the Streamlit concurrency finding when session credentials are placed in process-global environment variables.

### A1.10 Pattern definitions and entity groups

**Source:** `pii_leak_hunter/detection/patterns.py`.

```python
PATTERNS: dict[str, re.Pattern[str]] = {
    "EMAIL_ADDRESS": re.compile(
        r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"
    ),
    "US_SSN": re.compile(
        r"\b(?!000|666|9\d\d)\d{3}-\d{2}-\d{4}\b"
    ),
    "AWS_ACCESS_KEY_ID": re.compile(
        r"\b(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA|AGPA|AIPA)[A-Z0-9]{16}\b"
    ),
    "PRIVATE_KEY_BLOB": re.compile(
        r"-----BEGIN(?: RSA| OPENSSH| EC| DSA| PGP)? PRIVATE KEY-----",
        re.IGNORECASE,
    ),
}

SECRET_ENTITY_TYPES = {
    "API_KEY", "PRIVATE_KEY_BLOB", "AWS_ACCESS_KEY_ID",
    "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN",
}
```

The actual registry contains 25 patterns and additional entity sets. The important relationship is that a compiled pattern identifies syntax while a semantic group allows the correlator to reason about secrets without inspecting regular-expression details.

### A1.11 Presidio adapter

**Source:** `pii_leak_hunter/detection/presidio_adapter.py`.

```python
class PresidioAdapter:
    def __init__(self) -> None:
        self._engine = self._build_engine()

    @property
    def available(self) -> bool:
        return self._engine is not None

    def analyze(self, text: str) -> list[PresidioMatch]:
        if not self._engine or not text.strip():
            return []
        try:
            results = self._engine.analyze(
                text=text,
                language="en",
                entities=list(PRESIDIO_ENTITY_MAP.keys()),
            )
        except Exception:
            return []
        matches: list[PresidioMatch] = []
        for result in results:
            mapped = PRESIDIO_ENTITY_MAP.get(result.entity_type)
            if not mapped or mapped not in PII_ENTITY_TYPES:
                continue
            matches.append(PresidioMatch(
                entity_type=mapped,
                start=result.start,
                end=result.end,
                score=float(result.score),
            ))
        return matches
```

The adapter's closed fallback is useful for local operation but can hide reduced coverage. Phase 2 therefore recommends surfacing `available` in operator-facing summaries.

### A1.12 Field-name heuristic

**Source:** `pii_leak_hunter/detection/patterns.py`.

```python
def looks_like_name(value: str) -> bool:
    parts = [part for part in re.split(r"\s+", value.strip()) if part]
    if len(parts) < 2 or len(parts) > 4:
        return False
    return all(
        re.fullmatch(r"[A-Z][a-z]+(?:['-][A-Z][a-z]+)?", part)
        for part in parts
    )
```

This is a narrow, explainable heuristic rather than a general person-name model. It is useful when the source key supplies context, but it can miss lowercase, abbreviated, or culturally varied names.

### A1.13 Correlation engine

**Source:** `pii_leak_hunter/correlation/correlator.py`.

```python
def correlate(self, *, record: LogRecord, text: str,
              detections: list[DetectionResult]) -> list[Finding]:
    findings = [
        self._finding_from_detection(record, detection)
        for detection in detections
    ]
    findings.extend(self._masking_failures(record, text, detections))
    findings.extend(self._identity_bundles(record, detections))
    findings.extend(self._secret_pii_overlap(record, detections))
    findings.extend(self._credential_bundles(record, detections))
    findings.extend(self._control_plane_bundles(record, detections))
    return findings
```

The entry point first retains one entity finding per detection, then evaluates all five composite families. Later scoring can prioritize a composite while preserving the constituent detections for review.

### A1.14 Risk scoring and triage buckets

**Source:** `pii_leak_hunter/scoring/risk.py`.

```python
def triage_bucket(score_value: int) -> str:
    if score_value >= 90:
        return "immediate"
    if score_value >= 75:
        return "urgent"
    if score_value >= 60:
        return "high"
    if score_value >= 40:
        return "review"
    return "backlog"
```

The bucket is a workflow abstraction over the numeric score. It does not replace severity or priority. Phase 2 showed why the three fields must be reviewed together: a standalone generic API key could retain P2 priority while receiving low severity and a backlog score.

### A1.15 Offline validation and entropy

**Source:** `pii_leak_hunter/analysis/validation.py`.

```python
def _shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = defaultdict(int)
    for char in value:
        counts[char] += 1
    entropy = 0.0
    length = len(value)
    for count in counts.values():
        probability = count / length
        entropy -= probability * math.log2(probability)
    return entropy

def _looks_syntactically_valid(entity_type: str,
                                raw_value: str,
                                evidence: list[str]) -> bool:
    value = _extract_secret_value(raw_value)
    if entity_type == "AWS_ACCESS_KEY_ID":
        valid = bool(re.fullmatch(
            r"(?:AKIA|ASIA|AIDA|AROA|ANPA|ANVA|AGPA|AIPA)[A-Z0-9]{16}",
            value,
        ))
    else:
        valid = len(value) >= 8 and _shannon_entropy(value) >= 2.8
    evidence.append(
        "The value matched the expected provider-specific format."
        if valid else
        "The value did not match the expected provider-specific format."
    )
    return valid
```

The full source has provider-specific branches for AWS, GCP, Datadog, New Relic, Azure, Kubernetes, Terraform, and private keys. Entropy is a fallback signal and cannot prove liveness.

### A1.16 HMAC hashing

**Source:** `pii_leak_hunter/utils/hashing.py`.

```python
class HashingService:
    """Per-run HMAC hashing so values correlate only inside one scan."""

    def __init__(self, secret: bytes | None = None) -> None:
        self._secret = secret or secrets.token_bytes(32)

    def hash_value(self, value: str) -> str:
        digest = hmac.new(
            self._secret, value.encode("utf-8"), hashlib.sha256
        )
        return digest.hexdigest()
```

This is a keyed digest, not encryption. A per-run key limits cross-run correlation by default; a caller-supplied key makes comparison deterministic but must be protected separately.

### A1.17 JSON and evidence export

**Sources:** `pii_leak_hunter/output/json_writer.py` and `output/evidence_pack.py`.

```python
def write_json(result: ScanResult, path: str,
               include_values: bool = False) -> None:
    Path(path).write_text(
        json.dumps(
            result.to_safe_dict(include_values=include_values),
            indent=2,
        ),
        encoding="utf-8",
    )

def write_evidence_pack(result: ScanResult, path: str,
                        include_values: bool = False) -> None:
    target = Path(path)
    if target.suffix.lower() == ".zip":
        _write_zip_pack(result, target, include_values=include_values)
        return
    target.mkdir(parents=True, exist_ok=True)
    _write_pack_files(result, target, include_values=include_values)
```

JSON delegates safety decisions to `ScanResult.to_safe_dict()`. Evidence packs contain summary, report, and evidence files; the pack remains sensitive because metadata, hashes, previews, and source context reveal relationships.

### A1.18 CLI threshold and output policy

**Source:** `pii_leak_hunter/cli/main.py`.

```python
@app.command("scan-file")
def scan_file(
    path: Path,
    out_json: Path | None = typer.Option(None, "--out-json"),
    out_csv: Path | None = typer.Option(None, "--out-csv"),
    fail_on: str | None = typer.Option(None, "--fail-on"),
    unsafe_show_values: bool = typer.Option(
        False, "--unsafe-show-values",
        help="Include raw values in exported files.",
    ),
) -> None:
    loaded = build_source(str(path)).load()
    result = Pipeline().run(
        loaded.records,
        source=loaded.source,
        metadata=loaded.metadata,
    )
    _emit_outputs(result, out_json=out_json, out_csv=out_csv,
                  include_values=unsafe_show_values)
    _exit_for_threshold(result, fail_on)
```

The actual command includes additional output options and error handling. This excerpt demonstrates the default safe policy and threshold handling after scan completion.

### A1.19 Streamlit environment boundary

**Source:** `pii_leak_hunter/ui/app.py`, `_temporary_environment()`. The helper restores prior values in a `finally` block, which is correct for sequential use but does not isolate concurrent threads because `os.environ` is process-global.

```python
@contextmanager
def _temporary_environment(overrides: dict[str, str]):
    previous = {key: os.environ.get(key) for key in overrides}
    try:
        for key, value in overrides.items():
            os.environ[key] = value
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
```

This source excerpt explains why the single-threaded restoration test and the controlled concurrent reproduction lead to different conclusions.

## A2 – Screenshots

### A2.1 Genuine dashboard launch capture

![A2 Figure 1: Streamlit dashboard launch state](assets/streamlit-dashboard.png)

**Capture evidence:** The image was captured on 2026-12-08 from the locally launched `streamlit run pii_leak_hunter/ui/app.py` application using the synthetic/no-input initial state. It shows the v7.3.0 badge, repository link, session controls, file upload area, provider selector, and masked credential inputs. No real credential was entered.

### A2.2 Genuine uploaded-file scan capture

![A2 Figure 2: Streamlit uploaded-file scan and review summary](assets/streamlit-scan-results.png)

**Capture evidence:** Supplied as `screencapture-localhost-8501-2026-12-08-17_06_40.png`. The screenshot shows the synthetic `demo_logs.ndjson` fixture uploaded through the Files tab, a completed scan of four records, and the review summary with 4 critical, 0 high, 5 medium, and 1 low findings. It contains no production data or real credentials.

### A2.3 Reproducible CLI and test evidence

The following terminal output was captured from the repository during this documentation update. It is included as text because no terminal image was available in the workspace; it is not presented as a fabricated screenshot.

```text
$ .venv/bin/pii-leak-hunter --version
PII Leak Hunter v7.3.0
Repo: configure after publishing this project
Hunt diff signatures: 80 families

$ .venv/bin/pii-leak-hunter scan-file fixtures/demo_logs.ndjson --out-json /tmp/pii-findings.json --out-csv /tmp/pii-findings.csv --fail-on critical
Scanned 4 record(s) from fixtures/demo_logs.ndjson.
Findings: critical=4, high=0, medium=5, low=1

$ .venv/bin/pytest -q
65 passed in 3.95s
```

To capture additional genuine screenshots, run the commands above in a terminal and capture: version banner, demo scan, generated JSON/CSV files, pytest pass, dashboard overview after upload, findings/campaign filters, and report downloads. No dashboard results screenshot is claimed here because the upload interaction was not automated.
