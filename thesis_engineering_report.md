# ThreatShield: An Integrated Real-Time Endpoint Defense System
## Combining Machine Learning Web-Threat Detection with Host-Based File Quarantine and Cross-Layer Provenance Attribution

---

## Research Question & Scope Alignment

### Primary Research Question
> *How effectively can an integrated multi-vector defense pipeline—unifying machine learning-driven URL classification with real-time host-based file monitoring and automated quarantine—mitigate end-to-end payload delivery and reduce false-positive rates compared to isolated security controls?*

### Unified System Layers Addressed in This Report
1. **Web Threat & Inspection Layer (`MalGuard` Extension + System Inspection Proxy):** Intercepts navigation requests at both the browser edge (`chrome.webNavigation.onBeforeNavigate`) and the system-wide HTTP/HTTPS proxy (`127.0.0.1:8888`), extracts 4,000 character n-gram TF-IDF features alongside 12 lexical signals, classifies URLs with a balanced Random Forest model, and translates predictions into human-readable forensic explanations mapped to MITRE ATT&CK.
2. **Host Endpoint Monitoring & Isolation Layer (`mArUnGuard` Agent):** Monitors high-risk host directories (`~/Downloads`, `~/Desktop`, `~/Documents`, and `%TEMP%`) in real time, computes streaming SHA-256 digests in 4 KB chunks, hot-syncs definitions every 10 seconds, isolates matched payloads atomically into `quarantine_vault/`, strips permissions (`0o400`), verifies post-move dual-hash integrity, and integrates into Windows via native toast alerts, Explorer right-click scanning, and logon auto-start.
3. **Cross-Layer Correlation & Audit Layer (`CrossLayerCorrelationEngine`):** Bridges the semantic gap between browser/proxy telemetry and host quarantine actions using a sliding temporal window ($\Delta t \le 60\text{s}$), producing cryptographically hashed provenance records (`ThreatProvenanceRecord`) and streaming live events over WebSockets to the Velvet Midnight SecOps dashboard.

---

## Abstract / Synopsis

Most personal and small-enterprise environments still defend endpoints through disconnected tools. A browser filter or URL classifier looks at links in isolation, deciding whether a page looks suspicious without knowing whether a file later lands in the user's download folder. On the local machine, a signature-based antivirus watches files on disk without knowing which website or redirect chain delivered them. When an obfuscated link slips past the browser, or when an analyst needs to trace how a quarantined binary arrived on disk, that missing link between web ingress and host impact slows down response and weakens forensic confidence.

**ThreatShield** addresses that operational silo by unifying web-layer threat classification and host-layer file quarantine inside a single real-time pipeline. At the web perimeter, incoming URLs—captured either by the **MalGuard** Chrome Manifest V3 extension or by a lightweight asyncio **ThreatInspectionProxy** (`127.0.0.1:8888`)—are evaluated by a FastAPI inference service (`127.0.0.1:8000`). Rather than relying on static blacklists alone, the ML engine pairs a 4,000-feature character n-gram TF-IDF representation (3–5 grams) with 12 structural and lexical metrics—including Shannon entropy, subdomain depth, numeric density, and IP-host flags—inside a 100-tree `RandomForestClassifier` trained on 100,000 stratified, protocol-normalized URLs across four classes (`benign`, `defacement`, `malware`, and `phishing`). An accompanying Explainable AI module (`URLExplainer`) translates numerical model decisions into plain-language forensic summaries and MITRE ATT&CK technique tags, while a fast-path trusted-domain whitelist keeps latency under 0.3 ms for verified internet authorities.

When traffic is permitted or a download is triggered by the browser, the **mArUnGuard** endpoint daemon monitors user drop zones (`Downloads`, `Desktop`, `Documents`, and `Temp`) using OS filesystem events (`watchdog`). Any newly created or finalized binary is hashed in constant-memory 4 KB streams using SHA-256 and checked in $O(1)$ time against an in-memory signature set synchronized automatically with the central server. Matched files are immediately relocated to a protected `quarantine_vault/`, renamed with a `.quarantined` suffix, restricted to read-only permissions (`0o400`), re-verified post-move using dual SHA-256 and MD5 hashing to defeat Time-of-Check to Time-of-Use (TOCTOU) tampering, and documented in `.meta.json` forensic sidecars. Finally, the temporal correlation engine matches host quarantine events back to web download triggers within a 60-second window, generating tamper-evident provenance chains broadcast live to a SecOps dashboard.

Empirical evaluation on a 20,000-URL unseen holdout split confirms **83.33% overall 4-class accuracy** even after eliminating HTTP/HTTPS protocol distribution bias, with **99.48% malware precision** and **95.07% defacement precision**. Inference averages **17.53 ms** (median 17.05 ms), streaming SHA-256 hashing sustains **561.88 MB/s** under a `<12 MB` memory footprint, and all automated unit and end-to-end attack simulations pass with full restoration support for false positives.

---

## Chapter 1: Introduction

### 1.1 Technical Motivation

Modern web compromises rarely unfold in a single step. An attack typically begins with a deceptive link—sent over email, chat, or search poisoning—that redirects a user through an obfuscated URL to download an executable dropper, script, or archive onto the local filesystem. Yet security controls at the browser and at the operating system almost always operate blind to each other.

On the web side, static URL blacklists and hand-maintained regex filters lag behind adversaries who rotate domains, abuse free hosting subdomains, and spin up short-lived phishing kits faster than blocklists can be curated. Supervised machine learning offers a practical alternative because character-level n-grams and structural URL metrics generalize to newly registered malicious domains. However, academic URL classifiers frequently break in real deployments for two practical reasons: first, models trained without URL normalization accidentally memorize whether training samples started with `http://` versus `https://` rather than true lexical risk; second, black-box confidence scores rarely explain to a user or analyst *why* a link was flagged.

On the host side, cryptographic signature scanning remains indispensable because SHA-256 matching runs quickly, uses minimal CPU, and carries an almost zero false-positive rate on verified malware hashes. Still, signature scanning alone carries well-known operational constraints: databases go stale without automated synchronization, quarantine routines must disarm binaries safely without causing filesystem corruption or losing original path metadata for false-positive recovery, and local scans rarely preserve the originating URL that dropped the threat.

ThreatShield grew out of a straightforward engineering goal: instead of treating the URL classifier and the endpoint antivirus as two separate assignments, bind them together into one cohesive defensive loop—from pre-handshake URL scoring to real-time host isolation and end-to-end attack attribution.

### 1.2 Social & Operational Motivation

Cybersecurity failures hit ordinary people and small organizations hardest. Phishing links imitate familiar banking, university, and delivery portals, disproportionately affecting students, elderly users, and staff working outside heavily staffed Security Operations Centers (SOCs). Meanwhile, drive-by malware droppers exploit a simple human habit: clicking a link and letting a file land quietly in `Downloads` where a later double-click triggers execution.

Closed commercial security suites hide how these protections work behind opaque prompts. Building an open, inspectable system that explains its verdicts in plain English ("Elevated Shannon Entropy suggests a generated domain", "3 nested subdomains imitating brand infrastructure"), notifies the user immediately when a dropped payload is quarantined, and lets them inspect or safely restore false positives bridges both the operational defense gap and the educational transparency gap.

---

## Chapter 2: Aim, Objectives, Problem Identification & Project Scope

### 2.1 Aim
To design, implement, and empirically evaluate an integrated, real-time endpoint defense platform (**ThreatShield**) that bridges pre-delivery machine learning web-threat detection with real-time host-based SHA-256 quarantine and automated cross-layer attack provenance attribution.

### 2.2 Objectives
1. **Multi-Class Web-Threat Classification:** Build a reproducible preprocessing and training pipeline (`ml_engine/src/train.py`) combining character TF-IDF n-grams and 12 lexical signals to classify URLs across `benign`, `defacement`, `malware`, and `phishing` categories after stripping protocol/www bias.
2. **Low-Latency Enforcement Beyond a Single Browser:** Expose predictions via a FastAPI REST gateway (`127.0.0.1:8000`), enforce pre-navigation blocking in Chrome via Manifest V3 (`MalGuard`), and extend coverage system-wide through an asyncio forward HTTP/HTTPS inspection proxy (`127.0.0.1:8888`).
3. **Explainable Security Decisions (XAI):** Translate raw classifier outputs into human-interpretable structural signals and standardized MITRE ATT&CK techniques (`ml_engine/src/explainer.py`).
4. **Memory-Safe Real-Time Host Quarantine & OS Integration:** Implement a multi-directory `watchdog` endpoint agent (`mArUnGuard`) using 4 KB chunked SHA-256 hashing, $O(1)$ signature lookup, live 10-second rule synchronization, atomic `.quarantined` isolation (`0o400`) with post-move TOCTOU verification, Windows toast notifications, Explorer right-click scanning, and logon background service registration.
5. **Cross-Layer Provenance & SecOps Visibility:** Correlate browser/proxy web events with host quarantine events within a configurable $\Delta t \le 60\text{s}$ sliding window and stream live telemetry over WebSockets to a unified SecOps dashboard.

### 2.3 Problem Identification
1. **Siloed Perimeter & Host Telemetry:** Web filters do not monitor whether allowed or bypassed URLs drop executables locally, while local AV scanners cannot attribute quarantined binaries back to their originating web vector.
2. **Protocol-Bias Fragility in Academic URL Models:** Raw Kaggle URL datasets often correlate `https://` disproportionately with benign sites and bare strings with specific classes; models trained without normalization degrade sharply on real HTTPS phishing links.
3. **Static Stale Signature Stores:** User-space AV prototypes that read a local signature list once at startup miss freshly pushed threat intelligence unless hot-reloading is built into the daemon loop.
4. **Operational Opacity & High Friction:** Security tools without natural-language explanations, simple restoration workflows, or native OS entrypoints struggle during analyst triage and user adoption.

### 2.4 Project Scope

#### In-Scope Capabilities (Implemented & Verified)
* **Web Vector Layer (`extension_malguard/` + `proxy_service.py`):**
  * Chrome Manifest V3 service worker intercepting `onBeforeNavigate` and `downloads.onCreated`, blocking threats above `0.70` confidence via `pages/blocked.html`, and tracking user bypasses/whitelists.
  * System-wide local HTTP and HTTPS `CONNECT` inspection proxy (`127.0.0.1:8888`) enabling non-Chrome browsers and CLI clients (`curl`, PowerShell) to pass through the same ML engine and `403 Forbidden` enforcement.
* **Machine Learning & Explainability Layer (`ml_engine/`):**
  * Balanced 100,000-URL training pipeline (`25,000` per class from `data/dataset_2.csv`) producing serialized `joblib` artifacts and `model_metrics.json`.
  * Real-time predictor (`URLThreatPredictor`) with trusted-root fast-path bypass and `URLExplainer` forensic signal + MITRE ATT&CK generation.
* **Host Endpoint & Windows OS Integration (`endpoint_agent/` + `scripts/windows_host_integration.ps1`):**
  * Real-time multi-path `watchdog` monitoring across `~/Downloads`, `~/Desktop`, `~/Documents`, and `%TEMP%` with event debouncing and self-exclusion guards.
  * 4 KB streaming SHA-256 hashing, $O(1)$ signature lookup, automatic 10-second local + remote signature synchronization, atomic vault quarantine with `0o400` lock and post-move SHA-256/MD5 integrity verification, safe restore, and permanent deletion.
  * Native Windows toast alerts (`host_alert.py`), Explorer right-click `"Scan with ThreatShield"` (`context_scan.py`), silent logon Scheduled Task (`run_system.py --headless`), Windows `WinInet` system proxy toggling, standalone Tkinter desktop GUI (`av_gui.py`), and an interactive terminal demonstration CLI (`threatshield_cli.py`).
* **Correlation & Telemetry Hub (`backend/` + `frontend_dashboard/`):**
  * FastAPI REST API + WebSocket stream (`/api/v1/ws/telemetry`), sliding-window provenance attribution (`correlation_service.py`) with SHA-256 forensic chain hashes, and a Velvet Midnight SecOps web dashboard.

#### Explicit Out-of-Scope Boundaries
* **Kernel-Mode Minifilter Drivers:** ThreatShield operates strictly in user space (`watchdog` / `ReadDirectoryChangesW` on Windows); implementing signed C/C++ WDK filesystem minifilter drivers or pre-execution kernel hooks lies outside the Python user-space scope of this thesis.
* **TLS Man-in-the-Middle (MITM) Root CA Injection:** The HTTPS `CONNECT` proxy inspects destination domains/SNI hostnames (`https://<host>`) prior to opening the encrypted TCP tunnel rather than installing a custom root CA to decrypt HTTPS payloads in transit.
* **Zero-Day Behavioral / Sandbox Emulation on Unknown Binaries:** Host-level file inspection relies on exact cryptographic SHA-256 signature matching rather than dynamic PE emulation or behavioral API hooking; unknown compiled malware must first be intercepted at the URL layer or added via signature updates.

---

## Chapter 3: Status of Research in the Field and Literature

### 3.1 Evolution of Antivirus and Malicious URL Detection
Antivirus defenses began in the 1980s with exact byte-sequence and file-hash signatures. While signature matching delivers deterministic precision and minimal CPU cost on known malware, trivial packing or single-byte recompilation defeats static digests. Consequently, layered endpoint architectures evolved to combine fast cryptographic hashing with network controls, heuristics, and machine learning.

In parallel, malicious URL detection shifted away from manually curated blacklists toward lexical and statistical learning. Static blacklists fail against newly registered phishing domains and fast-flux infrastructure, whereas supervised models operating on character sub-sequences and structural ratios retain predictive power even on never-before-seen links.

### 3.2 Core Detection Methodologies Evaluated
1. **Cryptographic Signature Matching (Host Layer):** Maps file contents via `SHA-256` into fixed 256-bit fingerprints checked in $O(1)$ hash-set lookups. Near-zero false positives and low compute overhead, dependent on timely signature synchronization.
2. **Hybrid Lexical + TF-IDF Machine Learning (Web Layer):** Combines character n-gram morphology (`TfidfVectorizer`) with domain/path/entropy statistics (`URLLexicalExtractor`) inside an ensemble `RandomForestClassifier`, generalizing across unseen URLs without waiting for blacklist updates.

### 3.3 Literature Review: Host-Based Antivirus & Malware Detection
* **Manna, Chauhan, & Rawat — *"A Deep Dive into the Computer Virus and Its Detection Algorithms"*:** Traces virus mechanics (concealment, polymorphism, triggers) from early prototypes to WannaCry and APTs, framing modern defense around combining fast signature scans with anomaly detection.
* **Al Amro & Alkhalifah — *"A Comparative Study of Virus Detection Techniques"*:** Contrasts signature, heuristic, and behavioral techniques, showing why signature scanning remains essential for deterministic speed while requiring hybrid layering to counter zero-day variants.
* **Chess & White (IBM Research) — *"An Undetectable Computer Virus"*:** Proves via diagonalization that error-free malware detection is formally undecidable, establishing why practical defense relies on defense-in-depth and controllable false-positive recovery (quarantine/restore) rather than assuming perfect accuracy.
* **Al Daoud, Jebril, & Zaqaibeh (2008) — *"Computer Virus Strategies and Detection Methods"* & Khan (2012) — *"An Introduction to Computer Viruses"*:** Categorize infection vectors (appending, encrypted, oligomorphic, metamorphic) and advocate combining updated signature stores, least-privilege controls, and user education.
* **Joshi & Patil (2013), Letterkenny Institute of Technology (2015), & Chakraborty (2017):** Examine malware propagation lifecycles, packing, and hashing pipelines (MD5/SHA/fuzzy digests) used to derive shareable host IOCs.
* **Ollie Whitehouse (2014) & *"Virus Signature Detection Algorithm"*:** Situates endpoint AV inside a broader OS security posture alongside permission restrictions and fast pattern matching.

### 3.4 Literature Review: Malicious URL Detection
* **Abad et al. (2023, NCBI) — *"Classification of Malicious URLs Using Machine Learning"*:** Evaluates DT, RF, SVM, and KNN over ~650,000 four-class URLs (`benign`, `phishing`, `malware`, `defacement`), showing Random Forest achieves superior precision/recall/F1 tradeoffs.
* **Sahoo et al. (2017) — *"Malicious URL Detection using Machine Learning: A Survey"*:** Systematizes lexical, host, and contextual feature engineering alongside operational pitfalls such as dataset imbalance and real-time latency budgets.
* **Aljabri et al. (2022, IEEE) & Omolara et al. (2025, ScienceDirect, *"DaE2"*):** Benchmark ensemble tree methods against URL obfuscation and DGA patterns while emphasizing the absence of downstream host correlation.
* **Bolun Wang (2025) — *"Malicious URL Detection with Explainable Machine Learning Techniques"* & 2025 Multimodal URL Survey:** Highlight Explainable AI (XAI) as critical so human analysts understand model verdicts rather than blindly trusting opaque probabilities.
* **Browser Extension & Ensemble Implementations (2019–2026):** Recent work across *Nature Scientific Reports* (2024, 2026), *Taylor & Francis* (2024), *IJARCCE* (2024), *IJSRET* (2023), *Mendel Journal* (2019), *Elsevier Pure* (2024), and *IJERT* (2026) explores browser-coupled ML scoring, though most studies evaluate offline datasets or stop at browser alerts without tying detections into host-filesystem quarantine.

### 3.5 Identified Knowledge Gaps Addressed by ThreatShield
1. **Perimeter–Endpoint Disconnection:** Academic URL detectors stop at classifying strings and never inspect whether a file actually drops onto the user's disk.
2. **Missing Forensic Provenance:** Host AV scanners isolate files without preserving which web URL or browser session triggered the download.
3. **Lack of End-to-End Operational Engineering:** Few educational or academic prototypes combine normalized multi-class ML inference, XAI/MITRE diagnostics, system-wide proxying, multi-path filesystem watching, and WebSocket SOC monitoring in one runnable system.

---

## Chapter 4: System Design, Architecture & Implementation

### 4.1 High-Level Cross-Layer Architecture

```
                     [ Browser Navigation / System Traffic ]
                          │                          │
        (Chrome MV3)      ▼                          ▼  (Other Browsers / CLI)
              [ MalGuard Extension ]       [ Host Proxy :8888 ]
                          │                          │
                          └──────────┬───────────────┘
                                     ▼
                     [ FastAPI Gateway (:8000 /api/v1) ]
                       ├── Trusted Domain Fast-Path (< 0.3 ms)
                       ├── 4,000 Char TF-IDF (3-5) + 12 Lexical Signals
                       ├── Random Forest (100 Trees, max_depth=30)
                       └── URLExplainer (XAI + MITRE ATT&CK)
                                     │
                 ┌───────────────────┴───────────────────┐
                 ▼                                       ▼
       [ Score >= 0.70 Malicious ]               [ Benign / Download ]
       Redirect blocked.html / HTTP 403          Telemetry -> /web-event
                                                         │
                                                         ▼
                                      [ Host Filesystem: Downloads, Desktop, ]
                                      [ Documents, %TEMP% (watchdog)         ]
                                                         │
                                                         ▼
                                          [ mArUnGuard Endpoint Agent ]
                                          • 4 KB Chunked SHA-256 Stream
                                          • O(1) Signature DB (10s hot-sync)
                                          • Atomic Quarantine Vault (.quarantined, 0o400)
                                          • Post-Move SHA-256 + MD5 Audit + .meta.json
                                          • Native Windows Toast Alert
                                                         │
                                                         ▼
                                    [ Sliding-Window Correlator (delta t <= 60s) ]
                                    • Links Web URL <-> Quarantined File SHA-256
                                    • Generates Tamper-Evident Forensic Chain Hash
                                    • Broadcasts Live via WebSockets -> Dashboard
```

### 4.2 Technology Stack
* **Runtime & Core Backend:** Python 3.12 (`FastAPI 0.110+`, `Uvicorn`, `WebSockets`, `Pydantic V2`, `asyncio`)
* **Machine Learning & XAI:** `scikit-learn` (`RandomForestClassifier`, `TfidfVectorizer`, `StandardScaler`, `LabelEncoder`), `scipy.sparse`, `numpy`, `pandas`, `joblib`, custom `URLExplainer`
* **Browser Interception:** Chrome Extension Manifest V3 (`chrome.webNavigation`, `chrome.downloads`, `chrome.storage`, JavaScript/HTML5/CSS3)
* **Host Endpoint Agent & Windows OS Integration:** `watchdog` (`Observer`), `hashlib` (SHA-256/MD5 streaming), `shutil`, `tkinter` (`av_gui.py`), PowerShell + `.NET` Registry/Task Scheduler/`WinInet` automation (`scripts/windows_host_integration.ps1`)
* **SecOps Frontend:** Vanilla HTML5/CSS3 (`Velvet Midnight` design tokens), JavaScript WebSocket client, and `Chart.js`

### 4.3 Core Implementation Components

#### 1. Normalized Hybrid ML Pipeline & Resilient Feature Extraction (`ml_engine/src/`)
During early testing on real-world URL feeds (`data/dataset_2.csv`, ~651,000 URLs), two failure modes surfaced immediately: malformed bracketed IPv6 strings triggered `ValueError` exceptions in Python's `urllib.parse.urlparse`, and raw URL strings introduced protocol bias (`http://` vs. `https://` vs. `www.`). To harden the pipeline:
* `ml_engine/src/train.py` applies `normalize_url()` (lowercasing and stripping `http://`, `https://`, and leading `www.`) and performs stratified sampling of `25,000` URLs per class (`100,000` total: `80,000` train / `20,000` unseen holdout test).
* `URLLexicalExtractor` (`ml_engine/src/feature_extractor.py`) wraps `urlparse()` with a regex fallback parser and extracts 12 structural features (`url_length`, `domain_length`, `path_length`, `shannon_entropy`, `digit_ratio`, `letter_ratio`, `special_char_ratio`, `subdomain_count`, `has_ip_address`, `is_https`, `path_depth`, `tld_length`).
* Combined `4,012`-column sparse matrices (`4,000` character TF-IDF n-grams `3–5` with `sublinear_tf=True` + `12` scaled lexical features) feed a balanced `RandomForestClassifier(n_estimators=100, max_depth=30, class_weight="balanced")`.

```python
# Excerpt from ml_engine/src/train.py
tfidf = TfidfVectorizer(
    analyzer="char",
    ngram_range=(3, 5),
    max_features=4000,
    sublinear_tf=True,
)
X_train_tfidf = tfidf.fit_transform(X_train_urls)
X_train_lexical = URLLexicalExtractor.extract_features_batch(X_train_urls)
X_train_lexical_scaled = StandardScaler().fit_transform(X_train_lexical)
X_train_combined = hstack([X_train_tfidf, X_train_lexical_scaled]).tocsr()

rf_classifier = RandomForestClassifier(
    n_estimators=100,
    max_depth=30,
    n_jobs=-1,
    random_state=42,
    class_weight="balanced",
)
rf_classifier.fit(X_train_combined, y_train)
```

#### 2. Real-Time Inference, Trusted Whitelist & XAI Attribution (`ml_engine/src/inference.py`, `explainer.py`)
To avoid wasting compute on verified top-level infrastructure, `URLThreatPredictor.predict()` performs an in-memory root domain check (`TRUSTED_DOMAINS`) yielding `<0.3 ms` decisions. All non-whitelisted URLs run through the serialized vectorizer, scaler, and Random Forest model, followed by `URLExplainer.explain()`. This compares measured lexical features against empirical benign baselines (e.g., Shannon entropy `> 4.25`, `subdomain_count >= 3`, `has_ip_address == 1.0`, `url_length > 90`, `digit_ratio > 0.18`) and attaches MITRE ATT&CK tags (`T1566.002`, `T1656`, `T1189`, `T1105`, `T1027`, `T1491.001`).

#### 3. Dual Perimeter Enforcement: Chrome MV3 & System-Wide Inspection Proxy (`extension_malguard/`, `backend/app/services/proxy_service.py`)
* **Browser Edge:** `extension_malguard/background.js` hooks `chrome.webNavigation.onBeforeNavigate` with a `1200 ms` fail-open timeout, caching verdicts for 60 seconds and redirecting traffic scoring `>= 0.70` to `pages/blocked.html`. Simultaneously, `chrome.downloads.onCreated` forwards `(url, download_filename, timestamp)` telemetry to `/api/v1/telemetry/web-event`.
* **System-Wide Proxy:** `ThreatInspectionProxy` runs inside FastAPI's asyncio lifespan on `127.0.0.1:8888`. It inspects plain `http://` URLs and HTTPS `CONNECT host:port` tunnels through `predictor.predict()`, exempts loopback addresses, logs events directly into the correlation engine, returns a Velvet Midnight `403 Forbidden` page (`X-ThreatShield-Blocked: true`) on malicious targets, and forwards clean sockets transparently.

#### 4. Multi-Path Host Agent & Windows OS Integration (`endpoint_agent/`)
* **Multi-Directory Daemon & Live Sync (`file_monitor.py`):** `EndpointAgentDaemon` watches `~/Downloads` (recursive), `~/Desktop` (recursive), `~/Documents`, and `%TEMP%`. `_should_ignore_path()` prevents self-scanning inside `quarantine_vault/`, `backend/data/`, `.git/`, and `.crdownload`/`.tmp`/`.quarantined` artifacts, while `_is_duplicate_event()` debounces rapid OS write bursts. A background thread runs `sync_signatures_once()` every 10 seconds against both `signatures.json` file timestamps and `GET /api/v1/signatures`.
* **Memory-Safe Streaming Hashing (`hasher.py`):** `FileHasher.compute_sha256()` reads in 4,096-byte blocks with file-lock retry handling for active browser downloads, keeping memory strictly bounded (`<12 MB`) regardless of file size.
* **Atomic Vault Quarantine with TOCTOU Audit (`quarantine_manager.py`):** Matches move via `shutil.move()` into `quarantine_vault/<id>_<filename>.quarantined`, strip permissions via `os.chmod(..., 0o400)`, recompute both SHA-256 and MD5 directly from the moved file (`integrity_verified`), and persist a `.meta.json` sidecar supporting one-click restore (`restore_file`) or permanent purge (`delete_permanently`).
* **Native Windows Hooks (`host_alert.py`, `context_scan.py`, `scripts/windows_host_integration.ps1`):** Dispatches non-blocking Windows toast alerts on threat quarantine, provides Explorer right-click `"Scan with ThreatShield"` integration via user-scoped `HKCU` registry keys (requiring zero Administrator elevation), registers silent background auto-start (`pythonw.exe run_system.py --headless`) via Windows Task Scheduler, and configures Windows `Internet Settings` / `WinInet` proxy settings cleanly.

#### 5. Temporal Provenance Correlation & Live SecOps Hub (`backend/app/services/correlation_service.py`, `frontend_dashboard/`)
When the host agent reports a quarantine event to `/api/v1/telemetry/host-event`, `CrossLayerCorrelationEngine.record_host_event()` searches its in-memory deque of recent web events within `window_seconds = 60.0` matching filename or URL substrings. Each match computes a severity score (`0–100`), assigns a human-readable attribution narrative, and computes a SHA-256 `forensic_chain_hash`:
$$\text{ForensicChainHash} = \text{SHA256}(\text{ProvenanceID} \parallel \text{WebURL} \parallel \text{FileSHA256} \parallel \text{HostAction} \parallel \text{Timestamp})$$
Correlated records persist to `backend/data/logs/provenance_events.jsonl` and broadcast immediately over `/api/v1/ws/telemetry` to the Velvet Midnight dashboard (`frontend_dashboard/`).

---

## Chapter 5: Empirical Results, Verification & Analysis

### 5.1 Honest Holdout ML Evaluation (20,000 Unseen URLs)
Unlike earlier binary prototypes that retained `http://`/`https://` distribution leaks, the serialized ThreatShield model (`ml_engine/models/rf_url_classifier.joblib`, evaluated in `ml_engine/models/model_metrics.json`) tackles the harder **4-class protocol-normalized classification task** across `80,000` training and `20,000` unseen holdout URLs (`5,000` per class, trained in `43.77 seconds`):

| Threat Class | Precision | Recall | F1-Score | Holdout Support |
| :--- | :---: | :---: | :---: | :---: |
| **Benign** | 72.76% | 76.14% | 0.744 | 5,000 |
| **Defacement** | 95.07% | 84.54% | 0.895 | 5,000 |
| **Malware** | **99.48%** | **92.24%** | **0.957** | 5,000 |
| **Phishing** | 70.68% | 80.38% | 0.752 | 5,000 |
| **Overall / Macro Avg** | **84.50%** | **83.33%** | **0.837** | **20,000** |

**Confusion Matrix (Rows = Actual, Columns = `[benign, defacement, malware, phishing]`):**
```text
benign      [ 3807,    89,     2,  1102 ]
defacement  [  446,  4227,     1,   326 ]
malware     [  142,     7,  4612,   239 ]
phishing    [  837,   123,    21,  4019 ]
```

**Analytical Interpretation:**
1. **Near-Zero Malware False Alarms:** Malware detection achieves **99.48% precision** (only 2 benign URLs misclassified as malware out of 5,000) and **95.07% precision** on website defacement, driven by distinct path morphology and structural anomalies captured by 3–5 character n-grams.
2. **Benign vs. Phishing Overlap After Normalization:** Stripping `http://`/`www.` prevents artificial accuracy inflation, exposing the genuine lexical overlap between short corporate domains and newly crafted phishing URLs (`1,102` benign links leaned toward phishing, while `837` phishing links lacked distinguishing URL-only markers). This directly justifies ThreatShield's **two-tier mitigation design**: high-confidence threshold (`>= 0.70`), fast-path trusted root whitelisting, and downstream host SHA-256 quarantine as a safety net when deceptive links are permitted.

### 5.2 Latency & Host Throughput Benchmarks
Evaluated via `scripts/evaluate_benchmarks.py` on the balanced 1,000-URL sample (`data/sample_dataset.csv`) and a 25 MB synthetic binary stream:
* **ML Inference Latency Profile:**
  * Trusted Root Domain Whitelist Bypass: **`< 0.3 ms`**
  * Full Hybrid Model Inference (`1,000` URLs): **Mean `17.53 ms`**, **P50 `17.05 ms`**, **P90 `18.80 ms`**, **P99 `36.42 ms`** (well below Chrome's perceptible page-navigation budget).
* **4 KB Streaming SHA-256 Throughput:**
  * Processed `25 MB` in `0.0445 seconds` $\rightarrow$ **`561.88 MB/s`** while keeping peak heap footprint under `12 MB`.

### 5.3 Automated Verification & End-to-End Integration Results
All four test harnesses verify operational correctness:
1. **`tests/test_api.py` (6/6 Passing, `1.15s`):** Validates `/`, `/health`, `/api/v1/classify` (benign & defacement), `/api/v1/signatures`, `/api/v1/analytics/model`, and `/api/v1/proxy/status`.
2. **`tests/test_endpoint.py` (1/1 Passing, `0.04s`):** Validates streaming SHA-256 digests, $O(1)$ signature matching, atomic quarantine relocation, safe restoration, and permanent purge.
3. **`tests/test_host_integration.py` (3/3 Passing, `0.69s`):** Validates multi-path watcher exclusions & event debouncing, live `signatures.json` hot-reload, Explorer context-menu quarantine (`context_scan.py`), `403 Forbidden` blocking on HTTP & HTTPS `CONNECT` threats, and clean upstream HTTP forwarding.
4. **`tests/run_e2e_test.py` (All 3 Scenarios Passing):**
   * *Scenario 1 (Pre-Delivery Web Intercept):* Defacement URL blocked at `99.0%` confidence (`33.6 ms` end-to-end HTTP call).
   * *Scenario 2 (Dropper Quarantine & Provenance):* Registered `Trojan.ThesisSimulator.Dropper`, simulated C2 download (`http://c2-malware-payload-distributor.ru/agent_dropper.exe`), quarantined `agent_dropper.exe` into `quarantine_vault/`, and generated a correlated provenance chain (`delta = 0.0s`).
   * *Scenario 3 (False-Positive Recovery):* Safely restored the quarantined binary to its original path via `POST /api/v1/quarantine/restore`.

---

## Chapter 6: Conclusions, Limitations & Future Work

### 6.1 Conclusions
Returning to the primary research question, empirical implementation and testing demonstrate that **unifying machine learning URL classification with real-time host file quarantine closes the blind spot left by standalone perimeter and endpoint controls without sacrificing responsiveness**:
1. **Pre-Delivery Interception Reduces Exposure Early:** The normalized Random Forest pipeline detects malware infrastructure with **99.48% precision** and defacement with **95.07% precision** in **~17.5 ms**, stopping high-confidence web threats before a TCP payload transfer completes across both Chrome (`MalGuard`) and the system-wide `127.0.0.1:8888` proxy.
2. **Host-Layer Quarantine Safely Catches What URL Heuristics Miss:** Because static lexical classifiers face inherent ambiguity on clean-looking phishing links (83.33% 4-class accuracy), pairing them with a multi-path `watchdog` daemon (`Downloads`, `Desktop`, `Documents`, `%TEMP%`) streaming SHA-256 at **561.88 MB/s** provides deterministic last-mile protection—while atomic `.quarantined` isolation (`0o400`), TOCTOU dual-hash verification, and one-click restoration keep false positives reversible.
3. **Cross-Layer Attribution & XAI Make Defense Actionable:** Temporal sliding-window correlation ($\Delta t \le 60\text{s}$) resolves the classic forensic question—*"Which URL dropped this quarantined executable?"*—into a single tamper-evident chain enriched with plain-English XAI explanations, MITRE ATT&CK techniques, and native Windows OS integration.

### 6.2 Security & Engineering Limitations
1. **Static URL Evasion Ceiling:** Pure lexical + TF-IDF URL models can still be misled by IDN homograph encoding, legitimate URL shorteners hiding malicious redirects, or adversarial lookalike domains lacking structural anomalies.
2. **Signature Freshness on Novel Binaries:** While live 10-second rule sync eliminates restart lag, host-side SHA-256 matching still only catches known hashes; newly compiled polymorphic payloads require updated rules or behavioral analysis.
3. **User-Space Execution & Non-MITM HTTPS Proxy:** Operating in user space without a signed WDK kernel minifilter driver means files are hashed right after OS write completion rather than blocked pre-creation in kernel mode, and the `CONNECT` proxy evaluates destination hostnames rather than inspecting encrypted HTTPS URL paths inside TLS sessions.

### 6.3 Future Work
* **Automated Threat Intelligence Feeds:** Schedule background ingestion of live verified feeds (Abuse.ch MalwareBazaar SHA-256 hashes, OpenPhish/PhishTank URLs) into `/api/v1/signatures` and incremental retraining pipelines.
* **Lightweight Sequence & Calibration Models:** Benchmark calibrated probability thresholds (`CalibratedClassifierCV`) alongside character-level CNN / distilled transformer URL encoders to narrow the benign–phishing confusion gap without exceeding 25 ms inference latency.
* **PE Header & Entropy Heuristics on Host Files:** Complement SHA-256 lookups in `endpoint_agent/` with static Portable Executable (PE) section entropy, suspicious import-table scoring, and YARA rule matching for unknown droppers.

---

## Chapter 7: Appendices

### Appendix A: Implemented Repository Inventory (`ThreatShield`)
* **`backend/app/main.py` & `api/v1/endpoints.py`:** FastAPI core gateway (`127.0.0.1:8000`), Swagger OpenAPI docs, WebSocket telemetry, REST controls, and proxy lifecycle management.
* **`backend/app/services/correlation_service.py`:** Sliding-window ($\Delta t \le 60\text{s}$) provenance engine with SHA-256 forensic chain digests and MITRE ATT&CK enrichment.
* **`backend/app/services/proxy_service.py`:** System-wide asyncio HTTP and HTTPS `CONNECT` inspection proxy (`127.0.0.1:8888`).
* **`ml_engine/src/` & `ml_engine/models/`:** `feature_extractor.py`, `train.py`, `inference.py`, `explainer.py`, serialized `joblib` models, and `model_metrics.json`.
* **`endpoint_agent/`:** `hasher.py`, `signature_db.py`, `quarantine_manager.py`, `file_monitor.py`, `scanner.py`, `context_scan.py`, `host_alert.py`, and `av_gui.py`.
* **`extension_malguard/`:** Chrome Manifest V3 extension (`manifest.json`, `background.js`, `pages/blocked.*`, `popup/*`).
* **`frontend_dashboard/`:** Velvet Midnight SecOps dashboard (`index.html`, `styles.css`, `app.js`).
* **`scripts/` & `tests/`:** `run_system.py`, `threatshield_cli.py`, `evaluate_benchmarks.py`, `windows_host_integration.ps1`, `simulate_attack.py`, `run_e2e_test.py`, `test_api.py`, `test_endpoint.py`, and `test_host_integration.py`.

### Appendix B: Dataset Composition
* **Primary Training & Holdout Source (`data/dataset_2.csv`):** 651,191 raw multi-class URLs (`428,103` benign, `96,457` defacement, `94,111` phishing, and `32,520` malware); downsampled with stratified balancing to `100,000` normalized URLs (`25,000` per class: `80,000` train / `20,000` holdout evaluation) to eliminate severe class imbalance.
* **Tracked Reproducibility Sample (`data/sample_dataset.csv`):** 1,000 balanced URLs (`250` per class) included in version control for instant benchmark reproduction via `scripts/evaluate_benchmarks.py`.

---

## Chapter 8: Bibliography

1. Abad, S. et al. (2023) 'Classification of Malicious URLs Using Machine Learning', *NCBI*.
2. Al Amro, S. and Alkhalifah, A. 'A Comparative Study of Virus Detection Techniques'.
3. Al Daoud, E., Jebril, I. H. and Zaqaibeh, B. (2008) 'Computer Virus Strategies and Detection Methods'.
4. Aljabri, M. et al. (2022) 'Detecting Malicious URLs Using Machine Learning', *IEEE*.
5. Chakraborty, S. (2017) 'Module Functioning of Computer Worm, PC Virus and Anti Virus Programs'.
6. Chess, D. M. and White, S. R. 'An Undetectable Computer Virus', *IBM Thomas J. Watson Research Center*.
7. Joshi, M. and Patil, B. (2013) 'Computer Virus: Their Problems & Major Attacks in Real Life', *International Journal of P2P Network Trends and Technology*, 3(4).
8. Khan, I. (2012) 'An Introduction to Computer Viruses: Problems and Solutions', *Library Hi Tech News*, 29(7).
9. Letterkenny Institute of Technology (2015) 'Malware Analysis & Antivirus Signature Creation'.
10. Manna, A., Chauhan, R. and Rawat, R. 'A Deep Dive into the Computer Virus and Its Detection Algorithms'.
11. Omolara, A. E. et al. (2025) 'DaE2: Unmasking malicious URLs by leveraging diverse and efficient ensemble machine learning for online security', *ScienceDirect*.
12. Sahoo, D. et al. (2017) 'Malicious URL Detection using Machine Learning: A Survey'.
13. Wang, B. (2025) 'Malicious URL Detection with Explainable Machine Learning Techniques'.
14. Whitehouse, O. (2014) 'Antivirus Software: Technologies, Effectiveness, and Deployment Strategies'.
15. Real time identification of phishing attacks through browser extension (2026) *Nature Scientific Reports*. Available at: https://www.nature.com/articles/s41598-026-35655-7
16. Phishing URL detection with neural networks: empirical study (2024) *Nature Scientific Reports*. Available at: https://www.nature.com/articles/s41598-024-74725-6
17. Real-time phishing URL detection framework using deep learning (2024) *Taylor & Francis*. Available at: https://www.tandfonline.com/doi/full/10.1080/00051144.2024.2415797
18. Malicious Website Detection Using Machine Learning with Chrome Extension (2024) *IJARCCE*. Available at: https://ijarcce.com/wp-content/uploads/2024/04/IJARCCE.2024.134130.pdf
19. An Ensemble-Based Malware Detection Model Using Minimum Feature Set (2019) *Mendel Journal*. Available at: https://mendel-journal.org/index.php/mendel/article/view/102
20. Real-Time Phishing Detection using Lightweight Deep Learning Models (2026) *IJERT*. Available at: https://www.ijert.org/real-time-phishing-detection-using-lightweight-deep-learning-models-ijertv15is030957
21. Prevention of URL Attacks by Analyzing Browser Extension (2023) *IJSRET*. Available at: https://ijsret.com/wp-content/uploads/2023/11/IJSRET_V9_issue6_424.pdf
22. Ensembling Machine Learning Models for Malware Detection (2024) *Elsevier Pure*. Available at: https://abdn.elsevierpure.com/en/publications/ensembling-machine-learning-models-for-malware-detection/
