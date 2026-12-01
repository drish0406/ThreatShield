# ThreatShield: An Integrated Real-Time Endpoint Defense System
## Combining Machine Learning Web-Threat Detection with Host-Based File Quarantine and Cross-Layer Provenance Attribution

---

## Research Question & Scope Alignment

### Primary Research Question
> *How effectively can an integrated multi-vector defense pipeline—unifying machine learning-driven URL classification with real-time host-based file monitoring and automated quarantine—mitigate end-to-end payload delivery and reduce false-positive rates compared to isolated security controls?*

### System Components Unified in This Report
1. **Web Threat Layer (`MalGuard` Chrome MV3 Extension & Host Inspection Proxy):** Intercepts browser navigation requests (`chrome.webNavigation.onBeforeNavigate`) and system-wide HTTP/HTTPS traffic (`127.0.0.1:8888`), extracts character-level TF-IDF and 12 lexical/entropy features, and routes queries to a FastAPI ML inference service before malicious content can be delivered.
2. **Host Endpoint Monitoring & Isolation Layer (`mArUnGuard` Agent):** Continuously monitors user directories (`Downloads`, `Desktop`, `Documents`, and `Temp`) via OS filesystem events (`watchdog`), computes memory-bounded 4 KB chunked SHA-256 digests, checks signatures in $O(1)$ time, atomically moves matched payloads into an isolation vault (`0o400` permissions, `.quarantined` extension), writes forensic `.meta.json` sidecars, and raises native Windows alerts.
3. **Cross-Layer Correlation & Audit Layer (Unified Defense Backend):** Links browser navigation/download telemetry (`web_events.jsonl`, `url_classification.log`) with host file scan and quarantine records (`host_events.jsonl`, `av_log.txt`) across a configurable sliding time window ($\Delta t \le 60\text{s}$), producing tamper-evident forensic provenance chains and real-time SecOps dashboard streams.

---

## Abstract / Synopsis

Modern endpoint threats rarely operate within a single boundary. A typical attack starts on the web—through a spoofed login link, compromised website, or drive-by download—and finishes on the local filesystem when a dropped executable lands on disk. Yet traditional defenses still treat these stages separately: web filters inspect URLs without knowing whether a file was later written to disk, and host antivirus scanners isolate files without preserving where those files came from. **ThreatShield** addresses this gap by combining web-layer machine learning classification, real-time host-based file quarantine, and automated temporal provenance correlation inside one unified platform.

At the web layer (`MalGuard` and the system-wide inspection proxy), URLs are normalized to remove protocol and `www.` skew, then converted into a **4,012-dimensional hybrid feature vector** combining 4,000 character n-gram TF-IDF features (3–5 character windows with sublinear term scaling) and 12 structural and statistical metrics, including Shannon entropy, domain/path depth, digit ratios, and raw IP detection. A 100-tree **Random Forest classifier** (`max_depth=30`, balanced class weights) separates traffic across four classes—`benign`, `phishing`, `malware`, and `defacement`—backed by an Explainable AI diagnostics module (`URLExplainer`) and MITRE ATT&CK technique tagging. A FastAPI backend (`127.0.0.1:8000`) delivers real-time inference at a median latency of **17.05 ms** (and under 0.3 ms on trusted root domains), while achieving **99.48% precision on malware URLs** and **95.07% precision on defacement URLs** across a 20,000-URL holdout evaluation set.

At the host layer (`mArUnGuard`), the prototype evolved beyond manual scanning into a real-time multi-directory daemon powered by `watchdog`, paired with an on-demand Windows Explorer right-click scanner (`context_scan.py`) and a standalone Tkinter desktop interface (`av_gui.py`). Incoming files are hashed in 4,096-byte streams to keep memory overhead bounded under 12 MB at a measured throughput of **561.88 MB/s**. Confirmed threats are moved atomically to an isolated quarantine vault, stripped of execution rights, verified via post-move dual hashing (SHA-256 and MD5), and logged alongside remote signature updates pulled dynamically from the central API.

Finally, a sliding-window correlation engine bridges browser download triggers and host quarantine events, establishing cryptographically verifiable provenance chains (`prov_...`) and broadcasting live telemetry over WebSockets to a dedicated SecOps monitoring hub. All end-to-end attack simulation scenarios—pre-delivery web blocking, payload dropper isolation with cross-layer attribution, and false-positive restoration—alongside unit and proxy integration suites execute and pass reliably, demonstrating how coordinated browser, proxy, and endpoint defenses outperform isolated tools in both visibility and operational response.

---

## Chapter 1: Introduction

### 1.1 Technical Motivation

#### Web Threat Vector (`MalGuard` & Host Proxy)
Web links remain the primary entry point for credential theft, drive-by malware delivery, and website defacement. Legacy defenses depend heavily on static blocklists and manually curated regular-expression rules. While blocklists block previously cataloged domains cleanly, they struggle against fast-flux infrastructure, freshly registered lookalike domains, shortened URLs, and automated evasion tactics that rotate endpoints faster than threat feeds can synchronize.

Machine learning offers a practical alternative because statistical patterns in character sequences and URL structure often persist even when domain names change. However, deploying ML in a live browsing path introduces strict engineering constraints: classification must finish quickly enough that normal browsing is not noticeably delayed, malformed or adversarial URLs (such as bracketed IPv6 tricks or percent-encoded payloads) must not crash the parser, and analysts or users need human-readable reasons for why a site was blocked rather than an opaque binary label.

#### Endpoint Host Vector (`mArUnGuard` Antivirus & Quarantine Engine)
Once a file reaches a local workstation—either because a user bypassed a warning, used a non-browser client, or downloaded an archive from a compromised legitimate site—perimeter URL filtering can no longer stop execution. At that point, host-based endpoint detection takes over. Cryptographic hashing (specifically **SHA-256**) acts as a deterministic file fingerprint: identical contents always generate the same 64-character hexadecimal digest, whereas altering a single byte produces a completely different hash.

Because exact hash comparison relies on $O(1)$ set lookups rather than deep behavioral tracing, signature scanning carries low CPU overhead and minimal false positives for known threats. Still, building an effective host agent requires solving three practical engineering problems:
1. **Continuous Real-Time Interception & Lock Resilience:** Browsers create temporary `.crdownload` or `.tmp` files and hold file locks while writing payloads. A host monitor must track both file creation and atomic rename events while safely retrying locked handles.
2. **Safe Memory-Bounded Hashing & Quarantine Isolation:** Reading an entire multi-gigabyte installer into RAM can stall a workstation. Files must be hashed in fixed chunks (4 KB), moved atomically into a restricted vault, disarmed so they cannot be accidentally launched, and preserved with metadata so false positives can be safely restored instead of permanently destroyed.
3. **Cross-Layer Blindness:** Even when a traditional host antivirus quarantines a dropper successfully, the security operator often has no record of which webpage or download trigger delivered that binary. Linking the browser event to the host file event closes this forensic gap.

### 1.2 Social Motivation
Everyday banking, education, healthcare, and public administration now depend on continuous web access. When phishing links or malware droppers succeed, the impact extends beyond technical metrics to financial fraud, stolen personal records, encrypted family or institutional documents, and disrupted essential services. Attackers frequently exploit non-technical users through urgency, visual brand impersonation, and deceptive links.

From an academic and educational perspective, commercial security suites operate largely as closed black boxes: users see a warning banner or a generic "threat removed" notice without understanding how URLs are scored, how files are fingerprinted, or why keeping signature definitions synchronized matters. Building an open, modular, inspectable system bridges this divide. It protects endpoints practically while giving students, instructors, and security analysts hands-on visibility into every stage of an attack chain—from URL feature extraction and entropy analysis to SHA-256 vault isolation and restoration.

---

## Chapter 2: Problems, Aims, Objectives, and Project Scope

### 2.1 Aim
The aim of this work is to design, implement, and empirically validate **ThreatShield**—an integrated, real-time multi-vector endpoint defense platform that pairs low-latency machine learning web-threat detection with real-time host-based SHA-256 file quarantine and automated cross-layer provenance attribution.

### 2.2 Objectives
1. **Multi-Class ML Web Classifier:** Preprocess large-scale labeled URL data using protocol normalization and balanced sampling, combining character n-gram TF-IDF vectors with 12 structural/lexical signals inside a Random Forest ensemble distinguishing `benign`, `phishing`, `malware`, and `defacement` traffic.
2. **Real-Time Browser & System-Wide Web Enforcement:** Deploy the classifier behind a high-speed FastAPI service consumed both by a Chrome Manifest V3 extension (`MalGuard`) and an optional system-wide HTTP/HTTPS (`CONNECT`) local inspection proxy.
3. **Host Filesystem Monitoring & Safe Quarantine:** Build a multi-directory real-time endpoint daemon (`mArUnGuard`) alongside an Explorer right-click scanner and Tkinter GUI capable of 4 KB chunked SHA-256 hashing, $O(1)$ signature matching, atomic quarantine with `.quarantined` disarmament, permission locking (`0o400`), live signature hot-sync, and false-positive restoration.
4. **Explainable Correlation & SecOps Observability:** Implement a sliding-window correlation service that ties web download events to host quarantine actions, attaches MITRE ATT&CK mappings and human-readable XAI diagnostics, and streams alerts live over WebSockets to a unified SecOps dashboard.

### 2.3 Problem Identification
Isolated security tools create three interconnected weaknesses in academic prototypes and smaller operational environments:
- **Perimeter Blindness:** Browser URL classifiers focus strictly on pre-navigation links; once a download begins or originates from a compromised trusted host, the web classifier loses visibility over what touches disk.
- **Host Isolation Without Provenance:** Local signature scanners catch known hashes after download, yet operate with no knowledge of the originating URL or ML risk score that preceded the file write.
- **Educational & Operational Fragmentation:** Many student and research prototypes evaluate offline datasets in Jupyter notebooks or rely on manual file scans without real-time directory watchers, structured audit logs, safe restoration workflows, or Windows host integration.

### 2.4 Project Scope

#### In-Scope Capabilities (Fully Implemented)
1. **Web-Layer Interception & Scoring (`ml_engine/` & `extension_malguard/`):**
   - Protocol-normalized hybrid feature pipeline (4,000 char TF-IDF features + 12 lexical/entropy metrics).
   - Trusted authority domain fast-path whitelist bypass (`<0.3 ms` latency).
   - Chrome Manifest V3 service worker intercepting top-frame navigations (`webNavigation.onBeforeNavigate`) and download triggers (`downloads.onCreated`), redirecting malicious URLs (`confidence >= 0.70`) to an informative block screen (`blocked.html`).
   - Explainable AI (`URLExplainer`) and MITRE ATT&CK tagging (`T1566.002`, `T1189`, `T1105`, `T1027`, `T1204.002`).
2. **Host-Level Endpoint Defense (`endpoint_agent/` & `scripts/windows_host_integration.ps1`):**
   - Real-time multi-directory `watchdog` daemon watching `~/Downloads`, `~/Desktop`, `~/Documents`, and `%TEMP%` with automatic path exclusions, event debouncing, and 10-second live signature hot-sync against `GET /api/v1/signatures`.
   - Streaming 4,096-byte SHA-256 hasher with file-lock retry handling and $O(1)$ in-memory signature lookup.
   - Atomic quarantine vault relocation, read-only permission revocation (`chmod 0o400`), post-move dual-hash integrity verification (SHA-256 + MD5), forensic `.meta.json` sidecar generation, safe restoration, and permanent purge.
   - Windows Explorer right-click `"Scan with ThreatShield"` integration (`context_scan.py`), native Windows desktop toast notifications (`host_alert.py`), optional Windows logon auto-start Scheduled Task registration, and a standalone Tkinter AV application (`av_gui.py`).
   - System-wide asyncio HTTP/HTTPS (`CONNECT`) local inspection proxy (`127.0.0.1:8888`) extending URL inspection beyond Chrome to other browsers and CLI clients.
3. **Backend Correlation, Telemetry & Dashboard (`backend/` & `frontend_dashboard/`):**
   - FastAPI REST gateway (`127.0.0.1:8000`) with Swagger docs (`/docs`), WebSocket telemetry (`/api/v1/ws/telemetry`), and sliding-window attribution ($\Delta t \le 60\text{s}$) computing a forensic SHA-256 chain hash.
   - SecOps web hub (`/dashboard/`) styled in the **Velvet Midnight** theme for live attack chain inspection, quarantine restoration/deletion, signature deployment, ML evaluation analytics, and interactive URL scanning.

#### Out-of-Scope Boundaries (Intentional Engineering Constraints)
- **Kernel-Mode Minifilter Drivers:** Pre-execution kernel interception on modern Windows requires signed C/C++ WDK filesystem minifilter drivers; ThreatShield operates deliberately in **user-space** for portability, safety, and academic inspectability.
- **Automated Zero-Day Dynamic Sandboxing / Behavioral API Hooking:** Unknown binary payloads without a matching hash signature are not executed in a dynamic hypervisor sandbox; host protection focuses on cryptographic signature matching coupled with pre-delivery ML web filtering.
- **TLS Man-in-the-Middle Decryption:** The system-wide HTTPS proxy inspects target hostnames via `CONNECT` before establishing the TCP tunnel rather than terminating TLS with custom root CA certificates.

### 2.5 Summary
By unifying pre-delivery machine learning URL inspection, multi-directory real-time endpoint quarantine, Windows host integration, and temporal provenance correlation inside one reproducible codebase, ThreatShield satisfies its full multi-layer defense scope while remaining transparent and practical for MSc evaluation.

---

## Chapter 3: Status of Research in the Field and Literature

### 3.1 History and Evolution of Antivirus and URL Technologies
Endpoint protection evolved from simple byte-pattern and checksum scanners in the 1980s toward multi-layered engines combining cryptographic hashing, heuristic rules, behavioral telemetry, and statistical machine learning. As web browsers became the dominant workspace, attackers shifted from removable media to drive-by downloads, malicious redirects, and credential-harvesting sites. Static URL blocklists quickly fell behind ephemeral attacker infrastructure, motivating character-level NLP/TF-IDF representations and ensemble classifiers capable of generalizing to unseen links.

### 3.2 Detection Methodologies

| Methodology | Core Mechanism | Strengths | Limitations | Role in ThreatShield |
| :--- | :--- | :--- | :--- | :--- |
| **Cryptographic Signature Matching** | Streams file bytes into fixed-length SHA-256 digests and checks an $O(1)$ hash set. | Extremely fast, negligible false positives on exact matches, low CPU cost. | Cannot detect brand-new or repacked polymorphic binaries until signatures update. | Host-side payload isolation (`mArUnGuard`) with live remote sync. |
| **Hybrid ML URL Classification** | Combines character n-gram TF-IDF (3–5 chars) with lexical/entropy signals in a Random Forest. | Generalizes to unseen malicious URLs; sub-25 ms inference without external lookup lag. | Purely lexical models can misclassify bare-domain phishing or IDN homographs without page/HTML context. | Pre-delivery browser (`MalGuard`) and proxy (`127.0.0.1:8888`) inspection. |
| **Cross-Layer Temporal Correlation** | Matches browser download initiation metadata with host quarantine events within $\Delta t \le 60\text{s}$. | Establishes end-to-end attack provenance and links web verdicts to dropped files. | Requires synchronized clocks/telemetry across both browser/proxy and host agent. | Unified attribution engine (`CrossLayerCorrelationEngine`). |

### 3.3 Literature Review: Host-Based Antivirus & Malware Detection
1. **Manna, Chauhan, & Rawat — *"A Deep Dive into the Computer Virus and Its Detection Algorithms"*:** Traces virus evolution from Creeper to WannaCry and APTs, grouping defenses into signature/heuristic scanning and intelligent anomaly/sandbox methods.
2. **Al Amro & Alkhalifah — *"A Comparative Study of Virus Detection Techniques"*:** Demonstrates that signature scanning delivers fast, reliable detection for known malware when backed by frequent updates, while advocating layered designs to cover zero-day gaps.
3. **Chess & White (IBM Thomas J. Watson Research Center) — *"An Undetectable Computer Virus"*:** Proves formally via diagonalization that error-free detection of arbitrary polymorphic viruses is undecidable, establishing why practical defense relies on layered detection rather than any single silver-bullet algorithm.
4. **Al Daoud, Jebril, & Zaqaibeh (2008) — *"Computer Virus Strategies and Detection Methods"*:** Categorizes infection and concealment strategies (encrypted, oligomorphic, metamorphic) alongside static and dynamic countermeasures.
5. **Khan (2012) — *"An Introduction to Computer Viruses: Problems and Solutions"*:** Classifies virus taxonomies and emphasizes layered controls combining signatures, regular updates, and user education.
6. **Joshi & Patil (2013) — *"Computer Virus: Their Problems & Major Attacks in Real Life"*:** Analyzes lifecycle phases and real-world outbreaks including Melissa, ILOVEYOU, MyDoom, Nimda, SQL Slammer, and Code Red.
7. **Letterkenny Institute of Technology (2015) — *"Malware Analysis & Antivirus Signature Creation"*:** Details packing, obfuscation, and static/dynamic signature extraction (MD5, SHA-1, SSDEEP).
8. **Chakraborty (2017) — *"Module Functioning of Computer Worm, PC Virus and Anti Virus Programs"*:** Contrasts self-propagating worms with host-attached viruses and outlines obfuscation techniques.
9. **Whitehouse (2014) — *"Antivirus Software: Technologies, Effectiveness, and Deployment Strategies"*:** Situates endpoint scanning within defense-in-depth alongside least-privilege permissions, isolation, and gateway inspection.
10. **Virus Signature Detection Optimization Studies:** Demonstrates header/tail targeting and algorithmic optimizations ($O(n+m)$) for keeping signature comparisons lightweight on large files.

### 3.4 Literature Review: Malicious URL Detection
1. **Abad et al. (2023, NCBI) — *"Classification of Malicious URLs Using Machine Learning"*:** Evaluates Decision Trees, Random Forests, SVMs, and KNN across 650,000 URLs (`benign`, `phishing`, `malware`, `defacement`), showing Random Forest outperforming single classifiers across accuracy, precision, recall, and F1-score.
2. **Sahoo et al. (2017) — *"Malicious URL Detection using Machine Learning: A Survey"*:** Organizes URL features into lexical, host-based, content-based, and contextual groups while highlighting class imbalance, adversarial obfuscation, and real-time latency challenges.
3. **Aljabri et al. (2022, IEEE) — *"Detecting Malicious URLs Using Machine Learning"*:** Confirms Random Forest strength across multi-class URL benchmarks while noting limited behavioral/host correlation.
4. **Omolara et al. (2025, ScienceDirect) — *"DaE2: Unmasking malicious URLs by leveraging diverse and efficient ensemble machine learning"*:** Shows ensemble methods reduce false positives and false negatives under URL obfuscation.
5. **Wang (2025) — *"Malicious URL Detection with Explainable Machine Learning Techniques"*:** Emphasizes Explainable AI (XAI) so security operators receive clear rationales alongside automated classifications.
6. **Browser Extension & Deep Learning Benchmarks (2019–2026):** Recent studies in *Nature Scientific Reports* (2024, 2026), *Taylor & Francis* (2024), *IJARCCE* (2024), *IJSRET* (2023), *Mendel Journal* (2019), *Elsevier Pure* (2024), and *IJERT* (2026) confirm the viability of real-time Chrome extensions backed by REST APIs and ensemble models.

### 3.5 Identified Knowledge Gaps Addressed by ThreatShield
- **Siloed Detection Layers:** Prior systems evaluate URLs or files independently; ThreatShield monitors both web ingress and host filesystem writes concurrently.
- **Lack of Cross-Layer Provenance:** Traditional scanners quarantine a file without recording which URL delivered it; ThreatShield links both events via sliding-window provenance records and forensic chain hashes.
- **Offline Evaluation vs. Operational Integration:** Rather than stopping at offline scripts, ThreatShield operationalizes a live Chrome MV3 extension, asyncio host proxy, multi-folder OS watcher, Windows Explorer context scanner, and real-time WebSocket dashboard.

---

## Chapter 4: Methodology, Architecture & Implementation

### 4.1 System Architecture & Cross-Layer Sequence

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Host App
    participant Ext as MalGuard MV3 / Proxy (:8888)
    participant API as FastAPI + ML Engine (:8000)
    participant Host as mArUnGuard Watchdog Daemon
    participant Vault as Quarantine Vault (0o400)
    participant Dash as SecOps Dashboard (WebSockets)

    User->>Ext: Navigates to URL or initiates HTTP/CONNECT request
    Ext->>API: POST /api/v1/classify { url } (or in-memory proxy scoring)
    API->>API: Check Trusted Root Whitelist (<0.3 ms) else TF-IDF(4000) + 12 Lexical
    API->>API: Random Forest Inference + URLExplainer + MITRE Mapping

    alt Malicious (confidence >= 0.70)
        API-->>Ext: Verdict: BLOCK (phishing / malware / defacement)
        Ext->>User: Redirect to blocked.html / HTTP 403 Block Page
        API->>Dash: WebSocket: WEB_THREAT_DETECTED
    else Allowed / Benign or Fallback Download
        API-->>Ext: Verdict: Allow
        User->>Ext: Download initiated
        Ext->>API: POST /api/v1/telemetry/web-event (URL, filename)
        User->>Host: Payload written in Downloads / Desktop / Documents / Temp
        Host->>Host: Debounce + Stream SHA-256 (4 KB chunks) + O(1) Signature Lookup

        alt Known Malware Signature Match
            Host->>Vault: Atomic move (.quarantined), chmod 0o400, dual-hash audit
            Host->>Vault: Persist .meta.json forensic sidecar + Windows Toast Alert
            Host->>API: POST /api/v1/telemetry/host-event
            API->>API: Sliding-Window Correlation (delta t <= 60s) + Chain SHA-256
            API->>Dash: WebSocket: THREAT_PROVENANCE_LINKED
        end
    end
```

### 4.2 Production Technology Stack
- **Language & Runtime:** Python 3.12 (compatible with Python 3.10+), JavaScript (ES6+ Manifest V3), HTML5/CSS3, PowerShell.
- **Web API & Real-Time Streaming:** FastAPI, Uvicorn, Pydantic V2, WebSockets (`/api/v1/ws/telemetry`), `asyncio` TCP inspection proxy (`backend/app/services/proxy_service.py`).
- **Machine Learning Pipeline:** `scikit-learn` (`RandomForestClassifier`, `TfidfVectorizer`, `StandardScaler`, `LabelEncoder`), `scipy.sparse.hstack`, `joblib`, `pandas`, `numpy`.
- **Host Agent & Windows Integration:** `watchdog` (`ReadDirectoryChangesW`), `hashlib` (SHA-256 & MD5), `shutil`, `tkinter` (`av_gui.py`), Windows Scheduled Tasks & `HKCU` Explorer Registry hooks (`scripts/windows_host_integration.ps1`), native Windows Toast notifications (`endpoint_agent/host_alert.py`).
- **Dashboard & Visualization:** Vanilla JS + Chart.js in a custom **Velvet Midnight** dark theme (`frontend_dashboard/`).

### 4.3 Key Implemented Workflows (Actual Production Modules)

#### 1. Hybrid Feature Extraction & Training Pipeline (`ml_engine/src/feature_extractor.py`, `train.py`)
Raw URLs from `data/dataset_2.csv` undergo lowercase stripping and protocol/prefix normalization (`re.sub(r"^https?://", "", ...)` and `www.` removal) so the classifier cannot overfit to `http://` vs. `https://` dataset artifacts. Each URL is converted into 4,000 sublinear character n-grams (`ngram_range=(3, 5)`) stacked horizontally with 12 standardized lexical features extracted with defensive malformed-URL fallback parsing:
- `url_length`, `domain_length`, `path_length`, `shannon_entropy`, `digit_ratio`, `letter_ratio`, `special_char_ratio`, `subdomain_count`, `has_ip_address`, `is_https`, `path_depth`, `tld_length`.

Training runs a stratified balanced split (`25,000` samples per class $\rightarrow$ `80,000` training / `20,000` holdout test) using `RandomForestClassifier(n_estimators=100, max_depth=30, class_weight="balanced", random_state=42)` and exports compressed artifacts under `ml_engine/models/`.

#### 2. FastAPI Inference, XAI & Whitelist Fast-Path (`ml_engine/src/inference.py`, `explainer.py`, `endpoints.py`)
At request time, `URLThreatPredictor.predict(url)` first checks root domains against `TRUSTED_DOMAINS` for sub-millisecond clearance. All other URLs pass through the serialized `TfidfVectorizer`, `StandardScaler`, and `RandomForestClassifier`, followed by `URLExplainer.explain(...)` which synthesizes structural anomaly explanations and maps predictions to MITRE ATT&CK techniques (`T1566.002`, `T1656`, `T1189`, `T1105`, `T1027`, `T1491.001`).

#### 3. Chrome Extension & System-Wide Inspection Proxy (`extension_malguard/background.js`, `proxy_service.py`)
- **Browser Layer:** `background.js` intercepts top-frame navigations via `chrome.webNavigation.onBeforeNavigate`, enforces a `0.70` confidence block threshold with a 1-minute prediction cache (`1.2s` fail-open timeout so offline backends never break browsing), redirects blocked pages to `pages/blocked.html`, and reports `chrome.downloads.onCreated` events to `/api/v1/telemetry/web-event`.
- **Host Proxy Layer:** `ThreatInspectionProxy` listens on `127.0.0.1:8888` inside FastAPI's lifespan, inspecting plain HTTP requests (returning a styled `403 Forbidden` page) and HTTPS `CONNECT` tunnels before forwarding clean TCP streams, while exempting loopback traffic (`127.0.0.1`, `localhost`, `[::1]`).

#### 4. Multi-Path Endpoint Agent, Atomic Quarantine & OS Hooks (`endpoint_agent/`)
- **Streaming Hash & Debounced Monitor:** `EndpointAgentDaemon` watches `Downloads`, `Desktop`, `Documents`, and `%TEMP%`, ignores internal vault/log directories and partial `.crdownload`/`.tmp`/`.quarantined` files, debounces burst events (2-second window), computes 4,096-byte chunked SHA-256 with retry resilience for browser file locks, and polls `/api/v1/signatures` every 10 seconds for zero-restart rule updates.
- **Quarantine Vault Integrity:** `QuarantineManager.quarantine_file()` moves matched files via `shutil.move()`, renames them with `.quarantined`, applies `os.chmod(target_path, 0o400)`, performs a **post-move re-hash (SHA-256 + MD5)** to detect Time-of-Check-to-Time-of-Use (TOCTOU) tampering, writes a `.meta.json` sidecar, and fires a non-blocking Windows desktop toast alert.
- **On-Demand & OS Integration:** Users can right-click any file or folder in Windows Explorer (`"Scan with ThreatShield"` via `context_scan.py`), open the standalone Tkinter GUI (`av_gui.py`), or enable silent boot startup via `scripts/windows_host_integration.ps1`.

#### 5. Cross-Layer Provenance Correlation (`backend/app/services/correlation_service.py`)
When `record_host_event()` receives a quarantined file event, `CrossLayerCorrelationEngine` scans recent web events within $\Delta t \le 60\text{s}$ matching download filenames or URL substrings, generates a `ThreatProvenanceRecord` containing time delta, severity score (0–100), human attribution narrative, MITRE chain, and a cryptographic SHA-256 `forensic_chain_hash`.

### 4.4 Testing and Verification Strategy
System reliability was validated across four complementary test layers:
1. **ML Holdout & Throughput Benchmarks (`scripts/evaluate_benchmarks.py`):** Stratified 20,000-URL holdout evaluation (`model_metrics.json`), 1,000-URL latency profiling (`sample_dataset.csv`), and 25 MB payload streaming hash throughput benchmarking.
2. **Host Agent & Integration Tests (`tests/test_endpoint.py`, `tests/test_host_integration.py`):** Verified 4 KB SHA-256 computation, signature lookup, quarantine/restore/delete lifecycles, directory exclusion rules, signature hot-reload, Explorer context scanning, and live HTTP + HTTPS `CONNECT` blocking/forwarding through the proxy.
3. **REST API Tests (`tests/test_api.py`):** Verified `/`, `/health`, `/api/v1/classify` (benign and defacement), `/api/v1/signatures`, `/api/v1/analytics/model`, and `/api/v1/proxy/status` via FastAPI `TestClient`.
4. **End-to-End Attack Simulation (`tests/run_e2e_test.py`):** Automated three-stage simulation proving live web interception, host payload quarantine + provenance linkage, and false-positive file restoration against the running FastAPI service.

---

## Chapter 5: Results and Analysis

### 5.1 Holdout ML Classification Performance (20,000 Unseen URLs)
Measured directly from the serialized training evaluation ([model_metrics.json](file:///c:/Users/vatsa/OneDrive/Desktop/cyber%20thesis/ml_engine/models/model_metrics.json)) on `dataset_2.csv` (`80,000` training samples / `20,000` stratified holdout test samples; training completed in `43.77 seconds`):

| Threat Class | Precision | Recall | F1-Score | Support |
| :--- | :---: | :---: | :---: | :---: |
| **Benign** | 72.76% | 76.14% | 0.7441 | 5,000 |
| **Defacement** | 95.07% | 84.54% | 0.8950 | 5,000 |
| **Malware** | **99.48%** | **92.24%** | **0.9572** | 5,000 |
| **Phishing** | 70.68% | 80.38% | 0.7522 | 5,000 |
| **Overall / Macro Avg** | **84.50%** | **83.33%** | **0.8371** | **20,000** |

* **Overall Multi-Class Holdout Accuracy:** **83.33%** (`0.83325`) across all four categories.
* **Confusion Matrix Insights (`model_metrics.json`):**
  - Malware and Defacement exhibit exceptional precision (`99.48%` and `95.07%`), with only `2` benign URLs misclassified as malware out of `5,000`.
  - The primary source of error (`1,102` benign URLs predicted as phishing; `837` phishing URLs predicted as benign) occurs between **bare-domain benign links and phishing links** once protocol (`http://`/`https://`) and `www.` prefixes are stripped. Unlike malware droppers or CMS defacement injection paths, short phishing domains without DOM HTML inspection or WHOIS domain-age metadata share substantial lexical overlap with legitimate domains—a well-documented limitation of URL-only models that reinforces the need for host-layer fallback defense and trusted domain whitelisting.

### 5.2 Inference Latency & Streaming Endpoint Throughput (`evaluate_benchmarks.py`)
Evaluated on the balanced 1,000-URL benchmark sample ([sample_dataset.csv](file:///c:/Users/vatsa/OneDrive/Desktop/cyber%20thesis/data/sample_dataset.csv)) and a 25 MB synthetic binary stream:
- **Sample Benchmark Accuracy:** `83.30%` (`99.1%` Malware precision, `97.7%` Defacement precision).
- **Real-Time Inference Latency:** Mean **17.53 ms**, Median (P50) **17.05 ms**, P90 **18.80 ms**, P99 **36.42 ms** (sub-millisecond on trusted root whitelist hits).
- **Host 4 KB Chunked SHA-256 Throughput:** **561.88 MB/s** (`0.0445 seconds` for 25 MB), maintaining a bounded memory footprint under 12 MB.

### 5.3 End-to-End Multi-Vector Verification Results (`tests/run_e2e_test.py`)
Executed cleanly against the live backend (`127.0.0.1:8000`) and inspection proxy (`127.0.0.1:8888`):
1. **Scenario 1 (Pre-Delivery Web Intercept):** Navigating to a defacement target (`http://www.garage-pirenne.be/index.php?option=com_content&view=article&id=70`) returned `DEFACEMENT` (`is_malicious=True`, `99.0%` confidence, `33.57 ms` latency), blocking page delivery before payload download.
2. **Scenario 2 (Dropper Isolation & Provenance Attribution):** Registered the test dropper signature (`bed8766cd3bc4169...`), logged a download trigger from `http://c2-malware-payload-distributor.ru/agent_dropper.exe`, wrote `agent_dropper.exe` to disk, quarantined it automatically (`quar_...`, file removed from original path), and linked both events into a correlated attack chain in **0.0s correlation delta**.
3. **Scenario 3 (False-Positive Mitigation):** Invoking `POST /api/v1/quarantine/restore` cleanly restored the disarmed file to its original path (`success: True`).

### 5.4 Automated Test Suite Summary
All automated suites pass after the final host-level integration changes:
- `tests/test_endpoint.py`: **1/1 passing** (`0.037s`) — SHA-256 hashing, signature lookup, quarantine, restoration, and deletion.
- `tests/test_host_integration.py`: **3/3 passing** (`0.686s`) — multi-path exclusions/debouncing, signature hot-reload, Explorer context-menu quarantine, and HTTP/`CONNECT` proxy blocking (`403 Forbidden`) + upstream forwarding.
- `tests/test_api.py`: **6/6 passing** (`1.153s`) — root, `/health`, `/api/v1/classify`, `/api/v1/signatures`, `/api/v1/analytics/model`, and `/api/v1/proxy/status`.

---

## Chapter 6: Conclusions and Future Work

### 6.1 Conclusions
This project set out to answer whether unifying machine learning web-threat detection with real-time host-based file quarantine improves end-to-end attack mitigation and forensic attribution while keeping false positives manageable. Based on the engineering implementation and empirical results of **ThreatShield**, four conclusions follow directly:

1. **Closing the Silo Gap Works in Real Time:** Combining FastAPI ML inference (`17.05 ms` median latency) with an event-driven `watchdog` host agent (`561.88 MB/s` chunked SHA-256 throughput) and a 60-second sliding-window correlator establishes immediate, verifiable attack chains linking originating URLs to quarantined files (`0.0s` simulated attribution lag) without introducing perceptible system overhead.
2. **Layered Defense Compensates for Single-Control Weaknesses:** Purely lexical URL classifiers remain strong at catching malware droppers (`99.48%` precision) and defacements (`95.07%` precision), yet show natural overlap between bare phishing URLs and legitimate sites (`70.68%`–`72.76%` precision after protocol normalization). Pairing browser/proxy ML filtering with exact $O(1)$ SHA-256 host quarantine, domain whitelisting, and reversible vault restoration keeps false-positive disruption low while catching payloads that slip past web heuristics.
3. **Practical Host-Level Integration Is Achievable in User Space:** Extending browser-only enforcement via an asyncio HTTP/HTTPS proxy (`127.0.0.1:8888`), multi-folder OS monitoring, Windows Explorer context scanning, desktop toast alerts, and non-admin Task Scheduler registration transforms an academic prototype into an approachable, inspectable workstation defense tool.
4. **Transparency and Human Factors Matter:** Incorporating Explainable AI summaries (`URLExplainer`), MITRE ATT&CK tags, an interactive demonstration CLI (`threatshield_cli.py`), and a unified Velvet Midnight SecOps dashboard makes automated security decisions understandable for both analysts and academic evaluators.

### 6.2 Future Work
1. **Multi-Modal Phishing Enrichment:** Augment lexical URL vectors with lightweight WHOIS domain-age lookups, TLS certificate inspection, and DOM/HTML visual similarity checks to separate bare-domain phishing from benign sites more cleanly.
2. **Live Threat Intelligence Synchronization:** Integrate scheduled SHA-256 and URL feed ingestion from public threat repositories such as MalwareBazaar (Abuse.ch), PhishTank, and OpenPhish.
3. **Lightweight Deep Learning & In-Browser WASM Scoring:** Benchmark gradient boosting (`XGBoost`/`LightGBM`) and quantized character-level transformers (`ONNX` / WebAssembly) inside the MV3 extension for offline resilience when local backend services are paused.
4. **Signed Kernel Minifilter & Behavioral Tracing:** For enterprise deployment beyond user-space scope, pair the Python correlation backend with a signed Windows WDK filesystem minifilter driver and process-tree behavioral telemetry (Sysmon/ETW integration) to block unknown zero-day executables pre-execution.

---

## Chapter 7: Appendices

### Appendix A: Core ThreatShield Repository Modules
- **Machine Learning Engine (`ml_engine/`):** `src/feature_extractor.py`, `src/train.py`, `src/inference.py`, `src/explainer.py`, serialized artifacts under `models/` (`rf_url_classifier.joblib`, `tfidf_vectorizer.joblib`, `scaler.joblib`, `label_encoder.joblib`, `model_metrics.json`).
- **Backend & Proxy (`backend/`):** `app/main.py`, `app/core/config.py`, `app/models/schemas.py`, `app/api/v1/endpoints.py`, `app/services/correlation_service.py`, `app/services/proxy_service.py`, `app/services/websocket_manager.py`, signature/log stores under `backend/data/`.
- **Host Endpoint Agent (`endpoint_agent/`):** `file_monitor.py`, `hasher.py`, `signature_db.py`, `quarantine_manager.py`, `scanner.py`, `context_scan.py`, `host_alert.py`, `av_gui.py`.
- **Browser Extension (`extension_malguard/`):** `manifest.json` (MV3), `background.js`, `pages/blocked.{html,css,js}`, `popup/popup.{html,css,js}`.
- **SecOps Dashboard (`frontend_dashboard/`):** `index.html`, `styles.css` (Velvet Midnight theme), `app.js`.
- **Orchestration, CLI & Tests:** `run_system.py`, `scripts/threatshield_cli.py`, `scripts/evaluate_benchmarks.py`, `scripts/simulate_attack.py`, `scripts/windows_host_integration.ps1`, `tests/test_endpoint.py`, `tests/test_host_integration.py`, `tests/test_api.py`, `tests/run_e2e_test.py`.

### Appendix B: Dataset Provenance & Reproduction
- **Training Corpus:** `data/dataset_2.csv` (650k+ multi-class URLs across `benign`, `defacement`, `malware`, `phishing`), sampled symmetrically to 25,000 records per class (100,000 balanced URLs: 80,000 train / 20,000 test).
- **Reproducible Repository Sample:** `data/sample_dataset.csv` (1,000 stratified URLs, 250 per class) included directly in the ThreatShield repository so evaluators can execute `python scripts/evaluate_benchmarks.py` out of the box.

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
9. Manna, A., Chauhan, R. and Rawat, R. 'A Deep Dive into the Computer Virus and Its Detection Algorithms'.
10. Omolara, A. E. et al. (2025) 'DaE2: Unmasking malicious URLs by leveraging diverse and efficient ensemble machine learning for online security', *ScienceDirect*.
11. Sahoo, D. et al. (2017) 'Malicious URL Detection using Machine Learning: A Survey'.
12. Wang, B. (2025) 'Malicious URL Detection with Explainable Machine Learning Techniques'.
13. Whitehouse, O. (2014) 'Antivirus Software: Technologies, Effectiveness, and Deployment Strategies'.
14. Letterkenny Institute of Technology (2015) 'Malware Analysis & Antivirus Signature Creation'.
15. *Real time identification of phishing attacks through browser extension* (2026) Nature Scientific Reports. https://www.nature.com/articles/s41598-026-35655-7
16. *Phishing URL detection with neural networks: empirical study* (2024) Nature Scientific Reports. https://www.nature.com/articles/s41598-024-74725-6
17. *Real-time phishing URL detection framework using deep learning* (2024) Taylor & Francis. https://www.tandfonline.com/doi/full/10.1080/00051144.2024.2415797
18. *Malicious Website Detection Using Machine Learning with Chrome Extension* (2024) IJARCCE. https://ijarcce.com/wp-content/uploads/2024/04/IJARCCE.2024.134130.pdf
19. *An Ensemble-Based Malware Detection Model Using Minimum Feature Set* (2019) Mendel Journal. https://mendel-journal.org/index.php/mendel/article/view/102
20. *Real-Time Phishing Detection using Lightweight Deep Learning Models* (2026) IJERT. https://www.ijert.org/real-time-phishing-detection-using-lightweight-deep-learning-models-ijertv15is030957
21. *Prevention of URL Attacks by Analyzing Browser Extension* (2023) IJSRET. https://ijsret.com/wp-content/uploads/2023/11/IJSRET_V9_issue6_424.pdf
22. *Ensembling Machine Learning Models for Malware Detection* (2024) Elsevier Pure. https://abdn.elsevierpure.com/en/publications/ensembling-machine-learning-models-for-malware-detection/
