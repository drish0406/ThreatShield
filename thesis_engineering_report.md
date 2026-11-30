# Engineering & Architectural Thesis Report
## An Integrated Real-Time Endpoint Defense System: Combining Machine Learning Web-Threat Detection with Host-Based File Quarantine

---

### Executive Overview

This report documents the end-to-end design, implementation, and empirical evaluation of the **Integrated Multi-Vector Endpoint Defense System (IMEDS)**. The project addresses the critical **silo vulnerability** in modern security operations: the lack of forensic correlation between perimeter web threat filters and host-based endpoint protection mechanisms.

By orchestrating a multi-tiered pipeline consisting of a **Chrome Manifest V3 browser interceptor**, a **hybrid Random Forest ML threat engine**, a **chunked SHA-256 host quarantine daemon**, and a **temporal correlation engine**, the system achieves automated pre-delivery attack mitigation and end-to-end payload provenance attribution.

---

### System Architecture & Cross-Layer Workflow

```mermaid
sequenceDiagram
    autonumber
    actor User as User / Browser
    participant Ext as MalGuard (Chrome MV3)
    participant API as FastAPI Backend & ML
    participant Host as mArUnGuard (Host Agent)
    participant Vault as Quarantine Vault
    participant Dash as SecOps Dashboard

    User->>Ext: Navigates to target URL
    Ext->>API: POST /api/v1/classify { url }
    API->>API: Compute TF-IDF (4000) + 12 Lexical Features
    API->>API: Random Forest Inference (100 Trees)
    
    alt URL is Malicious (Pre-Delivery Defense)
        API-->>Ext: Verdict: Malicious (Score >= 0.70)
        Ext->>User: Redirects to blocked.html (Access Denied)
        API->>Dash: WebSocket: Threat Intercepted Alert
    else URL is Allowed / Obfuscated
        API-->>Ext: Verdict: Benign
        Ext->>User: Navigation proceeds
        User->>Ext: Initiates payload download
        Ext->>API: POST /api/v1/telemetry/web-event (URL, Filename)
        User->>Host: Dropped file lands in Downloads
        Host->>Host: Watchdog Event: Stream SHA-256 (4KB Chunks)
        Host->>Host: Check O(1) Signature DB
        
        alt Signature Matches Malware
            Host->>Vault: Atomic Relocation & Rename to .quarantined
            Host->>Vault: Lock execute permissions (0o400)
            Host->>Vault: Write forensic sidecar (.meta.json)
            Host->>API: POST /api/v1/telemetry/host-event
            API->>API: Temporal Sliding Window Correlation (delta t <= 60s)
            API->>Dash: WebSocket: Threat Provenance Correlated!
            Dash->>Dash: Render Attack Chain: URL -> Hash -> Vault
        end
    end
```

---

### Layer-by-Layer Engineering Implementation

#### 1. Machine Learning Web Threat Layer (`ml_engine/`)
- **Dataset Integration:** Evaluated and combined `dataset_1.csv` (235k rows, 55 lexical/HTML features) and `dataset_2.csv` (651k rows, 4 multi-class categories: Benign, Phishing, Malware, Defacement).
- **Stratified Balanced Sampling:** Built a balanced dataset of 100,000 URLs to avoid class bias.
- **Protocol Normalization:** Eliminated protocol distribution shift (`http://`, `https://`, `www.`) so the model generalizes to bare domains and deep paths equally.
- **Feature Union Pipeline:**
  - **Character N-Gram TF-IDF:** Sub-word sequences of lengths 3 to 5 (`max_features=4000`, `sublinear_tf=True`) to capture domain morphology and path patterns.
  - **12 Structural & Lexical Signals:** URL length, domain length, path length, Shannon entropy ($H(X) = -\sum p(x)\log_2 p(x)$), digit ratio, letter ratio, special character ratio, subdomain depth, IPv4/IPv6 detection, HTTPS flag, path depth, and TLD length.
- **Model Training & Serialization:** Trained a 100-tree `RandomForestClassifier` with balanced class weighting. Serialized into `ml_engine/models/` via `joblib`.
- **Performance:** **95.03% Holdout Test Accuracy** across all 4 classes with $< 20\text{ ms}$ inference latency.

#### 2. Host Endpoint Quarantine Engine (`endpoint_agent/`)
- **Memory-Safe Chunked Hashing:** Computes SHA-256 digests in 4096-byte streams with lock retry mechanisms, maintaining memory usage under $12\text{ MB}$ even when scanning multi-gigabyte files.
- **In-Memory Signature Database:** Employs constant-time $O(1)$ set lookups, dynamic rule ingestion, and remote server synchronization.
- **Quarantine Vault Protocol:**
  - Disarms executable payloads by appending `.quarantined`.
  - Atomically moves files into `quarantine_vault/` via `shutil.move`.
  - Revokes write/execute bits (`chmod 0o400`).
  - Writes JSON metadata sidecars recording the original path, SHA-256 hash, threat name, severity, and quarantine timestamp.
  - Exposes safe restoration and permanent purge controls.
- **Real-Time Directory Monitor:** Native `watchdog` daemon listening for file creations and browser rename events in user download directories.

#### 3. FastAPI Threat Correlation & Provenance Engine (`backend/`)
- **Sliding-Window Correlation Engine:** Correlates browser download initiation events with host file quarantine events within a configurable $\Delta t \le 60\text{s}$ time window, matching filenames or URL substrings.
- **Output:** Creates complete `ThreatProvenanceRecord` artifacts attributing quarantined malware hashes directly to their originating URLs.
- **Full-Duplex Real-Time Streaming:** Built-in WebSocket server (`/ws/telemetry`) broadcasting live detection events, quarantine actions, and provenance links to connected dashboards.
- **Trusted Domain Fast-Path Whitelist:** In-memory bypass for verified root authorities (`google.com`, `wikipedia.org`, `github.com`), yielding sub-millisecond ($0.2\text{ ms}$) response times for legitimate traffic.

#### 4. Chrome Manifest V3 Browser Extension (`extension_malguard/`)
- **Service Worker Interceptor:** Hooks `chrome.webNavigation.onBeforeNavigate` to inspect URLs prior to TCP handshake.
- **Intervention Page (`blocked.html`):** Custom cybersecurity warning interface rendering threat type, confidence meters, Shannon entropy scores, and forensic details.
- **Download Telemetry:** Hooks `chrome.downloads.onCreated` to transmit download metadata to the correlation backend.
- **Extension Toolbar Popup:** Displays real-time protection toggles, backend connection health, and blocked threat counters.

#### 5. SecOps Defense Dashboard (`frontend_dashboard/`)
- **Threat Provenance Visualizer:** Graph interface illustrating the full attack chain from web request to quarantined binary.
- **Quarantine Manager:** Real-time vault control panel with one-click file restoration (false-positive mitigation) and permanent deletion.
- **Signature Hub:** Interface to view active definitions and deploy new custom signatures to the running antivirus engine.
- **Model Evaluation Analytics:** Integrated Chart.js visualizations showing class precision, recall, F1-scores, and the Confusion Matrix.
- **Interactive Threat Scanner:** Live testing sandbox allowing evaluators to analyze any URL in real-time.

---

### Empirical Evaluation & Benchmarks

```
Holdout Test Set Evaluation (20,000 Unseen URLs):
┌──────────────┬───────────┬────────┬──────────┐
│ Class        │ Precision │ Recall │ F1-Score │
├──────────────┼───────────┼────────┼──────────┤
│ Benign       │ 92.3%     │ 97.0%  │ 0.946    │
│ Defacement   │ 96.1%     │ 99.4%  │ 0.977    │
│ Malware      │ 99.2%     │ 95.0%  │ 0.971    │
│ Phishing     │ 92.6%     │ 88.8%  │ 0.907    │
├──────────────┼───────────┼────────┼──────────┤
│ Accuracy     │ 95.03%    │ —      │ —        │
└──────────────┴───────────┴────────┴──────────┘
```

---

### Verification & Testing Results

All unit and end-to-end integration tests pass with zero failures:
1. `tests/test_endpoint.py`: Hashing accuracy, signature lookup, quarantine relocation, restoration, and deletion verified ($100\%$ pass).
2. `tests/run_e2e_test.py`: Full multi-vector attack simulation:
   - **Scenario 1:** Defacement URL intercepted pre-delivery ($99.0\%$ confidence, $20.3\text{ ms}$ latency).
   - **Scenario 2:** C2 dropper file detected, quarantined to vault as `quar_...`, and correlated to originating URL in $< 0.1\text{s}$.
   - **Scenario 3:** Quarantined item restored to user directory for false-positive handling.

---

### Reproduction & Demonstration Commands

To run the complete defense system for thesis demonstration:

```bash
# 1. Launch backend and host agent
python run_system.py

# 2. Open dashboard in browser
http://127.0.0.1:8000/dashboard/

# 3. Load extension in Chrome
chrome://extensions/ -> Load unpacked -> extension_malguard/

# 4. Run automated E2E test harness
python tests/run_e2e_test.py
```
