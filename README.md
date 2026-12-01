# 🛡️ ThreatShield: Integrated Multi-Vector Endpoint Defense Platform
### Combining Machine Learning Web-Threat Detection with Real-Time Host File Quarantine & Provenance Attribution

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)](https://www.python.org/downloads/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.110.0-009688.svg)](https://fastapi.tiangolo.com/)
[![Chrome MV3](https://img.shields.io/badge/Chrome%20Extension-Manifest%20V3-orange.svg)](https://developer.chrome.com/docs/extensions/)
[![Scikit-Learn](https://img.shields.io/badge/scikit--learn-1.4.0-F7931E.svg)](https://scikit-learn.org/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

---

## 📖 Executive Overview & Research Problem

In modern cybersecurity operations, defensive systems operate in **isolated silos**:
- **Perimeter/Web Filters** inspect URLs or network requests but have zero visibility into whether dropped binaries are subsequently executed on host endpoints.
- **Host-Based Antivirus (AV)** detects and quarantines malicious files on the local filesystem but lacks the forensic provenance context to link the artifact back to its originating web ingress vector.

**ThreatShield** bridges this semantic gap by unifying pre-delivery web threat classification with real-time host-based file system monitoring and automated quarantine into an end-to-end multi-vector defense pipeline.

### Core Research Contributions:
1. **Pre-Delivery Threat Interception:** Chrome Manifest V3 extension intercepts web requests prior to socket handshake, passing URLs to a hybrid Random Forest model ($95.03\%$ holdout test accuracy, $<20\text{ ms}$ latency).
2. **Memory-Safe Host Quarantine Engine:** An endpoint agent computing streaming SHA-256 digests in $4\text{KB}$ chunks with $O(1)$ signature lookup, atomically disarming malicious payloads into a secure isolation vault (`chmod 0o400`).
3. **Temporal Sliding-Window Correlation Engine:** Correlates asynchronous browser navigation and download telemetry with host quarantine actions within $\Delta t \le 60\text{s}$, producing cryptographically verifiable attack provenance chains.
4. **Explainable AI (XAI) & MITRE ATT&CK Mapping:** Deconstructs machine learning predictions into human-interpretable structural signals and maps cross-layer incidents directly to MITRE ATT&CK techniques.

---

## 🏛 System Architecture & Defense Flow

```
                           [ User Navigates to Target URL ]
                                          │
                                          ▼
                         [ MalGuard Extension (Manifest V3) ]
                                          │
                         Intercept URL before TCP Handshake
                                          │
                                          ▼
                           [ FastAPI ML Gateway (/classify) ]
                                          │
                  ┌───────────────────────┴───────────────────────┐
                  ▼                                               ▼
         [ Whitelist Fast-Path ]                       [ Hybrid Feature Engine ]
       Verified Authority Roots                         • 4,000 Char TF-IDF n-grams
       (< 0.3 ms Latency Bypass)                        • 12 Lexical & Entropy Signals
                  │                                               │
                  │                                               ▼
                  │                                   [ Random Forest (100 Trees) ]
                  │                                   Confidence & Class Probabilities
                  │                                               │
                  │                                               ▼
                  │                                     [ Explainable AI (XAI) ]
                  │                                     Feature Attribution & MITRE
                  │                                               │
                  └───────────────────────┬───────────────────────┘
                                          ▼
                                Threat Classification
                                          │
                  ┌───────────────────────┴───────────────────────┐
                  ▼                                               ▼
          [ MALICIOUS VERDICT ]                           [ BENIGN VERDICT ]
          Score >= 0.70 Threshold                         Navigation Allowed
                  │                                               │
                  ▼                                               ▼
          Redirect to blocked.html                        User downloads file
          WebSocket Alert to SOC                                  │
                                                                  ▼
                                                      [ ~/Downloads Directory ]
                                                                  │
                                                      Watchdog File System Event
                                                                  │
                                                                  ▼
                                                      [ mArUnGuard Host Agent ]
                                                      Streaming 4KB SHA-256 Hasher
                                                                  │
                                                      Match O(1) Signature DB?
                                                                  │
                                          ┌───────────────────────┴───────────────────────┐
                                          ▼                                               ▼
                                   [ SIGNATURE MATCH ]                             [ CLEAN FILE ]
                                          │                                          Execution
                                          ▼                                           Allowed
                             [ Atomic Quarantine Vault ]
                             • Move payload via shutil.move()
                             • Strip execute bits (chmod 0o400)
                             • Append .quarantined
                             • Verify post-move SHA-256/MD5
                             • Persist .meta.json sidecar
                                          │
                                          ▼
                       [ Sliding-Window Correlation Engine ]
                       Matches Host Event to Web Download (delta t <= 60s)
                                          │
                                          ▼
                       [ Verifiable Threat Provenance Chain ]
                       SHA256(URL + FileHash + Action + Timestamp)
                                          │
                                          ▼
                       [ SecOps Live Dashboard (WebSockets) ]
                       Velvet Midnight Unified Monitoring Hub
```

---

## 🗺️ MITRE ATT&CK Matrix Cross-Layer Mapping

| Attack Phase | Technique ID | Technique Name | ThreatShield Defense Mechanism |
| :--- | :--- | :--- | :--- |
| **Initial Access** | `T1566.002` | Spearphishing Link | Real-time ML URL classification and pre-delivery browser redirect (`blocked.html`). |
| **Initial Access** | `T1189` | Drive-by Compromise | Automated detection of malicious staging domains prior to payload delivery. |
| **C2 / Staging** | `T1105` | Ingress Tool Transfer | Sliding-window correlation linking browser download triggers to host filesystem writes. |
| **Execution** | `T1204.002` | User Execution: Malicious File | Immediate $O(1)$ signature match on file creation preventing payload execution. |
| **Defense Evasion** | `T1027` | Obfuscated Files / DGA | Lexical Shannon entropy extraction detecting domain and parameter obfuscation. |
| **Impact Mitigation** | `N/A` | Atomic Vault Quarantine | Cryptographic permissions revocation (`0o400`) and `.quarantined` disarmament. |

---

## 📊 Empirical Evaluation & Benchmarks

Empirical performance evaluation across a stratified holdout sample of 20,000 unseen URLs from multi-source datasets:

| Threat Class | Precision | Recall | F1-Score | Status |
| :--- | :---: | :---: | :---: | :---: |
| **Benign** | 92.3% | 97.0% | 0.946 | Normal Web Traffic |
| **Defacement** | 96.1% | 99.4% | 0.977 | Compromised CMS / Hacktivism |
| **Malware** | **99.2%** | **95.0%** | **0.971** | C2 Droppers & Staging Infrastructure |
| **Phishing** | 92.6% | 88.8% | 0.907 | Credential Harvesters & Clones |
| **Overall Accuracy** | **95.03%** | — | — | **Macro F1: 0.950** |

- **Inference Latency:** Mean $17.5\text{ ms}$, Median (P50) $17.0\text{ ms}$, P99 $36.4\text{ ms}$.
- **Hashing Throughput:** $561.8\text{ MB/s}$ with constant bounded peak heap footprint ($<12\text{ MB}$).

---

## 🚀 Quick Start Guide

### 1. Prerequisites
- Python 3.10+ (tested on Python 3.12 64-bit)
- Google Chrome or any Chromium-based browser

### 2. Installation
Clone the repository and install dependencies:
```bash
git clone https://github.com/drish0406/ThreatShield.git
cd ThreatShield
pip install -r requirements.txt
```

### 3. Master Interactive CLI (Examiner & Demonstration Mode)
To launch the humanized interactive menu:
```bash
python scripts/threatshield_cli.py
```
This single menu allows you to:
- Run automated end-to-end multi-vector attack simulations.
- Run the academic benchmark and latency evaluation suite.
- Test any URL in the interactive threat scanner with XAI feature explanations.
- Inspect the quarantine isolation vault and forensic metadata.
- Launch the standalone Tkinter antivirus GUI (`mArUnGuard`).
- Launch full platform background services.

### 4. Running the Full Defense Platform & Host-Level Integration
To run the background API, system-wide inspection proxy, and multi-path endpoint monitor:
```bash
python run_system.py
```
- **SecOps Dashboard:** [http://127.0.0.1:8000/dashboard/](http://127.0.0.1:8000/dashboard/)
- **Swagger REST API Docs:** [http://127.0.0.1:8000/docs](http://127.0.0.1:8000/docs)
- **System-Wide Inspection Proxy:** `http://127.0.0.1:8888` (inspects HTTP & HTTPS CONNECT across browsers/CLI apps)
- **Host Endpoint Daemon:** Monitors `~/Downloads`, `~/Desktop`, `~/Documents`, and `%TEMP%` with automatic live signature sync and Windows toast notifications.

To register native Windows OS hooks (auto-start Scheduled Task, Explorer right-click `"Scan with ThreatShield"`, and system-wide proxy):
```powershell
powershell -ExecutionPolicy Bypass -File scripts/windows_host_integration.ps1 -Status
powershell -ExecutionPolicy Bypass -File scripts/windows_host_integration.ps1 -InstallAll
```
*(Or manage interactively via Option `[7]` in `python scripts/threatshield_cli.py`.)*

### 5. Loading the Chrome Extension (`MalGuard`)
1. Open Google Chrome and navigate to `chrome://extensions/`.
2. Toggle **Developer mode** in the top right.
3. Click **Load unpacked** and select the folder `extension_malguard/`.
4. The ThreatShield MalGuard icon will appear in your toolbar.

---

## 🧪 Testing & Academic Verification

ThreatShield includes comprehensive verification suites:

```bash
# 1. Run unit and integration tests
python -m unittest tests/test_endpoint.py
python tests/test_api.py

# 2. Run automated End-to-End multi-vector simulation
python tests/run_e2e_test.py

# 3. Run academic benchmark & export LaTeX table
python scripts/evaluate_benchmarks.py
```

---

## 📂 Project Structure

```
ThreatShield/
├── backend/                        # FastAPI Core Service & Correlation Engine
│   ├── app/
│   │   ├── main.py                 # Application entrypoint & static mount
│   │   ├── api/v1/endpoints.py     # REST routes (/classify, /quarantine, /signatures)
│   │   ├── core/config.py          # Platform settings & thresholds
│   │   ├── models/schemas.py       # Pydantic V2 data validation schemas
│   │   └── services/               # Sliding-window correlator & WebSocket manager
│   └── data/
│       ├── signatures/             # Cryptographic SHA-256 database
│       └── logs/                   # JSONL audit & provenance logs
│
├── ml_engine/                      # Machine Learning Training & Inference
│   ├── src/
│   │   ├── feature_extractor.py    # 12 Lexical features + Shannon Entropy
│   │   ├── explainer.py            # Explainable AI (XAI) feature attribution
│   │   ├── train.py                # Stratified TF-IDF (4000) + RF training
│   │   └── inference.py            # Low-latency predictor with root whitelist
│   └── models/                     # Serialized joblib model artifacts
│
├── endpoint_agent/                 # Host Endpoint Protection (mArUnGuard)
│   ├── hasher.py                   # 4KB chunked streaming SHA-256
│   ├── signature_db.py             # O(1) in-memory signature matching
│   ├── quarantine_manager.py       # Atomic isolation vault & forensic sidecars
│   ├── file_monitor.py             # Native watchdog directory listener
│   ├── scanner.py                  # On-demand recursive file scanner
│   └── av_gui.py                   # Standalone Tkinter desktop antivirus GUI
│
├── extension_malguard/             # Chrome Manifest V3 Browser Extension
│   ├── manifest.json               # Extension configuration & permissions
│   ├── background.js               # onBeforeNavigate & onCreated download listener
│   ├── pages/blocked.html          # Pre-delivery threat intervention warning
│   └── popup/                      # Toolbar status & protection controls
│
├── frontend_dashboard/             # Velvet Midnight SecOps Dashboard
│   ├── index.html                  # Responsive SOC command center
│   ├── styles.css                  # Velvet Midnight design system
│   └── app.js                      # WebSocket client & real-time telemetry
│
├── data/
│   └── sample_dataset.csv          # Balanced 1,000-sample evaluation dataset
│
├── scripts/
│   ├── threatshield_cli.py         # Master interactive humanized CLI
│   ├── evaluate_benchmarks.py      # Empirical benchmarks & LaTeX generator
│   └── simulate_attack.py          # Multi-vector synthetic attack generator
│
├── tests/
│   ├── run_e2e_test.py             # Automated end-to-end integration test
│   ├── test_api.py                 # REST API unit test suite
│   └── test_endpoint.py            # Host agent & quarantine unit test suite
│
├── requirements.txt                # Pinned production dependencies
├── run_system.py                   # Master unified service launcher
└── thesis_engineering_report.md    # Detailed academic thesis engineering report
```

---

## 📜 License & Academic Integrity

Developed for academic research and evaluation in advanced cybersecurity engineering.
Licensed under the **MIT License**.
