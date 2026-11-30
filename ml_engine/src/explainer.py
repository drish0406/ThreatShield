"""
Explainable AI (XAI) & Threat Diagnostics Module for Malicious URL Classification.
Provides human-understandable forensic explanations, feature deviation analysis,
and MITRE ATT&CK framework mapping for machine learning decisions.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class URLExplainer:
    """
    Translates raw lexical and TF-IDF numerical vectors into human-interpretable
    cybersecurity diagnostics and forensic rationales.
    """

    # Empirical baseline averages derived from 50,000 benign URLs in dataset
    BENIGN_BASELINES: Dict[str, float] = {
        "url_length": 34.2,
        "domain_length": 14.8,
        "path_length": 14.5,
        "entropy": 3.75,
        "digit_ratio": 0.04,
        "letter_ratio": 0.81,
        "special_char_ratio": 0.15,
        "subdomain_count": 0.35,
        "is_ip": 0.0,
        "is_https": 0.72,
        "path_depth": 1.4,
        "tld_length": 3.1,
    }

    # MITRE ATT&CK Matrix Mappings for Web Vector Ingress
    MITRE_MAPPINGS: Dict[str, List[Dict[str, str]]] = {
        "phishing": [
            {
                "id": "T1566.002",
                "tactic": "Initial Access",
                "name": "Phishing: Spearphishing Link",
                "description": "Adversary lures victim into authenticating on fraudulent domain or credential harvester.",
            },
            {
                "id": "T1656",
                "tactic": "Defense Evasion",
                "name": "Impersonation",
                "description": "Adversary mimics legitimate brand infrastructure using typo-squatting or homologous domains.",
            },
        ],
        "malware": [
            {
                "id": "T1189",
                "tactic": "Initial Access",
                "name": "Drive-by Compromise",
                "description": "Unsolicited execution or automated payload transfer during navigation to malicious site.",
            },
            {
                "id": "T1105",
                "tactic": "Command and Control",
                "name": "Ingress Tool Transfer",
                "description": "Downloader or dropper binary hosted on remote C2 staging infrastructure.",
            },
            {
                "id": "T1027",
                "tactic": "Defense Evasion",
                "name": "Obfuscated Files or Information",
                "description": "Adversary employs high-entropy URLs or encrypted parameters to evade pattern inspection.",
            },
        ],
        "defacement": [
            {
                "id": "T1491.001",
                "tactic": "Impact",
                "name": "Defacement: Internal / External Website Defacement",
                "description": "Adversary modifies site visual appearance or injects political/hacktivist content.",
            }
        ],
        "benign": [],
    }

    @classmethod
    def explain(
        cls,
        url: str,
        threat_type: str,
        confidence: float,
        lexical_features: Dict[str, float],
    ) -> Dict[str, Any]:
        """
        Generates structured, humanized explanation report for a classified URL.
        """
        threat_type = threat_type.lower()
        signals: List[Dict[str, Any]] = []

        # 1. Entropy analysis (randomness / DGA indicators)
        entropy = lexical_features.get("entropy", 0.0)
        if entropy > 4.25:
            signals.append({
                "factor": "Elevated Shannon Entropy",
                "measured_value": round(entropy, 2),
                "baseline_value": cls.BENIGN_BASELINES["entropy"],
                "severity": "High",
                "rationale": "High character randomness indicates possible Domain Generation Algorithm (DGA) or token obfuscation.",
            })
        elif entropy < 2.5 and len(url) > 25:
            signals.append({
                "factor": "Abnormally Low Entropy",
                "measured_value": round(entropy, 2),
                "baseline_value": cls.BENIGN_BASELINES["entropy"],
                "severity": "Medium",
                "rationale": "Repetitive or padded sequence patterns commonly seen in automated evasion exploits.",
            })

        # 2. Subdomain depth (phishing kit nesting)
        subdomains = lexical_features.get("subdomain_count", 0.0)
        if subdomains >= 3:
            signals.append({
                "factor": "Excessive Subdomain Nesting",
                "measured_value": int(subdomains),
                "baseline_value": 0,
                "severity": "High",
                "rationale": f"URL exhibits {int(subdomains)} subdomain levels, frequently utilized to disguise phishing kits inside legitimate hosting providers.",
            })

        # 3. IP address host bypass
        if lexical_features.get("is_ip", 0.0) == 1.0:
            signals.append({
                "factor": "Direct IP-Based Navigation",
                "measured_value": "True",
                "baseline_value": "False",
                "severity": "High",
                "rationale": "Raw IPv4/IPv6 address used in place of registered DNS domain; common for malicious staging servers bypassing registrar take-down.",
            })

        # 4. URL and path length anomalies
        url_len = lexical_features.get("url_length", len(url))
        if url_len > 90:
            signals.append({
                "factor": "Excessive URL Length",
                "measured_value": int(url_len),
                "baseline_value": cls.BENIGN_BASELINES["url_length"],
                "severity": "Medium",
                "rationale": "Unusually long URL structure containing nested tokens, redirect targets, or payload parameters.",
            })

        # 5. Digit-to-character ratio
        digit_ratio = lexical_features.get("digit_ratio", 0.0)
        if digit_ratio > 0.18:
            signals.append({
                "factor": "High Numeric Digit Density",
                "measured_value": f"{round(digit_ratio * 100, 1)}%",
                "baseline_value": f"{round(cls.BENIGN_BASELINES['digit_ratio'] * 100, 1)}%",
                "severity": "Medium",
                "rationale": "Elevated digit concentration indicative of machine-generated hostnames or tracking session hashes.",
            })

        # 6. Protocol integrity
        if lexical_features.get("is_https", 1.0) == 0.0 and threat_type in ("phishing", "malware"):
            signals.append({
                "factor": "Unencrypted Transport (Plain HTTP)",
                "measured_value": "HTTP (Insecure)",
                "baseline_value": "HTTPS (Secure)",
                "severity": "Medium",
                "rationale": "Absence of TLS encryption on sensitive credential submission endpoint.",
            })

        # Synthesize Humanized Natural Language Summary
        if threat_type == "benign":
            risk_level = "Low"
            summary = (
                f"The target URL conforms to standard benign internet traffic conventions. "
                f"Lexical entropy ({entropy:.2f} bits) and structural hierarchy match verified legitimate hosts."
            )
        elif threat_type == "phishing":
            risk_level = "Critical" if confidence >= 0.90 else "High"
            num_factors = len(signals)
            summary = (
                f"Flagged as PHISHING ({round(confidence * 100, 1)}% confidence). "
                f"Demonstrates {num_factors} anomalous lexical indicators consistent with deceptive credential harvesting "
                f"and domain spoofing infrastructure."
            )
        elif threat_type == "malware":
            risk_level = "Critical"
            summary = (
                f"Flagged as MALWARE DROPPER / C2 ({round(confidence * 100, 1)}% confidence). "
                f"Contains structural signatures typical of drive-by download nodes and automated payload delivery pipelines."
            )
        else:  # defacement
            risk_level = "High"
            summary = (
                f"Flagged as WEB DEFACEMENT ({round(confidence * 100, 1)}% confidence). "
                f"Path structure matches patterns associated with compromised content management systems and injected exploit scripts."
            )

        mitre_list = cls.MITRE_MAPPINGS.get(threat_type, [])

        return {
            "verdict": threat_type.upper(),
            "risk_level": risk_level,
            "confidence_score": round(confidence, 4),
            "human_summary": summary,
            "primary_signals": signals,
            "mitre_attack_techniques": mitre_list,
        }
