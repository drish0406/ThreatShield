"""
Production-grade Real-Time ML Inference Service for Malicious URL Classification.
Loads serialized models and delivers sub-15ms predictions with confidence scores.
Includes URL normalization and in-memory whitelist bypass for trusted roots.
"""

from __future__ import annotations

import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urlparse

import joblib
import numpy as np
from scipy.sparse import hstack

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from feature_extractor import URLLexicalExtractor
from explainer import URLExplainer


def normalize_url(url: str) -> str:
    """Normalizes URL string consistently with training preprocessing."""
    if not isinstance(url, str):
        return ""
    u = url.strip().lower()
    u = re.sub(r"^https?://", "", u)
    u = re.sub(r"^www\.", "", u)
    return u.rstrip("/")


class URLThreatPredictor:
    """
    Thread-safe inference engine for classifying URLs into benign, phishing, malware, or defacement.
    """

    TRUSTED_DOMAINS: Set[str] = {
        "google.com",
        "google.co.in",
        "youtube.com",
        "wikipedia.org",
        "github.com",
        "microsoft.com",
        "apple.com",
        "amazon.com",
        "cloudflare.com",
        "stackoverflow.com",
        "linkedin.com",
        "nih.gov",
        "edu",
        "gov",
    }

    def __init__(self, models_dir: Optional[str] = None):
        if models_dir is None:
            models_dir = os.path.join(current_dir, "..", "models")
        self.models_dir = models_dir

        self.model_path = os.path.join(models_dir, "rf_url_classifier.joblib")
        self.vectorizer_path = os.path.join(models_dir, "tfidf_vectorizer.joblib")
        self.scaler_path = os.path.join(models_dir, "scaler.joblib")
        self.encoder_path = os.path.join(models_dir, "label_encoder.joblib")

        self.classifier = None
        self.vectorizer = None
        self.scaler = None
        self.label_encoder = None
        self.classes: List[str] = []
        self._is_loaded = False

    def load_artifacts(self) -> None:
        """Loads all serialized model assets from disk."""
        if not os.path.exists(self.model_path):
            raise FileNotFoundError(
                f"Model file not found at {self.model_path}. Please execute train.py first."
            )

        self.classifier = joblib.load(self.model_path)
        self.vectorizer = joblib.load(self.vectorizer_path)
        self.scaler = joblib.load(self.scaler_path)
        self.label_encoder = joblib.load(self.encoder_path)
        self.classes = self.label_encoder.classes_.tolist()
        self._is_loaded = True

    @property
    def is_loaded(self) -> bool:
        return self._is_loaded

    def is_trusted_domain(self, url: str) -> bool:
        """Checks if URL's root domain is on the built-in trusted authority list."""
        norm = normalize_url(url)
        host = norm.split("/")[0].split(":")[0]
        parts = host.split(".")
        if len(parts) >= 2:
            root_domain = ".".join(parts[-2:])
            if root_domain in self.TRUSTED_DOMAINS:
                return True
        return host in self.TRUSTED_DOMAINS

    def predict(self, url: str) -> Dict[str, Any]:
        """
        Executes real-time inference on a single URL string.
        Returns detailed threat diagnostics and prediction probabilities.
        """
        if not self._is_loaded:
            self.load_artifacts()

        start_time = time.perf_counter()
        normalized = normalize_url(url)
        lexical_dict = URLLexicalExtractor.extract_features_dict(url)

        # 1. Fast-path whitelist check
        if self.is_trusted_domain(url):
            latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
            explanation = URLExplainer.explain(url, "benign", 0.9999, lexical_dict)
            return {
                "url": url,
                "normalized_url": normalized,
                "threat_type": "benign",
                "is_malicious": False,
                "confidence": 0.9999,
                "class_probabilities": {
                    cls_name: (0.9999 if cls_name == "benign" else 0.0001)
                    for cls_name in self.classes
                },
                "lexical_features": lexical_dict,
                "whitelist_bypassed": True,
                "inference_time_ms": latency_ms,
                "risk_level": "Low",
                "explanation": explanation,
                "mitre_techniques": [],
            }

        # 2. Extract lexical features
        lexical_vec = np.array(
            [[lexical_dict[name] for name in URLLexicalExtractor.FEATURE_NAMES]],
            dtype=np.float32,
        )
        lexical_scaled = self.scaler.transform(lexical_vec)

        # 3. Extract TF-IDF vector on normalized string
        tfidf_vec = self.vectorizer.transform([normalized])

        # 4. Stack features
        X_combined = hstack([tfidf_vec, lexical_scaled]).tocsr()

        # 5. Predict probabilities
        probabilities = self.classifier.predict_proba(X_combined)[0]
        pred_idx = int(np.argmax(probabilities))
        pred_class = str(self.classes[pred_idx])
        confidence = float(probabilities[pred_idx])

        prob_map: Dict[str, float] = {
            cls_name: round(float(prob), 4)
            for cls_name, prob in zip(self.classes, probabilities)
        }

        is_malicious = pred_class != "benign"
        latency_ms = round((time.perf_counter() - start_time) * 1000.0, 3)
        explanation = URLExplainer.explain(url, pred_class, confidence, lexical_dict)
        mitre_techniques = [t["id"] for t in explanation.get("mitre_attack_techniques", [])]

        return {
            "url": url,
            "normalized_url": normalized,
            "threat_type": pred_class,
            "is_malicious": is_malicious,
            "confidence": round(confidence, 4),
            "class_probabilities": prob_map,
            "lexical_features": lexical_dict,
            "whitelist_bypassed": False,
            "inference_time_ms": latency_ms,
            "risk_level": explanation.get("risk_level", "Medium"),
            "explanation": explanation,
            "mitre_techniques": mitre_techniques,
        }

    def predict_batch(self, urls: List[str]) -> List[Dict[str, Any]]:
        return [self.predict(u) for u in urls]
