"""
Feature Extraction Module for Malicious URL Classification.
Extracts structural, statistical, and lexical features from URL strings,
including Shannon entropy, character distribution ratios, and path metrics.
Hardened with fallback parsing for corrupted or adversarial URLs.
"""

from __future__ import annotations

import math
import re
from typing import Any, Dict, List
from urllib.parse import urlparse

import numpy as np


class URLLexicalExtractor:
    """
    Extracts 12 industry-standard lexical and structural signals from raw URL strings.
    Designed for high-throughput batch and single-instance real-time inference.
    """

    FEATURE_NAMES: List[str] = [
        "url_length",
        "domain_length",
        "path_length",
        "shannon_entropy",
        "digit_ratio",
        "letter_ratio",
        "special_char_ratio",
        "subdomain_count",
        "has_ip_address",
        "is_https",
        "path_depth",
        "tld_length",
    ]

    IP_REGEX = re.compile(
        r"^(?:(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}"
        r"(?:25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$"
    )

    SPECIAL_CHARS = set("-_.!~*'();/?:@&=+$,%")

    @classmethod
    def calculate_entropy(cls, text: str) -> float:
        """Computes Shannon entropy of a string."""
        if not text:
            return 0.0
        length = len(text)
        freq_map: Dict[str, int] = {}
        for char in text:
            freq_map[char] = freq_map.get(char, 0) + 1
        entropy = 0.0
        for count in freq_map.values():
            p_x = count / length
            entropy -= p_x * math.log2(p_x)
        return float(entropy)

    @classmethod
    def extract_features_dict(cls, url: str) -> Dict[str, float]:
        """
        Parses a URL and extracts a key-value dictionary of numerical features.
        Employs defensive fallback parsing against malformed IPv6 brackets or encoding attacks.
        """
        if not isinstance(url, str):
            url = str(url) if url is not None else ""

        url_clean = url.strip()
        url_len = len(url_clean)

        if url_len == 0:
            return {name: 0.0 for name in cls.FEATURE_NAMES}

        # Defensive URL Parsing
        is_https = 0.0
        netloc = ""
        path = ""
        try:
            if not (url_clean.startswith("http://") or url_clean.startswith("https://")):
                parsed = urlparse("http://" + url_clean)
                is_https = 0.0
            else:
                parsed = urlparse(url_clean)
                is_https = 1.0 if parsed.scheme.lower() == "https" else 0.0
            netloc = parsed.netloc or ""
            path = parsed.path or ""
        except ValueError:
            # Fallback parsing for malformed IPv6 bracket formatting or special escapes
            is_https = 1.0 if url_clean.lower().startswith("https") else 0.0
            stripped = re.sub(r"^https?://", "", url_clean, flags=re.IGNORECASE)
            parts = stripped.split("/", 1)
            netloc = parts[0]
            path = "/" + parts[1] if len(parts) > 1 else ""

        domain_len = len(netloc)
        path_len = len(path)

        entropy = cls.calculate_entropy(url_clean)

        digits = sum(1 for c in url_clean if c.isdigit())
        letters = sum(1 for c in url_clean if c.isalpha())
        specials = sum(1 for c in url_clean if c in cls.SPECIAL_CHARS)

        digit_ratio = digits / url_len
        letter_ratio = letters / url_len
        special_ratio = specials / url_len

        # Subdomain count
        host_clean = netloc.split(":")[0].replace("[", "").replace("]", "")
        host_parts = host_clean.split(".")
        if len(host_parts) > 2:
            subdomain_count = len(host_parts) - 2
        else:
            subdomain_count = 0

        # IP check
        has_ip = 1.0 if cls.IP_REGEX.match(host_clean) else 0.0

        # Path depth
        path_segments = [p for p in path.split("/") if p]
        path_depth = len(path_segments)

        # TLD length
        tld_length = len(host_parts[-1]) if len(host_parts) > 1 else 0

        return {
            "url_length": float(url_len),
            "domain_length": float(domain_len),
            "path_length": float(path_len),
            "shannon_entropy": float(entropy),
            "digit_ratio": float(digit_ratio),
            "letter_ratio": float(letter_ratio),
            "special_char_ratio": float(special_ratio),
            "subdomain_count": float(subdomain_count),
            "has_ip_address": float(has_ip),
            "is_https": float(is_https),
            "path_depth": float(path_depth),
            "tld_length": float(tld_length),
        }

    @classmethod
    def extract_features_vector(cls, url: str) -> np.ndarray:
        """Returns 1D numpy array of 12 lexical features for a single URL."""
        f_dict = cls.extract_features_dict(url)
        return np.array([f_dict[name] for name in cls.FEATURE_NAMES], dtype=np.float32)

    @classmethod
    def extract_features_batch(cls, urls: List[str]) -> np.ndarray:
        """Returns 2D numpy matrix of shape (N, 12) for a batch of URLs."""
        matrix = [cls.extract_features_vector(u) for u in urls]
        return np.vstack(matrix)
