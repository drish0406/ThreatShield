"""
Model Training & Evaluation Pipeline for URL Threat Classification.
Trains a hybrid TF-IDF + Lexical Feature Random Forest Classifier.
Normalizes URLs to eliminate protocol distribution bias.
Saves model artifacts and comprehensive evaluation metrics.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
import time
from typing import Dict, Any

import joblib
import numpy as np
import pandas as pd
from scipy.sparse import hstack
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report, confusion_matrix, accuracy_score
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import LabelEncoder, StandardScaler

current_dir = os.path.dirname(os.path.abspath(__file__))
if current_dir not in sys.path:
    sys.path.insert(0, current_dir)

from feature_extractor import URLLexicalExtractor

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)],
)
logger = logging.getLogger("TrainPipeline")


def normalize_url(url: str) -> str:
    """Normalizes URL to eliminate protocol and www distribution bias."""
    if not isinstance(url, str):
        return ""
    u = url.strip().lower()
    u = re.sub(r"^https?://", "", u)
    u = re.sub(r"^www\.", "", u)
    return u.rstrip("/")


def load_and_preprocess_dataset(
    csv_path: str,
    samples_per_class: int = 25000,
    random_state: int = 42,
) -> tuple[pd.Series, pd.Series]:
    """
    Loads dataset, handles null values, normalizes URLs, and applies stratified balanced sampling.
    """
    logger.info("Loading dataset from: %s", csv_path)
    df = pd.read_csv(csv_path)

    df.columns = [c.strip().lower() for c in df.columns]
    if "url" not in df.columns or "type" not in df.columns:
        raise ValueError(f"Expected 'url' and 'type' columns, found: {df.columns.tolist()}")

    df = df.dropna(subset=["url", "type"])
    df["raw_url"] = df["url"].astype(str).str.strip()
    df["url"] = df["raw_url"].apply(normalize_url)
    df["type"] = df["type"].astype(str).str.strip().str.lower()
    df = df[df["url"].str.len() > 3]

    logger.info("Raw class counts:\n%s", df["type"].value_counts().to_string())

    sampled_dfs = []
    for cls_name, group in df.groupby("type"):
        n_samples = min(len(group), samples_per_class)
        sampled_dfs.append(group.sample(n=n_samples, random_state=random_state))

    balanced_df = pd.concat(sampled_dfs, ignore_index=True)
    balanced_df = balanced_df.sample(frac=1.0, random_state=random_state).reset_index(drop=True)

    logger.info(
        "Balanced dataset prepared with %d total records. Breakdown:\n%s",
        len(balanced_df),
        balanced_df["type"].value_counts().to_string(),
    )
    return balanced_df["url"], balanced_df["type"]


def run_training_pipeline(
    data_path: str,
    output_model_dir: str,
    samples_per_class: int = 25000,
    max_features_tfidf: int = 4000,
) -> Dict[str, Any]:
    """
    Executes end-to-end extraction, vectorization, training, and artifact persistence.
    """
    os.makedirs(output_model_dir, exist_ok=True)
    start_time = time.time()

    urls, labels = load_and_preprocess_dataset(data_path, samples_per_class=samples_per_class)

    label_encoder = LabelEncoder()
    y_encoded = label_encoder.fit_transform(labels)
    classes = label_encoder.classes_.tolist()
    logger.info("Target classes encoded: %s", classes)

    X_train_urls, X_test_urls, y_train, y_test = train_test_split(
        urls.tolist(),
        y_encoded,
        test_size=0.20,
        random_state=42,
        stratify=y_encoded,
    )
    logger.info("Train set: %d samples, Test set: %d samples", len(X_train_urls), len(X_test_urls))

    logger.info("Vectorizing URLs via character TF-IDF (ngrams 3-5, max_features=%d)...", max_features_tfidf)
    tfidf = TfidfVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        max_features=max_features_tfidf,
        sublinear_tf=True,
    )
    X_train_tfidf = tfidf.fit_transform(X_train_urls)
    X_test_tfidf = tfidf.transform(X_test_urls)
    logger.info("TF-IDF shape: %s", X_train_tfidf.shape)

    logger.info("Extracting 12 lexical & structural features...")
    X_train_lexical = URLLexicalExtractor.extract_features_batch(X_train_urls)
    X_test_lexical = URLLexicalExtractor.extract_features_batch(X_test_urls)

    scaler = StandardScaler()
    X_train_lexical_scaled = scaler.fit_transform(X_train_lexical)
    X_test_lexical_scaled = scaler.transform(X_test_lexical)

    X_train_combined = hstack([X_train_tfidf, X_train_lexical_scaled]).tocsr()
    X_test_combined = hstack([X_test_tfidf, X_test_lexical_scaled]).tocsr()
    logger.info("Combined feature matrix shape: %s", X_train_combined.shape)

    logger.info("Training RandomForestClassifier (100 estimators, max_depth=30)...")
    rf_classifier = RandomForestClassifier(
        n_estimators=100,
        max_depth=30,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    rf_classifier.fit(X_train_combined, y_train)

    logger.info("Evaluating model on holdout test set...")
    y_pred = rf_classifier.predict(X_test_combined)
    accuracy = float(accuracy_score(y_test, y_pred))
    report = classification_report(y_test, y_pred, target_names=classes, output_dict=True)
    conf_matrix = confusion_matrix(y_test, y_pred).tolist()

    logger.info("Holdout Accuracy: %.4f (%.2f%%)", accuracy, accuracy * 100.0)
    for cls_name in classes:
        cls_metrics = report[cls_name]
        logger.info(
            "Class [%s] -> Precision: %.3f, Recall: %.3f, F1: %.3f",
            cls_name,
            cls_metrics["precision"],
            cls_metrics["recall"],
            cls_metrics["f1-score"],
        )

    model_path = os.path.join(output_model_dir, "rf_url_classifier.joblib")
    vectorizer_path = os.path.join(output_model_dir, "tfidf_vectorizer.joblib")
    scaler_path = os.path.join(output_model_dir, "scaler.joblib")
    encoder_path = os.path.join(output_model_dir, "label_encoder.joblib")
    metrics_path = os.path.join(output_model_dir, "model_metrics.json")

    logger.info("Persisting artifacts to %s...", output_model_dir)
    joblib.dump(rf_classifier, model_path, compress=3)
    joblib.dump(tfidf, vectorizer_path, compress=3)
    joblib.dump(scaler, scaler_path, compress=3)
    joblib.dump(label_encoder, encoder_path)

    metrics_payload = {
        "accuracy": accuracy,
        "classes": classes,
        "classification_report": report,
        "confusion_matrix": conf_matrix,
        "feature_count_tfidf": max_features_tfidf,
        "feature_count_lexical": len(URLLexicalExtractor.FEATURE_NAMES),
        "lexical_feature_names": URLLexicalExtractor.FEATURE_NAMES,
        "total_train_samples": len(X_train_urls),
        "total_test_samples": len(X_test_urls),
        "training_duration_seconds": round(time.time() - start_time, 2),
        "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
    }

    with open(metrics_path, "w", encoding="utf-8") as f:
        json.dump(metrics_payload, f, indent=2)

    logger.info("Pipeline completed successfully in %.2f seconds.", time.time() - start_time)
    return metrics_payload


if __name__ == "__main__":
    DATA_PATH = os.path.join(current_dir, "..", "..", "data", "dataset_2.csv")
    OUTPUT_DIR = os.path.join(current_dir, "..", "models")
    run_training_pipeline(DATA_PATH, OUTPUT_DIR)
