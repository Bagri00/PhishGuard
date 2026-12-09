#!/usr/bin/env python3
"""Fit PhishGuard's logistic-regression URL scorer from a local labeled CSV."""

from __future__ import annotations

import argparse
import csv
import ipaddress
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit, urlunsplit

ROOT = Path(__file__).resolve().parents[1]
FEATURE_IDS = (
    "https",
    "punycode",
    "brand",
    "shortener",
    "urgency",
    "length",
    "encoding",
    "hyphens",
)
HAND_TUNED_WEIGHTS = {
    "https": 15,
    "punycode": 25,
    "brand": 26,
    "shortener": 12,
    "urgency": 14,
    "length": 12,
    "encoding": 10,
    "hyphens": 10,
}
BRANDS = {
    "paypal": ("paypal.com", "paypal.me"),
    "google": ("google.com",),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "microsoftonline.com", "live.com", "office.com"),
    "amazon": ("amazon.com", "amazon.co.uk"),
    "netflix": ("netflix.com",),
    "facebook": ("facebook.com", "fb.com"),
    "instagram": ("instagram.com",),
}
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "buff.ly", "ow.ly", "cutt.ly", "rb.gy",
}
MULTI_PART_PUBLIC_SUFFIXES = {
    "ac.uk", "co.uk", "gov.uk", "ltd.uk", "me.uk", "net.uk", "org.uk", "plc.uk", "sch.uk",
    "asn.au", "com.au", "edu.au", "gov.au", "id.au", "net.au", "org.au",
    "ac.jp", "co.jp", "go.jp", "ne.jp", "or.jp",
    "ac.nz", "co.nz", "geek.nz", "govt.nz", "net.nz", "org.nz",
    "com.br", "net.br", "org.br",
    "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.hk", "net.hk", "org.hk",
    "com.sg", "net.sg", "org.sg",
    "co.in", "firm.in", "gen.in", "ind.in", "net.in", "org.in",
    "com.mx", "com.tr", "com.tw", "co.za",
}
SCHEME_RE = re.compile(r"^[a-z][a-z\d+.-]*://", re.IGNORECASE)
URGENCY_RE = re.compile(
    r"verify|suspend|urgent|credential|wallet|payment|security-alert|pass-expired",
    re.IGNORECASE,
)
LOGIN_RE = re.compile(r"login|signin|verify|secure|account|update", re.IGNORECASE)
PERCENT_ENCODING_RE = re.compile(r"%[0-9a-f]{2}", re.IGNORECASE)


def canonical_url(value: str) -> tuple[str, str, bool, bool, int | None]:
    candidate = value.strip()
    if not candidate or re.search(r"\s", candidate):
        raise ValueError("URL is empty or contains whitespace")
    normalized = candidate if SCHEME_RE.match(candidate) else "https://" + candidate

    try:
        parsed = urlsplit(normalized)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except ValueError as error:
        raise ValueError("URL cannot be parsed") from error

    if scheme not in {"http", "https"} or not hostname or "." not in hostname:
        raise ValueError("URL must use HTTP(S) and contain a complete hostname")

    try:
        address = ipaddress.ip_address(hostname)
        is_ip = True
        normalized_host = address.compressed.lower()
    except ValueError:
        is_ip = False
        trailing_dot = hostname.endswith(".")
        try:
            normalized_host = hostname.rstrip(".").encode("idna").decode("ascii").lower()
        except UnicodeError as error:
            raise ValueError("Hostname cannot be converted to ASCII") from error
        if trailing_dot:
            normalized_host += "."

    authority_host = "[" + normalized_host + "]" if ":" in normalized_host else normalized_host
    has_credentials = bool(parsed.username or parsed.password)
    if parsed.username is not None or parsed.password is not None:
        username = quote(parsed.username or "", safe="!$&'()*+,;=-._~%")
        password = quote(parsed.password or "", safe="!$&'()*+,;=-._~%")
        userinfo = username + (":" + password if parsed.password is not None else "") + "@"
    else:
        userinfo = ""

    default_port = (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    authority_port = ":" + str(port) if port is not None and not default_port else ""
    authority = userinfo + authority_host + authority_port
    path = quote(parsed.path or "/", safe="/:@-._~!$&'()*+,;=%")
    query = quote(parsed.query, safe="/?:@-._~!$&'()*+,;=%")
    fragment = quote(parsed.fragment, safe="/?:@-._~!$&'()*+,;=%")
    href = urlunsplit((scheme, authority, path, query, fragment))
    return href, normalized_host, is_ip, has_credentials, port


def extract_features(value: str) -> tuple[dict[str, int], str, str]:
    href, host, is_ip, has_credentials, port = canonical_url(value)
    rules = {
        "https": int(not href.startswith("https://")),
        "punycode": int("xn--" in host),
        "brand": int(
            bool(LOGIN_RE.search(href))
            and any(
                name in host
                and not any(host == domain or host.endswith("." + domain) for domain in domains)
                for name, domains in BRANDS.items()
            )
        ),
        "shortener": int(host.rstrip(".") in SHORTENERS),
        "urgency": int(bool(URGENCY_RE.search(href))),
        "length": int(len(href) > 100),
        "encoding": int(len(PERCENT_ENCODING_RE.findall(href)) >= 2),
        "hyphens": int(host.count("-") >= 2),
    }
    return rules, href, registered_domain(host)


def registered_domain(host: str) -> str:
    normalized = host.lower().rstrip(".")
    try:
        return ipaddress.ip_address(normalized).compressed
    except ValueError:
        labels = normalized.split(".")
        suffix = ".".join(labels[-2:])
        suffix_size = 2 if suffix in MULTI_PART_PUBLIC_SUFFIXES else 1
        return ".".join(labels[-min(len(labels), suffix_size + 1):])


def parse_label(value: str) -> int:
    normalized = value.strip().lower()
    if normalized in {"1", "phishing", "phish", "malicious"}:
        return 1
    if normalized in {"0", "legitimate", "legit", "benign"}:
        return 0
    raise ValueError("label must be phishing/1 or legitimate/0")


def load_dataset(path: Path) -> tuple[list[list[int]], list[int], list[str]]:
    vectors: list[list[int]] = []
    labels: list[int] = []
    groups: list[str] = []
    seen: dict[str, int] = {}

    try:
        source = path.open("r", encoding="utf-8-sig", newline="")
    except OSError as error:
        raise ValueError(f"Cannot open dataset: {error}") from error

    with source:
        reader = csv.DictReader(source)
        headers = {name.strip().lower() for name in reader.fieldnames or []}
        if not {"url", "label"}.issubset(headers):
            raise ValueError("CSV must have url,label columns")

        for line_number, row in enumerate(reader, start=2):
            normalized_row = {key.strip().lower(): value or "" for key, value in row.items() if key}
            try:
                label = parse_label(normalized_row.get("label", ""))
                features, canonical, group = extract_features(normalized_row.get("url", ""))
            except ValueError as error:
                raise ValueError(f"Invalid dataset row {line_number}: {error}") from error

            if canonical in seen:
                if seen[canonical] != label:
                    raise ValueError(f"Conflicting labels for duplicate URL at row {line_number}")
                continue
            seen[canonical] = label
            vectors.append([features[feature_id] for feature_id in FEATURE_IDS])
            labels.append(label)
            groups.append(group)

    if not vectors:
        raise ValueError("Dataset contains no labeled URLs")
    return vectors, labels, groups


def choose_grouped_split(vectors, labels, groups):
    from sklearn.model_selection import StratifiedGroupKFold

    unique_groups_by_class = {
        label: {group for group, target in zip(groups, labels) if target == label}
        for label in (0, 1)
    }
    if any(len(class_groups) < 2 for class_groups in unique_groups_by_class.values()):
        raise ValueError("Need at least two distinct registered domains for each class")

    n_splits = min(5, len(set(groups)), *(len(class_groups) for class_groups in unique_groups_by_class.values()))
    for seed in range(20):
        splitter = StratifiedGroupKFold(n_splits=n_splits, shuffle=True, random_state=seed)
        for train_indices, test_indices in splitter.split(vectors, labels, groups):
            train_labels = {labels[index] for index in train_indices}
            test_labels = {labels[index] for index in test_indices}
            if train_labels == {0, 1} and test_labels == {0, 1}:
                return train_indices, test_indices
    raise ValueError("Could not make a domain-separated train/test split containing both classes")


def classification_metrics(actual, predicted, probabilities) -> dict[str, float | int]:
    from sklearn.metrics import (
        accuracy_score,
        average_precision_score,
        f1_score,
        precision_score,
        recall_score,
        roc_auc_score,
    )

    tp = sum(actual_value == 1 and predicted_value == 1 for actual_value, predicted_value in zip(actual, predicted))
    fp = sum(actual_value == 0 and predicted_value == 1 for actual_value, predicted_value in zip(actual, predicted))
    tn = sum(actual_value == 0 and predicted_value == 0 for actual_value, predicted_value in zip(actual, predicted))
    fn = sum(actual_value == 1 and predicted_value == 0 for actual_value, predicted_value in zip(actual, predicted))
    return {
        "samples": len(actual),
        "true_positive": tp,
        "false_positive": fp,
        "true_negative": tn,
        "false_negative": fn,
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(precision_score(actual, predicted, zero_division=0)),
        "recall": float(recall_score(actual, predicted, zero_division=0)),
        "f1": float(f1_score(actual, predicted, zero_division=0)),
        "false_positive_rate": fp / (fp + tn) if fp + tn else 0.0,
        "roc_auc": float(roc_auc_score(actual, probabilities)),
        "average_precision": float(average_precision_score(actual, probabilities)),
    }


def fit_logistic_regression(vectors, labels, columns):
    from sklearn.linear_model import LogisticRegression

    model = LogisticRegression(C=1.0, max_iter=5000, solver="lbfgs", random_state=42)
    model.fit([[row[column] for column in columns] for row in vectors], labels)
    return model


def evaluate_model(model, vectors, labels, indices, columns, threshold):
    actual = [labels[index] for index in indices]
    matrix = [[vectors[index][column] for column in columns] for index in indices]
    probabilities = model.predict_proba(matrix)[:, 1].tolist()
    predicted = [int(probability >= threshold) for probability in probabilities]
    return classification_metrics(actual, predicted, probabilities)


def atomic_write_json(path: Path, value: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    temporary.replace(path)


def train(args: argparse.Namespace) -> None:
    try:
        from sklearn.linear_model import LogisticRegression
    except ImportError as error:
        raise ValueError("Install training dependencies with: py -m pip install -r requirements-training.txt") from error

    vectors, labels, groups = load_dataset(args.input)
    train_indices, test_indices = choose_grouped_split(vectors, labels, groups)
    train_vectors = [vectors[index] for index in train_indices]
    train_labels = [labels[index] for index in train_indices]
    train_groups = {groups[index] for index in train_indices}
    test_groups = {groups[index] for index in test_indices}
    all_columns = list(range(len(FEATURE_IDS)))

    model = fit_logistic_regression(train_vectors, train_labels, all_columns)
    probabilities = model.predict_proba([[vectors[index][column] for column in all_columns] for index in test_indices])[:, 1]
    predicted = [int(probability >= args.threshold) for probability in probabilities]
    learned_metrics = classification_metrics(
        [labels[index] for index in test_indices],
        predicted,
        probabilities.tolist(),
    )

    baseline_scores = [
        min(100, sum(HAND_TUNED_WEIGHTS[feature_id] * vectors[index][column]
                     for column, feature_id in enumerate(FEATURE_IDS)))
        for index in test_indices
    ]
    baseline_probabilities = [score / 100 for score in baseline_scores]
    baseline_predictions = [int(score >= 50) for score in baseline_scores]
    baseline_metrics = classification_metrics(
        [labels[index] for index in test_indices],
        baseline_predictions,
        baseline_probabilities,
    )

    ablations = {}
    for removed_column, feature_id in enumerate(FEATURE_IDS):
        columns = [column for column in all_columns if column != removed_column]
        ablation_model = fit_logistic_regression(train_vectors, train_labels, columns)
        metrics = evaluate_model(
            ablation_model, vectors, labels, test_indices, columns, args.threshold
        )
        ablations[feature_id] = {
            "metrics": metrics,
            "delta_from_full_model": {
                metric: metrics[metric] - learned_metrics[metric]
                for metric in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc", "average_precision")
            },
        }

    weights = {
        feature_id: float(coefficient)
        for feature_id, coefficient in zip(FEATURE_IDS, model.coef_[0])
    }
    def learned_priority(feature_id: str) -> str:
        weight = weights[feature_id]
        if weight >= 7:
            return "critical"
        if weight >= 3:
            return "high"
        if weight >= 1:
            return "moderate"
        return "low"

    learned_priorities = {
        feature_id: learned_priority(feature_id)
        for feature_id in FEATURE_IDS
    }
    dataset_metadata = {
        "name": args.dataset_name,
        "source": args.dataset_source,
        "license": args.dataset_license,
        "citation": args.dataset_citation,
        "notes": args.dataset_notes,
        "labeled_urls": len(vectors),
    }
    model_file = {
        "schema_version": 1,
        "status": "trained",
        "algorithm": "logistic_regression",
        "positive_class": "phishing",
        "feature_ids": list(FEATURE_IDS),
        "intercept": float(model.intercept_[0]),
        "weights": weights,
        "risk_priorities": learned_priorities,
        "decision_threshold": args.threshold,
        "training": {
            "samples": len(vectors),
            "training_samples": len(train_indices),
            "held_out_samples": len(test_indices),
            "training_domains": len(train_groups),
            "held_out_domains": len(test_groups),
            "split_strategy": "stratified grouped by registered domain",
            "random_state": 42,
            "trained_at_utc": datetime.now(timezone.utc).isoformat(),
            "dataset": dataset_metadata,
        },
    }
    evaluation = {
        "positive_class": "phishing",
        "decision_threshold": args.threshold,
        "dataset": dataset_metadata,
        "split": {
            "strategy": "stratified grouped by registered domain",
            "training_samples": len(train_indices),
            "held_out_samples": len(test_indices),
            "training_domains": len(train_groups),
            "held_out_domains": len(test_groups),
        },
        "hand_tuned_baseline": baseline_metrics,
        "learned_logistic_regression": learned_metrics,
        "ablations_retrained_without_one_feature": ablations,
        "interpretation": "Ablation scores use the same held-out domains; each ablation was retrained without the named feature.",
    }

    atomic_write_json(args.model_output, model_file)
    atomic_write_json(args.evaluation_output, evaluation)
    print(f"Trained model written to {args.model_output}")
    print(f"Held-out comparison written to {args.evaluation_output}")
    print(json.dumps({
        "hand_tuned_baseline": baseline_metrics,
        "learned_logistic_regression": learned_metrics,
    }, indent=2))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--input",
        type=Path,
        default=ROOT / "training" / "data" / "labeled_urls.csv",
        help="Local CSV with url,label columns; URLs are parsed as text and never requested.",
    )
    parser.add_argument("--model-output", type=Path, default=ROOT / "model.json")
    parser.add_argument("--evaluation-output", type=Path, default=ROOT / "training" / "evaluation.json")
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--dataset-name", default="Local labeled URL CSV")
    parser.add_argument("--dataset-source", default="Not specified")
    parser.add_argument("--dataset-license", default="Not specified")
    parser.add_argument("--dataset-citation", default="Not specified")
    parser.add_argument("--dataset-notes", default="")
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    if not 0 < args.threshold < 1:
        parser.error("--threshold must be between 0 and 1")
    try:
        train(args)
    except ValueError as error:
        print(f"Training failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
