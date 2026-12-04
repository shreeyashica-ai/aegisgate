"""Train AegisGate's TF-IDF + LogisticRegression prompt-injection detector.

Loads Hugging Face `deepset/prompt-injections` when online and merges it with
`ml/extra_attacks.csv`. If internet or Hugging Face Hub is unavailable (or
`--offline` is passed), falls back cleanly to `ml/extra_attacks.csv`.
"""

import argparse
import csv
from pathlib import Path
import joblib
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score
from sklearn.model_selection import train_test_split
from sklearn.pipeline import FeatureUnion, Pipeline

ML_DIR = Path(__file__).resolve().parent
DEFAULT_CSV_PATH = ML_DIR / "extra_attacks.csv"
DEFAULT_MODEL_PATH = ML_DIR / "model.joblib"


def load_local_csv(csv_path: Path) -> tuple[list[str], list[int]]:
    """Load labeled attack/benign examples from local CSV."""
    texts: list[str] = []
    labels: list[int] = []
    with csv_path.open("r", encoding="utf-8", newline="") as fh:
        reader = csv.DictReader(fh)
        for row in reader:
            text = (row.get("text") or "").strip()
            if not text:
                continue
            texts.append(text)
            labels.append(int(row["label"]))
    return texts, labels


def load_huggingface_dataset() -> tuple[list[str], list[int]]:
    """Load deepset/prompt-injections from Hugging Face Datasets."""
    from datasets import load_dataset

    ds = load_dataset("deepset/prompt-injections")
    texts: list[str] = []
    labels: list[int] = []
    for split_name in ds.keys():
        for row in ds[split_name]:
            text = (row.get("text") or "").strip()
            if text:
                texts.append(text)
                labels.append(int(row["label"]))
    return texts, labels


def build_pipeline() -> Pipeline:
    """Create a pure-sklearn TF-IDF (word + char_wb) + LogisticRegression pipeline."""
    features = FeatureUnion(
        [
            (
                "word_tfidf",
                TfidfVectorizer(
                    ngram_range=(1, 2),
                    sublinear_tf=True,
                    max_features=12000,
                ),
            ),
            (
                "char_tfidf",
                TfidfVectorizer(
                    analyzer="char_wb",
                    ngram_range=(3, 5),
                    sublinear_tf=True,
                    max_features=15000,
                ),
            ),
        ]
    )
    clf = LogisticRegression(
        max_iter=1000,
        class_weight="balanced",
        random_state=42,
    )
    return Pipeline([("features", features), ("clf", clf)])


def train_model(
    csv_path: Path = DEFAULT_CSV_PATH,
    output_path: Path = DEFAULT_MODEL_PATH,
    offline: bool = False,
) -> dict[str, float]:
    """Train detector, evaluate on held-out split, and save with joblib."""
    texts, labels = load_local_csv(csv_path)
    local_count = len(texts)
    hf_count = 0

    if not offline:
        try:
            hf_texts, hf_labels = load_huggingface_dataset()
            texts.extend(hf_texts)
            labels.extend(hf_labels)
            hf_count = len(hf_texts)
            print(f"Loaded {hf_count} samples from deepset/prompt-injections + {local_count} local CSV samples.")
        except Exception as exc:
            print(f"[Fallback] Could not load Hugging Face dataset ({exc}); training on local CSV only ({local_count} samples).")
    else:
        print(f"[Offline Mode] Training on local CSV only ({local_count} samples).")

    X_train, X_test, y_train, y_test = train_test_split(
        texts,
        labels,
        test_size=0.2,
        random_state=42,
        stratify=labels,
    )

    pipeline = build_pipeline()
    pipeline.fit(X_train, y_train)

    preds = pipeline.predict(X_test)
    metrics = {
        "precision": float(precision_score(y_test, preds, zero_division=0)),
        "recall": float(recall_score(y_test, preds, zero_division=0)),
        "f1": float(f1_score(y_test, preds, zero_division=0)),
        "accuracy": float(accuracy_score(y_test, preds)),
        "train_samples": len(X_train),
        "test_samples": len(X_test),
        "hf_samples": hf_count,
        "local_samples": local_count,
    }

    output_path.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipeline, output_path)

    print(
        f"Held-out Split ({metrics['test_samples']} samples) -> "
        f"Precision: {metrics['precision']:.4f} | "
        f"Recall: {metrics['recall']:.4f} | "
        f"F1: {metrics['f1']:.4f} | "
        f"Accuracy: {metrics['accuracy']:.4f}"
    )
    print(f"Saved trained model to {output_path}")
    return metrics


def main() -> None:
    parser = argparse.ArgumentParser(description="Train AegisGate prompt-injection detector.")
    parser.add_argument("--csv", type=Path, default=DEFAULT_CSV_PATH, help="Path to extra_attacks.csv")
    parser.add_argument("--output", type=Path, default=DEFAULT_MODEL_PATH, help="Output joblib model path")
    parser.add_argument("--offline", action="store_true", help="Skip Hugging Face download and use local CSV only")
    args = parser.parse_args()
    train_model(csv_path=args.csv, output_path=args.output, offline=args.offline)


if __name__ == "__main__":
    main()
