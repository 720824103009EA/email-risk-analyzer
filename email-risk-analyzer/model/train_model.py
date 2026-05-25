"""
train_model.py
--------------
Trains a lightweight phishing-vs-legit classifier using TF-IDF + Logistic
Regression on dataset/phishing_emails.csv, then saves it to
model/phishing_model.pkl.

Usage:
    python model/train_model.py

The CSV must have columns: text,label  (label: 1 = phishing, 0 = legit)
"""

from __future__ import annotations
import os
import sys
import joblib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
DATA = os.path.join(ROOT, "dataset", "phishing_emails.csv")
OUT  = os.path.join(HERE, "phishing_model.pkl")


def main() -> int:
    if not os.path.exists(DATA):
        print(f"[!] Dataset not found at {DATA}")
        return 1

    df = pd.read_csv(DATA)
    if not {"text", "label"}.issubset(df.columns):
        print("[!] CSV must contain 'text' and 'label' columns")
        return 1

    X, y = df["text"].astype(str), df["label"].astype(int)
    Xtr, Xte, ytr, yte = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y if y.nunique() > 1 else None
    )

    pipe = Pipeline([
        ("tfidf", TfidfVectorizer(
            ngram_range=(1, 2), min_df=1, max_df=0.95, lowercase=True,
            stop_words="english"
        )),
        ("clf", LogisticRegression(max_iter=1000, class_weight="balanced")),
    ])
    pipe.fit(Xtr, ytr)

    pred = pipe.predict(Xte)
    acc  = accuracy_score(yte, pred)
    print(f"[+] Accuracy: {acc:.3f}")
    print("[+] Classification report:")
    print(classification_report(yte, pred, zero_division=0))
    print("[+] Confusion matrix:")
    print(confusion_matrix(yte, pred))

    joblib.dump(pipe, OUT)
    print(f"[+] Saved model -> {OUT}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
