"""Evaluate the eight-feature model on the held-out Friday traffic.

Run from the repository root after ml/train_v2.py.
"""

import pandas as pd
import joblib
import json
import os

from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix
)

model = joblib.load("models/ids_model_v2.joblib")

df = pd.read_csv("dataset/selected_data_v2.csv")

test = df[
    df["source_file"].str.startswith("Friday")
].copy()

features = list(model.feature_names_in_)

X = test[features]
y = test["target"]

predictions = model.predict(X)

tn, fp, fn, tp = confusion_matrix(
    y, predictions, labels=[0, 1]
).ravel()

test["correct"] = predictions == y

report = {
    "test_samples": len(test),
    "features": len(features),
    "accuracy": float(accuracy_score(y, predictions)),
    "balanced_accuracy": float(
        balanced_accuracy_score(y, predictions)
    ),
    "precision": float(
        precision_score(y, predictions, zero_division=0)
    ),
    "recall": float(
        recall_score(y, predictions, zero_division=0)
    ),
    "f1_score": float(
        f1_score(y, predictions, zero_division=0)
    ),
    "false_alarm_rate": float(fp / (fp + tn)),
    "majority_baseline": float(
        y.value_counts(normalize=True).max()
    ),
    "confusion_matrix": {
        "TN": int(tn),
        "FP": int(fp),
        "FN": int(fn),
        "TP": int(tp)
    },
    "category_accuracy": (
        test.groupby("Label")["correct"].mean() * 100
    ).to_dict()
}

print(json.dumps(report, indent=4))

os.makedirs("results", exist_ok=True)

with open("results/evaluation_v2.json", "w") as file:

    json.dump(report, file, indent=4)

print("\nEvaluation report saved successfully")