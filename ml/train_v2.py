"""Train three- and eight-feature models; select one on Thursday validation.

Run from the repository root.
"""

import pandas as pd
import joblib
import os

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    balanced_accuracy_score,
    precision_score,
    recall_score,
    f1_score
)

df = pd.read_csv("dataset/selected_data_v2.csv")

train = df[
    df["source_file"].str.startswith(
        ("Monday", "Tuesday", "Wednesday")
    )
]

validation = df[
    df["source_file"].str.startswith("Thursday")
]

train = train.sample(
    n=min(300000, len(train)),
    random_state=42
)

features_v1 = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets"
]

features_v2 = features_v1 + [
    "total_bytes",
    "minor_direction_bytes",
    "average_bytes",
    "syn_count",
    "ack_count"
]

best_model = None
best_score = -1

for features in [features_v1, features_v2]:

    print("\nTraining model with", len(features), "features")

    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=15,
        class_weight="balanced",
        random_state=42,
        n_jobs=-1
    )

    model.fit(train[features], train["target"])

    y_true = validation["target"]
    y_pred = model.predict(validation[features])

    score = balanced_accuracy_score(y_true, y_pred)

    print("Accuracy:", accuracy_score(y_true, y_pred))
    print("Balanced accuracy:", score)
    print("Precision:", precision_score(y_true, y_pred, zero_division=0))
    print("Recall:", recall_score(y_true, y_pred, zero_division=0))
    print("F1-score:", f1_score(y_true, y_pred, zero_division=0))

    if score > best_score:
        best_score = score
        best_model = model

os.makedirs("models", exist_ok=True)

joblib.dump(best_model, "models/ids_model_v2.joblib")

print("\nBest model saved successfully")
print("Selected features:", best_model.n_features_in_)
print("Best balanced accuracy:", best_score)