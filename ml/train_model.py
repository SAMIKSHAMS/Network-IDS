"""Train and evaluate the three-feature baseline model (v0.2.0).

Run from the repository root after ml/preprocess.py, ml/features.py and
ml/split_data.py.
"""

import os
import time

import joblib
import matplotlib

matplotlib.use("Agg")

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report
)

train = pd.read_csv("dataset/train.csv")

# Limit initial training size

train = train.sample(
    n=min(300000, len(train)),
    random_state=42
)

features = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets"
]

X_train = train[features]
y_train = train["target"]

model = RandomForestClassifier(
    n_estimators=100,
    max_depth=15,
    class_weight="balanced",
    random_state=42,
    n_jobs=-1
)

print("Training started...")
print("Training samples:", len(X_train))

start = time.time()

model.fit(X_train, y_train)

end = time.time()

print("Model training completed!")
print("Training time:", round(end - start, 2), "seconds")

print("\nFeature importance:")

for feature, importance in zip(
    features, model.feature_importances_
):
    print(feature, ":", round(importance, 4))

test = pd.read_csv("dataset/test.csv")

X_test = test[features]
y_test = test["target"]

print("\nTesting model...")

y_pred = model.predict(X_test)

print("\nAccuracy:", accuracy_score(y_test, y_pred))
print("Precision:", precision_score(y_test, y_pred, zero_division=0))
print("Recall:", recall_score(y_test, y_pred, zero_division=0))
print("F1-score:", f1_score(y_test, y_pred, zero_division=0))

print("\nConfusion Matrix:")
print(confusion_matrix(y_test, y_pred, labels=[0, 1]))

print("\nClassification Report:")
print(classification_report(
    y_test,
    y_pred,
    labels=[0, 1],
    target_names=["Benign", "Attack"],
    zero_division=0
))

cm = confusion_matrix(y_test, y_pred, labels=[0, 1])

sns.heatmap(
    cm,
    annot=True,
    fmt="d",
    cmap="Blues",
    xticklabels=["Benign", "Attack"],
    yticklabels=["Benign", "Attack"]
)

plt.xlabel("Predicted")
plt.ylabel("Actual")
plt.title("Network IDS - Confusion Matrix")

plt.tight_layout()

os.makedirs("results", exist_ok=True)

plt.savefig("results/confusion_matrix_v1_baseline.png", dpi=200)
plt.close()

os.makedirs("models", exist_ok=True)

joblib.dump(model, "models/ids_model.joblib")

print("Model saved successfully")
