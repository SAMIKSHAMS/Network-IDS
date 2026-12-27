"""Per-category accuracy of the three-feature baseline model.

Run from the repository root.
"""

import pandas as pd
import joblib

model = joblib.load("models/ids_model.joblib")

test = pd.read_csv("dataset/test.csv")

features = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets"
]

test["prediction"] = model.predict(test[features])

test["correct"] = (
    test["prediction"] == test["target"]
)

print("Accuracy by traffic category:")

print(
    test.groupby("Label")["correct"].mean() * 100
)

print("\nMajority class baseline:")

print(
    test["target"].value_counts(normalize=True).max() * 100
)