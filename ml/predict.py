"""Classify one hand-written flow with the baseline model.

Run from the repository root.
"""

import joblib
import pandas as pd

model = joblib.load("models/ids_model.joblib")

sample = pd.DataFrame([{
    "flow_duration": 1000000,
    "total_packets": 20,
    "minor_direction_packets": 8
}])

prediction = model.predict(sample)[0]

if prediction == 0:
    print("Prediction: Benign")
else:
    print("Prediction: Possible Attack")