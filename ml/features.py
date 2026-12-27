"""Build the three-feature baseline dataset (v0.2.0).

Run from the repository root.
"""

import pandas as pd

df = pd.read_csv("dataset/cleaned_data.csv")

# Create selected features

df["flow_duration"] = df["Flow Duration"]

df["total_packets"] = (
    df["Total Fwd Packets"] +
    df["Total Backward Packets"]
)

df["minor_direction_packets"] = df[
    ["Total Fwd Packets", "Total Backward Packets"]
].min(axis=1)

# Select required columns

features = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets"
]

data = df[features + [
    "target", "Label", "source_file"
]].copy()

# Remove invalid negative measurements

data = data[(data[features] >= 0).all(axis=1)]

print("Selected features:", features)

print("\nFirst 5 rows:")
print(data.head())

print("\nDataset shape:", data.shape)

data.to_csv("dataset/selected_data.csv", index=False)

print("\nFeature selection completed")