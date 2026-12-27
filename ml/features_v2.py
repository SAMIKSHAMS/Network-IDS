"""Build the eight-feature dataset used by the dashboard model.

Run from the repository root.
"""

import pandas as pd

df = pd.read_csv("dataset/cleaned_data.csv")

df["flow_duration"] = df["Flow Duration"]

df["total_packets"] = (
    df["Total Fwd Packets"] +
    df["Total Backward Packets"]
)

df["minor_direction_packets"] = df[
    ["Total Fwd Packets", "Total Backward Packets"]
].min(axis=1)

df["total_bytes"] = (
    df["Total Length of Fwd Packets"] +
    df["Total Length of Bwd Packets"]
)

df["minor_direction_bytes"] = df[
    ["Total Length of Fwd Packets",
     "Total Length of Bwd Packets"]
].min(axis=1)

df = df[df["total_packets"] > 0].copy()

df["average_bytes"] = (
    df["total_bytes"] / df["total_packets"]
)

df["syn_count"] = df["SYN Flag Count"]
df["ack_count"] = df["ACK Flag Count"]

features = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets",
    "total_bytes",
    "minor_direction_bytes",
    "average_bytes",
    "syn_count",
    "ack_count"
]

data = df[features + [
    "target", "Label", "source_file"
]].copy()

data = data[(data[features] >= 0).all(axis=1)]

data.to_csv(
    "dataset/selected_data_v2.csv",
    index=False
)

print("Selected features:", len(features))
print("Dataset shape:", data.shape)
print("Improved dataset saved successfully")