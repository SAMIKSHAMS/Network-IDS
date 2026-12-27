"""Merge and clean the raw CICIDS2017 MachineLearningCVE CSV files.

Run from the repository root.
"""

import pandas as pd
import numpy as np
from pathlib import Path

files = sorted(
    Path("dataset/MachineLearningCVE").glob("*.csv")
)

if not files:
    raise FileNotFoundError("No dataset CSV files found")

columns = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "SYN Flag Count",
    "ACK Flag Count"
]

dataframes = []

for file in files:

    df = pd.read_csv(
        file,
        encoding="latin1",
        usecols=lambda col: col.strip() in columns + ["Label"]
    )

    df.columns = df.columns.str.strip()

    df["source_file"] = file.name

    dataframes.append(df)

    print("Loaded:", file.name)

data = pd.concat(dataframes, ignore_index=True)

print("\nOriginal rows:", len(data))

for col in columns:
    data[col] = pd.to_numeric(data[col], errors="coerce")

data.replace([np.inf, -np.inf], np.nan, inplace=True)

data = data.dropna(subset=columns + ["Label"])

data["Label"] = data["Label"].str.strip()

data = data[data["Label"] != ""].copy()

data["target"] = (data["Label"] != "BENIGN").astype(int)

print("Cleaned rows:", len(data))
print("Missing values:", data.isnull().sum().sum())

print("\nBinary class distribution:")
print(data["target"].value_counts())

data.to_csv("dataset/cleaned_data.csv", index=False)

print("\nCleaned dataset saved successfully")