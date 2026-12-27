"""Inspect one raw CICIDS2017 CSV file.

Run from the repository root.
"""

import pandas as pd

df = pd.read_csv(
    "dataset/MachineLearningCVE/Wednesday-workingHours.pcap_ISCX.csv"
)

df.columns = df.columns.str.strip()

print("Dataset shape:", df.shape)

print("\nFirst 5 rows:")
print(df.head())

print("\nColumn names:")
print(df.columns.tolist())

print("\nTraffic distribution:")
print(df["Label"].value_counts())

print("\nMissing values:")
print(df.isnull().sum().sum())