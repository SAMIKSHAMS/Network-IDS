"""Split the baseline dataset by capture day (Friday is held out).

Run from the repository root.
"""

import pandas as pd

df = pd.read_csv("dataset/selected_data.csv")

# Separate Friday traffic

is_friday = df["source_file"].str.startswith("Friday")

train = df[~is_friday].copy()
test = df[is_friday].copy()

# Verify that both classes are available

assert train["target"].nunique() == 2
assert test["target"].nunique() == 2

print("Training samples:", len(train))
print("Testing samples:", len(test))

print("\nTraining class distribution:")
print(train["target"].value_counts())

print("\nTesting class distribution:")
print(test["target"].value_counts())

train.to_csv("dataset/train.csv", index=False)
test.to_csv("dataset/test.csv", index=False)

print("\nDataset splitting completed")