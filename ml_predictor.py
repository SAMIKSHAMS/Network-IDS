import pandas as pd
import numpy as np
import joblib

from pathlib import Path


BASE_DIR = Path(__file__).resolve().parent
MODEL_PATH = BASE_DIR / "models" / "ids_model_v2.joblib"


def load_model(path=MODEL_PATH):

    try:
        return joblib.load(path)

    except FileNotFoundError:
        raise FileNotFoundError(
            f"Trained model not found at {path}. "
            "Download CICIDS2017 and run the ML pipeline in ml/ "
            "(see README) to create it."
        ) from None


def predict_flows(data):

    model = load_model()

    features = list(model.feature_names_in_)

    missing = [
        feature for feature in features
        if feature not in data.columns
    ]

    if missing:
        raise ValueError(
            f"Missing features: {missing}"
        )

    X = data[features].apply(
        pd.to_numeric, errors="coerce"
    )

    if not np.isfinite(X.to_numpy()).all():
        raise ValueError("Invalid feature values")

    if (X < 0).any().any():
        raise ValueError("Negative feature values")

    predictions = model.predict(X)

    attack_index = list(model.classes_).index(1)

    scores = model.predict_proba(X)[:, attack_index]

    results = data.copy()

    results["prediction"] = predictions

    results["attack_score"] = scores

    results["classification"] = results[
        "prediction"
    ].map({
        0: "Benign",
        1: "Possible Attack"
    })

    return results


if __name__ == "__main__":

    data = pd.read_csv(
        "dataset/selected_data_v2.csv",
        nrows=1000
    )

    results = predict_flows(data)

    print("Total flows analyzed:", len(results))

    print("\nPrediction summary:")
    print(results["classification"].value_counts())

    results.to_csv(
        "dataset/ml_predictions.csv",
        index=False
    )

    print("\nML prediction report saved")
