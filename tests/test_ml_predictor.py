import unittest
import tempfile

import numpy as np
import pandas as pd

from pathlib import Path
from unittest.mock import patch

from sklearn.ensemble import RandomForestClassifier

from ml_predictor import load_model, predict_flows


FEATURES = [
    "flow_duration",
    "total_packets",
    "minor_direction_packets",
    "total_bytes",
    "minor_direction_bytes",
    "average_bytes",
    "syn_count",
    "ack_count"
]


def make_flows(rows, seed):

    rng = np.random.default_rng(seed)

    return pd.DataFrame(
        rng.integers(0, 1000, size=(rows, len(FEATURES))),
        columns=FEATURES
    )


def make_model():

    # A tiny model with the same interface as the trained one. It checks
    # the prediction plumbing only, not detection quality.

    data = make_flows(40, seed=0)

    target = (data["syn_count"] > 500).astype(int)

    model = RandomForestClassifier(n_estimators=5, random_state=0)

    model.fit(data, target)

    return model


class TestModelLoading(unittest.TestCase):

    def test_missing_model_message(self):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "missing.joblib"

            with self.assertRaisesRegex(FileNotFoundError, "ml/"):
                load_model(path)


class TestPredictions(unittest.TestCase):

    def setUp(self):

        self.patcher = patch(
            "ml_predictor.load_model",
            return_value=make_model()
        )

        self.patcher.start()

    def tearDown(self):

        self.patcher.stop()

    def test_prediction_columns(self):

        data = make_flows(10, seed=1)

        data["Label"] = "BENIGN"

        results = predict_flows(data)

        self.assertEqual(len(results), 10)

        self.assertIn("Label", results.columns)

        self.assertTrue(
            results["prediction"].isin([0, 1]).all()
        )

        self.assertTrue(
            results["attack_score"].between(0, 1).all()
        )

        self.assertTrue(
            results["classification"]
            .isin(["Benign", "Possible Attack"]).all()
        )

    def test_input_not_modified(self):

        data = make_flows(5, seed=2)

        columns = list(data.columns)

        predict_flows(data)

        self.assertEqual(list(data.columns), columns)


if __name__ == "__main__":

    unittest.main()
