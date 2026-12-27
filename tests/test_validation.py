import unittest
import tempfile
import pandas as pd

from pathlib import Path
from unittest.mock import patch, Mock

import database

from ids_engine import analyze_pcap
from ml_predictor import predict_flows


class TestDatabase(unittest.TestCase):

    def setUp(self):

        self.folder = tempfile.TemporaryDirectory()

        db_path = Path(self.folder.name) / "test.db"

        self.patcher = patch.object(
            database, "DB_NAME", str(db_path)
        )

        self.patcher.start()

        self.report = {
            "generated_at": "2026-12-27T10:00:00+00:00",
            "total_packets": 265,
            "total_bytes": 15000,
            "total_alerts": 3
        }

    def tearDown(self):

        self.patcher.stop()
        self.folder.cleanup()

    def test_empty_database(self):

        history = database.get_history()

        self.assertTrue(history.empty)

    def test_save_report(self):

        database.save_report("test.pcap", self.report)

        history = database.get_history()

        self.assertEqual(len(history), 1)

        self.assertEqual(
            history.iloc[0]["total_alerts"], 3
        )

    def test_multiple_reports(self):

        database.save_report("test1.pcap", self.report)
        database.save_report("test2.pcap", self.report)

        history = database.get_history()

        self.assertEqual(len(history), 2)


class TestInputValidation(unittest.TestCase):

    def setUp(self):

        self.model = Mock()

        self.model.feature_names_in_ = [
            "flow_duration",
            "total_packets",
            "minor_direction_packets"
        ]

        self.patcher = patch(
            "ml_predictor.joblib.load",
            return_value=self.model
        )

        self.patcher.start()

        self.data = pd.DataFrame([{
            "flow_duration": 1000,
            "total_packets": 20,
            "minor_direction_packets": 5
        }])

    def tearDown(self):

        self.patcher.stop()

    def test_missing_features(self):

        data = self.data.drop(columns=["total_packets"])

        with self.assertRaises(ValueError):
            predict_flows(data)

    def test_negative_values(self):

        self.data["total_packets"] = -10

        with self.assertRaises(ValueError):
            predict_flows(self.data)

    def test_invalid_text(self):

        self.data["flow_duration"] = "invalid"

        with self.assertRaises(ValueError):
            predict_flows(self.data)

    def test_infinite_values(self):

        self.data["flow_duration"] = float("inf")

        with self.assertRaises(ValueError):
            predict_flows(self.data)

    def test_missing_pcap(self):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "missing.pcap"

            with self.assertRaises(FileNotFoundError):
                analyze_pcap(str(path))


if __name__ == "__main__":

    unittest.main()