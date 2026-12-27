import unittest
import tempfile

from pathlib import Path
from unittest.mock import patch

from streamlit.testing.v1 import AppTest

import database
import generate_test
import ml_predictor


APP = str(Path(__file__).resolve().parents[1] / "app.py")


class TestDashboard(unittest.TestCase):

    def setUp(self):

        # Keep the history database and demo capture out of the repo.

        self.folder = tempfile.TemporaryDirectory()

        folder = Path(self.folder.name)

        self.capture = folder / "captures" / "test.pcap"

        self.patchers = [
            patch.object(database, "DB_NAME", str(folder / "test.db")),
            patch.object(generate_test, "DEFAULT_CAPTURE", self.capture)
        ]

        for patcher in self.patchers:
            patcher.start()

        self.app = AppTest.from_file(APP, default_timeout=60)

    def tearDown(self):

        for patcher in self.patchers:
            patcher.stop()

        self.folder.cleanup()

    def navigate(self, page):

        self.app.sidebar.radio[0].set_value(page).run()

        self.assertFalse(self.app.exception)

    def test_app_starts(self):

        self.app.run()

        self.assertFalse(self.app.exception)

        self.assertEqual(
            self.app.title[0].value,
            "Network Intrusion Detection System"
        )

    def test_demo_analysis(self):

        self.app.run()

        demo = next(
            button for button in self.app.button
            if button.label == "Analyze Demo Capture"
        )

        demo.click().run()

        self.assertFalse(self.app.exception)
        self.assertFalse(self.app.error)

        # The missing demo capture was generated on first use.

        self.assertTrue(self.capture.exists())

        metrics = {
            metric.label: metric.value
            for metric in self.app.metric
        }

        self.assertEqual(metrics["Packets"], "265")
        self.assertEqual(metrics["Alerts"], "3")

        alerts = self.app.dataframe[0].value

        self.assertEqual(len(alerts), 3)

        self.app.selectbox[0].select("High").run()

        alerts = self.app.dataframe[0].value

        self.assertEqual(list(alerts["type"]), ["Unusual SYN Burst"])

    def test_history_records_analysis(self):

        self.app.run()

        self.navigate("Analysis History")

        self.assertTrue(self.app.info)

        self.navigate("PCAP Analysis")

        demo = next(
            button for button in self.app.button
            if button.label == "Analyze Demo Capture"
        )

        demo.click().run()

        self.navigate("Analysis History")

        history = self.app.dataframe[0].value

        self.assertEqual(len(history), 1)
        self.assertEqual(history.iloc[0]["filename"], "test.pcap")
        self.assertEqual(history.iloc[0]["total_alerts"], 3)

    def test_missing_model_notice(self):

        missing = Path(self.folder.name) / "missing.joblib"

        with patch.object(ml_predictor, "MODEL_PATH", missing):

            self.app.run()

            self.navigate("Machine Learning")

        notices = [info.value for info in self.app.info]

        self.assertTrue(
            any("No trained model" in text for text in notices)
        )


if __name__ == "__main__":

    unittest.main()
