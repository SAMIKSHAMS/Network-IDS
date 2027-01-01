# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Fixed

- The synthetic demo and the test suite now work on a fresh clone. The
  dashboard creates the demo capture on first use, and the tests build their
  own capture. Previously, four tests failed and the demo button showed an
  error until `generate_test.py` had been run by hand.
- Uploading a file that is not a capture no longer fails with a
  `PermissionError` on Windows. Scapy left the rejected file open, which
  blocked clean-up of the temporary upload and hid the real error message.
- The demo capture no longer contains the host's real MAC address and does
  not trigger ARP lookups while it is generated.
- The history database and model paths no longer depend on the directory the
  application is started from.
- In `ml/train_model.py`, imports were scattered through the file, with one
  indented inside the feature-importance loop; they are now at the top. A
  blocking `plt.show()` call was removed.

### Changed

- Organized the repository into `ml/` (offline training pipeline), `tests/`
  and `results/` (recorded evaluation and benchmark output).
- `detector.py` and `analyzer.py` now reuse `ids_engine.analyze_pcap()`
  instead of duplicating its logic. As a result, `report.json` uses the same
  alert format as the dashboard export, with `observed_count` and `threshold`
  fields. All command-line tools accept a capture path.
- `benchmark.py` accepts captures, a run count and an output path.
- Detection thresholds and the time window are named constants.
- The ML page explains how to create the model when it is missing.
- Charts and tables have descriptive alternative text.

### Added

- Analysis API docstrings covering report fields, flow units, empty captures
  and validation errors; regression tests for valid captures without packets
  and malformed CSV files rejected before model prediction.
- Clear validation errors for non-capture files and for empty or malformed
  CSV files.
- 26 new tests (44 in total): input limits, PCAPNG input, alert details,
  time windows, ML prediction output, bidirectional flow extraction and
  headless dashboard tests with Streamlit `AppTest`.
- GitHub Actions CI (`ci.yml`) for pull requests to `main` and pushes to
  `main`, on Ubuntu and Windows. It checks syntax, generates the synthetic
  capture, runs the tests and smoke-tests the command-line tools. It needs
  neither the CICIDS2017 dataset nor a trained model.
- Dependabot configuration for grouped weekly pip and GitHub Actions
  updates.
- Seven dashboard screenshots: main dashboard, traffic analysis, protocol
  distribution, alerts, ML analysis, history and About page. They were
  captured from the running application with synthetic and public data and
  palette-optimized to 340 KB in total.
- Rewritten README with architecture, methodology, verified results and
  limitations; `SECURITY.md`; `CONTRIBUTING.md`; this changelog; a stricter
  `.gitignore` and `.gitattributes`.

## [1.0.0] - 2026-12-27

### Added

- Dashboard navigation with an About page, and a one-click synthetic demo
  analysis next to capture upload.
- Eight-feature model evaluation on the held-out Friday traffic
  (`evaluation_v2.json`) and a PCAP throughput benchmark
  (`benchmark_results.json`).
- 18 automated tests for traffic statistics, detection rule thresholds, the
  history database and ML input validation.
- Streamlit configuration that binds the dashboard to `127.0.0.1` and limits
  uploads to 50 MB.
- Pinned dependency versions in `requirements.txt`.

## [0.3.0] - 2026-12-26

### Added

- Interactive Streamlit dashboard (`app.py`) with protocol and source IP
  charts, an alert table with a severity filter, and JSON report export.
- Reusable analysis engine (`ids_engine.py`) that streams packets with
  `PcapReader`.
- Experimental ML classification of uploaded flow CSVs (`ml_predictor.py`)
  with feature validation.
- Bidirectional flow extraction (`pcap_flows.py`).
- Eight-feature dataset (`features_v2.py`) and model selection between three-
  and eight-feature models on Thursday validation traffic (`train_v2.py`).
- SQLite analysis history (`database.py`).

## [0.2.0] - 2026-12-26

### Added

- CICIDS2017 preprocessing and feature extraction.
- Capture-day split that holds out all Friday traffic for testing.
- Three-feature Random Forest baseline with evaluation and confusion matrix.

## [0.1.0] - 2026-12-26

### Added

- Offline PCAP analysis with Scapy: protocol statistics, top source IPs and
  flow summaries.
- Rule-based detection of possible port scans, SYN bursts and ICMP bursts in
  10-second windows, with JSON reports.
- Synthetic test capture generator.

[Unreleased]: https://github.com/SAMIKSHAMS/Network-IDS/compare/v1.0.0...HEAD
[1.0.0]: https://github.com/SAMIKSHAMS/Network-IDS/compare/v0.3.0...v1.0.0
[0.3.0]: https://github.com/SAMIKSHAMS/Network-IDS/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/SAMIKSHAMS/Network-IDS/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/SAMIKSHAMS/Network-IDS/releases/tag/v0.1.0
