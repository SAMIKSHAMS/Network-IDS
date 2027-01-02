# Network Intrusion Detection System

[![CI](https://github.com/SAMIKSHAMS/Network-IDS/actions/workflows/ci.yml/badge.svg)](https://github.com/SAMIKSHAMS/Network-IDS/actions/workflows/ci.yml)
![Python 3.13](https://img.shields.io/badge/python-3.13-blue)

An offline network intrusion detection prototype in Python. It parses
packet captures with Scapy, flags suspicious patterns with transparent
threshold rules, and presents the results in a Streamlit security dashboard.
It also includes an **experimental** Random Forest classifier trained and
evaluated on the CICIDS2017 dataset, with its weak results reported as they
are.

> **Status:** educational portfolio prototype. It is not production-ready and
> must not be used as a real security control. See
> [Limitations](#limitations).

![Network traffic analysis of the synthetic demo capture](screenshots/network-traffic-analysis.png)

## Contents

- [Problem statement](#problem-statement)
- [Features](#features)
- [Technology stack](#technology-stack)
- [Architecture](#architecture)
- [Repository structure](#repository-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Screenshots](#screenshots)
- [Detection mechanisms](#detection-mechanisms)
- [Machine learning methodology](#machine-learning-methodology)
- [Evaluation results](#evaluation-results)
- [Performance benchmarks](#performance-benchmarks)
- [Testing](#testing)
- [Limitations](#limitations)
- [Roadmap](#roadmap)
- [Author and acknowledgements](#author-and-acknowledgements)

## Problem statement

Security analysts often need a quick first look at a packet capture: which
protocols dominate, which hosts are most active, and whether there are signs
of scanning or flooding. This project builds that first-pass triage tool and
uses it to study two detection approaches:

1. **Rule-based detection.** Simple, explainable thresholds over short time
   windows.
2. **Machine learning detection.** A flow classifier, evaluated honestly on
   traffic from a capture day it never saw during training.

## Features

- Offline analysis of PCAP and PCAPNG files, streamed packet by packet.
- Protocol distribution (TCP, UDP, ICMP, other) and the most active source
  IPv4 addresses.
- Rule-based alerts for possible port scans, SYN bursts and ICMP echo bursts,
  with severity, time window, observed count and threshold.
- Streamlit dashboard with charts, a severity filter and JSON report export.
- One-click synthetic demo capture, so no real traffic is needed.
- Experimental Random Forest classification of CICIDS2017-style flow CSVs,
  with CSV export of the predictions.
- SQLite history of completed PCAP analyses.
- Input limits and validation for file size, packet count, CSV rows, file
  format and feature values.
- Command-line tools for analysis, detection, flow extraction and
  benchmarking.
- 44 automated tests and a syntax check, run by GitHub Actions on Ubuntu
  and Windows.

## Technology stack

| Area | Tools |
|---|---|
| Language | Python 3.13 |
| Packet parsing | Scapy |
| Data processing | pandas, NumPy |
| Machine learning | scikit-learn (Random Forest), joblib |
| Dashboard | Streamlit |
| Storage | SQLite |
| Visualization (offline) | Matplotlib, seaborn |
| Testing and CI | unittest, Streamlit AppTest, GitHub Actions |
| Traffic inspection | Wireshark (used during development) |

## Architecture

```mermaid
flowchart LR
    subgraph Inputs
        PCAP["PCAP / PCAPNG upload"]
        DEMO["Synthetic demo capture<br/>generate_test.py"]
        CSV["Flow feature CSV"]
    end

    subgraph Engine["Analysis engine"]
        PARSE["analyze_pcap()<br/>size and format checks,<br/>streaming Scapy reader"]
        STATS["Protocol and<br/>source IP statistics"]
        RULES["Threshold rules<br/>port scan, SYN burst,<br/>ICMP burst"]
        CSVCHK["analyze_flow_csv()<br/>row limit and<br/>feature validation"]
        ML["ml_predictor<br/>Random Forest<br/>(experimental)"]
    end

    subgraph Outputs["Dashboard: app.py"]
        VIEW["Metrics, charts<br/>and alert table"]
        JSON["JSON security report"]
        HIST[("SQLite<br/>analysis history")]
        PRED["Predictions CSV"]
    end

    subgraph Offline["Offline training: ml/"]
        CIC["CICIDS2017 CSVs"] --> PREP["preprocess.py<br/>features_v2.py"]
        PREP --> TRAIN["train_v2.py<br/>evaluate_v2.py"]
    end

    PCAP --> PARSE
    DEMO --> PARSE
    PARSE --> STATS
    PARSE --> RULES
    STATS --> VIEW
    RULES --> VIEW
    VIEW --> JSON
    VIEW --> HIST
    CSV --> CSVCHK --> ML --> PRED
    TRAIN -. "models/ids_model_v2.joblib" .-> ML
```

The dashboard, command-line tools and tests all use the same engine
(`ids_engine.py`), so a capture produces the same report everywhere.

## Repository structure

```text
Network-IDS/
├── app.py                  Streamlit dashboard
├── ids_engine.py           PCAP analysis, detection rules, CSV entry point
├── ml_predictor.py         Model loading and validated ML inference
├── database.py             SQLite analysis history
├── pcap_flows.py           Bidirectional flow extraction (experimental)
├── generate_test.py        Synthetic demo capture generator
├── detector.py             CLI: detect and write a JSON report
├── analyzer.py             CLI: traffic statistics
├── flow_analyzer.py        CLI: unidirectional flow summary
├── benchmark.py            CLI: analysis throughput benchmark
├── ml/                     Offline CICIDS2017 training and evaluation pipeline
├── results/                Recorded evaluation and benchmark results
├── screenshots/            Dashboard screenshots used in this README
├── tests/                  Unit and dashboard tests
├── .github/
│   ├── workflows/ci.yml    Continuous integration
│   └── dependabot.yml      Dependency update configuration
├── .streamlit/config.toml  Theme, localhost binding and upload limit
├── requirements.txt        Pinned dependencies
├── CHANGELOG.md
├── CONTRIBUTING.md
└── SECURITY.md
```

These paths are created locally and kept out of Git: `captures/`,
`dataset/`, `models/`, `analysis_history.db` and generated reports.

## Installation

You need Python 3.13, the version used for development and CI, and Git.

```bash
git clone https://github.com/SAMIKSHAMS/Network-IDS.git
cd Network-IDS

python -m venv venv
# Windows
venv\Scripts\activate
# macOS / Linux
source venv/bin/activate

pip install -r requirements.txt
```

Reading capture files does not require Npcap or libpcap.

## Usage

### Dashboard

```bash
python -m streamlit run app.py
```

Open <http://127.0.0.1:8501>. The dashboard has four pages:

| Page | What it does |
|---|---|
| PCAP Analysis | Upload a `.pcap`/`.pcapng` file (up to 50 MB) or click **Analyze Demo Capture**. Shows metrics, charts and alerts, and lets you download the JSON report. |
| Machine Learning | Upload a flow CSV with the eight model features and download the predictions. This page requires a trained model (see below). |
| Analysis History | Lists previous PCAP analyses stored in the local SQLite database. |
| About Project | Summarizes capabilities and limitations. |

The demo capture is generated automatically the first time you use it. It
contains only synthetic traffic from the `192.0.2.0/24` documentation range.

### Command-line tools

```bash
python generate_test.py                        # create captures/test.pcap
python detector.py captures/test.pcap -o report.json
python analyzer.py captures/test.pcap
python flow_analyzer.py captures/test.pcap
python pcap_flows.py captures/test.pcap
python benchmark.py captures/test.pcap --output my_benchmark.json
```

Each tool analyzes `captures/test.pcap` when no path is given. Without
`--output`, `benchmark.py` overwrites `results/benchmark_results.json`.

On success, `detector.py` prints packet and alert totals to standard output
and confirms that it saved the JSON report. The summary omits addresses
and file paths. The report defaults to `report.json` in the working directory.
Both the report and the output of `analyzer.py` can include source IP
addresses. Review them before sharing.

### Training the ML model (optional)

Trained models are not stored in the repository. To create one:

1. Download the **MachineLearningCSV** files of
   [CICIDS2017](https://www.unb.ca/cic/datasets/ids-2017.html) and extract
   the eight CSV files into `dataset/MachineLearningCVE/`.
2. Run the pipeline from the repository root:

   ```bash
   python ml/preprocess.py     # merge and clean the raw CSV files
   python ml/features_v2.py    # build the eight-feature dataset
   python ml/train_v2.py       # train, select on Thursday, save models/ids_model_v2.joblib
   python ml/evaluate_v2.py    # evaluate on Friday, write results/evaluation_v2.json
   ```

   The original three-feature baseline can be reproduced with
   `ml/features.py`, `ml/split_data.py`, `ml/train_model.py` and
   `ml/evaluate_model.py`.

A compatible CSV needs these columns: `flow_duration`, `total_packets`,
`minor_direction_packets`, `total_bytes`, `minor_direction_bytes`,
`average_bytes`, `syn_count` and `ack_count`. Extra columns, such as a
ground-truth `Label`, are kept in the output. For example, to take 1,000
flows from the held-out Friday traffic:

```bash
python -c "import pandas as pd; d = pd.read_csv('dataset/selected_data_v2.csv'); d[d.source_file.str.startswith('Friday')].sample(1000, random_state=42).to_csv('friday_sample.csv', index=False)"
```

## Screenshots

All screenshots were captured from the running application. They use the
synthetic demo capture, a second synthetic capture of ordinary-looking
DNS/HTTPS/ping traffic, and public CICIDS2017 flow features. The network
traffic analysis view is shown at the top of this page.

**Main dashboard.** Upload a capture or run the built-in synthetic demo.

![Main dashboard](screenshots/main-dashboard.png)

**Protocol and source IP visualization.** The synthetic demo contains
TCP and ICMP traffic from three documentation-range hosts.

![Protocol distribution and top source IPs](screenshots/protocol-distribution.png)

**Security alerts.** All three rules fire on the demo capture. Each alert
shows its window, observed count and threshold.

![Security alerts table](screenshots/security-alerts.png)

**Experimental ML analysis.** 1,000 randomly sampled flows from the
held-out Friday traffic: 575 benign, 232 PortScan, 189 DDoS and 4 Bot. All
425 attack flows were classified as benign, and all 9 "Possible Attack"
predictions were false alarms on benign flows. The `Label` column shows the
ground truth. This matches the evaluation results below.

![Experimental ML analysis](screenshots/ml-analysis.png)

**Analysis history.** Previous analyses stored in SQLite.

![Analysis history](screenshots/analysis-history.png)

**About Project.** Capabilities and limitations, shown inside the
application.

![About Project page](screenshots/about-project.png)

## Detection mechanisms

Each rule counts events per (source IP, destination IP) pair inside fixed,
non-overlapping 10-second windows:

| Rule | Triggers when | Severity |
|---|---|---|
| Possible Port Scan | A source sends TCP SYN packets to **20 or more distinct destination ports** on one host | Medium |
| Unusual SYN Burst | **100 or more TCP SYN packets** from one source to one host | High |
| Unusual ICMP Burst | **100 or more ICMP echo requests** from one source to one host | Medium |

Only packets whose TCP flags are exactly SYN are counted, and only IPv4
traffic is evaluated. Every alert records its window start, observed count
and threshold, so an analyst can see why it fired. The thresholds are
illustrative defaults and have not been tuned on real network traffic.

Input safeguards:
- Captures are limited to 50 MiB and 250,000 packets.
- Flow CSVs are limited to 25,000 rows.
- Files that are not PCAP/PCAPNG are rejected.
- ML features must be present, numeric, finite and non-negative.

## Machine learning methodology

The goal was to test whether a lightweight flow classifier can recognize
attack traffic from capture days it never saw.

| Step | Details |
|---|---|
| Dataset | CICIDS2017 MachineLearningCVE: 8 CSV files, **2,830,743 flows**, captured Monday to Friday |
| Cleaning | Numeric conversion; removal of infinite, missing and negative values and of flows with zero packets. **2,830,628 flows** remain. |
| Labels | Binary: `BENIGN` = 0, any attack = 1 |
| Features | `flow_duration`, `total_packets`, `minor_direction_packets`, `total_bytes`, `minor_direction_bytes`, `average_bytes`, `syn_count`, `ack_count` |
| Split | By capture day, so traffic from one day never appears in two sets. **Train:** Monday to Wednesday (1,668,477 flows; a random sample of 300,000 is used). **Validation:** Thursday (458,953 flows). **Test:** Friday (703,198 flows). |
| Model | `RandomForestClassifier(n_estimators=100, max_depth=15, class_weight="balanced", random_state=42)` |
| Selection | A three-feature and an eight-feature model are compared on Thursday balanced accuracy, and the better one is saved. The eight-feature model was selected. |

The day-based split avoids the leakage of a random row split, where
near-identical flows from the same attack session end up in both training
and test data. It also makes the test much harder, because each day contains
different attack families:

| Day | Attack families |
|---|---|
| Monday | None (benign only) |
| Tuesday | FTP-Patator, SSH-Patator |
| Wednesday | DoS Hulk, GoldenEye, Slowloris, Slowhttptest, Heartbleed |
| Thursday (validation) | Web brute force, XSS, SQL injection, infiltration |
| Friday (test) | **PortScan, DDoS, Bot**. None of these appear in training. |

## Evaluation results

These figures come from `results/evaluation_v2.json`. They were recomputed
from the saved model and dataset during this release review and matched
exactly.

**Dashboard model (eight features) on the held-out Friday traffic:**

| Metric | Value |
|---|---|
| Test samples | 703,198 |
| Accuracy | **58.20%** |
| Majority-class baseline (always "benign") | 58.91% |
| Balanced accuracy | **49.40%** |
| Attack recall | **0.031%** (89 of 288,923 attack flows) |
| Attack precision | 1.72% |
| F1-score (attack class) | 0.06% |
| False alarm rate | 1.23% |

| | Predicted benign | Predicted attack |
|---|---|---|
| **Actual benign** | 409,188 | 5,087 |
| **Actual attack** | 288,834 | 89 |

Accuracy by traffic type: benign 98.77%, PortScan 0.06%, DDoS 0.00%,
Bot 0.00%.

**Interpretation.** The classifier does **not** detect the unseen Friday
attacks. Its accuracy is below the majority-class baseline, and its balanced
accuracy is at chance level. On Thursday validation it reached 97.70%
accuracy, but only because 99.5% of Thursday's flows are benign; its balanced
accuracy there was 49.96% and its attack recall 1.76%. High accuracy on
imbalanced security data is therefore misleading. Balanced accuracy and
per-class recall are the metrics that matter.

**Baseline comparison.** The earlier three-feature baseline was trained on a
300,000-flow sample of Monday to Thursday. On the same Friday test set it
reached 59.36% accuracy, 52.27% balanced accuracy and 12.46% attack recall
(see `results/confusion_matrix_v1_baseline.png`). It is somewhat better, but
still far from usable. Model selection on Thursday preferred the eight-feature
model, which then generalized worse to Friday. Because the validation set
lacks the test-day attack families, it is a poor guide for model selection.

These results are reported as measured. The dataset was not rebalanced,
re-split or filtered to improve them.

## Performance benchmarks

`benchmark.py` measures end-to-end `analyze_pcap()` time, including Scapy
parsing, as the median of three runs. These results are recorded in
`results/benchmark_results.json` and were measured on the development machine
(Windows 11, Python 3.13):

| Capture | Packets | Median time | Throughput |
|---|---|---|---|
| Synthetic demo (`test.pcap`) | 265 | 0.037 s | **7,235.79 packets/s** |
| Real capture (not distributed) | 15,274 | 6.093 s | **2,506.99 packets/s** |

Throughput depends on hardware, system load and traffic mix. Repeated runs
of the synthetic capture during review ranged from about 4,700 to 6,500
packets/s. Scapy's per-packet decoding is the bottleneck, so the tool suits
offline triage of small and medium captures, not line-rate monitoring.

## Testing

```bash
python -m compileall -q -x venv .          # syntax check
python -m unittest discover -s tests -v    # 44 tests
```

The suite has **44 tests**: the 18 original tests plus 26 added in this
release. They pass locally on Windows with Python 3.13 and in CI.
[GitHub Actions](.github/workflows/ci.yml) runs on Ubuntu and Windows for
every pull request to `main` and every push to `main`. The workflow:

1. Checks syntax.
2. Generates the synthetic capture.
3. Runs the tests.
4. Smoke-tests every command-line tool.

The pull-request checks must pass before a change can be merged.

| Module | Covers |
|---|---|
| `test_ids.py` | Packet, protocol, byte and alert counts on the synthetic capture |
| `test_rules.py` | Rule thresholds just below and at each limit |
| `test_engine.py` | Size, packet and row limits; invalid, empty and PCAPNG files; alert fields; time windows |
| `test_validation.py` | History database; rejection of missing, text, infinite and negative ML features |
| `test_ml_predictor.py` | Prediction output columns, score ranges, missing-model message |
| `test_pcap_flows.py` | Bidirectional flow direction, duration and packet counts |
| `test_app.py` | Headless dashboard tests with Streamlit `AppTest`: start-up, demo analysis, severity filter, history and missing-model notice |

The tests generate their own synthetic captures and use temporary
databases. They do not need the dataset, a trained model or network access.

## Limitations

- **The ML classifier is experimental and ineffective.** It misses 99.97% of
  attacks on held-out traffic, and its predictions are not security findings.
- **Direct PCAP-to-ML compatibility is unverified.** The model was trained
  on CICFlowMeter features. `pcap_flows.py` computes only three of the eight
  features, and its flow definitions (timeouts, direction) have not been
  validated against CICFlowMeter. The ML page therefore accepts only CSVs
  with precomputed features.
- **The rules are simple.** Thresholds are fixed and untuned, and counting
  per source-destination pair in fixed windows misses slow scans, scans
  spread across many hosts or sources, and bursts that straddle a window
  boundary.
- **Only IPv4 traffic is evaluated by the rules.** Only pure SYN packets
  count toward the TCP rules.
- **Offline only.** There is no live capture, and throughput is limited by
  Scapy.
- **No authentication.** The dashboard is intended for local use on
  `127.0.0.1`.
- **Not production-ready.** Alerts require human investigation. See
  [SECURITY.md](SECURITY.md).

## Roadmap

- Validate PCAP-derived flow features against CICFlowMeter output before
  connecting PCAP analysis to the classifier.
- Evaluate with leave-one-attack-family-out splits, report per-family recall,
  and test feature sets that capture scanning and flooding behaviour.
- Make detection thresholds configurable and add sliding windows and
  per-destination aggregation for distributed scans.
- Add IPv6 support.
- Use a faster parser (for example dpkt or tshark) for larger captures.
- Package the dashboard with Docker for reproducible deployment.

## Author and acknowledgements

**Samiksha MS** is a third-year engineering student interested in network
security and applied machine learning. GitHub:
[@SAMIKSHAMS](https://github.com/SAMIKSHAMS)

**Dataset.** CICIDS2017, Canadian Institute for Cybersecurity, University of
New Brunswick: <https://www.unb.ca/cic/datasets/ids-2017.html>

> Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, "Toward
> Generating a New Intrusion Detection Dataset and Intrusion Traffic
> Characterization", *4th International Conference on Information Systems
> Security and Privacy (ICISSP)*, Portugal, January 2018.

The dataset is not redistributed in this repository.

Release history: [CHANGELOG.md](CHANGELOG.md). How to contribute:
[CONTRIBUTING.md](CONTRIBUTING.md). Security policy:
[SECURITY.md](SECURITY.md).
