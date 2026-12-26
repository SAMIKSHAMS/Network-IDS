# Network Intrusion Detection System

A Python-based network intrusion detection
prototype that analyzes PCAP files and identifies
potentially suspicious network activity.

## Features

- Network packet analysis
- IPv4 feature extraction
- Protocol statistics
- Network flow analysis
- Possible port scan detection
- SYN and ICMP burst detection
- JSON security reports
- Synthetic packet testing

## Technologies

- Python
- Scapy
- Wireshark
- Git

## Installation

```bash
pip install -r requirements.txt
```

## Usage

```bash
python generate_test.py
python analyzer.py
python flow_analyzer.py
python detector.py
```

## Current version

v0.1.0 - Rule-based offline intrusion detection.

## Limitations

- Experimental detection thresholds
- Limited to offline packet analysis
- Alerts require further investigation
- Machine learning is not yet implemented

## Future improvements

- Machine learning detection
- Interactive security dashboard
- Real-time traffic monitoring
- Detection accuracy evaluation

## Machine Learning Engine - v0.2.0

- Algorithm: Random Forest Classifier
- Dataset: CICIDS2017
- Training samples: 300,000
- Testing samples: 703,198
- Input features: 3
- Evaluation: Separate capture-day testing

### Baseline Results

| Metric | Score |
|---|---|
| Accuracy | 59% |
| Macro Precision | 56% |
| Macro Recall | 52% |
| Macro F1-score | 46% |

The current model is experimental and requires
further feature engineering and validation.
PCAP-to-ML integration is not yet implemented.

Dataset source:
https://www.unb.ca/cic/datasets/ids-2017.html

## v0.3.0 - Interactive Security Dashboard

### Features

- Offline PCAP analysis
- Bidirectional flow analysis
- Rule-based intrusion detection
- Experimental Random Forest traffic classification
- Interactive Streamlit dashboard
- Protocol and source IP visualization
- Security report export
- SQLite analysis history

### Run the application

```bash
pip install -r requirements.txt
python generate_test.py
python -m streamlit run app.py
```

### Machine learning setup

Download CICIDS2017 MachineLearningCSV from:
https://www.unb.ca/cic/datasets/ids-2017.html

Extract the files into dataset/MachineLearningCVE/.

```bash
python preprocess.py
python features_v2.py
python train_v2.py
```

### Eight-feature model validation

- Accuracy: 97.70%
- Balanced accuracy: 49.96%
- Attack recall: 1.76%

### Limitations

The machine learning model is experimental and
currently has poor attack recall.

PCAP detection uses predefined security rules.
ML classification requires compatible flow CSVs.

Direct PCAP-to-ML feature compatibility has not
yet been validated.

This application is an offline educational
cybersecurity prototype.