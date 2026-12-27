# Contributing

Thank you for your interest in improving Network IDS. This is a small
educational project, so the workflow is intentionally simple.

## Development setup

You need Python 3.13 and Git.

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

Start the dashboard with `python -m streamlit run app.py`. The synthetic demo
capture is created automatically the first time you use it, or with
`python generate_test.py`.

## Checks to run before opening a pull request

CI runs the same commands on Ubuntu and Windows:

```bash
python -m compileall -q -x venv .            # syntax check
python generate_test.py                      # synthetic capture for the CLI tools
python -m unittest discover -s tests -v      # unit and dashboard tests
```

The tests create their own captures and temporary databases. They need no
dataset, trained model or network access, and they never modify
`analysis_history.db`.

When you change behaviour, add or update a test in `tests/`:

- Detection logic and input validation: `test_engine.py` and `test_rules.py`.
- Dashboard behaviour: `test_app.py`, which uses Streamlit `AppTest`.

## Branches and pull requests

`main` is protected. All changes go through a pull request, and the CI
checks must pass before merging.

1. Create a branch from `main`, for example `fix/csv-validation` or
   `feature/ipv6-support`.
2. Make focused commits with messages that explain why the change is
   needed.
3. Open a pull request against `main` that describes the change and how
   you tested it.
4. Merge after the checks pass and every review conversation is resolved.

Add notable changes to the `[Unreleased]` section of
[CHANGELOG.md](CHANGELOG.md).

## Data handling

- Never commit packet captures, datasets, trained models, history databases,
  generated reports or credentials. `.gitignore` excludes them, so do not
  force-add them.
- Use synthetic traffic in tests and examples. Use RFC 5737 documentation
  addresses (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and
  locally administered MAC addresses such as `02:00:00:00:00:01`. Always set
  Ethernet addresses explicitly: otherwise Scapy fills in the host's real
  MAC address.
- Screenshots must come from the running application and must not show
  real network traffic or personal information.

## Results and claims

Report measured results only. If you change the model or the evaluation,
regenerate `results/` with the scripts in `ml/` and update the README with
the new numbers, including unfavourable ones.

## Security issues

Do not report vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).
