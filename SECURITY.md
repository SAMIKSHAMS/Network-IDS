# Security policy

Network IDS is an offline, educational intrusion detection prototype. It is
**not a production security control** and should not be relied on to
protect a network.

## Supported versions

Only the latest commit on `main` receives fixes.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use GitHub's
private reporting instead: **Security → Report a vulnerability** on the
repository page. If that option is not available, open an issue that asks
for a private contact without including exploit details.

Helpful details include the affected file or feature, steps to reproduce,
and the impact you expect.

## Threat model and design limits

| Area | Behaviour |
|---|---|
| Untrusted capture files | Parsed with Scapy. Files larger than 50 MiB or containing more than 250,000 packets are rejected, and files that are not PCAP/PCAPNG raise a validation error. Parser bugs in Scapy itself are out of scope for this project but worth reporting upstream. |
| Untrusted CSV files | Limited to 25,000 rows. Model features must be present, numeric, finite and non-negative. |
| Uploaded files | Written to a temporary directory for analysis and deleted afterwards. |
| Network exposure | `.streamlit/config.toml` binds the dashboard to `127.0.0.1`. The dashboard has **no authentication**; do not expose it on a shared or public network. |
| Model files | `joblib` model files are Python pickles and can execute code when loaded. Only load models you trained yourself. Model files are never committed to this repository. |
| Stored data | The local SQLite history stores the capture file name, analysis time and packet, byte and alert totals. JSON reports contain IP addresses from the analyzed capture. |

## Data handling and responsible use

- Capture and analyze only traffic you own or are explicitly authorized to
  monitor. Packet captures can contain personal data and credentials, and
  capturing other people's traffic may be illegal.
- Never commit captures, datasets, trained models, history databases or
  generated reports. `.gitignore` excludes these by default.
- The included demo capture is synthetic. It uses only RFC 5737
  documentation addresses (`192.0.2.0/24`) and locally administered MAC
  addresses, so it contains no real traffic.
- Alerts indicate traffic that matched a simple rule. Each alert needs
  human investigation before any action is taken. The experimental ML
  classifier misses almost all attacks in its held-out evaluation (see the
  README) and must not be used to make security decisions.
