# COMP_H2702 - Scenario A: Security Log Investigation

Reads firewall.log and authentication.log, correlates IPs
against suspicious_ips.txt, scores risk, writes outputs in report.txt,
report.json, report.csv.

Synthetic teaching data only.

## Run
    py log_analyser.py

## Requirements
Python 3.10+. Standard library only. No pip install needed.

## Risk ratings
Set in THRESHOLDS at the top of log_analyser.py. HIGH triggers: one IP
with >=20 blocks, >=50 failed logins, any lockout, or >=5 watchlist hits.

## Error handling
Missing files print [ERROR] and the run continues. Malformed lines are
counted and skipped.
