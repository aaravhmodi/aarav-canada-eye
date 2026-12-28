# Canada threat brief

One page, refreshed every 30 minutes:

- **Canadian Cyber Centre** alerts and advisories
- **Vulnerabilities being exploited**, from CISA's list, last 30 days
- **Security news**, stories that mention Canada first
- **Police releases** from Vancouver and Calgary, appeals first
- **Lookalike web addresses** of Canadian brands, found daily with dnstwist
- **Counterfeit currency** figures published by the RCMP

It republishes what those sources say, with a link to each. It does not search for, match
or profile people, and it keeps police releases in memory only.

## Run

```sh
python brief.py            # http://localhost:8094
python brief.py --check    # fetch every source once
python -m unittest         # tests
docker compose up -d --build
```

Python 3.12. The lookalike check needs `dnstwist` and `dnspython`, which the container installs.
No keys, no database.
