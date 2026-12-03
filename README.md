# SSH Brute Force Detector

A small Python tool that reads an SSH authentication log, finds failed login attempts, and flags IP addresses that look like brute-force attacks.

I built this to practice log analysis and detection, which is a core skill for SOC analyst work.

## What it does

1. Reads an `auth.log` file line by line
2. Uses regex to extract the time, username and IP from every failed login
3. Counts failed logins per IP address
4. Flags an IP as **BRUTE FORCE** if it fails 5 or more times within 5 minutes
5. Flags an IP as **SLOW ATTACK** if it fails 5 or more times in total, spread over a long period
6. Raises a **CRITICAL** alert if an IP successfully logged in after failing (possible compromise)
7. Saves everything to `report.csv`

## How to run

You need Python 3 only. No extra packages.

```
python analyzer.py
```

Or with your own log file:

```
python analyzer.py /var/log/auth.log
```

## Settings

At the top of `analyzer.py`:

| Setting | Default | Meaning |
|---|---|---|
| `MAX_FAILS` | 5 | Failures needed to trigger an alert |
| `WINDOW_MINUTES` | 5 | Time window for the burst check |
| `SLOW_ATTACK_TOTAL` | 5 | Total failures for the slow-attack check |

## Sample data

`auth.log` is a made-up log containing four different behaviours:

| IP | Behaviour | Expected result |
|---|---|---|
| 203.0.113.45 | 12 fast attempts on many usernames, then a successful root login | Brute force + critical alert |
| 192.0.2.77 | 6 fast attempts against one user | Brute force |
| 198.51.100.23 | 6 attempts, roughly one every 45 minutes | Slow attack |
| 10.0.0.8 | 1 typo, then success | Not flagged (normal) |

## Example output

![alt text](image.png)

## What I learned

- How SSH failed and accepted logins appear in `auth.log`
- Parsing logs with regular expressions
- Sliding time-window detection
- Why slow attacks need a different rule than fast ones
- Why a successful login after many failures is the most dangerous event

## Ideas to improve it

- Look up flagged IPs on AbuseIPDB
- Send an email or Telegram alert
- Automatically block flagged IPs
- Read the log live instead of once
- Map the detections to MITRE ATT&CK (T1110 Brute Force)