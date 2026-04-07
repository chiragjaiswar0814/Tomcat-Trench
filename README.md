# Tomcat-Trench

Tomcat-Trench is a **Tomcat Manager exposure + access auditing** utility.

It is intentionally built as an **auditor** (not an exploit). It does **not** bruteforce credentials, generate payloads, deploy WAR files, or trigger remote code execution.

## WARNING
If you are performing any authorized testing that involves shells, listeners, or payload execution, ensure you fully understand the target environment and scope.

## Legal Disclaimer
This project is provided for **authorized security testing**, **CTF/lab environments**, and **defensive validation** only.

You must have **explicit permission** to test the target. Misuse against systems you do not own or lack authorization to assess may be illegal.

## Install
```bash
git clone <YOUR_REPO_URL>
cd Tomcat-Trench
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage
Probe whether Tomcat Manager is exposed and see how it responds without credentials:
```bash
python3 tomcat_trench.py -t http://10.10.10.10:8080
```

Validate a single credential pair (no bruteforce):
```bash
python3 tomcat_trench.py -t http://10.10.10.10:8080 --user tomcat --pass s3cr3t
```

If your target uses HTTPS with a self-signed cert:
```bash
python3 tomcat_trench.py -t https://10.10.10.10:8443 --insecure
```

## Output
Tomcat-Trench prints a compact table of HTTP status codes for:
- `/manager/html`
- `/manager/text/serverinfo` (only if auth looks valid)
- `/manager/text/list` (only if auth looks valid)
