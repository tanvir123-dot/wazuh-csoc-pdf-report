# Wazuh CSOC PDF Report

Automatic **weekly and monthly PDF security reports** for [Wazuh](https://wazuh.com), built from the Wazuh Manager API and the Wazuh Indexer. Works with an **all-in-one** server or a **distributed (three-server)** deployment, and has been designed for fleets of 800-1000 agents.

> Community project - not affiliated with or endorsed by Wazuh Inc. All screenshots below use **generated demo data**.

## What the report contains

| Page | Content |
|---|---|
| **Weekly State** | Alerts per monitoring area (agent group) by severity: Critical / High / Medium / Low, pending agents, agent status (connected / disconnected / total) |
| | **Most alert generation (Top 10 agents)** - ID, name, IP, OS, critical alert count |
| | **Most frequently generated security alerts (Top 10)** - rule level 12 and above only |
| **Monthly State** | Same layout for the previous calendar month |
| **Inactive since last 30 days** | Disconnected agents not seen for N days, with group, ID, name, IP and OS |

![Weekly page](docs/images/page-1.png)

## Features

- Pulls data directly from the Wazuh Manager API (agents) and Indexer (alerts) - no manual export
- **Weekly report every Sunday 08:00** and **monthly report on the 1st**, using systemd timers
- **Catch-up after downtime**: `Persistent=true` timers + a wait-until-Wazuh-is-ready loop, so a report missed while the server was off is created after boot
- Missing agent IP is recovered by agent name or from the alert itself (agents re-registered under a new ID)
- Clean file names, e.g. `October_2026_CSOC_State.pdf` and `15_November_2026_to_21_November_2026_Weekly_CSOC_State.pdf`
- One-command installer, updater and a connection doctor for troubleshooting
- Optional SSH-tunnel units when firewalls block direct access to the Manager/Indexer
- `--demo` mode generates a report from synthetic data (no Wazuh needed)

## Requirements

RHEL 10 (also works on similar systemd Linux), Python 3.9+, root access, network access from the machine that runs the tool to the Manager API (`55000`) and the Indexer (`9200`). A read-only API user and an Indexer user with read access to `wazuh-alerts-*` are enough.

## Quick start

```bash
# try it without Wazuh
pip install -r requirements.txt
python3 wazuh_report.py --demo report --period both -o demo.pdf

# real install (as root, on the Dashboard server or the all-in-one server)
./wazuh_doctor.sh show                      # find the Wazuh logins
./wazuh_doctor.sh MANAGER_IP INDEXER_IP     # test the connection (use 127.0.0.1 on all-in-one)
./install_new.sh --timezone Asia/Dhaka --run-now
```

Reports are written to `/home/Downloads/` (change `--downloads DIR`).

Step-by-step PDF guides: [three-server setup](docs/Wazuh_Report_Setup_Guide_ThreeServer.pdf) - [all-in-one setup](docs/Wazuh_Report_Setup_Guide_AllInOne.pdf). A sample report is in [docs/Sample_CSOC_Report_DEMO_DATA.pdf](docs/Sample_CSOC_Report_DEMO_DATA.pdf).

## Commands

```bash
wazuh_report.py report --period weekly|monthly|both [-o FILE] [--month YYYY-MM] [--no-inactive] [--wait SECONDS]
wazuh_report.py test-connection
```

Severity mapping (configurable): Low 0-6, Medium 7-8, High 9-11, Critical 12-15.

## Update

```bash
tar xzf wazuh_report_tool.tar.gz && cd wazuh_report && ./update_report.sh --test
```

## Security notes

- `config.yaml` holds API passwords: it is created `chmod 600` and is git-ignored. **Never commit it or real reports.**
- Use read-only Wazuh users. TLS verification is off by default for self-signed certificates; enable `verify_tls` with your CA where possible.

## License

MIT - see [LICENSE](LICENSE).
