#!/usr/bin/env python3
"""
wazuh_report.py - CSOC PDF report generator for a Wazuh deployment
(all-in-one or distributed: separate Manager / Indexer / Dashboard servers).

Data sources
  * Wazuh Manager API  (:55000) -> agent inventory / status / group / OS
  * Wazuh Indexer      (:9200)  -> alert counts & aggregations

Commands
  report            Build the CSOC PDF (weekly, monthly or both)
  test-connection   Verify Manager API + Indexer credentials

Add --demo to any command to run on synthetic data (no Wazuh needed).
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import logging
import os
import random
import sys
import time
from pathlib import Path

import requests
import urllib3
import yaml
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (Flowable, PageBreak, Paragraph, SimpleDocTemplate,
                                Spacer, Table, TableStyle)

log = logging.getLogger("wazuh_report")

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
DEFAULTS = {
    "manager": {"url": "https://wazuh-manager:55000", "user": "wazuh-wui",
                "password": "", "verify_tls": True, "ca_cert": None},
    "indexer": {"url": "https://wazuh-indexer:9200", "user": "admin",
                "password": "", "verify_tls": True, "ca_cert": None,
                "index_pattern": "wazuh-alerts-*", "timeout": 120},
    "severity": {  # [from, to) rule.level ranges
        "low": [0, 7], "medium": [7, 9], "high": [9, 12], "critical": [12, 16]},
    "monitoring_area": "group",       # "group" (agent group) or "os" (OS platform)
    "report": {"output_dir": "~/Downloads", "title": "CSOC STATE",
               "weekly_days": 7, "monthly_days": 30, "top_n": 10,
               "organization": ""},
    "inactive": {"enabled": True, "days": 30,
                 "include_never_connected": False,   # also list agents that never connected
                 "show_last_seen": False},           # extra 'Last Seen' column
}


def deep_merge(base: dict, over: dict) -> dict:
    out = dict(base)
    for k, v in (over or {}).items():
        out[k] = deep_merge(out[k], v) if isinstance(v, dict) and isinstance(out.get(k), dict) else v
    return out


def load_config(path: str | None) -> dict:
    cfg = DEFAULTS
    if path:
        with open(path, encoding="utf-8") as fh:
            cfg = deep_merge(DEFAULTS, yaml.safe_load(fh) or {})
    # secrets from environment win over the file
    env = os.environ.get
    if env("WAZUH_API_PASSWORD"):
        cfg["manager"]["password"] = env("WAZUH_API_PASSWORD")
    if env("WAZUH_INDEXER_PASSWORD"):
        cfg["indexer"]["password"] = env("WAZUH_INDEXER_PASSWORD")
    return cfg


# --------------------------------------------------------------------------- #
# Wazuh clients
# --------------------------------------------------------------------------- #
def _verify(section: dict):
    if not section.get("verify_tls", True):
        urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
        return False
    return section.get("ca_cert") or True


class WazuhManager:
    """Wazuh server API (JWT auth). Point it at the master node of the cluster."""

    def __init__(self, cfg: dict):
        self.c = cfg["manager"]
        self.base = self.c["url"].rstrip("/")
        self.s = requests.Session()
        self.s.verify = _verify(self.c)
        self._login()

    def _login(self):
        r = self.s.post(f"{self.base}/security/user/authenticate",
                        params={"raw": "true"},
                        auth=(self.c["user"], self.c["password"]), timeout=30)
        r.raise_for_status()
        self.s.headers["Authorization"] = f"Bearer {r.text.strip()}"

    def _get(self, path, **params):
        r = self.s.get(f"{self.base}{path}", params=params, timeout=60)
        if r.status_code == 401:          # token expired (default 15 min)
            self._login()
            r = self.s.get(f"{self.base}{path}", params=params, timeout=60)
        r.raise_for_status()
        return r.json()

    def agents(self) -> list[dict]:
        """All agents, paginated (500/page) - fine for 800-1000+ agents."""
        out, offset, page = [], 0, 500
        while True:
            d = self._get("/agents", limit=page, offset=offset,
                          select="id,name,ip,status,group,os.name,os.platform,os.version,lastKeepAlive",
                          sort="+id")["data"]
            items = d["affected_items"]
            out.extend(items)
            offset += page
            if offset >= d["total_affected_items"] or not items:
                break
        return out


class WazuhIndexer:
    def __init__(self, cfg: dict):
        self.c = cfg["indexer"]
        self.base = self.c["url"].rstrip("/")
        self.index = self.c["index_pattern"]
        self.s = requests.Session()
        self.s.auth = (self.c["user"], self.c["password"])
        self.s.verify = _verify(self.c)

    def search(self, body: dict) -> dict:
        r = self.s.post(f"{self.base}/{self.index}/_search",
                        params={"ignore_unavailable": "true", "request_cache": "false"},
                        json=body, timeout=self.c.get("timeout", 120))
        r.raise_for_status()
        return r.json()

    @staticmethod
    def _time_filter(gte, lte="now"):
        return {"range": {"@timestamp": {"gte": gte, "lte": lte}}}

    def per_agent_severity(self, since: str, sev: dict, until: str = "now") -> dict[str, dict]:
        """{agent_id: {low,medium,high,critical,total,name}} for the window."""
        body = {"size": 0, "track_total_hits": True,
                "query": {"bool": {"filter": [self._time_filter(since, until)]}},
                "aggs": {"agents": {
                    "terms": {"field": "agent.id", "size": 5000},
                    "aggs": {
                        "name": {"terms": {"field": "agent.name", "size": 1}},
                        "ip": {"terms": {"field": "agent.ip", "size": 1}},
                        "sev": {"range": {"field": "rule.level", "ranges": [
                            {"key": k, "from": v[0], "to": v[1]} for k, v in sev.items()]}}}}}}
        res = self.search(body)
        out = {}
        for b in res["aggregations"]["agents"]["buckets"]:
            row = {s["key"]: s["doc_count"] for s in b["sev"]["buckets"]}
            row["total"] = b["doc_count"]
            nm = b["name"]["buckets"]
            row["name"] = nm[0]["key"] if nm else ""
            ib = b.get("ip", {}).get("buckets", [])
            row["ip"] = ib[0]["key"] if ib else ""
            out[str(b["key"])] = row
        return out

    def top_rules(self, since: str, n: int, until: str = "now", min_level: int = 0) -> list[dict]:
        flt = [self._time_filter(since, until)]
        if min_level:
            flt.append({"range": {"rule.level": {"gte": min_level}}})
        body = {"size": 0, "query": {"bool": {"filter": flt}},
                "aggs": {"r": {"terms": {"field": "rule.id", "size": n},
                               "aggs": {"d": {"terms": {"field": "rule.description", "size": 1}},
                                        "lvl": {"max": {"field": "rule.level"}}}}}}
        out = []
        for b in self.search(body)["aggregations"]["r"]["buckets"]:
            d = b["d"]["buckets"]
            out.append({"rule_id": str(b["key"]),
                        "description": d[0]["key"] if d else "-",
                        "level": int(b["lvl"]["value"] or 0),
                        "count": b["doc_count"]})
        return out



# --------------------------------------------------------------------------- #
# Data assembly
# --------------------------------------------------------------------------- #
def sev_name(level: int, sev: dict) -> str:
    for name in ("critical", "high", "medium", "low"):
        lo, hi = sev[name]
        if lo <= level < hi:
            return name.capitalize()
    return "Pending"


def short_os(a: dict) -> str:
    """'Microsoft Windows 11 Pro' -> 'Windows-11', 'Ubuntu' 22.04.3 -> 'Ubuntu-22.04' (as in the Word template)."""
    os_ = a.get("os") or {}
    name = os_.get("name") or os_.get("platform") or "Unknown"
    for junk in ("Microsoft ", " Pro", " Enterprise", " Standard", " Datacenter", " Home", " Education", " LTS"):
        name = name.replace(junk, "")
    ver = str(os_.get("version", "") or "")
    if ver and not any(ch.isdigit() for ch in name) and os_.get("platform") != "windows":
        parts = ver.split(".")
        name = f"{name} {'.'.join(parts[:2]) if os_.get('platform') == 'ubuntu' else parts[0]}"
    return "-".join(name.split()) or "Unknown"


def _parse_ts(v):
    if not v:
        return None
    try:
        t = dt.datetime.fromisoformat(str(v).replace("Z", "+00:00"))
        return t if t.tzinfo else t.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        return None


def inactive_agents(agents: list[dict], cfg: dict) -> list[dict]:
    """Agents not seen for more than `days` days (status disconnected + old lastKeepAlive)."""
    c = cfg["inactive"]
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=c["days"])
    out = []
    for a in agents:
        if str(a["id"]).zfill(3) == "000":
            continue
        st = a.get("status", "")
        last = _parse_ts(a.get("lastKeepAlive"))
        if st == "disconnected" and (last is None or last < cutoff):
            pass
        elif st == "never_connected" and c.get("include_never_connected"):
            pass
        else:
            continue
        groups = [g for g in (a.get("group") or []) if g]
        out.append({"group": groups[0] if groups else "Unassigned", "id": str(a["id"]).zfill(3),
                    "name": a.get("name", ""), "ip": a.get("ip", "-"), "os": short_os(a),
                    "last_seen": last.strftime("%Y-%m-%d") if last else "Never"})
    return sorted(out, key=lambda r: r["id"])


def area_of(a: dict, mode: str) -> str:
    if mode == "os":
        return (a.get("os") or {}).get("platform", "unknown").capitalize()
    groups = [g for g in (a.get("group") or []) if g]
    return groups[0] if groups else "Unassigned"


def build_report_data(manager, indexer, cfg: dict, days: int) -> dict:
    sev = cfg["severity"]
    top_n = cfg["report"]["top_n"]
    since = f"now-{days}d"
    agents = [a for a in manager.agents() if str(a["id"]) != "000"]
    per_agent = indexer.per_agent_severity(since, sev)
    rules = indexer.top_rules(since, top_n, min_level=sev["critical"][0])
    return assemble(agents, per_agent, rules, cfg, days)


def assemble(agents, per_agent, rules, cfg, days) -> dict:
    mode = cfg["monitoring_area"]
    sev_keys = ("critical", "high", "medium", "low")
    areas: dict[str, dict] = collections.defaultdict(lambda: {
        **{k: 0 for k in sev_keys}, "pending": 0,
        "connected": 0, "disconnected": 0, "total": 0})
    by_id = {str(a["id"]).zfill(3): a for a in agents}
    by_name = {str(a.get("name", "")).strip().lower(): a for a in agents if a.get("name")}

    for a in agents:
        row = areas[area_of(a, mode)]
        st = a.get("status", "")
        row["total"] += 1
        if st == "active":
            row["connected"] += 1
        elif st == "disconnected":
            row["disconnected"] += 1
        else:                      # pending / never_connected -> awaiting evaluation
            row["pending"] += 1

    for aid, cnt in per_agent.items():
        a = by_id.get(str(aid).zfill(3))
        row = areas[area_of(a, mode) if a else "Wazuh Manager / Unmapped"]
        for k in sev_keys:
            row[k] += cnt.get(k, 0)

    area_rows = sorted(areas.items(), key=lambda kv: (-kv[1]["critical"], -kv[1]["total"], kv[0]))

    top_agents = []
    for aid, cnt in sorted(per_agent.items(), key=lambda kv: -kv[1].get("critical", 0)):
        if cnt.get("critical", 0) == 0:
            break
        # Agent record: by ID first; if the ID is unknown to the Manager (agent was re-registered
        # under a new ID) fall back to the agent NAME, then to the IP stored in the alert itself.
        name = cnt.get("name", "")
        a = by_id.get(str(aid).zfill(3)) or by_name.get(str(name).strip().lower()) or {}
        ip = next((x for x in (a.get("ip"), cnt.get("ip")) if x and str(x).lower() not in ("-", "any")), "-")
        top_agents.append({"id": str(aid).zfill(3), "name": a.get("name") or name,
                           "ip": ip, "os": short_os(a) if a else "-",
                           "critical": cnt["critical"]})
        if len(top_agents) >= cfg["report"]["top_n"]:
            break
    return {"days": days, "areas": area_rows, "top_agents": top_agents, "top_rules": rules,
            "totals": {k: sum(r[k] for _, r in area_rows) for k in
                       (*sev_keys, "pending", "connected", "disconnected", "total")}}


# --------------------------------------------------------------------------- #
# PDF (layout mirrors the supplied .docx: landscape, 3 tables per period)
# --------------------------------------------------------------------------- #
_ss = getSampleStyleSheet()
H_TITLE = ParagraphStyle("t", parent=_ss["Normal"], fontName="Helvetica-Bold", fontSize=13, alignment=1)
H_SUB = ParagraphStyle("s", parent=_ss["Normal"], fontName="Helvetica-Bold", fontSize=10.5)
H_SEC = ParagraphStyle("h", parent=_ss["Normal"], fontName="Helvetica-Bold", fontSize=10.5, spaceBefore=8, spaceAfter=4)
CELL = ParagraphStyle("c", parent=_ss["Normal"], fontName="Helvetica", fontSize=8, leading=9.5, alignment=1)
CELL_L = ParagraphStyle("cl", parent=CELL, alignment=0)
HDR = ParagraphStyle("hd", parent=CELL, fontName="Helvetica-Bold")
SMALL = ParagraphStyle("sm", parent=_ss["Normal"], fontSize=8, textColor=colors.grey)
HEADER_BG = colors.white          # table heading rows: plain white, no grey shading
CRIT_RED = colors.HexColor("#B00020")


def _p(t, st=CELL):
    return Paragraph(str(t), st)


def _grid(extra=()):
    return TableStyle([("GRID", (0, 0), (-1, -1), 0.6, colors.black),
                       ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                       ("TOPPADDING", (0, 0), (-1, -1), 1.5), ("BOTTOMPADDING", (0, 0), (-1, -1), 1.5),
                       *extra])


def _sn(i):
    return f"{i:02d}."


def area_table(d: dict, label: str, W: float):
    head1 = [_p(x, HDR) for x in ("S/N", "Monitoring Area / Platform", "Critical", "High", "Medium", "Low",
                                  "Pending-Evaluation", "Agent Status", "", "")]
    head2 = [_p("", HDR)] * 7 + [_p(x, HDR) for x in ("Connected", "Disconnected", "Total")]
    rows = [head1, head2]
    for i, (name, r) in enumerate(d["areas"], 1):
        rows.append([_p(_sn(i)), _p(name, CELL_L), _p(f"{r['critical']:,}"), _p(f"{r['high']:,}"),
                     _p(f"{r['medium']:,}"), _p(f"{r['low']:,}"), _p(r["pending"]),
                     _p(r["connected"]), _p(r["disconnected"]), _p(r["total"])])
    t = d["totals"]
    rows.append([_p(""), _p("<b>TOTAL</b>", CELL_L)] + [_p(f"<b>{t[k]:,}</b>") for k in
                ("critical", "high", "medium", "low", "pending", "connected", "disconnected", "total")])
    cw = [W * x for x in (.05, .23, .08, .08, .08, .08, .12, .09, .10, .09)]
    tb = Table(rows, colWidths=cw, repeatRows=2)
    tb.setStyle(_grid([("SPAN", (0, 0), (0, 1)), ("SPAN", (1, 0), (1, 1)), ("SPAN", (2, 0), (2, 1)),
                       ("SPAN", (3, 0), (3, 1)), ("SPAN", (4, 0), (4, 1)), ("SPAN", (5, 0), (5, 1)),
                       ("SPAN", (6, 0), (6, 1)), ("SPAN", (7, 0), (9, 0)),
                       ("BACKGROUND", (0, 0), (-1, 1), HEADER_BG),
                       ("TEXTCOLOR", (2, 2), (2, -2), CRIT_RED)]))
    return tb


def agents_table(d, W):
    rows = [[_p(x, HDR) for x in ("S/N", "Agent ID", "Agent Name", "Agent IP Address", "OS Platform",
                                  "Total Alerts (Critical Only)")]]
    for i, a in enumerate(d["top_agents"], 1):
        rows.append([_p(_sn(i)), _p(a["id"]), _p(a["name"]), _p(a["ip"]), _p(a["os"]), _p(f"{a['critical']:,}")])
    if len(rows) == 1:
        rows.append([_p("-")] * 6)
    tb = Table(rows, colWidths=[W * x for x in (.06, .10, .24, .20, .20, .20)], repeatRows=1)
    tb.setStyle(_grid([("BACKGROUND", (0, 0), (-1, 0), HEADER_BG)]))
    return tb


def inactive_page(rows, cfg, W):
    c = cfg["inactive"]
    show = c.get("show_last_seen")
    head = ["S/N", "Agent Group", "Agent ID", "Agent Name", "Agent IP Address", "OS Platform"] + (["Last Seen"] if show else [])
    data = [[_p(x, HDR) for x in head]]
    for i, r in enumerate(rows, 1):
        data.append([_p(_sn(i)), _p(r["group"]), _p(r["id"]), _p(r["name"]), _p(r["ip"]), _p(r["os"])] +
                    ([_p(r["last_seen"])] if show else []))
    if not rows:
        data.append([_p("-")] + [_p(f"No inactive agents in the last {c['days']} days")] + [_p("")] * (len(head) - 2))
    widths = (.06, .20, .12, .20, .20, .22) if not show else (.06, .17, .10, .18, .18, .18, .13)
    tb = Table(data, colWidths=[W * x for x in widths], repeatRows=1)
    st = [("BACKGROUND", (0, 0), (-1, 0), HEADER_BG)]
    if not rows:
        st.append(("SPAN", (1, 1), (-1, 1)))
    tb.setStyle(_grid(st))
    return [PageBreak(), Paragraph(f"<u>{cfg['report']['title']}</u>", H_TITLE), Spacer(1, 4),
            Paragraph(f"<u>INACTIVE SINCE LAST {c['days']} DAYS</u> &nbsp;&nbsp;<font size=8 color='grey'>"
                      f"(total: {len(rows)})</font>", H_SUB), Spacer(1, 8), tb]


def rules_table(d, cfg, W):
    rows = [[_p(x, HDR) for x in ("S/N", "Alert Description", "Rule ID", "Severity Level", "Alert Level",
                                  "Total Occurrences")]]
    for i, r in enumerate(d["top_rules"], 1):
        rows.append([_p(_sn(i)), _p(r["description"]), _p(r["rule_id"]),
                     _p(sev_name(r["level"], cfg["severity"])), _p(r["level"]), _p(f"{r['count']:,}")])
    empty = len(rows) == 1
    if empty:
        rows.append([_p("-"), _p(f"No alerts of level {cfg['severity']['critical'][0]} or above in this period")] + [_p("")] * 4)
    tb = Table(rows, colWidths=[W * x for x in (.06, .38, .10, .16, .12, .18)], repeatRows=1)
    tb.setStyle(_grid([("BACKGROUND", (0, 0), (-1, 0), HEADER_BG)] + ([("SPAN", (1, 1), (-1, 1))] if empty else [])))
    return tb


def period_story(d, label, cfg, W, generated, first=True):
    st = []
    if not first:
        st.append(PageBreak())
    st += [Paragraph(f"<u>{cfg['report']['title']}</u>", H_TITLE), Spacer(1, 4),
           Paragraph(f"<u>{label} State</u> &nbsp;&nbsp;<font size=8 color='grey'>"
                     f"({d.get('range_text') or 'last %d days' % d['days']}, generated {generated})</font>", H_SUB), Spacer(1, 8),
           area_table(d, label, W),
           Paragraph(f"<u>MOST ALERT GENERATION (TOP {cfg['report']['top_n']} AGENTS)</u>", H_SEC),
           agents_table(d, W),
           Paragraph(f"<u>MOST FREQUENTLY GENERATED SECURITY ALERTS (TOP {cfg['report']['top_n']})</u>", H_SEC),
           rules_table(d, cfg, W)]
    return st


class _Mark(Flowable):
    """Zero-size marker: tells the footer which period (Weekly/Monthly) the following pages belong to."""
    def __init__(self, label):
        super().__init__()
        self.label = label

    def wrap(self, *a):
        return 0, 0

    def draw(self):
        pass


def build_pdf(path: Path, periods: list[tuple[str, dict]], cfg: dict, inactive=None):
    pg = landscape(A4)
    M = 14 * mm
    W = pg[0] - 2 * M
    gen = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    org = cfg["report"].get("organization", "")

    def footer_text(label):
        # "<Organization> CSOC Report | generated <date time>"   (same for weekly and monthly pages)
        return f"{org + ' ' if org else ''}CSOC Report | generated {gen}"

    class Doc(SimpleDocTemplate):
        cur = periods[0][0] if periods else "Weekly"

        def afterFlowable(self, f):          # remember which period the current page belongs to
            if isinstance(f, _Mark):
                self.cur = f.label

        def afterPage(self):                 # runs at the END of each page -> label is correct
            c = self.canv
            c.saveState()
            c.setFont("Helvetica", 7.5)
            c.setFillColor(colors.grey)
            c.drawString(M, 8 * mm, footer_text(self.cur))
            c.drawRightString(pg[0] - M, 8 * mm, f"Page {self.page}")
            c.restoreState()

    story = []
    for i, (label, d) in enumerate(periods):
        st = period_story(d, label, cfg, W, gen, first=(i == 0))
        story += ([st[0], _Mark(label)] + st[1:]) if not (i == 0) else ([_Mark(label)] + st)
    if inactive is not None:
        ip = inactive_page(inactive, cfg, W)
        story += [ip[0], _Mark("Monthly")] + ip[1:]
    path.parent.mkdir(parents=True, exist_ok=True)
    Doc(str(path), pagesize=pg, leftMargin=M, rightMargin=M, topMargin=9 * mm,
        bottomMargin=12 * mm, title="Wazuh CSOC Report", author="wazuh_report.py").build(story)
    return path


# --------------------------------------------------------------------------- #
# Demo data (no Wazuh required)
# --------------------------------------------------------------------------- #
class DemoBackend:
    GROUPS = ["Windows-Servers", "Windows-Workstations", "Linux-Servers", "Network-DMZ", "Database", "default"]
    OSES = [("windows", "Microsoft Windows 11 Pro", "10.0"), ("windows", "Microsoft Windows Server 2022", "10.0"),
            ("ubuntu", "Ubuntu", "22.04"), ("centos", "CentOS Linux", "7")]

    def __init__(self, n=900, seed=7):
        r = random.Random(seed)
        self.r = r
        self._agents = []
        for i in range(1, n + 1):
            plat, name, ver = r.choice(self.OSES)
            self._agents.append({"id": f"{i:03d}", "name": f"Agent-{i:03d}", "ip": f"192.168.{40 + i // 250}.{i % 250 + 1}",
                                 "status": r.choices(["active", "disconnected", "pending", "never_connected"], [90, 7, 2, 1])[0],
                                 "group": [r.choice(self.GROUPS)], "os": {"platform": plat, "name": name, "version": ver}})
            if self._agents[-1]["status"] == "disconnected":
                self._agents[-1]["lastKeepAlive"] = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=r.choice([2, 5, 12, 29, 31, 45, 70, 120]))).isoformat()

    def agents(self):
        return self._agents

    @staticmethod
    def _days(since, until="now"):
        if since.startswith("now-"):
            return int(since.split("-")[1].rstrip("d"))
        end = dt.datetime.now(dt.timezone.utc) if until == "now" else dt.datetime.fromisoformat(until)
        return max(1, (end - dt.datetime.fromisoformat(since)).days)

    def per_agent_severity(self, since, sev, until="now"):
        days = self._days(since, until)
        r = random.Random(days)
        out = {}
        for a in self._agents:
            crit = int(r.random() ** 4 * 60 * days / 7) if r.random() < .25 else 0
            high, med, low = r.randint(0, 40) * days // 7, r.randint(0, 300) * days // 7, r.randint(0, 2000) * days // 7
            out[a["id"]] = {"critical": crit, "high": high, "medium": med, "low": low,
                            "total": crit + high + med + low, "name": a["name"]}
        return out

    def top_rules(self, since, n, until="now", min_level=0):
        days = self._days(since, until)
        base = [("5710", "sshd: Attempt to login using a non-existent user", 5), ("60122", "Logon failure - Unknown user or bad password", 5),
                ("5503", "PAM: User login failed.", 5), ("18107", "Multiple Windows logon failures", 10),
                ("40111", "Multiple authentication failures", 10), ("100002", "Multiple Failed Login Attempts", 12),
                ("92213", "Executable file dropped in folder commonly used by malware", 15),
                ("550", "Integrity checksum changed", 7), ("31151", "Multiple web server 400 error codes from same source IP", 10),
                ("87105", "VirusTotal: Alert - malware detected", 12)]
        base = [x for x in base if x[2] >= min_level]
        return [{"rule_id": a, "description": b, "level": c, "count": (n - i) * 1317 * days // 7}
                for i, (a, b, c) in enumerate(base[:n])]



# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #
def backends(cfg, demo):
    if demo:
        b = DemoBackend()
        return b, b
    return WazuhManager(cfg), WazuhIndexer(cfg)


MONTHS = ["January", "February", "March", "April", "May", "June", "July", "August",
          "September", "October", "November", "December"]       # fixed English names (no locale dependence)


def period_window(p: str, cfg: dict, now: dt.datetime | None = None, month: str | None = None) -> dict:
    """Time window of a report period.
    weekly  : rolling last `weekly_days` days (ends now)
    monthly : previous CALENDAR month (1st 00:00 -> last day 23:59:59, server local time);
              set report.monthly_mode: rolling to use the last `monthly_days` days instead."""
    r = cfg["report"]
    now = (now or dt.datetime.now().astimezone())
    if p == "monthly" and (month or r.get("monthly_mode", "previous_calendar_month") == "previous_calendar_month"):
        if month:                                   # --month YYYY-MM : that calendar month
            y, m = (int(x) for x in month.split("-"))
            ny, nm = (y + 1, 1) if m == 12 else (y, m + 1)
            first_this = now.replace(year=ny, month=nm, day=1, hour=0, minute=0, second=0, microsecond=0)
        else:
            first_this = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        last_prev = first_this - dt.timedelta(seconds=1)
        start = last_prev.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        return {"gte": start.isoformat(), "lte": last_prev.isoformat(), "days": (first_this - start).days,
                "text": f"{start:%B %Y}: {start:%Y-%m-%d} to {last_prev:%Y-%m-%d}", "file_tag": f"{start:%Y-%m}"}
    days = r[f"{p}_days"]
    return {"gte": f"now-{days}d", "lte": "now", "days": days, "text": f"last {days} days", "file_tag": ""}


def wait_ready(cfg: dict, seconds: int):
    """After a reboot Wazuh may still be starting: retry every 30 s until it answers (or time is up)."""
    deadline = time.time() + seconds
    while True:
        try:
            WazuhManager(cfg).agents()
            WazuhIndexer(cfg).search({"size": 0})
            return
        except Exception as e:  # noqa: BLE001
            if time.time() >= deadline:
                raise
            log.warning("Wazuh not ready yet (%s). Retrying in 30 s ...", str(e)[:120])
            time.sleep(30)


def cmd_report(a, cfg):
    if a.wait and not a.demo:
        wait_ready(cfg, a.wait)
    mgr, idx = backends(cfg, a.demo)
    all_agents = mgr.agents()
    agents = [x for x in all_agents if str(x["id"]) != "000"]
    periods = []
    sel = ["weekly", "monthly"] if a.period == "both" else [a.period]
    tag = ""
    for p in sel:
        w = period_window(p, cfg, month=a.month)
        log.info("Collecting %s data (%s) ...", p, w["text"])
        d = assemble(agents, idx.per_agent_severity(w["gte"], cfg["severity"], w["lte"]),
                     idx.top_rules(w["gte"], cfg["report"]["top_n"], w["lte"], min_level=cfg["severity"]["critical"][0]), cfg, w["days"])
        d["range_text"] = w["text"]
        periods.append((p.capitalize(), d))
        if p == "monthly" and w["file_tag"]:
            tag = "_" + w["file_tag"]
    # Inactive page goes below the Monthly State page (monthly / both), not into the weekly-only PDF
    inactive = None
    if cfg["inactive"]["enabled"] and not a.no_inactive and a.period in ("monthly", "both"):
        inactive = inactive_agents(agents, cfg)
        log.info("Inactive agents (last %d days): %d", cfg["inactive"]["days"], len(inactive))
    if a.output:
        out = Path(os.path.expanduser(a.output))
    else:
        outdir = Path(os.path.expanduser(cfg["report"]["output_dir"]))
        if a.period == "monthly" and tag:        # October_2026_CSOC_State.pdf
            y, m = (int(x) for x in tag.lstrip("_").split("-"))
            out = outdir / f"{MONTHS[m - 1]}_{y}_CSOC_State.pdf"
        elif a.period == "weekly":               # 15_November_2026_to_21_November_2026_Weekly_CSOC_State.pdf
            today = dt.date.today()
            d1, d2 = today - dt.timedelta(days=7), today - dt.timedelta(days=1)
            f = lambda d: f"{d.day:02d}_{MONTHS[d.month - 1]}_{d.year}"
            out = outdir / f"{f(d1)}_to_{f(d2)}_Weekly_CSOC_State.pdf"
        else:
            out = outdir / f"CSOC_{a.period}{tag}_{dt.datetime.now():%Y%m%d_%H%M}.pdf"
    build_pdf(out, periods, cfg, inactive=inactive)
    log.info("PDF written: %s", out)
    print(out)


def cmd_test_conn(a, cfg):
    m = WazuhManager(cfg)
    ag = m.agents()
    print(f"Manager API OK - {len(ag)} agents")
    i = WazuhIndexer(cfg)
    t = i.search({"size": 0, "track_total_hits": True})["hits"]["total"]["value"]
    print(f"Indexer OK - {t:,} documents in {cfg['indexer']['index_pattern']}")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-c", "--config", default="config.yaml")
    ap.add_argument("--demo", action="store_true", help="use synthetic data")
    ap.add_argument("-v", "--verbose", action="store_true")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("report")
    r.add_argument("--period", choices=["weekly", "monthly", "both"], default="both")
    r.add_argument("-o", "--output", help="PDF file name (default: <output_dir>/CSOC_<period>_<date>.pdf)")
    r.add_argument("--month", metavar="YYYY-MM", help="monthly report for this calendar month, e.g. 2026-09 (default: previous month)")
    r.add_argument("--wait", type=int, default=0, metavar="SECONDS",
                   help="wait up to SECONDS for Wazuh to be ready (use after a reboot / for scheduled runs)")
    r.add_argument("--no-inactive", action="store_true", help="skip the Inactive Last 30 Days page (it is added to monthly / both reports)")
    r.set_defaults(fn=cmd_report)
    sub.add_parser("test-connection").set_defaults(fn=cmd_test_conn)
    a = ap.parse_args()
    logging.basicConfig(level=logging.DEBUG if a.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s")
    cfg = load_config(a.config if Path(a.config).exists() else None)
    try:
        a.fn(a, cfg)
    except requests.HTTPError as e:
        log.error("HTTP error: %s -> %s", e, getattr(e.response, "text", "")[:300])
        sys.exit(2)
    except Exception as e:
        log.exception("Failed: %s", e)
        sys.exit(1)


if __name__ == "__main__":
    main()
