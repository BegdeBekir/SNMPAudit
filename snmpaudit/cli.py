"""SNMPAudit — SNMP agents that answer vendor-default communities (public, private, ...), what those communities expose
(system description, Windows accounts, running processes and their command lines, installed software, listening ports,
ARP table), whether a community is writable (a SET on a read-only object, so nothing can change), and the SNMPv3 engine."""
from __future__ import annotations

import functools
import re

from . import __version__
from . import _core as core
from . import _snmp as snmp

DEFAULT_COMMUNITIES = ["public", "private", "community", "manager", "admin", "snmp", "monitor", "cisco", "ILMI", "secret"]
WALKS = {
    "users": ("1.3.6.1.4.1.77.1.2.25.1.1", "Windows user accounts (LanMgr MIB)"),
    "shares": ("1.3.6.1.4.1.77.1.2.27.1.1", "Windows shares (LanMgr MIB)"),
    "processes": ("1.3.6.1.2.1.25.4.2.1.2", "running processes"),
    "process_args": ("1.3.6.1.2.1.25.4.2.1.5", "process command-line parameters"),
    "software": ("1.3.6.1.2.1.25.6.3.1.2", "installed software"),
    "tcp_listen": ("1.3.6.1.2.1.6.13.1.1", "TCP connection table"),
    "arp": ("1.3.6.1.2.1.4.22.1.2", "ARP table"),
    "interfaces": ("1.3.6.1.2.1.2.2.1.2", "interfaces"),
}
SECRET_ARGS = re.compile(r"(?:^|\s)(?:--?pass(?:word|wd)?|/p(?:assword)?|--?secret|--?token|--?api-?key|-pw|-p|password|passwd|pwd)"
                         r"(?:\s*[=:]\s*|\s+)['\"]?([^\s'\"]{3,})", re.I)


def try_community(host: str, community: str, args):
    names = list(snmp.SYS)
    for version in ((snmp.V2C, snmp.V1) if not args.v1_only else (snmp.V1,)):
        r = snmp.get(host, community, [snmp.SYS[n] for n in names], version, args.port, args.timeout, args.retries)
        if r and r.error == 0 and r.varbinds:
            by_oid = {o: v for o, _, v in r.varbinds}
            return version, {n: by_oid.get(snmp.SYS[n]) for n in names}
    return None


def write_test(host: str, community: str, version: int, descr, args) -> str:
    """SET sysDescr.0 (read-only in every MIB) to its current value. Read-write communities get notWritable / readOnly,
    read-only ones noAccess / authorizationError / no answer. The object cannot change either way."""
    cur = descr if isinstance(descr, bytes) else str(descr or "").encode("latin-1", "replace")
    pkt = snmp.request(community, [snmp.SYS["sysDescr"]], snmp.SET, version, set_values=[snmp.octets(cur)])
    raw = snmp.udp(host, pkt, args.port, args.timeout, 0)
    if not raw:
        return "no answer"
    try:
        return snmp.parse(raw).error_name
    except snmp.SNMPError:
        return "invalid"


def collect(host: str, community: str, version: int, args) -> dict:
    out = {}
    for key, (root, _) in WALKS.items():
        if key in args.skip_walk:
            continue
        rows = snmp.walk(host, community, root, version, args.port, args.timeout, args.max_walk)
        out[key] = [v.decode("latin-1", "replace") if isinstance(v, bytes) else v for _, _, v in rows]
        if key == "tcp_listen":  # tcpConnState: 2 = listen; the port is in the OID
            out[key] = sorted({int(o.split(".")[-6]) for o, _, v in rows if v == 2 and len(o.split(".")) > 6})
    return out


def audit(host: str, args):
    eng = None if args.no_v3 else snmp.engine(host, args.port, args.timeout)
    rows, findings, valid = [], [], []
    for community in args.communities:
        res = try_community(host, community, args)
        if not res:
            continue
        version, vals = res
        valid.append(community)
        descr = vals.get("sysDescr")
        row = {"host": host, "community": community, "version": "v1" if version == snmp.V1 else "v2c",
               "name": vals.get("sysName", ""), "descr": (descr.decode("latin-1", "replace") if isinstance(descr, bytes) else str(descr or ""))[:120],
               "contact": vals.get("sysContact", ""), "location": vals.get("sysLocation", ""), "object_id": vals.get("sysObjectID", ""),
               "write": "", "data": "", "engine": ""}
        shown = community if args.show_communities or community in DEFAULT_COMMUNITIES else community[:2] + "***"
        sev = "medium"
        findings.append(core.Finding(host, args.port, "snmp-default-community", "SNMP community '%s' accepted (%s)" % (shown, row["version"]), sev,
                                     "%s answers SNMP %s with the community '%s': %s." % (host, row["version"], shown, row["descr"][:100]),
                                     {"community": shown, "version": row["version"], "sysName": row["name"], "sysDescr": row["descr"]},
                                     "Remove default communities; use SNMPv3 with authPriv, or a long random community restricted by ACL "
                                     "to the monitoring servers."))
        if args.write_test:
            w = write_test(host, community, version, descr, args)
            row["write"] = {"notWritable": "read-write", "readOnly": "read-write", "noAccess": "read-only",
                            "authorizationError": "read-only"}.get(w, w)
            if row["write"] == "read-write":
                findings.append(core.Finding(host, args.port, "snmp-write-community", "SNMP community '%s' is writable" % shown, "high",
                                             "A SET on the read-only sysDescr.0 was rejected with %s, which agents return only to a "
                                             "read-write community. With it an attacker can change the configuration — on network "
                                             "devices, download / replace the running config over TFTP (CISCO-CONFIG-COPY-MIB)." % w,
                                             {"community": shown, "set_result": w},
                                             "Remove write communities; manage the device over SSH / SNMPv3 authPriv."))
        elif community == "private":
            row["write"] = "untested"
        if not args.no_walk and not (rows and rows[0].get("data")):  # the same agent view: read it once per host
            data = collect(host, community, version, args)
            summary = {k: len(v) for k, v in data.items() if v}
            row["data"] = ", ".join("%s %d" % kv for kv in summary.items())
            if data.get("users"):
                findings.append(core.Finding(host, args.port, "snmp-windows-users", "SNMP exposes %d Windows account names" % len(data["users"]),
                                             "medium", "The LanMgr MIB lists the local / domain accounts of %s: %s." % (
                                                 host, ", ".join(data["users"][:15])), {"users": data["users"][:200]},
                                             "Remove the SNMP service from Windows hosts or restrict it to the monitoring servers."))
            secrets = []
            for a in data.get("process_args", []):
                m = SECRET_ARGS.search(str(a))
                if m:
                    secrets.append(str(a)[:200] if args.show_secrets else SECRET_ARGS.sub(lambda x: x.group(0).replace(x.group(1), "****"), str(a))[:200])
            if secrets:
                findings.append(core.Finding(host, args.port, "snmp-process-secrets", "Process command lines with credentials readable over SNMP",
                                             "high", "hrSWRunParameters on %s contains %d command line(s) with a password / token argument "
                                             "(values masked; --show-secrets prints them)." % (host, len(secrets)),
                                             {"command_lines": secrets[:20]},
                                             "Do not pass secrets on command lines; restrict the HOST-RESOURCES MIB view."))
            if data.get("processes") or data.get("software"):
                findings.append(core.Finding(host, args.port, "snmp-host-inventory", "SNMP exposes the host inventory", "low",
                                             "Readable: %s." % row["data"], {"counts": summary,
                                                                             "listening_tcp": data.get("tcp_listen", [])[:50]},
                                             "Restrict the SNMP view to the system group."))
        rows.append(row)
        if not args.all_communities:
            break
    if eng:
        e = "%s %s %s" % (eng["vendor"] or eng["enterprise"], eng["engine_format"], eng["engine_data"])
        for r in rows:
            r["engine"] = e
        if not rows:
            rows.append({"host": host, "community": "", "version": "v3", "name": "", "descr": "", "contact": "", "location": "",
                         "object_id": "", "write": "", "data": "", "engine": e})
        findings.append(core.Finding(host, args.port, "snmp-v3-engine", "SNMPv3 engine: %s" % e.strip(), "info",
                                     "The unauthenticated discovery REPORT returns engine ID %s (boots %d, up %d s)." % (
                                         eng["engine_id"], eng["boots"], eng["time"]), eng, "No action needed; shown for inventory."))
    if not rows:
        return None
    return rows, findings


async def run(args) -> int:
    args.communities = list(dict.fromkeys(args.community if args.only else DEFAULT_COMMUNITIES + args.community))
    if not args.communities:
        raise core.TargetError("--only needs at least one --community")
    targets = core.build_targets(args, services=("snmp",), ports=(161,))
    hosts = list(dict.fromkeys(t.host for t in targets))
    report = core.Report("snmpaudit", __version__, targets=len(hosts))
    res = await core.run_all(hosts, functools.partial(audit, args=args), args.concurrency, args.rate, not args.quiet, "hosts")
    for r in res:
        if r:
            report.results += r[0]
            report.findings += r[1]
    core.write_report(report, args, COLUMNS)
    return 0


COLUMNS = [("host", "HOST"), ("community", "COMMUNITY"), ("version", "VER"), ("write", "WRITE"), ("name", "SYSNAME"), ("descr", "DESCRIPTION"),
           ("data", "READABLE"), ("engine", "V3 ENGINE")]


def _list(s: str) -> list:
    return [x for x in s.split(",") if x]


def parser():
    p = core.base_parser("snmpaudit", "SNMP: vendor-default communities, what they expose (Windows users, process command lines, software, "
                         "ports), writable communities (non-modifying SET test), SNMPv3 engine ID.", __version__,
                         epilog="examples:\n  snmpaudit 10.0.0.0/24\n  snmpaudit --from scan.json --write-test -o snmp.json\n"
                                "  snmpaudit 10.0.0.1 --community 'N0c-R3ad' --all-communities")
    g = p.add_argument_group("options")
    g.add_argument("--community", action="append", default=[], help="community to try in addition to the vendor defaults (repeatable)")
    g.add_argument("--only", action="store_true", help="try only the --community values, not the defaults")
    g.add_argument("--all-communities", action="store_true", help="keep testing after the first community that works")
    g.add_argument("--write-test", action="store_true", help="SET sysDescr.0 (read-only object) to its own value to tell read-write from "
                   "read-only communities; nothing can change")
    g.add_argument("--no-walk", action="store_true", help="do not read users / processes / software / ports")
    g.add_argument("--skip-walk", type=_list, default=[], help="walks to skip: " + ",".join(WALKS))
    g.add_argument("--max-walk", type=int, default=300, help="entries per walk (default 300)")
    g.add_argument("--show-secrets", action="store_true", help="print credentials found in process command lines")
    g.add_argument("--show-communities", action="store_true", help="print custom communities in clear")
    g.add_argument("--no-v3", action="store_true", help="skip SNMPv3 engine discovery")
    g.add_argument("--v1-only", action="store_true", help="use SNMPv1 only")
    g.add_argument("--port", type=int, default=161)
    g.add_argument("--retries", type=int, default=1)
    p.set_defaults(timeout=2.0, concurrency=64)
    return p


def main(argv=None) -> int:
    return core.main_wrapper(run, parser(), argv)
