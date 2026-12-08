import argparse
import struct

import pytest

from snmpaudit import _snmp as snmp
from snmpaudit import cli


def enc(v):
    if isinstance(v, tuple):  # (tag, int)
        return snmp.integer(v[1], v[0])
    if isinstance(v, int):
        return snmp.integer(v)
    if isinstance(v, str) and v.startswith("OID:"):
        return snmp.oid(v[4:])
    return snmp.octets(v)


def key(o):
    return tuple(int(x) for x in o.split("."))


class Agent:
    """A scripted SNMP agent: {community: "ro" | "rw"}, a MIB {oid: value}, optional SNMPv3 engine ID."""

    def __init__(self, communities, mib, engine=None, v1_only=False):
        self.communities, self.mib, self.engine, self.v1_only = communities, mib, engine, v1_only
        self.sets = []

    def udp(self, host, data, port=161, timeout=2, retries=1):
        if data[2:5] == b"\x02\x01\x03":  # SNMPv3 discovery
            if not self.engine:
                return None
            usm = snmp.seq(snmp.octets(self.engine), snmp.integer(7), snmp.integer(12345), snmp.octets(b""), snmp.octets(b""), snmp.octets(b""))
            return snmp.seq(snmp.integer(3), snmp.seq(snmp.integer(1), snmp.integer(65507), snmp.octets(b"\x00"), snmp.integer(3)),
                            snmp.octets(usm), snmp.seq(snmp.octets(self.engine), snmp.octets(b""), snmp.seq(tag=snmp.REPORT)))
        req = snmp.parse(data)
        if req.community not in self.communities or (self.v1_only and req.version != snmp.V1):
            return None
        err, vbs = 0, []
        if req.pdu == snmp.SET:
            self.sets.append(req.varbinds)
            err = 17 if self.communities[req.community] == "rw" else 6
            vbs = [snmp.seq(snmp.oid(o), snmp.NULL) for o, _, _ in req.varbinds]
        elif req.pdu == snmp.GET:
            vbs = [snmp.seq(snmp.oid(o), enc(self.mib[o]) if o in self.mib else b"\x80\x00") for o, _, _ in req.varbinds]
        else:
            o = req.varbinds[0][0]
            nxt = sorted((k for k in self.mib if key(k) > key(o)), key=key)
            vbs = [snmp.seq(snmp.oid(nxt[0]), enc(self.mib[nxt[0]])) if nxt else snmp.seq(snmp.oid(o), b"\x82\x00")]
        return snmp.seq(snmp.integer(req.version), snmp.octets(req.community),
                        snmp.seq(snmp.integer(req.request_id), snmp.integer(err), snmp.integer(0), snmp.seq(*vbs), tag=snmp.RESPONSE))


SYSTEM = {"1.3.6.1.2.1.1.1.0": "Hardware: Intel64 - Software: Windows Version 6.3 (Build 9600 Multiprocessor Free)",
          "1.3.6.1.2.1.1.2.0": "OID:1.3.6.1.4.1.311.1.1.3.1.2", "1.3.6.1.2.1.1.3.0": (0x43, 123456),
          "1.3.6.1.2.1.1.4.0": "it@corp.local", "1.3.6.1.2.1.1.5.0": "FS01", "1.3.6.1.2.1.1.6.0": "DC1 rack 4"}
WINDOWS = dict(SYSTEM, **{"1.3.6.1.4.1.77.1.2.25.1.1.5.65.100.109.105.110": "Administrator",
                          "1.3.6.1.4.1.77.1.2.25.1.1.6.115.118.99.95.98.107": "svc_backup",
                          "1.3.6.1.2.1.25.4.2.1.2.4": "System", "1.3.6.1.2.1.25.4.2.1.2.812": "sqlservr.exe",
                          "1.3.6.1.2.1.25.4.2.1.5.812": "-sMSSQLSERVER",
                          "1.3.6.1.2.1.25.4.2.1.5.900": "backup.ps1 -User svc_backup -Password Winter2026!",
                          "1.3.6.1.2.1.6.13.1.1.0.0.0.0.445.0.0.0.0.0": 2, "1.3.6.1.2.1.6.13.1.1.0.0.0.0.3389.0.0.0.0.0": 2,
                          "1.3.6.1.2.1.6.13.1.1.10.0.0.5.445.10.0.0.9.50000": 5})


def args(**kw):
    a = argparse.Namespace(communities=list(cli.DEFAULT_COMMUNITIES), v1_only=False, port=161, timeout=0.1, retries=0, write_test=False,
                           no_walk=False, skip_walk=[], max_walk=100, show_secrets=False, show_communities=False, no_v3=False,
                           all_communities=False)
    a.__dict__.update(kw)
    return a


def install(monkeypatch, agent):
    monkeypatch.setattr(cli.snmp, "udp", agent.udp)
    return agent


# --- BER / messages -------------------------------------------------------------------------------------------------------

def test_oid_roundtrip():
    for o in ("1.3.6.1.2.1.1.1.0", "1.3.6.1.4.1.311.1.1.3.1.2", "2.999.3", "1.3.6.1.4.1.77.1.2.25.1.1.5.65.100.109.105.110"):
        assert snmp.decode_oid(snmp.read(snmp.oid(o))[1]) == o


def test_request_parse_roundtrip():
    r = snmp.parse(snmp.request("public", ["1.3.6.1.2.1.1.5.0"], snmp.GET, snmp.V1, 42))
    assert r.version == 0 and r.community == "public" and r.pdu == snmp.GET and r.request_id == 42
    assert r.varbinds == [("1.3.6.1.2.1.1.5.0", 0x05, b"")]


def test_long_lengths_and_errors():
    big = snmp.octets("x" * 300)
    t, v, end = snmp.read(big)
    assert t == 4 and len(v) == 300 and end == len(big)
    with pytest.raises(snmp.SNMPError):
        snmp.parse(b"\x30\x05\x02\x01")
    with pytest.raises(snmp.SNMPError):
        snmp.read(b"\x04\x85\x00")


def test_engine_id_formats():
    assert snmp.decode_engine_id(bytes.fromhex("80001f8803") + bytes.fromhex("0011223344ee"))["engine_data"] == "00:11:22:33:44:ee"
    d = snmp.decode_engine_id(bytes.fromhex("800000090100000a01"))
    d = snmp.decode_engine_id(struct.pack(">I", 0x80000009) + b"\x01" + bytes([10, 0, 0, 1]))
    assert d["vendor"] == "Cisco" and d["engine_format"] == "ipv4" and d["engine_data"] == "10.0.0.1"
    assert snmp.decode_engine_id(struct.pack(">I", 0x8000001F) + b"\x04router1")["engine_data"] == "router1"
    assert snmp.decode_engine_id(b"\x00")["enterprise"] is None


def test_v3_discovery_roundtrip(monkeypatch):
    install(monkeypatch, Agent({}, {}, engine=struct.pack(">I", 0x80001F88) + b"\x03" + bytes.fromhex("0011223344ee")))
    e = snmp.engine("10.0.0.1")
    assert e["vendor"] == "net-snmp" and e["engine_data"] == "00:11:22:33:44:ee" and e["boots"] == 7 and e["time"] == 12345


def test_walk_stops_at_subtree_end(monkeypatch):
    install(monkeypatch, Agent({"public": "ro"}, WINDOWS))
    w = snmp.walk("10.0.0.1", "public", "1.3.6.1.4.1.77.1.2.25.1.1")
    assert [v for _, _, v in w] == ["Administrator", "svc_backup"]
    assert len(snmp.walk("10.0.0.1", "public", "1.3.6.1.2.1.25.4.2.1.2", limit=1)) == 1


# --- audit ----------------------------------------------------------------------------------------------------------------

def test_public_on_windows(monkeypatch):
    install(monkeypatch, Agent({"public": "ro"}, WINDOWS))
    rows, findings = cli.audit("10.0.0.5", args())
    assert rows[0]["community"] == "public" and rows[0]["name"] == "FS01" and rows[0]["version"] == "v2c"
    by = {f.check: f for f in findings}
    assert by["snmp-default-community"].severity == "medium"
    assert by["snmp-windows-users"].evidence["users"] == ["Administrator", "svc_backup"]
    sec = by["snmp-process-secrets"]
    assert sec.severity == "high" and "Winter2026!" not in str(sec.evidence) and "****" in str(sec.evidence)
    assert by["snmp-host-inventory"].evidence["listening_tcp"] == [445, 3389]


def test_show_secrets(monkeypatch):
    install(monkeypatch, Agent({"public": "ro"}, WINDOWS))
    _, findings = cli.audit("10.0.0.5", args(show_secrets=True))
    assert "Winter2026!" in str([f.evidence for f in findings if f.check == "snmp-process-secrets"])


def test_write_test_distinguishes_rw(monkeypatch):
    agent = install(monkeypatch, Agent({"public": "ro", "private": "rw"}, SYSTEM))
    rows, findings = cli.audit("10.0.0.1", args(write_test=True, all_communities=True))
    assert [(r["community"], r["write"]) for r in rows] == [("public", "read-only"), ("private", "read-write")]
    assert [f.title for f in findings if f.check == "snmp-write-community"] == ["SNMP community 'private' is writable"]
    assert all(vb[0][0] == "1.3.6.1.2.1.1.1.0" for vb in agent.sets)  # only ever the read-only sysDescr.0, with its own value
    assert agent.sets[0][0][2] == SYSTEM["1.3.6.1.2.1.1.1.0"]


def test_first_community_only_by_default(monkeypatch):
    install(monkeypatch, Agent({"public": "ro", "private": "rw"}, SYSTEM))
    rows, _ = cli.audit("10.0.0.1", args())
    assert [r["community"] for r in rows] == ["public"]


def test_private_untested_without_write_test(monkeypatch):
    install(monkeypatch, Agent({"private": "rw"}, SYSTEM))
    rows, findings = cli.audit("10.0.0.1", args())
    assert rows[0]["write"] == "untested" and "snmp-write-community" not in {f.check for f in findings}


def test_v1_only_agent(monkeypatch):
    install(monkeypatch, Agent({"public": "ro"}, SYSTEM, v1_only=True))
    rows, _ = cli.audit("10.0.0.1", args(no_walk=True))
    assert rows[0]["version"] == "v1"


def test_custom_community_masked(monkeypatch):
    install(monkeypatch, Agent({"N0c-Read-77": "ro"}, SYSTEM))
    _, findings = cli.audit("10.0.0.1", args(communities=["N0c-Read-77"], no_walk=True))
    assert findings[0].title == "SNMP community 'N0***' accepted (v2c)"


def test_v3_only_agent(monkeypatch):
    install(monkeypatch, Agent({}, {}, engine=struct.pack(">I", 0x80000009) + b"\x03" + bytes.fromhex("aabbccddeeff")))
    rows, findings = cli.audit("10.0.0.1", args())
    assert rows[0]["version"] == "v3" and "Cisco mac aa:bb:cc:dd:ee:ff" in rows[0]["engine"]
    assert [f.check for f in findings] == ["snmp-v3-engine"]


def test_silent(monkeypatch):
    install(monkeypatch, Agent({}, {}))
    assert cli.audit("10.0.0.1", args()) is None


def test_secret_regex():
    for line in ("app.exe --password=abc123", "tool -p Secr3t", "run.cmd /password:Hunter2", "x --api-key 0123456789", "svc pwd=letmein"):
        assert cli.SECRET_ARGS.search(line), line
    assert not cli.SECRET_ARGS.search("-sMSSQLSERVER") and not cli.SECRET_ARGS.search("--port 8080")
