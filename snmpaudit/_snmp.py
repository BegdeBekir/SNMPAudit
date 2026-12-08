"""SNMP v1 / v2c / v3 over UDP: BER encoding, GET / GETNEXT / SET messages, response parsing, a bounded walk, and SNMPv3
engine discovery (the unauthenticated REPORT that reveals the engine ID, boots and uptime)."""
from __future__ import annotations

import os
import socket
import struct
from dataclasses import dataclass, field
from typing import Optional

GET, GETNEXT, RESPONSE, SET, GETBULK, REPORT = 0xA0, 0xA1, 0xA2, 0xA3, 0xA5, 0xA8
V1, V2C, V3 = 0, 1, 3
NULL = b"\x05\x00"
ERRORS = {0: "noError", 1: "tooBig", 2: "noSuchName", 3: "badValue", 4: "readOnly", 5: "genErr", 6: "noAccess", 7: "wrongType",
          8: "wrongLength", 9: "wrongEncoding", 10: "wrongValue", 11: "noCreation", 12: "inconsistentValue", 13: "resourceUnavailable",
          14: "commitFailed", 15: "undoFailed", 16: "authorizationError", 17: "notWritable", 18: "inconsistentName"}
ENTERPRISES = {9: "Cisco", 11: "HP", 43: "3Com", 311: "Microsoft", 674: "Dell", 1916: "Extreme", 2011: "Huawei", 2636: "Juniper",
               2021: "UCD-SNMP", 8072: "net-snmp", 4526: "Netgear", 12356: "Fortinet", 25461: "Palo Alto", 14988: "MikroTik",
               6876: "VMware", 3375: "F5", 1991: "Brocade", 30065: "Arista", 41112: "Ubiquiti", 6574: "Synology", 2620: "Check Point",
               11129: "Google", 4413: "Broadcom", 232: "HPE (Compaq)", 1588: "Brocade", 5951: "Citrix (NetScaler)",
               3076: "Cisco (Altiga)", 2604: "Sophos", 8741: "SonicWall", 4491: "CableLabs", 1347: "Kyocera", 1602: "Canon",
               2435: "Brother", 253: "Xerox", 367: "Ricoh", 18334: "Konica Minolta", 10876: "Supermicro", 3183: "Lantronix"}

SYS = {"sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0", "sysUpTime": "1.3.6.1.2.1.1.3.0",
       "sysContact": "1.3.6.1.2.1.1.4.0", "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0"}


class SNMPError(ValueError):
    pass


# --- BER ----------------------------------------------------------------------------------------------------------------

def _len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + _len(len(value)) + value


def integer(n: int, tag: int = 0x02) -> bytes:
    return tlv(tag, n.to_bytes(max(1, (n.bit_length() + 8) // 8), "big", signed=True))


def octets(s, tag: int = 0x04) -> bytes:
    return tlv(tag, s.encode("latin-1") if isinstance(s, str) else s)


def seq(*items: bytes, tag: int = 0x30) -> bytes:
    return tlv(tag, b"".join(items))


def oid(dotted: str) -> bytes:
    parts = [int(x) for x in dotted.strip(".").split(".")]
    if len(parts) < 2:
        raise SNMPError("bad OID")
    out = bytearray()
    for p in [parts[0] * 40 + parts[1]] + parts[2:]:  # the first sub-identifier can exceed 127 too (2.999...)
        chunk = [p & 0x7F]
        p >>= 7
        while p:
            chunk.append(0x80 | (p & 0x7F))
            p >>= 7
        out += bytes(reversed(chunk))
    return tlv(0x06, bytes(out))


def read(data: bytes, p: int = 0) -> tuple[int, bytes, int]:
    if p + 2 > len(data):
        raise SNMPError("truncated")
    tag, n = data[p], data[p + 1]
    p += 2
    if n & 0x80:
        k = n & 0x7F
        if k == 0 or k > 4 or p + k > len(data):
            raise SNMPError("bad length")
        n = int.from_bytes(data[p:p + k], "big")
        p += k
    if p + n > len(data):
        raise SNMPError("truncated value")
    return tag, data[p:p + n], p + n


def children(v: bytes) -> list:
    out, p = [], 0
    while p < len(v):
        t, val, p = read(v, p)
        out.append((t, val))
    return out


def decode_oid(b: bytes) -> str:
    if not b:
        return ""
    subs, n = [], 0
    for x in b:
        n = (n << 7) | (x & 0x7F)
        if not x & 0x80:
            subs.append(n)
            n = 0
    if not subs:
        return ""
    top = min(subs[0] // 40, 2)
    return ".".join(str(x) for x in [top, subs[0] - 40 * top] + subs[1:])


def to_int(b: bytes) -> int:
    return int.from_bytes(b, "big", signed=True) if b else 0


def value(tag: int, v: bytes):
    if tag == 0x02:
        return to_int(v)
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(v, "big")
    if tag == 0x06:
        return decode_oid(v)
    if tag == 0x40 and len(v) == 4:
        return socket.inet_ntoa(v)
    if tag == 0x04:
        try:
            s = v.decode("utf-8")
            return s if s.isprintable() or not s else v
        except UnicodeDecodeError:
            return v
    if tag in (0x80, 0x81, 0x82):
        return None
    return v


# --- messages -----------------------------------------------------------------------------------------------------------

@dataclass
class Response:
    version: int
    community: str
    pdu: int
    request_id: int
    error: int
    error_index: int
    varbinds: list = field(default_factory=list)   # [(oid, tag, value)]

    @property
    def error_name(self) -> str:
        return ERRORS.get(self.error, str(self.error))


def request(community: str, oids: list, pdu: int = GET, version: int = V2C, request_id: Optional[int] = None, set_values=None) -> bytes:
    rid = request_id if request_id is not None else int.from_bytes(os.urandom(3), "big")
    vbs = []
    for i, o in enumerate(oids):
        val = set_values[i] if set_values else NULL
        vbs.append(seq(oid(o), val))
    a, b = (0, 0) if pdu != GETBULK else (0, 10)
    return seq(integer(version), octets(community), seq(integer(rid), integer(a), integer(b), seq(*vbs), tag=pdu))


def parse(data: bytes) -> Response:
    try:
        t, body, _ = read(data)
        if t != 0x30:
            raise SNMPError("not a sequence")
        parts = children(body)
        version = to_int(parts[0][1])
        if version == V3:
            raise SNMPError("SNMPv3 message (use parse_v3)")
        community = parts[1][1].decode("latin-1")
        ptag, pbody = parts[2]
        f = children(pbody)
        r = Response(version, community, ptag, to_int(f[0][1]), to_int(f[1][1]), to_int(f[2][1]))
        for _, vb in children(f[3][1]):
            (ot, ov), (vt, vv) = children(vb)[:2]
            r.varbinds.append((decode_oid(ov), vt, value(vt, vv)))
        return r
    except (IndexError, ValueError) as e:
        raise SNMPError("malformed SNMP message: %s" % e) from e


def udp(host: str, data: bytes, port: int = 161, timeout: float = 2.0, retries: int = 1) -> Optional[bytes]:
    fam = socket.AF_INET6 if ":" in host else socket.AF_INET
    s = socket.socket(fam, socket.SOCK_DGRAM)
    s.settimeout(timeout)
    try:
        for _ in range(retries + 1):
            try:
                s.sendto(data, (host, port))
                while True:
                    r, _ = s.recvfrom(65535)
                    return r
            except socket.timeout:
                continue
        return None
    except OSError:
        return None
    finally:
        s.close()


def get(host: str, community: str, oids: list, version: int = V2C, port: int = 161, timeout: float = 2.0, retries: int = 1) -> Optional[Response]:
    rid = int.from_bytes(os.urandom(3), "big")
    r = udp(host, request(community, oids, GET, version, rid), port, timeout, retries)
    if not r:
        return None
    try:
        resp = parse(r)
    except SNMPError:
        return None
    return resp if resp.request_id == rid else None


def walk(host: str, community: str, root: str, version: int = V2C, port: int = 161, timeout: float = 2.0, limit: int = 500) -> list:
    """GETNEXT walk below root: [(oid, tag, value)], at most `limit` entries."""
    out, cur = [], root
    prefix = root.rstrip(".") + "."
    for _ in range(limit):
        rid = int.from_bytes(os.urandom(3), "big")
        r = udp(host, request(community, [cur], GETNEXT, version, rid), port, timeout, 1)
        if not r:
            break
        try:
            resp = parse(r)
        except SNMPError:
            break
        if resp.error or not resp.varbinds:
            break
        o, t, v = resp.varbinds[0]
        if not o.startswith(prefix) or t in (0x80, 0x81, 0x82) or o == cur:
            break
        out.append((o, t, v))
        cur = o
    return out


# --- SNMPv3 discovery ---------------------------------------------------------------------------------------------------

def v3_discovery(msg_id: Optional[int] = None) -> bytes:
    mid = msg_id if msg_id is not None else int.from_bytes(os.urandom(3), "big")
    usm = seq(octets(b""), integer(0), integer(0), octets(b""), octets(b""), octets(b""))
    scoped = seq(octets(b""), octets(b""), seq(integer(int.from_bytes(os.urandom(3), "big")), integer(0), integer(0), seq(), tag=GET))
    return seq(integer(V3), seq(integer(mid), integer(65507), octets(b"\x04"), integer(3)), octets(usm), scoped)


def parse_v3(data: bytes) -> dict:
    try:
        _, body, _ = read(data)
        parts = children(body)
        if to_int(parts[0][1]) != V3:
            raise SNMPError("not SNMPv3")
        usm = children(read(parts[2][1])[1])
        engine = usm[0][1]
        out = {"engine_id": engine.hex(), "boots": to_int(usm[1][1]), "time": to_int(usm[2][1]), "user": usm[3][1].decode("latin-1")}
        out.update(decode_engine_id(engine))
        return out
    except (IndexError, ValueError) as e:
        raise SNMPError("malformed SNMPv3 message: %s" % e) from e


def decode_engine_id(e: bytes) -> dict:
    """RFC 3411 SnmpEngineID: enterprise number and, for the common formats, MAC / IPv4 / text."""
    out = {"enterprise": None, "vendor": "", "engine_format": "", "engine_data": ""}
    if len(e) < 5:
        return out
    ent = struct.unpack(">I", e[:4])[0]
    if not ent & 0x80000000:  # pre-RFC 3411 format: 12 bytes, enterprise + opaque
        out.update(enterprise=ent, vendor=ENTERPRISES.get(ent, ""), engine_format="legacy", engine_data=e[4:].hex())
        return out
    ent &= 0x7FFFFFFF
    fmt, rest = e[4], e[5:]
    out.update(enterprise=ent, vendor=ENTERPRISES.get(ent, ""))
    if fmt == 1 and len(rest) == 4:
        out.update(engine_format="ipv4", engine_data=socket.inet_ntoa(rest))
    elif fmt == 2 and len(rest) == 16:
        out.update(engine_format="ipv6", engine_data=socket.inet_ntop(socket.AF_INET6, rest))
    elif fmt == 3 and len(rest) == 6:
        out.update(engine_format="mac", engine_data=rest.hex(":"))
    elif fmt == 4:
        out.update(engine_format="text", engine_data=rest.decode("latin-1", "replace"))
    else:
        out.update(engine_format="octets" if fmt == 5 else "enterprise-specific", engine_data=rest.hex())
    return out


def engine(host: str, port: int = 161, timeout: float = 2.0) -> Optional[dict]:
    r = udp(host, v3_discovery(), port, timeout, 1)
    if not r:
        return None
    try:
        return parse_v3(r)
    except SNMPError:
        return None
