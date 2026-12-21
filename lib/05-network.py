"""Section 5: listening ports and firewall — ported from offline/lib/05-network.sh (v0.2.2)."""
from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

from .context import Context
from .report import Report

# Services that should almost never be public (databases, caches, internal APIs).
RISKY_PORTS: Dict[str, str] = {
    "3306": "MySQL/MariaDB", "5432": "PostgreSQL", "6379": "Redis", "11211": "Memcached", "27017": "MongoDB",
    "9200": "Elasticsearch", "9300": "Elasticsearch", "5984": "CouchDB", "8086": "InfluxDB", "2379": "etcd",
    "11434": "Ollama", "9000": "PHP-FPM/MinIO", "33060": "MySQL X Protocol",
}
DOCKER_API_DEFAULT = ("2375", "2376")
DHCP_CLIENT_UDP = ("68", "546")


# --- ports ---------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Listener:
    proto: str
    addr: str
    port: str
    proc: str
    scope: str

    @property
    def num(self) -> int:
        return int(self.port) if re.fullmatch(r"[0-9]+", self.port) else 0   # as sort -n and awk: not a number → 0


_USERS = re.compile(r'users:\(\("([^"]+)"')


def parse_ss(text: str) -> List[Listener]:
    """ "ss -H -tulpn" lines → listeners, sorted by port, protocol, address; each once."""
    seen: Dict[Tuple[str, str, str], Listener] = {}
    for line in text.splitlines():
        f = line.split()
        if not f:
            continue
        loc = f[4] if len(f) > 4 else ""
        m = _USERS.search(line)
        proc = (m.group(1) if m else "").replace("|", "?").strip(" \t")   # chosen by whoever starts it
        addr, port = (loc.rsplit(":", 1) if ":" in loc else (loc, loc))
        seen.setdefault((f[0], addr, port), Listener(f[0], addr, port, proc, addr_scope(addr)))
    return sorted(seen.values(), key=lambda x: (x.num, x.proto, x.addr))


_SCOPES = [
    ("all", ["0.0.0.0", "[*]", "::"]),
    ("local", ["127.*", "::1"]),
    ("multicast", ["22[4-9].*", "23[0-9].*", "[fF][fF][0-9a-fA-F][0-9a-fA-F]:*"]),   # group addresses
    ("private", ["10.*", "192.168.*", "169.254.*", "172.1[6-9].*", "172.2[0-9].*", "172.3[01].*",
                 "100.6[4-9].*", "100.[7-9][0-9].*", "100.1[01][0-9].*", "100.12[0-7].*",   # shared, e.g. Tailscale
                 "[fF][cCdD][0-9a-fA-F][0-9a-fA-F]:*", "[fF][eE][89aAbB][0-9a-fA-F]:*"]),  # IPv6 unique/link local
]


def addr_scope(addr: str) -> str:
    """A listening address as ss prints it → all | local | private | multicast | public."""
    a = addr[1:] if addr.startswith("[") else addr
    a = a.split("]", 1)[0].split("%", 1)[0]
    if a.lower().startswith("::ffff:") and a[7:].count(".") >= 3:   # IPv4 on an IPv6 socket (often Java)
        a = a[7:]
    for scope, patterns in _SCOPES:
        if any(fnmatch.fnmatchcase(a, p) for p in patterns):
            return scope
    return "public"


# --- ufw -----------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class UfwRule:
    """One incoming ALLOW/LIMIT rule of "ufw status verbose": the ports it opens ("" = all), where from, on which
    interface ("" = any)."""
    ports: str
    source: str
    iface: str

    def covers(self, port: int) -> bool:
        if self.ports == "":
            return True
        if self.ports.endswith("/udp"):
            return False
        for item in re.sub(r"/tcp$", "", self.ports).split(","):
            ends = item.split(":")
            if len(ends) == 2:
                if _num(ends[0]) <= port <= _num(ends[1]):
                    return True
            elif _num(item) == port:
                return True
        return False


def _num(s: str) -> int:
    m = re.match(r"[0-9]+", s)
    return int(m.group(0)) if m else 0


@dataclass
class Ufw:
    active: bool = False
    deny_incoming: bool = False
    rules: List[UfwRule] = field(default_factory=list)


_ACTION = re.compile(r" (ALLOW|LIMIT|DENY|REJECT)( (IN|OUT|FWD))?( |$)")
_APP = re.compile(r" \([^()]*(\([^()]*\))?[^()]*\)")   # "(OpenSSH)", "(OpenSSH (v6))"
_SPEC = re.compile(r"[0-9][0-9,:]*(/(tcp|udp))?")


def parse_ufw(text: str) -> Ufw:
    """ufw status verbose → state, default and the rules that let incoming traffic in. A rule it cannot read counts
    as open: a name without ports (ufw status without verbose) opens every port, a rule to one address of the host
    opens it for all of them."""
    ufw = Ufw()
    for line in text.splitlines():
        if line.startswith("Status: "):
            words = line.split()
            ufw.active = len(words) > 1 and words[1] == "active"
        elif line.startswith("Default: "):
            ufw.deny_incoming = re.search(r"(deny|reject) \(incoming\)", line) is not None
        m = _ACTION.search(line)
        if not m:
            continue
        action = m.group(0).strip()
        if not action.startswith(("ALLOW", "LIMIT")) or "OUT" in action or "FWD" in action:
            continue
        to, source = _APP.sub("", line[:m.start()]), line[m.end():]
        source = re.sub(r"\s#.*$", "", source).replace(" (v6)", "").strip()
        iface = ""
        on = re.search(r" on [^ ]+", to)
        if on:
            iface, to = on.group(0)[4:], to[:on.start()]
        words = to.split()
        ports = words[-1] if words and _SPEC.fullmatch(words[-1]) else ""
        ufw.rules.append(UfwRule(ports, source, iface))
    return ufw


def ufw_access(ufw: Optional[Ufw], port: int) -> Tuple[str, str]:
    """How ufw treats incoming TCP to PORT: ("any", ""), ("from", "SOURCE, SOURCE…"), ("blocked", ""), or ("", "")
    when it is not known (no root data, ufw off, allow by default)."""
    if ufw is None or not ufw.active or not ufw.deny_incoming:
        return "", ""
    sources: List[str] = []
    for r in ufw.rules:
        if not r.covers(port):
            continue
        if r.source == "Anywhere" and not r.iface:
            return "any", ""
        s = r.source + (f" on {r.iface}" if r.iface else "")
        if s not in sources:
            sources.append(s)
    return ("from", ", ".join(sources)) if sources else ("blocked", "")


# --- Docker and SSH ports ------------------------------------------------------------------------------------------

_HOST_OPT = re.compile(r"""(^|[\s"'=])(-H|--host)(=|\s*)["']?tcp://[^"'\s,;]*""")
_TCP = re.compile(r"""tcp://[^"'\s,;]*""")
DOCKER_CONFIGS = ["/etc/docker/daemon.json", "/var/snap/docker/current/config/daemon.json", "/etc/default/docker",
                  "/lib/systemd/system/docker.service", "/usr/lib/systemd/system/docker.service",
                  "/etc/systemd/system/docker.service"]


def docker_tcp_hosts(ctx: Context, files: Optional[Sequence[str]] = None) -> List[str]:
    """Where the Docker daemon serves its API over TCP: "hosts" in daemon.json, -H / --host in the service files and
    in the running unit → its tcp://… addresses. Other tcp:// addresses there are not the API (log drivers:
    syslog-address, gelf, fluentd). Also for section 9."""
    found: List[str] = []
    if files is None:
        dropin_dir = ctx.sys("/etc/systemd/system/docker.service.d")
        dropins = sorted(str(p)[len(ctx.sysroot):] for p in dropin_dir.glob("*.conf"))
        files = DOCKER_CONFIGS + dropins
        found += [m.group(0) for m in _HOST_OPT.finditer(ctx.run(["systemctl", "show", "docker", "-p", "ExecStart",
                                                                  "--value"]).out)]
    for name in files:
        path = ctx.sys(name)
        if not (path.is_file() and os.access(path, os.R_OK)):
            continue
        try:
            text = path.read_bytes().decode("utf-8", "surrogateescape")
        except OSError:
            continue
        if name.endswith(".json"):   # JSON: may span lines
            found += re.findall(r'"hosts"\s*:\s*\[[^]]*', text.replace("\n", " "))
        else:
            for line in text.split("\n"):
                if not re.match(r"\s*#", line):
                    found += [m.group(0) for m in _HOST_OPT.finditer(line)]
    return [url for chunk in found for url in _TCP.findall(chunk)]


def docker_api_ports(ctx: Context, files: Optional[Sequence[str]] = None) -> List[str]:
    """TCP ports of the Docker API, sorted as sort -u sorts them (as text). Other dockerd ports (metrics, Swarm
    2377/7946) are not the API."""
    ports = set()
    for url in docker_tcp_hosts(ctx, files):
        m = re.search(r":([0-9]+)/?$", url)
        if m:
            ports.add(m.group(1))
    return sorted(ports)


def detect_ssh_ports(ctx: Context) -> None:
    """SSH's ports → ctx.ssh_ports: from "sshd -T" (root data), else the first Port line of sshd_config. Without sshd
    and without root data they stay as they are (22)."""
    sshd = ctx.which("sshd") or "/usr/sbin/sshd"
    data = ctx.read("sshd.txt") or ""
    if not (os.access(sshd, os.X_OK) or data):
        return
    ports = [f[1] if len(f) > 1 else "" for f in (ln.split() for ln in data.split("\n")) if f and f[0] == "port"]
    p = " ".join(ports)
    if not p:
        conf = ["/etc/ssh/sshd_config"] + sorted(str(x)[len(ctx.sysroot):]
                                                 for x in ctx.sys("/etc/ssh/sshd_config.d").glob("*.conf"))
        p = _first_port_line(ctx, conf)
    ctx.ssh_ports = (p or "22").split()


def _first_port_line(ctx: Context, files: List[str]) -> str:
    for name in files:
        for line in (ctx.read_sys(name) or "").split("\n"):
            if re.match(r"[ \t\n\v\f\r]*Port[ \t\n\v\f\r]+[0-9]+", line, re.IGNORECASE):
                return line.split()[1]
    return ""


# --- the section ---------------------------------------------------------------------------------------------------

def section_network(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_network"))
    ufw_text = ctx.read("ufw.txt")
    ufw = parse_ufw(ufw_text) if ufw_text is not None else None
    if ctx.has("ss"):
        r.h3(t("h3_ports"))
        if not ctx.has_root:
            r.out(f"_{t('note_ports_nosudo')}_", "")
        r.header(t("h_protocol"), t("h_address"), "Port", t("h_process"), t("h_scope"))
        api = ctx.docker_api_ports if ctx.docker_api_ports is not None else docker_api_ports(ctx)
        ss = ctx.read("ss.txt")
        seen: Set[Tuple[str, str]] = set()
        for x in parse_ss(ss if ss is not None else ctx.run(["ss", "-H", "-tulpn"]).out):
            r.row(x.proto, x.addr, x.port, x.proc, t("scope_" + x.scope))
            if (x.proto, x.port) in seen:
                continue
            exposed = x.scope in ("all", "public")
            sfx = "_pub" if x.scope == "public" else ""   # a public address is reachable like all interfaces
            proc = x.proc or "?"
            if x.port in DOCKER_API_DEFAULT or (x.proc == "dockerd" and x.port in api):
                seen.add((x.proto, x.port))
                r.finding("CRIT", "f_docker_tcp", f"{x.addr}:{x.port}")
            elif exposed and x.proto == "tcp" and x.port not in (*ctx.ssh_ports, "80", "443"):
                seen.add((x.proto, x.port))
                # Docker publishes its ports around ufw
                kind, sources = ("", "") if x.proc == "docker-proxy" else ufw_access(ufw, x.num)
                svc = RISKY_PORTS.get(x.port)
                if svc:
                    if kind == "blocked":
                        r.finding("WARN", "f_risky_ufw" + sfx, svc, x.port)
                    elif kind == "from":
                        r.finding("WARN", "f_risky_from" + sfx, svc, x.port, sources)
                    else:
                        r.finding("CRIT", "f_risky_port" + sfx, svc, x.port)
                elif x.proc == "docker-proxy":
                    r.finding("WARN", "f_container_port", x.port)
                elif kind == "blocked":   # another port: only a note when ufw keeps it closed, or open to some only
                    r.finding("INFO", "f_open_port_ufw" + sfx, x.port, proc)
                elif kind == "from":
                    r.finding("INFO", "f_open_port_from" + sfx, x.port, proc, sources)
                else:
                    r.finding("WARN", "f_open_port" + sfx, x.port, proc)
            elif exposed and x.proto == "udp" and x.port not in DHCP_CLIENT_UDP:
                seen.add((x.proto, x.port))
                r.finding("INFO", "f_open_udp" + sfx, x.port, proc)
    else:
        r.skipped("sk_no_ss")
    _firewall(r, ctx, ufw_text)


def _firewall(r: Report, ctx: Context, ufw_text: Optional[str]) -> None:
    t = r.t
    r.h3(t("h3_firewall"))
    r.header(t("h_item"), t("h_state"))
    state = default = ""
    rules_shown: Optional[str] = None
    if os.access(ctx.sys("/usr/sbin/ufw"), os.X_OK) or ctx.has("ufw"):
        if ufw_text is not None:
            rules_shown = ufw_text
            state = "\n".join(ln[8:] for ln in ufw_text.splitlines() if ln.startswith("Status: "))
            default = "\n".join(ln[9:] for ln in ufw_text.splitlines() if ln.startswith("Default: "))
            r.row("ufw", state or "?")
            r.row(t("r_ufw_default"), default or "?")
        else:
            conf = ctx.read_sys("/etc/ufw/ufw.conf") or ""
            state = "active" if re.search(r"^ENABLED=yes", conf, re.MULTILINE) else "inactive"
            r.row("ufw", t("ufw_from_conf", state))
    else:
        r.row("ufw", t("missing"))
    incoming = ""
    if ctx.has_root:
        nft, ipt, incoming = ((ctx.read(n) or "").rstrip("\n") for n in ("nft_lines.txt", "ipt_rules.txt",
                                                                          "input_filter.txt"))
        r.row(t("r_nft"), nft or "—")
        r.row(t("r_iptables"), ipt or "—")
        r.row(t("r_input_filter"), incoming or "—")
    if state.startswith("active"):
        r.finding("OK", "f_ufw_on")
        if default and "deny (incoming)" not in default and "reject (incoming)" not in default:
            r.finding("WARN", "f_ufw_allow", default)
    elif re.fullmatch(r"[0-9]+", incoming) and int(incoming) > 0:
        r.finding("INFO", "f_input_rules")   # only rules on incoming traffic count: Docker's do not protect the host
    elif not ctx.has_root:
        r.out("")
        r.needs_root(False, "nr_fw_rules")   # nftables/iptables rules are root only: no claim either way
    else:
        r.finding("WARN", "f_no_firewall")   # a provider's firewall (outside the server) is out of sight
    if rules_shown:
        r.out("", f"{t('ufw_rules')}:", "")
        r.block(rules_shown.splitlines())
