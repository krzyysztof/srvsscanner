"""Section 9: Docker engine, containers, images — ported from offline/lib/09-docker.sh (v0.2.2)."""
from __future__ import annotations

import grp
import os
import pwd
import re
import stat
from typing import List

from . import section
from .context import Context
from .helpers import human, join_list, lines_of, os_ecosystem, yn
from .report import Report, md
from .shell import (any_char, arith, awk_fields, awk_v, c_order, cmdsub, cut_field, grep, grep_c, read_lines, read_sep,
                    words)

IMAGE_MAX_DAYS = 90   # older image in use → WARN


def tpl_safe(expr: str) -> str:
    """A docker template that prints EXPR with "|" and newlines as "?": values an IMAGE chooses (USER, VOLUME paths,
    labels) would otherwise shift the fields after them (privileged, network, mounts) and hide findings."""
    return '{{join (split (join (split %s "|") "?") "\\n") "?"}}' % expr


# Whitelisted docker inspect fields — no Env and no Cmd/Args (that is where passwords live).
CONTAINER_TPL = (
    "{{.Name}}|{{.Config.Image}}|{{.Image}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}"
    "|{{.RestartCount}}|{{.State.OOMKilled}}|{{.HostConfig.RestartPolicy.Name}}|" + tpl_safe(".Config.User")
    + "|{{.HostConfig.Privileged}}|{{.HostConfig.NetworkMode}}|{{.HostConfig.Memory}}"
    "|{{range .HostConfig.CapAdd}}{{.}} {{end}}"
    "|{{range .HostConfig.SecurityOpt}}" + tpl_safe(".") + " {{end}}"
    "|{{range $p, $b := .HostConfig.PortBindings}}{{range $b}}{{.HostIp}}:{{.HostPort}}->{{$p}} {{end}}{{end}}"
    "|{{range .Mounts}}" + tpl_safe(".Source") + "->" + tpl_safe(".Destination") + "({{if .RW}}rw{{else}}ro{{end}}) "
    "{{end}}"
    "|" + tpl_safe('(index .Config.Labels "com.docker.compose.project")')
    + "|" + tpl_safe('(index .Config.Labels "com.docker.compose.service")') + "|{{.Id}}")

INFO_TPL = ("{{.ServerVersion}}|{{.Driver}}|{{.DockerRootDir}}|{{.LiveRestoreEnabled}}|{{.CgroupVersion}}"
            "|{{.Containers}}|{{.ContainersRunning}}|{{.ContainersStopped}}|{{.Images}}|{{json .SecurityOptions}}")
IMAGE_TPL = "{{.Id}}|{{range .RepoTags}}{{.}} {{end}}|{{range .RepoDigests}}{{.}} {{end}}|{{.Created}}|{{.Size}}"
NETWORK_TPL = "{{.Name}}|{{.Driver}}|{{.Internal}}|{{len .Containers}}"

# Probe run inside a container (sh): base OS and runtime versions. Read-only.
PROBE = '''. /etc/os-release 2>/dev/null; echo "system|${PRETTY_NAME:-?}|${ID:-}|${VERSION_ID:-}"
for b in php php-fpm node python3 python nginx httpd apache2 postgres psql redis-server mysqld mariadbd mongod java ollama openssl; do
  command -v "$b" >/dev/null 2>&1 || continue
  case "$b" in
    php) v=$(php -r "echo PHP_VERSION;" 2>/dev/null) ;;
    php-fpm|nginx|httpd|apache2) v=$("$b" -v 2>&1 | head -n 1) ;;
    node) v=$(node --version 2>/dev/null) ;;
    java) v=$(java -version 2>&1 | head -n 1) ;;
    ollama) v=$(ollama --version 2>&1 | grep -i version | tail -n 1) ;;
    openssl) v=$(openssl version 2>/dev/null) ;;
    *) v=$("$b" --version 2>&1 | head -n 1) ;;
  esac
  echo "$b|$v"
done'''   # noqa: E501

# Container packages: dpkg (source package — as used by vulnerability databases) or apk.
PROBE_PACKAGES = (r'if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f="\${db:Status-Abbrev}|'
                  r'\${source:Package}|\${source:Version}|\${Package}|\${Version}\n" 2>/dev/null | grep "^ii"; '
                  r'elif command -v apk >/dev/null 2>&1; then apk info -v 2>/dev/null | sed "s/^/apk|/"; fi')

# Whitelisted PHP settings (not php -i — it prints environment variables).
PHP_INI = ('foreach (["expose_php","display_errors","log_errors","allow_url_fopen","allow_url_include","memory_limit",'
           '"max_execution_time","upload_max_filesize","post_max_size","disable_functions","open_basedir",'
           '"opcache.enable","session.cookie_secure","session.cookie_httponly","default_socket_timeout"] as $k) '
           '{ $v = ini_get($k); echo $k, "|", ($v === false ? "-" : ($v === "" ? "\\"\\"" : $v)), PHP_EOL; }')

_PORT_ALL = re.compile(r"(^| ):([0-9])")   # empty HostIp = all interfaces
_CAPS = re.compile(r"SYS_ADMIN|ALL|NET_ADMIN|SYS_PTRACE|SYS_MODULE")
_APK_VERSION = re.compile(r"-[0-9][^-]*-r[0-9]+$")
_PHP_SKIP = re.compile(r"^\[|^$")
_ON = re.compile(r"1|On|on")
_NO_DATE = re.compile(r"(19[0-9][0-9]|0001)-")   # reproducible builds: 1970/1980, Go zero time: 0001


def mapfile(text: str) -> List[str]:
    """mapfile -t: the lines, a last one without a newline too, NUL bytes dropped."""
    return lines_of(text.replace("\0", ""))


def sort_lines(lines: List[str], unique: bool = False) -> List[str]:
    return sorted(set(lines) if unique else lines, key=c_order)


def awk_split(line: str) -> List[str]:
    """awk -F'|' fields: none on an empty line."""
    return line.split("|") if line else []


def field(fields: List[str], n: int) -> str:
    return fields[n - 1] if n <= len(fields) else ""


def apk_inventory(eco: str, container: str, pkgs: str) -> List[str]:
    """apk packages → inventory lines. ECO comes from the container's os-release, which the image chooses: data, never
    a program."""
    e, g = awk_v(eco), awk_v("container " + container)
    out = []
    for line in pkgs.split("\n"):
        f = awk_split(line)
        name = field(f, 2)
        m = _APK_VERSION.search(name)
        if field(f, 1) == "apk" and m and m.start() > 0:
            out.append(f"{e}|{name[:m.start()]}|{name[m.start() + 1:]}|{g}")
    return out


def sock_owner(path: str) -> str:
    """stat -c '%U:%G %a' (the link itself, not where it points)."""
    try:
        st = os.lstat(path)
    except OSError:
        return ""
    try:
        user = pwd.getpwuid(st.st_uid).pw_name
    except KeyError:
        user = "UNKNOWN"
    try:
        group = grp.getgrgid(st.st_gid).gr_name
    except KeyError:
        group = "UNKNOWN"
    return f"{user}:{group} {stat.S_IMODE(st.st_mode):o}"


def section_docker(r: Report, ctx: Context) -> None:
    t = r.t
    r.h2(t("s_docker"))
    if not ctx.has("docker"):
        r.out(t("no_docker"))
        return
    info = cmdsub(ctx.run(["docker", "info", "--format", INFO_TPL], timeout=20).out)
    if not info:
        r.skipped("sk_docker_access")
        return
    ver, drv, dir_, live, cgv, c_all, c_run, c_stop, imgs, sec = read_sep(info.split("\n", 1)[0], "|", 10)
    sec = re.sub(r"^name=", "", re.sub(r'[]["]', "", sec).replace(",name=", ", "))
    r.header(t("h_item"), t("h_value"))
    r.row("Engine", ver)
    r.row("Compose", cmdsub(ctx.run(["docker", "compose", "version", "--short"], timeout=10).out))
    r.row("Driver / cgroup", f"{drv} / v{cgv}")
    r.row("Data root", dir_)
    r.row(t("r_containers"), t("containers_fmt", c_all, c_run, c_stop))
    r.row(t("r_images"), imgs)
    r.row("Security options", sec)
    r.row("live-restore", live)
    if "rootless" in sec:
        r.finding("OK", "f_rootless")
    sock_path = str(ctx.sys("/var/run/docker.sock"))
    try:
        is_sock = stat.S_ISSOCK(os.stat(sock_path).st_mode)
    except OSError:
        is_sock = False
    if is_sock:
        sock = sock_owner(sock_path)
        r.row("docker.sock", sock)
        mode = sock.rsplit(" ", 1)[-1]
        if re.fullmatch("[0-7]+", mode) and int(mode, 8) & 0o006:
            r.finding("CRIT", "f_sock_world", sock)
    if section("05-network").docker_tcp_hosts(ctx):   # "hosts" / -H only: log drivers also use tcp://
        r.finding("CRIT", "f_docker_tcp_cfg")
    daemon = str(ctx.sys("/etc/docker/daemon.json"))
    if os.access(daemon, os.R_OK):
        r.h3("daemon.json")
        try:
            with open(daemon, "rb") as f:
                text = f.read().decode("utf-8", "surrogateescape")
        except OSError:
            text = ""
        r.block_text(text)
    r.h3("Compose")
    r.block_text(ctx.run(["docker", "compose", "ls", "-a"], timeout=15).out)

    ids = mapfile(ctx.run(["docker", "ps", "-aq", "--no-trunc"], timeout=15).out)
    containers = ""
    state_lines: List[str] = []
    if ids:
        containers = ctx.run(["docker", "inspect", "--format", CONTAINER_TPL, *ids], timeout=30).out
    r.h3(t("h3_containers"))
    if not containers:
        if ids:
            r.skipped("sk_docker_inspect", str(len(ids)))
        else:
            r.out(t("none"))   # never "none" by mistake
    else:
        r.header(t("h_container"), t("h_image"), t("h_state"), t("h_restarts"), t("h_user"), t("h_ports"),
                 t("h_ram_limit"), "Compose")
        no_limit: List[str] = []
        details: List[str] = []
        for line in read_lines(containers):
            (name, image, _image_id, state, health, restarts, oom, policy, user, priv, net, mem, caps, secopt, ports,
             mounts, project, service, id_) = read_sep(line, "|", 19)
            name = name[1:] if name.startswith("/") else name
            ports = _PORT_ALL.sub(lambda m: m.group(1) + "0.0.0.0:" + m.group(2), ports)
            ports = re.sub(" +$", "", re.sub("^ +", "", ports))
            r.row(name, image, state + (f" ({health})" if health else ""), restarts, user or "root", ports or "—",
                  "—" if mem == "0" else human(mem),
                  f"{project}/{service}" if project else "")
            details.append(md(f"- **{name}**: restart {policy}; network {net}; privileged {priv}; "
                              f"cap_add {caps or '—'}; security_opt {secopt or '—'}; mounts: {mounts or '—'}"))
            state_lines.append(f"{id_}|{name}|{state}")
            public = "".join(e + " " for e in words(ports) if e.startswith(("0.0.0.0:", ":::", "[::]:")))
            if public:
                r.finding("WARN", "f_c_public", name, public[:-1])
            if priv == "true":
                r.finding("CRIT", "f_c_priv", name)
            if "/docker.sock->" in mounts:
                r.finding("CRIT", "f_c_sock", name)
            if " /->" in " " + mounts:
                r.finding("CRIT", "f_c_rootfs", name)
            if net == "host":
                r.finding("WARN", "f_c_hostnet", name)
            if _CAPS.search(caps):
                r.finding("WARN", "f_c_caps", name, caps[:-1] if caps.endswith(" ") else caps)
            if "unconfined" in secopt:
                r.finding("WARN", "f_c_unconfined", name, secopt[:-1] if secopt.endswith(" ") else secopt)
            if oom == "true":
                r.finding("WARN", "f_c_oom", name)
            if health == "unhealthy":
                r.finding("WARN", "f_c_unhealthy", name)
            if state == "restarting":
                r.finding("WARN", "f_c_restarting", name)
            if re.fullmatch("[0-9]+", restarts):
                n = arith(restarts)
                if n is not None and n > 5:
                    r.finding("WARN", "f_c_restarts", name, restarts)
            if state == "running" and mem == "0":
                no_limit.append(name)
        if no_limit:
            r.finding("INFO", "f_c_no_limit", join_list(no_limit))
        r.h3(t("h3_container_details"))
        r.out(*(d for d in details if d))
        section_docker_inside(r, ctx, state_lines)
    section_docker_images(r, ctx, containers)


def section_docker_inside(r: Report, ctx: Context, state_lines: List[str]) -> None:
    t = r.t
    if ctx.no_containers:
        r.skipped("sk_no_containers")
        return
    r.h3(t("h3_inside"))
    r.out(f"_{t('note_php_cli')}_")
    for line in state_lines:
        id_, name, state = read_sep(line, "|", 3)
        if state != "running":
            continue
        r.out("", f"**{name}**", "")
        res = cmdsub(ctx.run(["docker", "exec", id_, "sh", "-c", PROBE], timeout=30).out)
        if not res:
            r.out(t("no_shell"))
            continue
        r.header(t("h_item"), t("h_value"))
        eco = ""
        for kv in res.split("\n"):
            k, v, r1, r2 = read_sep(kv, "|", 4)
            if k == "system":
                r.row(t("r_base_os"), v)
                eco = os_ecosystem(r1, r2, v)
            else:
                r.row(k, v)
        top = ctx.run(["docker", "top", id_, "-eo", "pid,user,comm"], timeout=15).out
        procs = []
        for rec in lines_of(top)[1:]:
            f = awk_fields(rec)
            procs.append(f"{field(f, 2)} → {field(f, 3)}")
        r.row(t("r_processes"), join_list(sort_lines(procs, unique=True)))
        if any(x.startswith("php|") for x in res.split("\n")):
            mods = grep(ctx.run(["docker", "exec", id_, "php", "-m"], timeout=20).out, _PHP_SKIP, invert=True)
            r.row("PHP modules", " ".join(sort_lines(mods, unique=True)))
            for kv in read_lines(ctx.run(["docker", "exec", id_, "php", "-r", PHP_INI], timeout=20).out):
                k, v = read_sep(kv, "|", 2)
                if not k:
                    continue
                r.row(f"PHP {k}", v)
                if k == "allow_url_include" and _ON.fullmatch(v):
                    r.finding("CRIT", "f_php_include", name)
                if k == "expose_php" and _ON.fullmatch(v):
                    r.finding("INFO", "f_php_expose", name)
        pkgs = cmdsub(ctx.run(["docker", "exec", id_, "sh", "-c", PROBE_PACKAGES], timeout=60).out)
        if pkgs:
            r.row(t("r_sys_packages"), t("see_appx", str(grep_c(pkgs, any_char))))
            r.appx("", "### " + t("appx_packages_of", name), "")
            records = pkgs.split("\n")
            if pkgs.startswith("apk|"):
                r.appx_block(sort_lines([cut_field(x, "|", 2) for x in records]))
                if eco:
                    ctx.inventory += apk_inventory(eco, name, pkgs)
            else:
                r.appx_block(sort_lines([field(awk_split(x), 4) + " " + field(awk_split(x), 5) for x in records]))
                if eco:
                    e, g = awk_v(eco), awk_v("container " + name)
                    inv = "".join(f"{e}|{field(awk_split(x), 2)}|{field(awk_split(x), 3)}|{g}\n" for x in records)
                    ctx.inventory += sort_lines(lines_of(inv), unique=True)   # sort -u: a newline from -v splits


def section_docker_images(r: Report, ctx: Context, containers: str) -> None:
    t = r.t
    r.h3(t("h3_images"))
    imgs = sort_lines(lines_of(ctx.run(["docker", "image", "ls", "-q", "--no-trunc"], timeout=15).out), unique=True)
    if not imgs:
        r.out(t("none"))
        return
    images = ctx.run(["docker", "image", "inspect", "--format", IMAGE_TPL, *imgs], timeout=30).out
    r.header(t("h_image"), "ID", t("h_created"), t("h_age_days"), t("h_size"), t("h_in_use"), "Digest")
    dangling = unused = 0
    in_use = containers.replace("\0", "\n")
    for line in read_lines(images):
        id_, tags, digests, created, size = read_sep(line, "|", 5)
        tags = tags[:-1] if tags.endswith(" ") else tags
        digests = digests[:-1] if digests.endswith(" ") else digests
        used = f"|{id_}|" in in_use
        if not tags:
            dangling += 1
        if not used:
            unused += 1
        age = ""
        if not _NO_DATE.match(created):
            days = ctx.days_since(created)
            age = "" if days is None else str(days)
        dig = digests.split(" ", 1)[0].rsplit("@", 1)[-1]
        short = id_[7:] if id_.startswith("sha256:") else id_
        short = short.encode("utf-8", "surrogateescape")[:12].decode("utf-8", "surrogateescape")   # cut -c (bytes)
        r.row(tags or "<untagged>", short, created.split("T", 1)[0], age or "?", human(size),
              yn(t, "1" if used else "0"), dig[:19])
        if not used:
            continue
        if age and int(age) > IMAGE_MAX_DAYS:
            r.finding("WARN", "f_img_old", tags or id_[7:19], age)
        if digests and ":latest" in " " + tags:
            r.finding("WARN", "f_img_latest", tags)
    if dangling > 0:
        r.finding("INFO", "f_img_dangling", str(dangling))
    if unused > dangling:
        r.finding("INFO", "f_img_unused", str(unused - dangling))

    r.h3(t("h3_networks"))
    r.header(t("h_network"), "Driver", t("h_internal"), t("h3_containers"))
    nets = words(cmdsub(ctx.run(["docker", "network", "ls", "-q"], timeout=10).out))
    out = ctx.run(["docker", "network", "inspect", "--format", NETWORK_TPL, *nets], timeout=15).out
    for line in sort_lines(lines_of(out)):
        n, d, i, c = read_sep(line, "|", 4)
        r.row(n, d, yn(t, i), c)
    vols = "\n".join(sort_lines(lines_of(ctx.run(["docker", "volume", "ls", "-q"], timeout=15).out)))
    r.out("", t("volumes_fmt", str(grep_c(vols, any_char)), join_list(vols)))
