"""The secret filter and the anonymization — as offline/lib/core.sh (strip_ctl, redact_secrets, mask_ips,
prepare_anonymization). The sed rules are the Bash version's, word for word (tests/test_anon.py compares them), run by
scanner/sed.py.

What is shortened: IPs to three parts (0.0.0.0 and 127.x stay: they tell who can connect), domains of this server's
sites and certificates and those in links and e-mail addresses (public services stay), the host name, personal
accounts (UID 1000+, crontab owners), e-mail names and home directories to 3 characters. Secrets become ***.
"""
from __future__ import annotations

import os
import re
from typing import List, Optional, Sequence, Tuple

from .sed import Sed, ere

# --- control characters ---------------------------------------------------------------------------------------------

_CTL_BYTES = bytes(range(0, 9)) + bytes(range(11, 32)) + b"\x7f"
_C1 = re.compile("[\x80-\x9f]")


def strip_ctl(s: str) -> str:
    """Terminal control characters out: C0 except tab and newline, DEL, C1, and bytes that are not UTF-8 (read with
    errors="surrogateescape" they are U+DC80–U+DCFF). On the bytes, in the order of tr | iconv -c | sed: a control
    byte inside a broken character goes first."""
    b = s.encode("utf-8", "surrogateescape").translate(None, _CTL_BYTES)
    return _C1.sub("", b.decode("utf-8", "ignore"))


def mask_name(s: str) -> str:
    return (s[:3] if len(s) > 3 else s[:1]) + "***"


# --- IPs --------------------------------------------------------------------------------------------------------------
# The same rules as mask_ips in core.sh, in the same order; the IPv4 rule runs twice, because each match takes the
# character after it. Replacements use \g<N>: Python would read "\1127" as the octal character \112.
_IP3 = r"([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})"
_AFTER = r"([^0-9A-Za-z.~+_-]|\.([^0-9A-Za-z]|$)|$)"
_IP_RULES = [
    (r"(^|[^0-9.])0\.0\.0\.0([^0-9.]|$)", r"\g<1>QQZEROQQ\g<2>"),
    (r"(^|[^0-9.])127\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})([^0-9.]|$)",
     r"\g<1>127QQDOTQQ\g<2>QQDOTQQ\g<3>QQDOTQQ\g<4>\g<5>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}-" + _IP3 + r"\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)",
     r"\g<1>\g<2>.x-\g<3>.x\g<4>"),
    (r"([A-Za-z]:)" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9A-Za-z.:~+_-])" + _IP3 + r"\.[0-9]{1,3}" + _AFTER, r"\g<1>\g<2>.x\g<3>"),
    (r"(^|[^0-9a-fA-F:])([23][0-9a-fA-F]{3}):([0-9a-fA-F]{1,4}):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>:\g<3>:x::"),
    (r"(^|[^0-9a-fA-F:])([fF][eE][89abAB][0-9a-fA-F]):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>::x"),
    (r"(^|[^0-9a-fA-F:])([fF][cdCD][0-9a-fA-F]{2}):[0-9a-fA-F:]*[0-9a-fA-F]", r"\g<1>\g<2>:x::"),
    (r"(::[fF]{4}:)" + _IP3 + r"\.[0-9]{1,3}([^0-9A-Za-z.~+_-]|$)", r"\g<1>\g<2>.x\g<3>"),
    (r"QQZEROQQ", "0.0.0.0"),
    (r"QQDOTQQ", "."),
]
_IP_RULES_C = [(re.compile(p), r) for p, r in _IP_RULES]


def mask_ips(text: str) -> str:
    lines = []
    for line in text.split("\n"):   # as sed: line by line, so ^ and $ are a line's ends
        for rx, rep in _IP_RULES_C:
            line = rx.sub(rep, line)
        lines.append(line)
    return "\n".join(lines)


# --- secrets ----------------------------------------------------------------------------------------------------------

KEY_REMOVED = "[PRIVATE KEY REMOVED]"
_SP = "[ \t\n\v\f\r]*"   # awk (mawk) reads bytes: its [[:space:]] is ASCII only
_KEY_BEGIN = re.compile(_SP + "-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----" + _SP)
_KEY_END = re.compile(_SP + "-----END [A-Z0-9 ]*PRIVATE KEY-----" + _SP)
_KEY_BODY = re.compile(_SP + "([A-Za-z0-9+/=]+|Proc-Type:.*|DEK-Info:.*)?" + _SP)
_KEY_INLINE = re.compile("-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[^-]*-----END [A-Z0-9 ]*PRIVATE KEY-----")


def redact_keys(text: str) -> str:
    """PEM private keys: a BEGIN line with the key-shaped lines after it (through END), or a whole key inside one line
    (JSON with \\n). A marker inside other text removes nothing else: a filter that deleted everything up to some END
    line would let anyone hide the rest of the report."""
    if not text:
        return text
    lines = text.split("\n")
    if lines[-1] == "":
        lines.pop()
    out: List[str] = []
    k = False
    for line in lines:
        if k and _KEY_END.fullmatch(line):
            k = False
            continue
        if k and _KEY_BODY.fullmatch(line):
            continue
        k = False
        if _KEY_BEGIN.fullmatch(line):
            out.append(KEY_REMOVED)
            k = True
            continue
        out.append(_KEY_INLINE.sub(KEY_REMOVED, line))
    return "".join(line + "\n" for line in out)   # awk ends every line it prints with a newline


# Secret filter — the last line of defence for the WHOLE report (the real protection is not collecting secrets).
# Comments on the rules: offline/lib/core.sh, redact_secrets. Kept as long as there: compared character by character.
REDACT_SED = r"""s#([a-zA-Z][a-zA-Z0-9+.-]*://)[^/@:[:space:]]*:[^/@[:space:]]+@#\1***:***@#g
s#(https?://)[^/@:[:space:]]+@#\1***@#g
s#(hooks\.slack\.com/(services|workflows|triggers)/|discord(app)?\.com/api/webhooks/|webhook\.office\.com/webhookb2/)[A-Za-z0-9/@_-]+#\1***#g
s#(://[^/[:space:]]+/hooks/)[A-Za-z0-9]{16,}#\1***#g
s#\b(hc-ping\.com/|nosnch\.in/|cronitor\.link/(p/)?|heartbeat\.uptimerobot\.com/|ntfy\.sh/)[A-Za-z0-9_-]+#\1***#g
s#(://[^[:space:]]*/(ping|api/push|api/v1/heartbeat)/)[A-Za-z0-9_-]+#\1***#g
:uuid
s#(://[^[:space:]]*)[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}#\1***#
t uuid
s#\bbot[0-9]{6,}:[A-Za-z0-9_-]{30,}#bot***#g
s/(gh[pousr]_|github_pat_)[A-Za-z0-9_]{16,}/\1***/g
s/glpat-[A-Za-z0-9_-]{16,}/glpat-***/g
s/xox[abposr]-[A-Za-z0-9-]{8,}/xox?-***/g
s/\bsk-(ant-)?[A-Za-z0-9_-]{16,}/sk-***/g
s/\b([sr]k_(live|test)_|whsec_)[A-Za-z0-9]{16,}/\1***/g
s/\bAKIA[0-9A-Z]{16}\b/AKIA***/g
s/\bAIza[0-9A-Za-z_-]{30,}/AIza***/g
s/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/[JWT ***]/g
s#\bbase64:([A-Za-z0-9+/]|\\+/){16,}={0,2}#base64:***#g
s/\b((Proxy-)?Authorization["']?[[:space:]]*[:=][[:space:]]*["']?)([A-Za-z-]+[[:space:]]+)?[^*[:space:]"',;][^[:space:]"',;]*/\1\3***/gI
s#\b(Bearer|Basic)[[:space:]]+([A-Za-z0-9._~+/=-]|\\+/){8,}#\1 ***#gI
s/\bNOPASSWD:/NOPASSWD@@SEP@@/g
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*)"([^"\\]|\\.)*"/\1\4"***"/gI
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*)'[^']*'/\1\4'***'/gI
s/\b([A-Za-z0-9_.-]*(pass|passwd|password|pwd|passphrase|secret|token|key|apikey|auth|credentials?|cookie|salt|dsn|signature|sig)[0-9]*([_.-][A-Za-z0-9_.-]*)?)(["']?[[:space:]]*[:=][[:space:]]*["']?)[^*[:space:]"',;][^[:space:]"',;]*/\1\4***/gI
s/(--[A-Za-z0-9_-]*(pass|passwd|password|secret|token|apikey|api-key)[A-Za-z0-9_-]*)([= ]+)[^[:space:]-][^[:space:]]*/\1\3***/gI
s/(^|[[:space:]"'=([{,;])(-(pass|passwd|password|secret|token|apikey|api-key)[A-Za-z0-9_-]*)([= ]+)[^[:space:]-][^[:space:]]*/\1\2\4***/gI
s/\b(mysql|mysqldump|mariadb|mariadb-dump)([^|;&]*[[:space:]])-p('[^']*'|"[^"]*"|[^[:space:]]+)/\1\2-p***/g
s/\b(sshpass[[:space:]]+-p)[[:space:]]*('[^']*'|"[^"]*"|[^[:space:]]+)/\1 ***/g
s/\b((mongo|mongosh|mongodump|mongorestore|mongoexport|mongoimport|mongofiles|mongostat|mongotop|ncftp|ncftpget|ncftpput|ncftpls)\b[^|;&]*[[:space:]]-p([[:space:]]+|=)?)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((un)?zip\b[^|;&]*[[:space:]]-[A-Za-z0-9]*P[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((7z[ar]?|rar|unrar)\b[^|;&]*[[:space:]]-p)('[^']*'|"[^"]*"|[^*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(openssl\b[^|;&]*[[:space:]]-[kK][[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(ldap[a-z]*\b[^|;&]*[[:space:]]-[A-Za-z]*w[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(ldappasswd\b[^|;&]*[[:space:]]-[as][[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b((sqlcmd|bcp)\b[^|;&]*[[:space:]]-P[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(sendemail\b[^|;&]*[[:space:]]-xp[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/gI
s/\b((docker|podman|buildah|skopeo|nerdctl|helm)[[:space:]]+([a-z-]+[[:space:]]+)?login\b[^|;&]*[[:space:]]-p[[:space:]]*)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/g
s/\b(aws[[:space:]]+configure[[:space:]]+set[[:space:]]+[A-Za-z0-9_.-]*(secret|key|token)[A-Za-z0-9_.-]*[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)/\1***/gI
s/([[:space:]](-U|--user(name)?[= ])[[:space:]]*["']?[^%[:space:]"']*%)[^*[:space:]"'][^[:space:]"']*/\1***/g
s#\b(smbclient[[:space:]]+(-[^[:space:]]+[[:space:]]+)*//[^[:space:]]+[[:space:]]+)('[^']*'|"[^"]*"|[^-*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)#\1***#g
s/\b(htpasswd[[:space:]]([^|;&<>]*[[:space:]])?-[A-Za-z0-9]*b[^|;&<>]*[[:space:]])('[^']*'|"[^"]*"|[^*[:space:]\\|;&<>'"][^[:space:]\\|;&<>'"]*)([[:space:]]+([|;&]|[0-9]*[<>])|[|;&]|[[:space:]]*$)/\1***\4/g
s/\b((echo|printf)([[:space:]]+-[A-Za-z]+)*[[:space:]]+)[^*|;&\\[:space:]]([^|;&\\]*[^|;&\\[:space:]])?([[:space:]]*\|[[:space:]]*(sudo[[:space:]]([^|;&]*[[:space:]])?(-[A-Za-z]*S|--stdin)|chpasswd|passwd[[:space:]]+--stdin|[^|;&]*--password-stdin))/\1***\5/g
:login
s/\b((curl|lftp)\b[^|;&]*[[:space:]](-u[[:space:]]*|--user(=|[[:space:]]+))["']?)[^*[:space:]"'][^[:space:]"']*/\1***/
t login
s/\b(redis-cli\b[^|;&]*[[:space:]]-a[[:space:]]*)('[^']*'|"[^"]*"|[^*[:space:]-][^[:space:]]*)/\1***/g
s/\b((add_header|proxy_set_header|fastcgi_param|uwsgi_param|SetEnv|(Request)?Header([[:space:]]+always)?[[:space:]]+(set|add|append|merge))[[:space:]]+["']?[A-Za-z0-9_.-]*(pass|pwd|secret|token|key|auth|credential|cookie|signature|session)[A-Za-z0-9_.-]*["']?[[:space:]]+["']?)[^$[:space:]"';][^[:space:]"';]*/\1***/gI
s/@@SEP@@/:/g"""
_REDACT = Sed(REDACT_SED)


def redact_secrets(text: str) -> str:
    return _REDACT.run(redact_keys(text))


# The masks look like Markdown ("[JWT ***]"): a "(", "[" or ":" right after one would make a link of it. Report only.
MD_MASKS_SED = r"""s/(\[(JWT \*\*\*|PRIVATE KEY REMOVED)\])([[(:])/\1\\\3/g"""
_MD_MASKS = Sed(MD_MASKS_SED)


def md_masks(text: str) -> str:
    return _MD_MASKS.run(text)


# --- names and domains ------------------------------------------------------------------------------------------------

# Names that say nothing about whose server it is: as a hostname or an account they stay as they are.
GENERIC_NAMES = ("ubuntu|debian|admin|user|git|docker|www|web|app|test|ftp|localhost|server|vagrant|raspberrypi|"
                 "default|linux|master|main|node|host|guest|demo|cloud|devel|prod|production|staging|backup|mail|"
                 "smtp|proxy|gateway|router|firewall|monitor|monitoring|nginx|apache|mysql|mariadb|postgres|"
                 "postgresql|redis|mongo|gitlab|jenkins|grafana|nextcloud|wordpress")
_GENERIC = frozenset(GENERIC_NAMES.split("|"))


def generic_name(s: str) -> bool:
    return s.lower() in _GENERIC


# Where the name before these is a customer's own (acme.duckdns.org, acme.github.io): that name is the one shortened.
_SHARED_SUFFIXES = frozenset("""github.io gitlab.io herokuapp.com netlify.app vercel.app pages.dev workers.dev web.app
firebaseapp.com appspot.com azurewebsites.net cloudapp.net duckdns.org ddns.net no-ip.org no-ip.biz hopto.org zapto.org
dynu.net synology.me myqnapcloud.com""".split())

# Public services: a link or an e-mail address there says nothing about whose server it is, so these stay. Only for
# domains found in the report's text — those of this server's web sites and certificates are always shortened.
_PUBLIC = frozenset("""github.com githubusercontent.com gitlab.com bitbucket.org codeberg.org sourceforge.net
ubuntu.com canonical.com launchpad.net launchpadcontent.net snapcraft.io debian.org kernel.org docker.com docker.io
gcr.io ghcr.io quay.io k8s.io ecr.aws microsoft.com google.com googleapis.com cloudflare.com letsencrypt.org
python.org pypi.org pythonhosted.org npmjs.org npmjs.com yarnpkg.com nodesource.com nodejs.org golang.org go.dev
php.net sury.org getcomposer.org packagist.org rubygems.org nginx.org nginx.com apache.org mysql.com mariadb.org
mariadb.com postgresql.org mongodb.org mongodb.com redis.io elastic.co grafana.com hashicorp.com hc-ping.com
healthchecks.io gmail.com googlemail.com outlook.com hotmail.com yahoo.com icloud.com proton.me protonmail.com wp.pl
o2.pl onet.pl interia.pl op.pl gazeta.pl example.com example.org example.net""".split())
_RESERVED = (".example", ".invalid", ".localhost")   # for documentation and tests


def public_name(s: str) -> bool:
    return s in _PUBLIC or s.endswith(_RESERVED)


def split_domain(d: str) -> Optional[Tuple[str, str]]:
    """The part of a domain that says whose it is: "www.example.com.pl" → (example, com.pl); "www.acme.duckdns.org" →
    (acme, duckdns.org). Split as Bash's IFS=. read -ra does: one empty field at the end is dropped."""
    d = d.lower()
    if d.endswith("."):
        d = d[:-1]
    p = d.split(".") if d else []
    if p and p[-1] == "":
        p.pop()
    n = len(p)
    if n < 2:
        return None
    if n >= 3 and (len(p[n - 2]) <= 3 or f"{p[n - 2]}.{p[n - 1]}" in _SHARED_SUFFIXES):
        return p[n - 3], f"{p[n - 2]}.{p[n - 1]}"
    return p[n - 2], p[n - 1]


def public_domain(d: str) -> bool:
    """A host name of a public service."""
    d = d.lower()
    if d.endswith("."):
        d = d[:-1]
    parts = d.rsplit(".", 2)
    if public_name(".".join(parts[1:]) if len(parts) == 3 else d):   # its last two parts
        return True
    sd = split_domain(d)
    return sd is not None and public_name(f"{sd[0]}.{sd[1]}")


# Host names in links, e-mail addresses, "user@host:path" and image names ("registry.example.com/app:1"): their domains
# are shortened wherever they appear in the report, not only those of the web sites and certificates.
_H_URL = re.compile(ere(r"[A-Za-z][A-Za-z0-9+.-]*://([^/@[:space:]]*@)?[A-Za-z0-9.-]+"))
_H_URL_HEAD = re.compile(ere(r"^[^:]*://([^@]*@)?"))
_H_AT = re.compile(ere(r"@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}"))
_H_UNIT = re.compile(ere(r"\.(service|socket|timer|target|mount|automount|swap|path|slice|scope|device)$"))
_H_PATH = re.compile(ere("(^|[[:space:]|(=\"'])[A-Za-z0-9-]+(\\.[A-Za-z0-9-]+)*\\.[A-Za-z]{2,}(:[0-9]+)?(/|:[/~])"))
_H_PATH_LEAD = re.compile(ere("^[[:space:]|(=\"']"))
_H_PATH_TAIL = re.compile(ere(r"(:[0-9]+)?(/|:[/~])$"))
_H_FILE = re.compile(ere(r"\.(conf|cfg|ini|php|py|sh|rb|js|json|ya?ml|xml|html?|txt|log|md|lock|key|pem|crt|sql|gz|"
                         r"tgz|zip|tar|xz|old|bak|git)$"))
_H_DOTS = re.compile(r"\.*$")
_H_NAME = re.compile(ere(r"\.[A-Za-z][A-Za-z0-9-]*$"))


def harvest_domains(text: str) -> List[str]:
    """Host names in the text, as harvest_domains in core.sh finds them (in its order)."""
    urls, ats, paths = [], [], []
    for line in text.split("\n"):   # grep: line by line
        urls += [_H_URL_HEAD.sub("", m.group(0), count=1) for m in _H_URL.finditer(line)]
        ats += [m.group(0)[1:] for m in _H_AT.finditer(line)]
        paths += [_H_PATH_TAIL.sub("", _H_PATH_LEAD.sub("", m.group(0), count=1), count=1)
                  for m in _H_PATH.finditer(line)]
    found = urls + [d for d in ats if not _H_UNIT.search(d)] + [d for d in paths if not _H_FILE.search(d)]
    found = [_H_DOTS.sub("", d, count=1) for d in found]
    return [d for d in found if _H_NAME.search(d)]   # ends with a name, not a number (an IP)


# --- the anonymization script -----------------------------------------------------------------------------------------

# E-mail addresses and user@host: the name to 3 characters. Role names (root@) and systemd units (user@1000.service)
# are marked first, so that they stay; links to buckets (s3://name) the same way.
EMAIL_SED = r"""s/(^|[^A-Za-z0-9._%+-])(git|root|postmaster|hostmaster|webmaster|abuse|noreply|no-reply|mailer-daemon)@/\1\2QQATQQ/gI
s/@([A-Za-z0-9_.-]*\.(service|socket|timer|target|mount|automount|swap|path|slice|scope|device))([^A-Za-z0-9_.-]|$)/QQATQQ\1\3/g
s/(^|[^A-Za-z0-9._%+-])([A-Za-z0-9_%+-][A-Za-z0-9._%+-]{2})[A-Za-z0-9._%+-]+@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}|([0-9]{1,3}\.){3}([0-9]{1,3}|x))/\1\2***@\3/g
s/(^|[^A-Za-z0-9._%+-])([A-Za-z0-9_%+-])[A-Za-z0-9._%+-]{0,2}@([A-Za-z0-9-]+(\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}|([0-9]{1,3}\.){3}([0-9]{1,3}|x))/\1\2***@\3/g
s/QQATQQ/@/g
s#\b(s3|s3a|gs|b2|r2|swift)://([A-Za-z0-9._-]{3})[A-Za-z0-9._-]+#\1://\2***#gI"""
# Home directories: whoever's they are (also accounts this computer does not list), except generic names.
HOME_GENERIC_SED = r"s#(^|[^A-Za-z0-9._~-])/home/(%s)([^A-Za-z0-9._@$-]|$)#\1/QQHOMEQQ/\2\3#gI" % GENERIC_NAMES
HOME_SED = r"""s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-]{3})[A-Za-z0-9._@$-]+#\1\2\3***#g
s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-])[A-Za-z0-9._@$-]{0,2}([^A-Za-z0-9._@$*-]|$)#\1\2\3***\4#g
s#(^|[^A-Za-z0-9._~-])(/home/)([A-Za-z0-9._@$-])[A-Za-z0-9._@$-]{0,2}([^A-Za-z0-9._@$*-]|$)#\1\2\3***\4#g
s#/QQHOMEQQ/#/home/#g"""

_ESC = re.compile(r"[\].*^$/\[+?(){}|\\]")
_ESCR = re.compile(r"[\\/&]")
_DOMAIN_OK = re.compile(r"[A-Za-z0-9.-]+")
_HOST_OK = re.compile(r"[A-Za-z0-9-]{4,}")
_AWK_NUM = re.compile(r"[ \t\n]*[-+]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][-+]?[0-9]+)?[ \t\n]*")


def _esc(s: str) -> str:
    return _ESC.sub(lambda m: "\\" + m.group(0), s)


def _escr(s: str) -> str:
    return _ESCR.sub(lambda m: "\\" + m.group(0), s)


def _read_two(line: str) -> Tuple[str, str]:
    """Bash's read -r k d: blanks around both trimmed, d the rest of the line."""
    parts = re.split(r"[ \t]+", line.strip(" \t"), maxsplit=1)
    return parts[0], (parts[1] if len(parts) > 1 else "")


class Anonymization:
    """What prepare_anonymization needs: the host name, the domains of this server's sites, certificates and its
    full name (own: always shortened), and personal accounts."""

    def __init__(self, host: str, own_domains: Sequence[str] = (), accounts: Sequence[str] = ()):
        self.host = host
        self.own_domains = list(own_domains)
        self.accounts = list(accounts)

    def script(self, report: str = "") -> str:
        """The sed script, as prepare_anonymization writes it. REPORT: the report's text, for its domains."""
        lines = {"own " + d for d in self.own_domains} | {"seen " + d for d in harvest_domains(report)}
        domain_rules, seen = [], set()
        for line in sorted(lines):   # "own" first: those are shortened even if they look public
            k, d = _read_two(line)
            if d.startswith("*."):
                d = d[2:]
            if "." not in d or not _DOMAIN_OK.fullmatch(d):
                continue
            if k == "seen" and public_domain(d):
                continue
            sd = split_domain(d)
            if sd is None or f"{sd[0]}.{sd[1]}" in seen:
                continue
            seen.add(f"{sd[0]}.{sd[1]}")
            name, suffix = sd
            domain_rules.append("s/(^|[^A-Za-z0-9-])%s\\.%s([^A-Za-z0-9-]|$)/\\1%s.%s\\2/gI\n"
                                % (name.replace(".", "\\."), suffix.replace(".", "\\."), mask_name(name), suffix))
        names = []
        if _HOST_OK.fullmatch(self.host) and not generic_name(self.host):   # also in "web01-db", "WEB01"
            names.append("s/(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)/\\1%s\\2/gI"
                         % (_esc(self.host), mask_name(self.host)))
        for raw in sorted(set(self.accounts)):
            u = raw.strip(" \t")
            if not u or generic_name(u):
                continue
            if len(u) >= 5:   # a long name also inside "backup-jkowalski.tar.gz"
                names.append("s/(^|[^A-Za-z0-9])%s([^A-Za-z0-9]|$)/\\1%s\\2/g" % (_esc(u), _escr(mask_name(u))))
            else:
                names.append("s/(^|[^A-Za-z0-9_-])%s([^A-Za-z0-9_]|$)/\\1%s\\2/g" % (_esc(u), _escr(mask_name(u))))
        names_txt = "\n".join(names) + "\n"
        # names twice: in "app:app" the first match takes the shared character
        return (EMAIL_SED + "\n" + "".join(domain_rules) + names_txt + HOME_GENERIC_SED + "\n" + HOME_SED + "\n"
                + names_txt)

    def sed(self, report: str = "") -> Sed:
        return Sed(self.script(report))


def _uid_personal(uid: str) -> bool:
    """Bash: [[ -z "$uid" ]] || (( uid >= 1000 && (uid < 60000 || uid > 65535) )) — a number with a leading 0 is
    octal there; anything else is no number of an account."""
    if uid == "":
        return True
    if not re.fullmatch(r"[0-9]+", uid):
        return False
    try:
        n = int(uid, 8) if len(uid) > 1 and uid.startswith("0") else int(uid)
    except ValueError:
        return False
    return n >= 1000 and (n < 60000 or n > 65535)


def _awk_ge(field: str, n: int) -> int:
    """awk's comparison of a field with a number: as numbers if the field looks like one, otherwise as text."""
    if _AWK_NUM.fullmatch(field):
        a = float(field)
        return (a > n) - (a < n)
    s = str(n)
    return (field > s) - (field < s)


def personal_accounts(ctx) -> List[str]:   # noqa: ANN001 — Context (scanner.context), not imported: no cycle
    """Account names to shorten: UID 1000+ (not the 60000–65535 system range), and crontab owners."""
    out = []
    lines = ctx.run(["getent", "passwd"]).out.split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    for line in lines:
        f = line.split(":")
        uid = f[2] if len(f) > 2 else ""
        if _awk_ge(uid, 1000) >= 0 and (_awk_ge(uid, 60000) < 0 or _awk_ge(uid, 65535) > 0):
            out.append(f[0])
    cron = ctx.collected / "cron" if ctx.collected is not None else None
    if cron is None or not cron.is_dir():
        return out
    for name in sorted(os.listdir(cron)):   # owners of crontabs: also accounts from LDAP, which getent may not list
        if name.startswith(".") or not (cron / name).is_file():
            continue
        got = ctx.run(["getent", "passwd", name]).out.split("\n")
        if got and got[-1] == "":
            got.pop()
        uid = "\n".join(((f + ["", ""])[2] if len(f) > 1 else f[0]) for f in (g.split(":") for g in got))
        uid = uid.rstrip("\n")   # as $(…)
        if _uid_personal(uid):
            out.append(name)
    return out


def anonymization(ctx, host: str) -> Anonymization:   # noqa: ANN001
    """From the system: the full host name (hostname -f) as one more own domain, and the personal accounts."""
    fqdn = ctx.run(["hostname", "-f"]).out.rstrip("\n")
    own = list(ctx.domains) + ([fqdn] if "." in fqdn else [])
    return Anonymization(host, own, personal_accounts(ctx))
