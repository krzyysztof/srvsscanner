# lib/12-projects.sh — section 12: git, lockfiles, .env and key permissions.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- 12. Projects -----------------------------------------------------------------------------------

# --- git: never run inside a repository that another account can change ------------------------------
# A repository's own config can make git run commands (core.fsmonitor, filters, hooks) — that is why git refuses
# repositories of other owners (CVE-2022-24765). So branch, commit and origin are read from .git as plain text,
# which runs nothing. Git itself runs only where nothing it takes configuration from can be changed by another
# account, and even there with fsmonitor and hooks switched off.

declare -gA GROUP_PRIVATE=()   # cache "gid:uid" → 1/0

group_private() {   # GID UID → true if no account other than UID can be in group GID (Ubuntu: umask 002, private groups)
  local key="$1:$2" name mem ok=1
  if [[ -z "${GROUP_PRIVATE[$key]:-}" ]]; then
    name="$(getent passwd "$2" | cut -d: -f1)"
    mem="$(getent group "$1" | cut -d: -f4)"
    [[ -n "$name" && ( -z "$mem" || "$mem" == "$name" ) ]] || ok=0
    getent passwd | awk -F: -v g="$1" -v u="$2" '$4 == g && $3 != u { f = 1 } END { exit !f }' && ok=0
    GROUP_PRIVATE[$key]=$ok
  fi
  (( GROUP_PRIVATE[$key] ))
}

only_owner_writes() {   # PATH → owned by us or root, and no other account can write to it
  local uid gid mode
  read -r uid gid mode < <(stat -c '%u %g %a' -- "$1" 2>/dev/null) || return 1
  [[ "$uid" == "$EUID" || "$uid" == 0 ]] || return 1
  (( 8#$mode & 8#002 )) && return 1
  if (( 8#$mode & 8#020 )); then group_private "$gid" "$uid" || return 1; fi
  return 0
}

git_trusted() {   # DIR → git may run here: work tree, .git and .git/config writable only by their owner (us or root)
  local g="$1/.git" p
  [[ -d "$g" && ! -L "$g" && -f "$g/config" && ! -L "$g/config" ]] || return 1
  for p in "$1" "$g" "$g/config"; do only_owner_writes "$p" || return 1; done
  ! grep -qiE '^[[:space:]]*\[[[:space:]]*include' "$g/config"   # [include]/[includeIf] would pull in another file
}

# git in a trusted repository: no fsmonitor, hooks, signature checks, lazy fetch or index writes
git_safe() {
  local d="$1"; shift
  GIT_OPTIONAL_LOCKS=0 GIT_NO_LAZY_FETCH=1 GIT_TERMINAL_PROMPT=0 timeout 15 git -C "$d" \
    -c safe.directory="$(readlink -f -- "$d")" -c core.fsmonitor=false -c core.hooksPath=/dev/null \
    -c log.showSignature=false "$@" < /dev/null 2>/dev/null
}

# --- who can get to a file through its directories (its own mode aside) ----------------------------------------
dir_mode() { stat -c '%a %u %g %G' -- "$1" 2>/dev/null; }   # DIR → mode, owner uid, group gid, group name
# path_gate FILE → "GATE|DIR|MODE". GATE: "" = everyone (each directory lets others pass), a group name = only that
# group (each directory that keeps others out lets it pass), "-" = nobody else (no way in, or only for the owner, also
# through the owner's own group, as /home/jan 750 jan:jan). DIR, MODE: the first directory that keeps others out.
# A directory that cannot be looked at ends the walk: what is known so far stands.
path_gate() {
  local p d="" s a u g gn gate="" first="" parts=() dirs=(/)
  p="$(readlink -m -- "$1" 2>/dev/null)"; p="${p:-$1}"
  IFS=/ read -ra parts <<<"${p%/*}"
  for s in "${parts[@]}"; do [[ -n "$s" ]] && d+="/$s" && dirs+=("$d"); done
  for d in "${dirs[@]}"; do
    read -r a u g gn <<<"$(dir_mode "$d")"; [[ "$a" =~ ^[0-7]+$ ]] || break
    (( 8#$a & 8#001 )) && continue
    [[ -n "$first" ]] || first="$d|$a"
    if (( 8#$a & 8#010 )) && ! group_private "$g" "$u" && [[ -z "$gate" || "$gate" == "$gn" ]]; then gate="$gn"
    else gate="-"; break; fi
  done
  echo "$gate|$first"
}
gate_note() { if [[ "$1" == - ]]; then m note_dir_closed "$2" "$3"; else m note_dir_group "$2" "$3" "$1"; fi; }   # GATE DIR MODE

read_small() { [[ -f "$1" && ! -L "$1" ]] && head -c "${2:-4096}" -- "$1" 2>/dev/null; }   # regular file, size-capped

git_text() {   # DIR → branch|commit|origin read from the files in .git (plain text: runs nothing)
  local d="$1" gd="$1/.git" common hd ref br="" sha="" url=""
  if [[ -f "$gd" ]]; then   # submodule / linked work tree: ".git" is a file "gitdir: PATH"
    gd="$(read_small "$gd" | sed -nE '1s/^gitdir:[[:space:]]*//p')"
    [[ -n "$gd" ]] || return 0
    [[ "$gd" == /* ]] || gd="$d/$gd"
  fi
  common="$gd"   # refs and config of a linked work tree live in the common directory
  if [[ -f "$gd/commondir" ]]; then common="$(read_small "$gd/commondir" | head -n1)"; [[ "$common" == /* ]] || common="$gd/$common"; fi
  hd="$(read_small "$gd/HEAD" | head -n1)"
  if [[ "$hd" =~ ^ref:\ (refs/heads/([A-Za-z0-9._/@+-]+))$ && "$hd" != *..* ]]; then
    ref="${BASH_REMATCH[1]}"; br="${BASH_REMATCH[2]}"
    sha="$(read_small "$common/$ref" 128 | head -n1)"
    [[ -n "$sha" ]] || sha="$(read_small "$common/packed-refs" 4194304 | awk -v r="$ref" '$2 == r { print $1; exit }')"
  elif [[ "$hd" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then
    br="HEAD"; sha="$hd"   # detached, shown the way git rev-parse --abbrev-ref shows it
  fi
  [[ "$br" == .invalid ]] && br=""   # reftable repositories keep a placeholder HEAD
  if [[ "$sha" =~ ^[0-9a-f]{40}([0-9a-f]{24})?$ ]]; then sha="${sha:0:7}"; else sha=""; fi
  url="$(read_small "$common/config" 65536 | awk '
    /^[[:space:]]*\[/ { o = ($0 ~ /^[[:space:]]*\[[[:space:]]*[Rr][Ee][Mm][Oo][Tt][Ee][[:space:]]+"origin"[[:space:]]*\]/); next }
    o && tolower($0) ~ /^[[:space:]]*url[[:space:]]*=/ { sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]+$/, ""); gsub(/^"|"$/, ""); print; exit }')"
  printf '%s|%s|%s\n' "$br" "$sha" "$url"
}

# Lockfile parser: S|prod|dev, D|name|version (direct), A|name|version|prod/dev (all)
PY_LOCK='
import json, os, sys
path = sys.argv[1]; name = os.path.basename(path); base = os.path.dirname(path)
def load(p):
    try:
        with open(p, encoding="utf-8") as f: return json.load(f)
    except Exception: return {}
data = load(path); allp = []; direct = []
if name == "composer.lock":
    for p in data.get("packages", []) or []: allp.append((p.get("name", ""), p.get("version", ""), "prod"))
    for p in data.get("packages-dev", []) or []: allp.append((p.get("name", ""), p.get("version", ""), "dev"))
    ver = {n: v for n, v, _ in allp}
    req = load(os.path.join(base, "composer.json")).get("require", {}) or {}
    for n in sorted(req):
        direct.append((n, ver[n]) if n in ver else (n, str(req[n]) + " *"))
elif name == "package-lock.json":
    pk = data.get("packages")
    if isinstance(pk, dict):
        for k, v in pk.items():
            if k: allp.append((k.split("node_modules/")[-1], v.get("version", ""), "dev" if v.get("dev") else "prod"))
        for n in sorted((pk.get("", {}) or {}).get("dependencies", {}) or {}):
            direct.append((n, (pk.get("node_modules/" + n, {}) or {}).get("version", "?")))
    else:
        def walk(d):
            for n, v in (d or {}).items():
                allp.append((n, v.get("version", ""), "dev" if v.get("dev") else "prod")); walk(v.get("dependencies"))
        walk(data.get("dependencies"))
        ver = {n: v for n, v, _ in allp}
        for n in sorted(load(os.path.join(base, "package.json")).get("dependencies", {}) or {}):
            direct.append((n, ver.get(n, "?")))
print("S|%d|%d" % (sum(1 for x in allp if x[2] == "prod"), sum(1 for x in allp if x[2] == "dev")))
for n, v in direct: print("D|%s|%s" % (n, v))
for n, v, t in sorted(set(allp)): print("A|%s|%s|%s" % (n, v, t))
'

section_projects() {
  h2 "$(m s_projects)"
  local k
  for k in $SEARCH_DIRS; do share_skip "$k" in && continue; [[ -d "$k" ]] && ROOTS+=("$k"); done   # see lib/core.sh
  ((${#ROOTS[@]})) || { out "$(m no_dirs "$SEARCH_DIRS")"; return; }
  out "$(m dirs_searched "${ROOTS[*]}")"
  [[ -n "$C" ]] || out "_$(m note_dirs_nosudo)_"
  local prune=( \( -name node_modules -o -name vendor -o -name .cache -o -name __pycache__ \) -prune -o )

  h3 "$(m h3_git)"
  local repos=() g d br co dt ch r st tb tc tu untrusted=0
  mapfile -t repos < <(find "${ROOTS[@]}" -xdev -maxdepth 6 "${prune[@]}" -name .git -print 2>/dev/null | sort)
  if ((${#repos[@]} == 0)); then out "$(m none)"
  else
    header "$(m h_directory)" "$(m h_branch)" "Commit" "$(m h_date)" "$(m h_changed)" "origin"
    for g in "${repos[@]}"; do
      d="${g%/.git}"; br=""; co=""; dt=""; ch=""; r=""
      if ! has git; then :
      elif git_trusted "$d"; then
        br="$(git_safe "$d" rev-parse --abbrev-ref HEAD)"; co="$(git_safe "$d" rev-parse --short HEAD)"
        dt="$(git_safe "$d" log -1 --format=%cs)"; r="$(git_safe "$d" remote get-url origin)"
        st="$(git_safe "$d" status --porcelain --untracked-files=no --ignore-submodules=all)" && ch="$(grep -c . <<<"$st")"
      else
        untrusted=1   # another account can change this repository: plain text only, git is not run
      fi
      IFS='|' read -r tb tc tu <<<"$(git_text "$d")"   # fills in whatever git did not give
      br="${br:-$tb}"; co="${co:-$tc}"; r="${r:-$tu}"
      r="$(mask_repo_url "$r")"   # owner and groups shortened
      row "$d" "$br" "$co" "$dt" "$ch" "$r"
      [[ "$ch" =~ ^[0-9]+$ ]] && (( ch > 0 )) && finding INFO f_git_dirty "$d" "$ch"
    done
    (( untrusted )) && { out ""; out "_$(m note_git_untrusted)_"; }
  fi
  for r in "${WEBROOTS[@]}"; do
    find "$r" -maxdepth 3 -name .git 2>/dev/null | grep -q . && finding WARN f_git_webroot "$r"
  done

  h3 "$(m h3_lockfiles)"
  local locks=() f res lp ld eco
  mapfile -t locks < <(find "${ROOTS[@]}" -xdev -maxdepth 6 "${prune[@]}" -type f \( -name composer.lock -o -name package-lock.json \
    -o -name yarn.lock -o -name pnpm-lock.yaml -o -name poetry.lock -o -name Pipfile.lock -o -name requirements.txt \
    -o -name go.sum -o -name Cargo.lock -o -name Gemfile.lock \) -print 2>/dev/null | sort)
  ((${#locks[@]})) || out "$(m none)"
  for f in "${locks[@]}"; do
    case "$f" in
      */composer.lock|*/package-lock.json)
        has python3 || { out "- \`$(code "$f")\` — $(m no_python)"; continue; }
        res="$(t 30 python3 -I -c "$PY_LOCK" "$f" 2>/dev/null)"   # -I: no modules from the current directory
        [[ -n "$res" ]] || { out "- \`$(code "$f")\` — $(m read_error)"; continue; }
        IFS='|' read -r _ lp ld <<<"$(grep -m1 '^S|' <<<"$res")"
        out ""; out "**\`$(code "$f")\`** — $(m lock_counts "$lp" "$ld")"; out ""
        header "$(m h_direct_dep)" "$(m h_version)"
        grep '^D|' <<<"$res" | while IFS='|' read -r _ n v; do row "$n" "$v"; done
        appx ""; appx "### $(md "$f")"; appx ""
        grep '^A|' <<<"$res" | awk -F'|' '{ print $2 " " $3 " (" $4 ")" }' | block_to "$APPENDIX"
        eco=Packagist; [[ "$f" == */package-lock.json ]] && eco=npm
        grep '^A|' <<<"$res" | awk -F'|' -v e="$eco" -v g="$f" '$3 != "" { v = $3; sub(/^v/, "", v); print e "|" $2 "|" v "|" g ($4 == "dev" ? " (dev)" : "") }' >> "$INVENTORY"
        ;;
      *) out "- \`$(code "$f")\` — $(m lock_unsupported)" ;;
    esac
  done

  h3 "$(m h3_env)"
  local envs=() own perm target note gate gd gm g
  mapfile -t envs < <(find "${ROOTS[@]}" -xdev -maxdepth 6 "${prune[@]}" \( -type f -o -type l \) -name '.env*' \
    ! -name '*.example' ! -name '*.sample' ! -name '*.dist' ! -name '*.template' -print 2>/dev/null | sort)
  if ((${#envs[@]} == 0)); then out "$(m none)"
  else
    header "$(m h_file)" "$(m h_owner)" "$(m h_mode)" "$(m h_notes)"
    for f in "${envs[@]}"; do
      note=""; [[ -L "$f" ]] && note="→ $(readlink "$f")"
      own="$(stat -L -c '%U:%G' "$f" 2>/dev/null)"; perm="$(stat -L -c '%a' "$f" 2>/dev/null)"
      gate=""
      if [[ "$perm" =~ ^[0-7]+$ ]] && (( 8#$perm & 8#044 )); then   # others or the group may read it: can they get there?
        IFS='|' read -r gate gd gm <<<"$(path_gate "$f")"
        [[ -z "$gate" ]] || note+="${note:+; }$(gate_note "$gate" "$gd" "$gm")"
      fi
      row "$f" "${own:-?}" "${perm:-?}" "$note"
      [[ "$perm" =~ ^[0-7]+$ ]] && (( 8#$perm & 8#004 )) && [[ -z "$gate" ]] && finding WARN f_env_world "$f" "$perm"
      target="$(readlink -f "$f")"
      for r in "${WEBROOTS[@]}"; do
        [[ "$f" == "$r"/* || "$target" == "$r"/* ]] && finding CRIT f_env_webroot "$f" "$r"
      done
    done
  fi

  h3 "$(m h3_keys)"
  local places=("${ROOTS[@]}") s keys=() sshd=()
  for s in /etc/nginx/ssl /etc/ssl/private /etc/letsencrypt/archive; do share_skip "$s" in || { [[ -d "$s" ]] && places+=("$s"); }; done
  share_skip /root || sshd+=(/root/.ssh)
  if ! share_skip /home; then for s in /home/*; do share_skip "$s" || sshd+=("$s/.ssh"); done; fi   # /home/*: names only
  mapfile -t keys < <( { {
    ((${#places[@]})) && find "${places[@]}" -xdev -maxdepth 6 "${prune[@]}" -type f \( -name '*.key' -o -name '*.p12' -o -name '*.pfx' -o -name '*.jks' \
      -o -name 'id_rsa' -o -name 'id_dsa' -o -name 'id_ecdsa' -o -name 'id_ed25519' -o -name 'id_*_sk' -o -name '*privkey*.pem' -o -name '*private*.pem' \) -print0 2>/dev/null
    for s in "${sshd[@]}"; do
      [[ -d "$s" ]] && find "$s" -maxdepth 1 -type f ! -name '*.pub' ! -name 'known_hosts*' ! -name 'authorized_keys*' \
        ! -name config ! -name environment ! -name rc -print0 2>/dev/null
    done
  } | while IFS= read -r -d '' f; do echo "${f//[$'\n|']/?}|$(stat -c '%U:%G|%a' -- "$f" 2>/dev/null)"; done   # newline, | → ?
    cf keys_perm.txt && cat "$C/keys_perm.txt"   # root-only places, from the collector
  } | awk -F'|' '!($1 in b) || b[$1] !~ /[|][^|]+[|]/ { b[$1] = $0 } END { for (k in b) print b[k] }' | sort )   # entry with owner/mode wins
  if ((${#keys[@]} == 0)); then out "$(m none_or_hidden)"
  else
    header "$(m h_file)" "$(m h_owner)" "$(m h_mode)" "$(m h_notes)"
    for e in "${keys[@]}"; do
      IFS='|' read -r f own perm <<<"$e"
      gate=""; note=""
      if [[ "$perm" =~ ^[0-7]+$ ]] && (( 8#$perm & 8#044 )); then
        IFS='|' read -r gate gd gm <<<"$(path_gate "$f")"
        [[ -z "$gate" ]] || note="$(gate_note "$gate" "$gd" "$gm")"
      fi
      row "$f" "${own:-?}" "${perm:-?}" "$note"
      [[ "$perm" =~ ^[0-7]+$ ]] || continue
      if (( 8#$perm & 8#004 )) && [[ -z "$gate" ]]; then finding CRIT f_key_world "$f" "$perm"
      else   # who else reads it: the group that gets through the directories, or the key's group if it gets there
        g=""
        if (( 8#$perm & 8#004 )) && [[ "$gate" != - ]]; then g="$gate"
        elif (( 8#$perm & 8#040 )) && [[ -z "$gate" || "$gate" == "${own#*:}" ]]; then g="${own#*:}"; fi
        [[ -n "$g" && "$g" != ssl-cert ]] && finding WARN f_key_group "$f" "$g" "$perm"
      fi
    done
  fi
}
