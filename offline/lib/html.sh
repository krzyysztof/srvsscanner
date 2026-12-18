# lib/html.sh — the report as one HTML page, made from the finished Markdown: after the secret filter and the
# anonymization, so the page holds nothing the .md does not. Every text from the .md is escaped; the page has no scripts,
# links nowhere outside itself and loads nothing (its CSP says so too, in case an escape were ever missed).
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/ (html_*).
#
# The awk below must also run on mawk 1.3.3 and busybox awk: no {n,m} in regexes, no gensub, no match() with an array.
# Texts come in through ENVIRON (awk -v would read backslashes as escapes). Every step is linear in the line length:
# a 100 000-character line from a hostile file name must not stall the report.

md_to_html() {   # FILE CRIT WARN INFO OK SKIPPED(0|1) → the page on stdout. FILE: the finished report (.md)
  printf '<!DOCTYPE html>\n<html lang="%s">\n<head>\n%s\n' "$LANG_CODE" "$HTML_HEAD"
  H_N_CRIT="$2" H_N_WARN="$3" H_N_INFO="$4" H_N_OK="$5" H_SKIPPED="$6" H_PARTIAL="$([[ -n "$C" ]] && echo 0 || echo 1)" \
  H_L_CRIT="$(m lvl_CRIT)" H_L_WARN="$(m lvl_WARN)" H_L_INFO="$(m lvl_INFO)" H_L_OK="$(m lvl_OK)" \
  H_FLABEL="$(m findings_label)" H_APPX="$(m appendix)" \
  H_KICKER="${M[html_kicker]-}" H_SKIP="${M[html_skip]-}" H_TOC="${M[html_toc]-}" H_TOTOP="${M[html_totop]-}" \
  H_TOFIX="${M[html_tofix]-}" H_TOFIX_SR="${M[html_tofix_sr]-}" H_INFOS="${M[html_infos]-}" H_OKS="${M[html_oks]-}" \
  H_SKIPS="${M[html_skips]-}" H_SHOW="${M[html_show]-}" H_LINE1="${M[html_line1]-}" H_LINE2="${M[html_line2]-}" \
  H_LINE5="${M[html_line5]-}" H_V_CRIT_H="${M[html_v_crit_h]-}" H_V_CRIT="${M[html_v_crit]-}" \
  H_V_WARN_H="${M[html_v_warn_h]-}" H_V_WARN="${M[html_v_warn]-}" H_V_OK_H="${M[html_v_ok_h]-}" H_V_OK="${M[html_v_ok]-}" \
  H_V_PARTIAL="${M[html_v_partial]-}" H_FOOTER="${M[html_footer]-}" \
    awk "$HTML_AWK" "$1"
}

read -r -d '' HTML_HEAD <<'HTML' || :
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<meta name="referrer" content="no-referrer">
<meta name="robots" content="noindex, nofollow">
<meta name="color-scheme" content="light dark">
<style>
:root {
  --bg: #ffffff; --surface: #f5f7fa; --surface-2: #eaeef3; --border: #d6dce4;
  --text: #1a1f26; --muted: #56606b; --link: #1d5fc4; --focus: #1d5fc4;
  --crit: #b42318; --crit-bg: #fef3f2; --crit-bd: #f5a8a0;
  --warn: #8f3b0b; --warn-bg: #fffaeb; --warn-bd: #f5c467;
  --info: #175cd3; --info-bg: #eff8ff; --info-bd: #93c5fd;
  --ok:   #067647; --ok-bg:   #ecfdf3; --ok-bd:   #8bd9ae;
  --s1: 4px; --s2: 8px; --s3: 12px; --s4: 16px; --s5: 24px; --s6: 32px; --s7: 48px;
  --radius: 8px;
  --mono: ui-monospace, SFMono-Regular, "DejaVu Sans Mono", Menlo, Consolas, monospace;
  color-scheme: light dark;
}
/* dark theme on screen only: print always uses the light colours */
@media screen and (prefers-color-scheme: dark) {
  :root {
    --bg: #0e1116; --surface: #161b22; --surface-2: #202731; --border: #2e3642;
    --text: #e6e9ee; --muted: #9ba6b4; --link: #7fb3ff; --focus: #7fb3ff;
    --crit: #ff8f86; --crit-bg: #2b1517; --crit-bd: #7c2d2a;
    --warn: #fcc66f; --warn-bg: #2a2113; --warn-bd: #77591e;
    --info: #86c3ff; --info-bg: #12213a; --info-bd: #29507e;
    --ok:   #74dca0; --ok-bg:   #102a1c; --ok-bd:   #22603e;
  }
}
* { box-sizing: border-box; }
html { -webkit-text-size-adjust: 100%; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 16px/1.55 system-ui, -apple-system, "Segoe UI", Roboto, Ubuntu, "Noto Sans", sans-serif; }
.wrap { max-width: 76rem; margin: 0 auto; padding: 0 var(--s5); }
a { color: var(--link); text-underline-offset: 2px; }
a:focus-visible, summary:focus-visible { outline: 3px solid var(--focus); outline-offset: 2px; border-radius: 4px; }
.vh { position: absolute; width: 1px; height: 1px; overflow: hidden; clip: rect(0 0 0 0); white-space: nowrap; }
.skip { position: absolute; left: -999px; top: var(--s2); background: var(--bg); padding: var(--s2) var(--s3); z-index: 10; }
.skip:focus { left: var(--s2); }

/* header */
header.top { background: var(--surface); border-bottom: 1px solid var(--border); padding: var(--s6) 0 var(--s5); }
.kicker { margin: 0; color: var(--muted); font-size: .875rem; }
h1 { margin: var(--s1) 0 var(--s4); font-size: 1.75rem; line-height: 1.25; overflow-wrap: anywhere; }
.meta { display: flex; flex-wrap: wrap; gap: var(--s3) var(--s6); margin: 0; }
.meta dt { color: var(--muted); font-size: .8125rem; }
.meta dd { margin: 0; font-weight: 600; }

/* page + table of contents: a small box with the sections in columns */
main.wrap { padding-top: var(--s5); padding-bottom: var(--s7); }
.toc { border: 1px solid var(--border); border-radius: var(--radius); background: var(--surface); padding: var(--s2) var(--s4) var(--s3); margin: 0 0 var(--s6); }
.toc-title { font-size: .75rem; font-weight: 600; text-transform: uppercase; letter-spacing: .06em; color: var(--muted); margin: 0 0 var(--s1); }
.toc ol { list-style: none; margin: 0; padding: 0; columns: 4 8.5rem; column-gap: var(--s4); }   /* 4 columns, 2 on a phone */
.toc li { break-inside: avoid; }
.toc a { display: flex; align-items: center; gap: var(--s2); padding: 3px 0; text-decoration: none; color: var(--text); font-size: .875rem; line-height: 1.35; }
.toc a:hover .name { text-decoration: underline; }
.toc .cnt { margin-left: auto; font-size: .75rem; font-weight: 700; color: var(--muted); font-variant-numeric: tabular-nums; }
.totop { position: fixed; right: var(--s4); bottom: var(--s4); padding: var(--s2) var(--s3); border-radius: 999px;
  background: var(--surface); border: 1px solid var(--border); color: var(--text); text-decoration: none; font-size: .875rem;
  box-shadow: 0 2px 8px rgb(0 0 0 / .12); }
.dot { width: .625rem; height: .625rem; border-radius: 50%; flex: none; border: 2px solid var(--muted); }   /* hollow = no findings */
.dot.crit { background: var(--crit); border-color: var(--crit); } .dot.warn { background: var(--warn); border-color: var(--warn); }
.dot.info { background: var(--info); border-color: var(--info); } .dot.ok { background: var(--ok); border-color: var(--ok); }

/* headings, sections */
main section { scroll-margin-top: var(--s4); }
h2 { font-size: 1.375rem; line-height: 1.3; margin: 0 0 var(--s4); }
h3 { font-size: 1.0625rem; margin: var(--s5) 0 var(--s3); }
.sec { padding-top: var(--s6); margin-top: var(--s6); border-top: 1px solid var(--border); }
p { margin: 0 0 var(--s3); }

/* overview */
.verdict { border-radius: var(--radius); padding: var(--s4) var(--s5); border: 1px solid; font-size: 1.0625rem; margin: 0 0 var(--s5); }
.verdict.crit { background: var(--crit-bg); border-color: var(--crit-bd); }
.verdict.warn { background: var(--warn-bg); border-color: var(--warn-bd); }
.verdict.ok   { background: var(--ok-bg);   border-color: var(--ok-bd); }
.tiles { list-style: none; padding: 0; margin: 0 0 var(--s5); display: grid; grid-template-columns: repeat(auto-fit, minmax(8.5rem, 1fr)); gap: var(--s3); }
.tile { border: 1px solid var(--border); border-top: 4px solid; border-radius: var(--radius); padding: var(--s3) var(--s4); }
.tile.crit { border-top-color: var(--crit); } .tile.warn { border-top-color: var(--warn); }
.tile.info { border-top-color: var(--info); } .tile.ok { border-top-color: var(--ok); }
.tile .n { display: block; font-size: 2rem; font-weight: 700; line-height: 1.1; font-variant-numeric: tabular-nums; }
.tile .l { color: var(--muted); font-size: .875rem; }
.tile.zero { border-top-color: var(--border); } .tile.zero .n { color: var(--muted); }

/* findings */
.findings { list-style: none; margin: 0 0 var(--s4); padding: 0; display: grid; gap: var(--s2); }
.f { display: grid; grid-template-columns: 7.5rem minmax(0, 1fr); gap: var(--s1) var(--s3); align-items: baseline;
  padding: var(--s3) var(--s4); border: 1px solid var(--border); border-left: 4px solid; border-radius: var(--radius); overflow-wrap: anywhere; }
.f.crit { border-left-color: var(--crit); background: var(--crit-bg); }
.f.warn { border-left-color: var(--warn); background: var(--warn-bg); }
.f.info { border-left-color: var(--info); }
.f.ok   { border-left-color: var(--ok); }
.f .where { grid-column: 2; font-size: .8125rem; }
.badge { justify-self: start; display: inline-block; font-size: .6875rem; font-weight: 700; letter-spacing: .04em; line-height: 1.6;
  padding: 0 8px; border-radius: 999px; border: 1px solid; white-space: nowrap; }
.badge.crit { color: var(--crit); border-color: var(--crit-bd); background: var(--crit-bg); }
.badge.warn { color: var(--warn); border-color: var(--warn-bd); background: var(--warn-bg); }
.badge.info { color: var(--info); border-color: var(--info-bd); background: var(--info-bg); }
.badge.ok   { color: var(--ok);   border-color: var(--ok-bd);   background: var(--ok-bg); }
h2 .badge { font-size: .75rem; margin-left: var(--s2); vertical-align: middle; position: relative; top: -2px; }

/* collapsibles, notes */
details.more { margin: 0 0 var(--s3); border: 1px solid var(--border); border-radius: var(--radius); }
details.more > summary { cursor: pointer; padding: var(--s3) var(--s4); font-weight: 600; }
details.more[open] > summary { border-bottom: 1px solid var(--border); }
details.more > .findings { padding: var(--s3) var(--s4); margin: 0; }
details.code { margin: 0 0 var(--s4); }
details.code > summary { cursor: pointer; color: var(--link); padding: var(--s1) 0; }
details.code > pre { margin-top: var(--s2); }
.note { background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius); padding: var(--s3) var(--s4); margin: 0 0 var(--s4); }
.note h3 { margin: 0 0 var(--s2); font-size: 1rem; }
.note ul { margin: 0; padding-left: 1.25rem; }
.muted { color: var(--muted); font-size: .9375rem; font-style: italic; }

/* tables, code */
.tbl { overflow-x: auto; border: 1px solid var(--border); border-radius: var(--radius); margin: 0 0 var(--s4); }
table { border-collapse: collapse; width: 100%; font-size: .9375rem; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { background: var(--surface); font-weight: 600; font-size: .8125rem; color: var(--muted); white-space: nowrap; }
tr:last-child td { border-bottom: 0; }
td { overflow-wrap: break-word; }
td.nw { white-space: nowrap; }
table.kv td:first-child { color: var(--muted); width: 36%; }
td.num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
code { font-family: var(--mono); font-size: .875em; background: var(--surface-2); padding: 1px 5px; border-radius: 4px; overflow-wrap: anywhere; }
pre { font: .8125rem/1.5 var(--mono); background: var(--surface); border: 1px solid var(--border); border-radius: var(--radius);
  padding: var(--s3) var(--s4); overflow-x: auto; margin: 0 0 var(--s4); }
pre code { background: none; padding: 0; font-size: inherit; overflow-wrap: normal; }
.label { margin: var(--s4) 0 var(--s2); }

footer { border-top: 1px solid var(--border); background: var(--surface); color: var(--muted); font-size: .875rem; padding: var(--s5) 0 var(--s7); }
footer p { margin: 0 0 var(--s1); }

@media (max-width: 40rem) {
  .wrap { padding: 0 var(--s4); }
  h1 { font-size: 1.5rem; }
  .f { grid-template-columns: minmax(0, 1fr); }
  .f .where { grid-column: 1; }
}

/* print */
@page { margin: 14mm 14mm 16mm; }
@media print {
  body { font-size: 10pt; }
  .skip, .totop { display: none; }
  header.top { padding: 0 0 var(--s4); background: none; }
  a { color: inherit; text-decoration: none; }
  h2, h3, .label { break-after: avoid; break-inside: avoid; }
  /* Firefox ignores break-after: avoid — a heading needs room for itself and ~5 lines, or it moves to the next page */
  h2::after, h3::after, .label::after { content: ""; display: block; height: 5em; margin-bottom: -5em; }
  .f, tr, .tile, .verdict, .note { break-inside: avoid; }
  pre { white-space: pre-wrap; overflow-wrap: anywhere; }
  .tbl { overflow: visible; }
  * { -webkit-print-color-adjust: exact; print-color-adjust: exact; }
}
</style>
HTML

# The report's shape (build_report): "# title", header table, notice (not on the page), "## summary" with one "###" group
# per level that has findings (CRIT, WARN, INFO, OK — the counts come from build_report, not from the labels, which the
# anonymization may change) and the skipped checks, then "## sections", then "## appendix".
read -r -d '' HTML_AWK <<'AWK' || :
function out(s) { printf "%s", s }
function esc(s) {
  gsub(/&/, "\\&amp;", s); gsub(/</, "\\&lt;", s); gsub(/>/, "\\&gt;", s); gsub(/"/, "\\&quot;", s); gsub(/'/, "\\&#39;", s)
  return s
}
function put(s, a, b) { if (b >= a) out(esc(substr(s, a, b - a + 1))) }
function trim(s) { sub(/^[ \t]+/, "", s); sub(/[ \t]+$/, "", s); return s }
function fill(f, a,    i) { i = index(f, "%s"); return i ? substr(f, 1, i - 1) a substr(f, i + 2) : f }
function plural(n,    d, h) {   # 1 / 2–4 except 12–14 / the rest: right for Polish, and for English with two equal forms
  d = n % 10; h = n % 100
  if (n == 1) return ENVIRON["H_LINE1"]
  return (d >= 2 && d <= 4 && (h < 12 || h > 14)) ? ENVIRON["H_LINE2"] : ENVIRON["H_LINE5"]
}
function blank(l) { return l ~ /^[ \t]*$/ }
function fence(l) { return l ~ /^```/ }
function blockstart(l) { return blank(l) || fence(l) || l ~ /^#+ / || l ~ /^\|/ || l ~ /^- / || l ~ /^> / }

# --- inline: \-escapes, `code`, **strong** (not nested); everything else is text ---
function inl(s) { span(s, 1, length(s), 1) }
function span(s, a, b, strong,    i, st, c, j, k, nocl) {
  i = a; st = a; nocl = 0
  while (i <= b) {
    c = substr(s, i, 1)
    if (c == "\\") {
      if (i < b && index(PUN, substr(s, i + 1, 1))) { put(s, st, i - 1); out(esc(substr(s, i + 1, 1))); i += 2; st = i }
      else i++
      continue
    }
    if (c == "`") {   # code span: up to the next backtick; inside, the text as it is
      for (j = i + 1; j <= b && substr(s, j, 1) != "`"; j++) ;
      if (j <= b) { put(s, st, i - 1); out("<code>" esc(codetext(substr(s, i + 1, j - i - 1))) "</code>"); i = j + 1; st = i }
      else i++   # no backtick after it: none to look for later either
      continue
    }
    if (c == "*" && strong) {
      for (k = i; k <= b && substr(s, k, 1) == "*"; k++) ;
      if (k - i == 2 && !nocl && k <= b && substr(s, k, 1) != " ") {
        j = closer(s, k, b)
        if (j) { put(s, st, i - 1); out("<strong>"); span(s, k, j - 1, 0); out("</strong>"); i = j + 2; st = i; continue }
        nocl = 1   # nothing up to the end closes it: no later ** can be closed either
      }
      i = k; continue
    }
    i++
  }
  put(s, st, b)
}
function closer(s, j, b,    c, m) {   # position of the ** that closes one opened before j, or 0
  while (j <= b) {
    c = substr(s, j, 1)
    if (c == "\\") { j += 2; continue }
    if (c == "`") { for (m = j + 1; m <= b && substr(s, m, 1) != "`"; m++) ; j = (m <= b) ? m + 1 : j + 1; continue }
    if (c == "*") {
      for (m = j; m <= b && substr(s, m, 1) == "*"; m++) ;
      if (m - j == 2 && substr(s, j - 1, 1) != " ") return j
      j = m; continue
    }
    j++
  }
  return 0
}
function codetext(t,    n) {   # one space on each side of a code span is padding
  n = length(t)
  if (n > 2 && substr(t, 1, 1) == " " && substr(t, n, 1) == " " && t ~ /[^ ]/) t = substr(t, 2, n - 2)
  return t
}
function plain(s,    i, n, c, r) {   # a short text (title, date) without Markdown escapes, for <title>
  if (length(s) > 300) s = substr(s, 1, 300)
  n = length(s); r = ""
  for (i = 1; i <= n; i++) {
    c = substr(s, i, 1)
    if (c == "\\" && i < n && index(PUN, substr(s, i + 1, 1))) { i++; c = substr(s, i, 1) }
    r = r c
  }
  return r
}

# --- blocks ---
function cells(l, A,    n, i, c, st, len, r) {   # a table row → A[1..n]; "\|" stays inside its cell
  split("", A); n = 0; len = length(l)
  i = (substr(l, 1, 1) == "|") ? 2 : 1; st = i
  while (i <= len) {
    c = substr(l, i, 1)
    if (c == "\\") { i += 2; continue }
    if (c == "|") { A[++n] = trim(substr(l, st, i - st)); st = i + 1 }
    i++
  }
  if (st <= len) { r = trim(substr(l, st)); if (r != "") A[++n] = r }
  return n
}
function tdclass(t) {
  if (t ~ /^[0-9]+$/) return " class=\"num nw\""
  if (t !~ /[ \t]/ && length(t) <= 24) return " class=\"nw\""
  return ""
}
function table(a, b,    n, m, i, k) {
  n = cells(L[a], H)
  i = a + 1
  if (i <= b && L[i] ~ /^\|[ \t]*:?-/) i++
  out("<div class=\"tbl\"><table" (n == 2 ? " class=\"kv\"" : "") ">\n<thead><tr>")
  for (k = 1; k <= n; k++) { out("<th>"); inl(H[k]); out("</th>") }
  out("</tr></thead>\n<tbody>\n")
  for (; i <= b; i++) {
    m = cells(L[i], R)
    out("<tr>")
    for (k = 1; k <= m; k++) { out("<td" tdclass(R[k]) ">"); inl(R[k]); out("</td>") }
    out("</tr>\n")
  }
  out("</tbody></table></div>\n")
}
function code(a, b, fold,    i, n) {   # lines a..b of a ``` block; long ones, and all in the appendix, folded
  n = b - a + 1; if (n < 0) n = 0
  if (n > 30) fold = 1
  if (fold) out("<details class=\"code\">\n<summary>" esc(fill(ENVIRON["H_SHOW"], n " " plural(n))) "</summary>\n")
  out("<pre><code>")
  for (i = a; i <= b; i++) out(esc(L[i]) (i < b ? "\n" : ""))
  out("</code></pre>\n")
  if (fold) out("</details>\n")
}
function render(a, b, appx,    i, j, l, n) {   # Markdown lines a..b → HTML
  i = a
  while (i <= b) {
    l = L[i]
    if (blank(l)) { i++; continue }
    if (fence(l)) {
      for (j = i + 1; j <= b && L[j] !~ /^```[ \t]*$/; j++) ;
      code(i + 1, (j <= b ? j : b + 1) - 1, appx); i = j + 1; continue
    }
    if (l ~ /^#+ /) {
      n = index(l, " "); out(n > 4 ? "<h4>" : "<h3>"); inl(trim(substr(l, n + 1))); out(n > 4 ? "</h4>\n" : "</h3>\n"); i++; continue
    }
    if (l ~ /^\|/) { for (j = i; j <= b && L[j] ~ /^\|/; j++) ; table(i, j - 1); i = j; continue }
    if (l == FLABEL) {   # the section's own list of findings: already at the top of the section
      for (j = i + 1; j <= b && blank(L[j]); j++) ;
      for (; j <= b && L[j] ~ /^- /; j++) ;
      i = j; continue
    }
    if (l ~ /^- /) {
      out("<ul>\n")
      for (; i <= b && L[i] ~ /^- /; i++) { out("<li>"); inl(substr(L[i], 3)); out("</li>\n") }
      out("</ul>\n"); continue
    }
    for (j = i + 1; j <= b && !blockstart(L[j]); j++) ;
    para(i, j - 1); i = j
  }
}
function para(a, b,    i, l, n) {
  l = L[a]; n = length(l)
  if (a == b && n > 2 && substr(l, 1, 1) == "_" && substr(l, n, 1) == "_") {   # a note: _…_
    out("<p class=\"muted\">"); inl(substr(l, 2, n - 2)); out("</p>\n"); return
  }
  if (substr(l, 1, 2) == "> ") l = substr(l, 3)
  out(substr(l, 1, 2) == "**" ? "<p class=\"label\">" : "<p>")
  for (i = a; i <= b; i++) { if (i > a) out("\n"); inl(i == a ? l : L[i]) }
  out("</p>\n")
}

# --- findings ---
function fitem(f, where,    c) {
  c = CL[FLV[f]]
  out("<li class=\"f " c "\"><span class=\"badge " c "\">" esc(LBL[FLV[f]]) "</span><span>"); inl(FTX[f]); out("</span>")
  if (where && FSEC[f] != "") {
    if (FSEC[f] in SID) { out("<a class=\"where\" href=\"#s" SID[FSEC[f]] "\">→ "); inl(FSEC[f]); out("</a>") }
    else { out("<span class=\"where\">"); inl(FSEC[f]); out("</span>") }
  }
  out("</li>\n")
}
function more(lv, fmt,    f, n) {   # INFO and OK: folded
  n = 0; for (f = 1; f <= nf; f++) if (FLV[f] == lv) n++
  if (!n) return
  out("<details class=\"more\">\n<summary>" esc(fill(fmt, n)) "</summary>\n<ol class=\"findings\">\n")
  for (f = 1; f <= nf; f++) if (FLV[f] == lv) fitem(f, 1)
  out("</ol>\n</details>\n")
}
function worst(k,    j) { for (j = 1; j <= 4; j++) if (SC[k, LV[j]] > 0) return LV[j]; return "" }
function lastpos(s, p,    base, t, i, r) {   # the last p in s, looked for in the last 300 characters only
  base = length(s) - 300; if (base < 0) base = 0
  t = substr(s, base + 1); r = 0
  while ((i = index(t, p)) > 0) { r = base + i; base += i; t = substr(t, i + 1) }
  return r
}

BEGIN {
  PUN = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"   # what a backslash escapes in Markdown
  split("CRIT WARN INFO OK", LV, " ")
  CL["CRIT"] = "crit"; CL["WARN"] = "warn"; CL["INFO"] = "info"; CL["OK"] = "ok"
  for (k = 1; k <= 4; k++) { LBL[LV[k]] = ENVIRON["H_L_" LV[k]]; CNT[LV[k]] = ENVIRON["H_N_" LV[k]] + 0 }
  FLABEL = "**" ENVIRON["H_FLABEL"] ":**"
}
{ L[++N] = $0 }
END {
  for (i = 1; i <= N; i++) {
    if (fence(L[i])) { for (i++; i <= N && L[i] !~ /^```[ \t]*$/; i++) ; continue }   # "## " in a code block is text
    if (!T && L[i] ~ /^# /) T = i; else if (L[i] ~ /^## /) H2[++nh] = i
  }
  OV = nh ? H2[1] : 0; last = nh
  if (nh > 1 && substr(L[H2[nh]], 4) == ENVIRON["H_APPX"]) { AH = H2[nh]; last = nh - 1 }
  for (k = 2; k <= last; k++) { ST[++ns] = substr(L[H2[k]], 4); SH[ns] = H2[k]; if (!(ST[ns] in SID)) SID[ST[ns]] = ns }

  for (i = T + 1; OV && i < OV; i++)   # header table: date, scanner, mode, duration
    if (L[i] ~ /^\|/ && L[i] !~ /^\|[ \t]*:?-/ && cells(L[i], R) >= 2 && R[1] R[2] != "") { MK[++nm] = R[1]; MV[nm] = R[2] }

  for (k = 1; k <= 4; k++) if (CNT[LV[k]] > 0) ORD[++nl] = LV[k]
  e = ns ? SH[1] - 1 : (AH ? AH - 1 : N)
  for (i = OV + 1; OV && i <= e; i++) {   # summary: "- text _(section)_" under each level, then the skipped checks
    l = L[i]
    if (l ~ /^### /) { g++; cur = (g <= nl) ? ORD[g] : (ENVIRON["H_SKIPPED"] == "1" ? "SKIP" : ""); continue }
    if (cur == "" || l !~ /^- /) continue
    t = substr(l, 3)
    if (cur == "SKIP") { SK[++nsk] = t; continue }
    sec = ""
    if (substr(t, length(t) - 1) == ")_" && (p = lastpos(t, " _(")) > 0) { sec = substr(t, p + 3, length(t) - p - 4); t = substr(t, 1, p - 1) }
    FTX[++nf] = t; FLV[nf] = cur; FSEC[nf] = sec
    if (sec in SID) { k = SID[sec]; SF[k, ++SN[k]] = nf; SC[k, cur]++ }
  }

  title = T ? substr(L[T], 3) : ""
  date = nm ? MV[1] : ""; sub(/ .*/, "", date)
  out("<title>" esc(plain(title)) (date != "" ? " — " esc(plain(date)) : "") "</title>\n</head>\n<body>\n")
  out("<a class=\"skip\" href=\"#ov\">" esc(ENVIRON["H_SKIP"]) "</a>\n\n<header class=\"top\" id=\"top\">\n<div class=\"wrap\">\n")
  out("<p class=\"kicker\">" esc(ENVIRON["H_KICKER"]) "</p>\n<h1>"); inl(title); out("</h1>\n")
  if (nm) {
    out("<dl class=\"meta\">\n")
    for (k = 1; k <= nm; k++) { out("<div><dt>"); inl(MK[k]); out("</dt><dd>"); inl(MV[k]); out("</dd></div>\n") }
    out("</dl>\n")
  }
  out("</div>\n</header>\n\n<main id=\"main\" class=\"wrap\">\n")

  if (ns || AH) {   # contents: a dot for the worst level found in the section (hollow: none), and the number to fix
    out("<nav class=\"toc\" aria-labelledby=\"toc-title\" id=\"toc\">\n<p class=\"toc-title\" id=\"toc-title\">" esc(ENVIRON["H_TOC"]) "</p>\n<ol>\n")
    for (k = 1; k <= ns; k++) {
      w = worst(k); n = SC[k, "CRIT"] + SC[k, "WARN"]
      out("<li><a href=\"#s" k "\"><span class=\"dot" (w != "" ? " " CL[w] : "") "\" aria-hidden=\"true\"></span><span class=\"name\">")
      inl(ST[k]); out("</span>")
      if (n) out("<span class=\"cnt\">" n "</span><span class=\"vh\">" esc(fill(ENVIRON["H_TOFIX_SR"], n)) "</span>")
      out("</a></li>\n")
    }
    if (AH) { out("<li><a href=\"#appx\"><span class=\"dot\" aria-hidden=\"true\"></span><span class=\"name\">"); inl(substr(L[AH], 4)); out("</span></a></li>\n") }
    out("</ol>\n</nav>\n")
  }

  if (OV) {
    out("\n<section id=\"ov\" aria-labelledby=\"ov-h\">\n<h2 id=\"ov-h\">"); inl(substr(L[OV], 4)); out("</h2>\n")
    if (CNT["CRIT"]) { v = "crit"; vh = ENVIRON["H_V_CRIT_H"]; vt = fill(ENVIRON["H_V_CRIT"], CNT["CRIT"]) }
    else if (CNT["WARN"]) { v = "warn"; vh = ENVIRON["H_V_WARN_H"]; vt = fill(ENVIRON["H_V_WARN"], CNT["WARN"]) }
    else { v = "ok"; vh = ENVIRON["H_V_OK_H"]; vt = ENVIRON["H_V_OK"] }
    if (ENVIRON["H_PARTIAL"] == "1") vt = vt " " ENVIRON["H_V_PARTIAL"]
    out("<p class=\"verdict " v "\"><strong>" esc(vh) "</strong> — " esc(vt) "</p>\n<ul class=\"tiles\">\n")
    for (k = 1; k <= 4; k++)
      out("<li class=\"tile " CL[LV[k]] (CNT[LV[k]] ? "" : " zero") "\"><span class=\"n\">" CNT[LV[k]] "</span><span class=\"l\">" esc(LBL[LV[k]]) "</span></li>\n")
    out("</ul>\n")
    n = 0; for (f = 1; f <= nf; f++) if (FLV[f] == "CRIT" || FLV[f] == "WARN") n++
    if (n) {
      out("<h3>" esc(fill(ENVIRON["H_TOFIX"], n)) "</h3>\n<ol class=\"findings\">\n")
      for (f = 1; f <= nf; f++) if (FLV[f] == "CRIT" || FLV[f] == "WARN") fitem(f, 1)
      out("</ol>\n")
    }
    more("INFO", ENVIRON["H_INFOS"]); more("OK", ENVIRON["H_OKS"])
    if (nsk) {
      out("<div class=\"note\">\n<h3>" esc(fill(ENVIRON["H_SKIPS"], nsk)) "</h3>\n<ul>")
      for (k = 1; k <= nsk; k++) { out("<li>"); inl(SK[k]); out("</li>") }
      out("</ul>\n</div>\n")
    }
    out("</section>\n")
  } else render(T + 1, N, 0)   # not the shape of our report: just the text

  for (k = 1; k <= ns; k++) {   # sections: their findings first (all levels, from the summary), then the text
    out("\n<section id=\"s" k "\" class=\"sec\" aria-labelledby=\"s" k "-h\">\n<h2 id=\"s" k "-h\">"); inl(ST[k])
    for (j = 1; j <= 4; j++) if (SC[k, LV[j]] > 0) out(" <span class=\"badge " CL[LV[j]] "\">" SC[k, LV[j]] " " esc(LBL[LV[j]]) "</span>")
    out("</h2>\n")
    if (SN[k]) { out("<ol class=\"findings\">\n"); for (j = 1; j <= SN[k]; j++) fitem(SF[k, j], 0); out("</ol>\n") }
    render(SH[k] + 1, (k < ns) ? SH[k + 1] - 1 : (AH ? AH - 1 : N), 0)
    out("</section>\n")
  }
  if (AH) {
    out("\n<section id=\"appx\" class=\"sec\" aria-labelledby=\"appx-h\">\n<h2 id=\"appx-h\">"); inl(substr(L[AH], 4)); out("</h2>\n")
    render(AH + 1, N, 1)
    out("</section>\n")
  }
  out("</main>\n\n<a class=\"totop\" href=\"#toc\">" esc(ENVIRON["H_TOTOP"]) "</a>\n\n<footer>\n<div class=\"wrap\">\n<p>")
  if (nm >= 2) { inl(MV[2]); out(" · ") }
  out(esc(ENVIRON["H_FOOTER"]) "</p>\n</div>\n</footer>\n</body>\n</html>\n")
}
AWK
