# lib/report.sh — appendix and report assembly.
# Part of srvsscanner.sh (sourced by it, runs as the calling user). No user-facing texts here: see lang/.

# --- appendix and report ----------------------------------------------------------------------------

appendix_packages() {
  has dpkg-query || return 0
  local rows eco
  rows="$(dpkg-query -W -f='${db:Status-Abbrev}|${source:Package}|${source:Version}|${Package}|${Version}\n' 2>/dev/null | grep '^ii')"
  appx ""; appx "### $(m appx_dpkg)"; appx ""
  awk -F'|' '{ print $4 " " $5 }' <<<"$rows" | sort | block_to "$APPENDIX"
  eco="$(os_ecosystem "$OS_ID" "$OS_VERSION" "$OS_NAME")"
  [[ -n "$eco" ]] && awk -F'|' -v e="$eco" '{ print e "|" $2 "|" $3 "|host" }' <<<"$rows" | sort -u >> "$INVENTORY"
}

build_report() {
  local secs="$1" file dir="" l lv txt sec f mdf htmlf="" base
  for f in "$FINDINGS" "$BODY" "$APPENDIX" "$SKIPPED"; do   # first: a control character could split a secret or an IP
    strip_ctl < "$f" > "$f.clean"; mv "$f.clean" "$f"
  done
  if [[ -n "$OUTPUT" ]]; then file="$OUTPUT"
  else
    dir="${REAL_HOME:-$HOME}/$(m report_dir)"
    mkdir -p "$dir" && chmod 700 "$dir"
    file="$dir/$(m report_prefix)-${HOST:0:3}-$(date +%Y-%m-%d-%H%M).md"
  fi
  mdf="$file"
  case "$FORMAT" in   # the HTML page is made from the finished .md; "html" alone keeps that .md only until the exit
    html) mdf="$TMPD/report.md"; htmlf="$file"; [[ -n "$OUTPUT" ]] || htmlf="${file%.md}.html" ;;
    both) base="$file"; [[ "${base,,}" =~ \.(md|html?)$ ]] && base="${base%.*}"; mdf="$base.md"; htmlf="$base.html" ;;
  esac
  local -A cnt=()
  for l in "${LEVELS[@]}"; do cnt[$l]="$(awk -F'\t' -v p="$l" '$1 == p' "$FINDINGS" | grep -c .)"; done
  local counts; counts="$(for l in "${LEVELS[@]}"; do printf '%s: %s · ' "$(m "lvl_$l")" "${cnt[$l]}"; done)"; counts="${counts% · }"
  local raw="$TMPD/report.raw"   # first the whole text: the domains in it are shortened everywhere
  {
    echo "# $(m report_title "$(mask_name "$HOST")")"
    echo
    echo "| | |"
    echo "| --- | --- |"
    echo "| $(m h_date) | $(date '+%Y-%m-%d %H:%M %Z') |"
    echo "| $(m r_scanner) | $SCANNER_NAME $VERSION ($LANG_CODE) |"
    echo "| $(m r_mode) | $([[ -n "$C" ]] && m mode_full || m mode_partial) |"
    echo "| $(m r_duration) | $secs s |"
    echo
    m report_notice; echo
    echo
    echo "## $(m summary)"
    echo
    echo "**$counts**"
    for l in "${LEVELS[@]}"; do
      (( ${cnt[$l]} > 0 )) || continue
      echo; echo "### $(m "lvl_$l")"; echo
      awk -F'\t' -v p="$l" '$1 == p { print "- " $3 " _(" $2 ")_" }' "$FINDINGS" | mask_ips
    done
    [[ -s "$SKIPPED" ]] && { echo; echo "### $(m skipped_title)"; echo; sed 's/^/- /' "$SKIPPED"; }
    mask_ips < "$BODY"
    if [[ -s "$APPENDIX" ]]; then echo; echo "## $(m appendix)"; cat "$APPENDIX"; fi   # "if": an empty appendix is no error
  } > "$raw"
  prepare_anonymization "$raw"
  redact_secrets < "$raw" | md_masks | sed -E -f "$TMPD/anon.sed" > "$mdf.tmp" && mv "$mdf.tmp" "$mdf" \
    || { rm -f "$mdf.tmp" "$raw"; m err_write "$mdf" >&2; return 1; }   # never "Report: …" for a file that is not there
  rm -f "$raw"
  chmod 600 "$mdf"
  if [[ -n "$htmlf" ]]; then
    md_to_html "$mdf" "${cnt[CRIT]}" "${cnt[WARN]}" "${cnt[INFO]}" "${cnt[OK]}" "$([[ -s "$SKIPPED" ]] && echo 1 || echo 0)" \
      > "$htmlf.tmp" && mv "$htmlf.tmp" "$htmlf" || { rm -f "$htmlf.tmp"; m err_write "$htmlf" >&2; return 1; }
    chmod 600 "$htmlf"
  fi
  {
    echo
    echo "$(m done_fmt "$secs") — ${counts// · /, }"
    awk -F'\t' '$1 == "CRIT" || $1 == "WARN" { print $1 "\t" $3 }' "$FINDINGS" \
      | while IFS=$'\t' read -r lv txt; do printf '  [%s] %s\n' "$(m "lvl_$lv")" "$txt"; done | md_plain | mask_ips | redact_secrets | sed -E -f "$TMPD/anon.sed"
    [[ "$FORMAT" == html ]] || echo "$(m report_path "$mdf")"
    [[ -z "$htmlf" ]] || echo "$(m report_path "$htmlf")"
    [[ -n "$C" ]] || m partial_hint
    m delete_hint
  } >&2
}
