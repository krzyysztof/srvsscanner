# Changelog

## Unreleased

- Lockfiles (`composer.lock`, `package-lock.json`) and the `composer.json` / `package.json` beside them are read only
  when they are regular files, up to 32 MiB; a larger lockfile is listed as not read. A named pipe or a huge file in
  a project directory no longer stops the scan or fills the memory (0.3.0 read them with no limit and could wait
  forever).
- Dates are read only in the forms they come in (distro-info, openssl, Docker); any other is unknown ("?"). The
  Bash version gave them to `date -d`, which read some relative to today: an empty date was today's midnight, so a
  certificate or an image without a date could show "expires in 0 days" or "0 days old".
- Python older than 3.8: a clear message instead of a SyntaxError.
- Tests: no longer depend on the day they run. `SRVS_GOLDEN=update` saves the Python version's results where the
  report is meant to change; `python3 tests/golden.py text FILE` shows a saved file as text (also for `git diff`).

## 0.3.0

- The scanner is written in Python now (3.8 or newer, standard library only) and gives the same report. Only
  `collect-root.sh`, the part that runs as root, stays in Bash. Start it with `./srvsscanner.py`; files are at the top
  of the repository (`lib/`, `lang/`, `collect-root.sh`). The Bash version stays under tags up to `v0.2.2`.
- Every command it runs has a time limit: one that hangs no longer stops the scan.
- `/etc/os-release` is read as data, never run.
- `-d` directories and account names are taken as written (`*` is never expanded).
- Lockfiles are read by the scanner itself: no separate `python3`.
- Started as root: `collect-root.sh` is checked like the other files, and Python ignores its environment variables
  and modules in the current directory.
- Bytes that are not valid UTF-8 never reach the report.

## 0.2.2

- An open port that ufw blocks, or opens only to some addresses, is a note, not a warning.
- License: PolyForm Shield 1.0.0.

## 0.2.1

- SSH: `Match` blocks are checked too.
- Accounts: sudoers is read like sudo reads it.
- sshguard and CrowdSec are recognized, not only fail2ban.
- nginx: SSLv3 in a comment no longer gives a warning.
- TLS certificates: each is listed once; expiry warnings fit the certificate's lifetime.
- PostgreSQL, MySQL/MariaDB and Redis settings are read the way the servers read them.
- MySQL: X Protocol and `SET PERSIST` settings are checked.
- A database port blocked by ufw is a warning, not critical.
- A network share that does not respond no longer stops the scan.

## 0.2.0

- HTML report. The scanner asks: Markdown, HTML or both.

## 0.1.4

- More secrets and identifiers are masked.

## 0.1.3

- Fixes from the first code review.

## 0.1.2

- Every check can be tested on fake files; more tests.

## 0.1.1

- Test suite.

## 0.1.0

- First version.
