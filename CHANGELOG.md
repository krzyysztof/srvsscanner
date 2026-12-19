# Changelog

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
