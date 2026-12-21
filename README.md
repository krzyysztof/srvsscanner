# srvsscanner

**English** · [Polski](#polski)

A tool that produces a **security & inventory report** of a Linux server (Ubuntu/Debian)
as a Markdown file, an HTML page, or both — **without secrets**. Python 3.8 or newer (Ubuntu 20.04+, Debian 11+),
standard library only; the short part that runs as root is a Bash script.

It covers:
- OS support status, pending updates
- software versions, also **inside Docker containers**
- services, open ports, firewall
- SSH, accounts, brute-force protection (fail2ban, sshguard, CrowdSec)
- Docker
- web servers: nginx, Apache, TLS certificates
- databases on the host: PostgreSQL, MySQL/MariaDB, Redis, MongoDB
- projects (git, lockfiles, `.env`/key permissions)
- cron
- system hardening

The report starts with a summary: **CRITICAL / WARNING / INFO / OK**.

| Path | What |
|---|---|
| `srvsscanner.py` | entry point: options, language, root collector, run order, the report (runs as a normal user) |
| `lib/` | the engine — one file per section (`01-system.py` … `14-hardening.py`), `report.py`, `html.py` (the HTML page), `anon.py` (redaction, anonymization), `context.py` (root data, system files, commands with a time limit) and helpers |
| `collect-root.sh` | the only part run as root (~310 lines of Bash): read-only commands, keeps only what the report needs |
| `lang/en.sh`, `pl.sh` | report texts (English, Polish) |
| `tests/` | tests (`python3 -m unittest`) |
| `online/` | planned: known-vulnerability (CVE) check |

**Adding a language:** copy `lang/en.sh` to a file named after the language code and translate the values —
no code changes.

The Bash version of the scanner (up to v0.2.2) is under its tags; v0.3.0 gives the same report, now in Python.

### Usage

```bash
./srvsscanner.py --lang en
```

No Python 3 on the server (a minimal Debian): `sudo apt install python3`, or the Bash version from tag `v0.2.2`.

Run it as a normal user, **not with sudo** (it refuses): it starts `collect-root.sh` with `sudo` itself (password asked
once) and processes everything else without privileges. `--no-root` skips root data; `--from DIR` uses data from
a manual `sudo ./collect-root.sh`. Logged in as root itself, it runs entirely as root and loads only files owned by root.

Options: `--lang CODE` report language (default: system locale, fallback English), `-d DIR` extra project
directories (default `/var/www /srv /opt`), `-o FILE` report path, `--format md|html|both` report format,
`--no-containers` skip `docker exec`, `-h` help.
Report goes to `~/srvsscanner-reports/` (`~/srvsscanner-raporty/` in Polish), mode 600. If it can't be saved, srvsscanner
says so and exits with code 1.

**Report format.** In a terminal srvsscanner first asks: Markdown (Enter), HTML or both. It asks before the sudo
password, so the scan then runs on its own. From cron, a pipe or `ssh` without `-t` it asks nothing and writes Markdown.
`--format` skips the question, and so does `-o`: a name ending in `.html` means HTML. The HTML page is made from the
finished Markdown (after the redaction filter and the shortening), so it holds nothing the `.md` does not. It is one
file with no scripts that loads nothing from the network: open it in any browser. It has a short table of contents and
a summary that links to the sections, in a light or dark theme.

### Tests

```bash
python3 -m unittest discover -s tests -t .   # all tests
python3 -m unittest tests.test_ssh           # only tests/test_ssh.py
```

Standard library only; some tests also need `openssl`, `git`, `ssh-keygen` and `unshare -r` (they are skipped
without them). Every section has its `tests/test_<name>.py`, plus tests of the entry point, the report, the HTML page,
the redaction filter and the anonymization, and `test_collector.py` for collect-root.sh. They run on fake data only —
collect-root.sh output, commands (`docker`, `apt-get`, `getent`…) and system files under a path prefix only the tests
set — so results don't depend on the machine: the scenarios of the Bash version's tests, hundreds of generated ones per
section, thousands of generated lines for the filter. The expected results are those of the Bash version v0.2.2, saved
in `tests/golden/` (how they are recorded: `tests/golden.py`): the Python version gives the same report, byte for byte.
Besides the findings, they check the attacks from *Safety*: planted names, links, named pipes and repository commands,
trap secrets that must never reach the report.

### Safety

- **Least privilege**: only `collect-root.sh` runs as root — short, auditable, sources no other files and refuses
  to start if anyone else could have modified it. Files other accounts control (e.g. `authorized_keys`) are read only
  as regular files: a link never leads into kernel files, a named pipe can't hang the scan.
- **Read-only**: installs, restarts and changes nothing, no network access. Inside containers it runs only read-only
  commands (versions, package lists) with `docker exec`; `--no-containers` turns that off. Program versions are checked
  from `/`, with automatic toolchain downloads (Go, rustup) off.
- **Never runs commands planted in scanned directories**: a repository's config can make git run commands, so git
  runs only in repositories no other account can modify (and even there with fsmonitor and hooks off); in all others
  branch, commit and origin are read from `.git` as plain text. Lockfiles are read as data by the scanner itself.
  Started as root, it loads only files owned by root and ignores Python's environment variables and modules in the
  current directory.
- **Never reads**:
  - `.env` contents or private keys (permissions only),
  - container environment variables,
  - process command lines,
  - full web server or database configs (selected keys only; MySQL `debian.cnf` is skipped, Redis password only as set/not set).
- **Redaction filter** over the whole report: passwords, tokens, keys, credentials in URLs and command options,
  sensitive web-server headers, chat webhooks, cron monitoring links. It removes only what looks like a key, so a key marker in a file name
  can't hide the rest of the report.
- **Names from outside**: what other accounts or container images choose (process and file names, USER, VOLUME paths,
  labels, `os-release`) is only ever data: it can't run as a command, shift the report's columns or add links, images
  or HTML to the report, and it reaches your terminal and the report without control characters. The HTML page escapes
  every text, and its CSP forbids scripts and loading anything.
- **Crontabs** of all accounts leave root as they are, into a directory only your account can read (srvsscanner
  deletes it at the end; after a manual `collect-root.sh`, delete it yourself). Variables set in them show no values
  (except `SHELL`, `PATH`, `MAILTO` and the like); secrets in the commands are masked by the filter.
- **Shortened identifiers**: IPs (`203.0.113.x`, `2a01:4f8:x::`), hostname, personal accounts and home directories
  (`dep***`), e-mail addresses (`jan***@exa***.com`), domains (`shop.exa***.com`) — also those in links, e-mail
  addresses and image names; public services such as github.com stay as they are.
- The report still lists software versions — don't publish it, don't leave it on the server.

### Why not Lynis?

[Lynis](https://github.com/CISOfy/lynis) is the established system auditor — broader and more mature; use it too.
srvsscanner answers a narrower question — *what runs on this web server, in which versions, and what is exposed* — and
its report is built to be handed over (to a colleague, a consultant or an AI assistant): no secrets, shortened
identifiers, software versions also inside Docker containers and project lockfiles, ready for a CVE check.

### License

srvsscanner is licensed under the [PolyForm Shield License 1.0.0](LICENSE). You may use it, change it and pass it on,
also at work; you may not use it to provide a product that competes with it or with the author's products built on it.
The exact terms are in [LICENSE](LICENSE).

---

## Polski

Narzędzie, które tworzy **raport bezpieczeństwa i inwentarza** serwera Linux (Ubuntu/Debian)
w pliku Markdown, jako stronę HTML albo oba naraz — **bez sekretów**. Python 3.8 lub nowszy (Ubuntu 20.04+,
Debian 11+), tylko biblioteka standardowa; krótka część uruchamiana jako root to skrypt w Bashu.

Zakres:
- wsparcie systemu, aktualizacje,
- wersje programów, także **w kontenerach Dockera**,
- usługi, porty, firewall,
- SSH, konta, ochrona przed zgadywaniem haseł (fail2ban, sshguard, CrowdSec),
- Docker,
- serwery WWW: nginx, Apache, certyfikaty TLS,
- bazy danych na hoście: PostgreSQL, MySQL/MariaDB, Redis, MongoDB,
- projekty (git, lockfile'y, uprawnienia `.env` i kluczy),
- cron,
- utwardzenie systemu.

Na początku raportu jest podsumowanie: **KRYTYCZNE / UWAGA / INFO / OK**.

| Ścieżka | Co to |
|---|---|
| `srvsscanner.py` | punkt startowy: opcje, język, kolektor roota, kolejność sekcji, raport (działa jako zwykły użytkownik) |
| `lib/` | silnik — plik na sekcję (`01-system.py` … `14-hardening.py`), `report.py`, `html.py` (strona HTML), `anon.py` (maskowanie, anonimizacja), `context.py` (dane roota, pliki systemu, komendy z limitem czasu) i funkcje pomocnicze |
| `collect-root.sh` | jedyna część uruchamiana jako root (~310 linii Basha): komendy tylko do odczytu, zostawia tylko to, czego potrzebuje raport |
| `lang/en.sh`, `pl.sh` | teksty raportu (angielski, polski) |
| `tests/` | testy (`python3 -m unittest`) |
| `online/` | w planach: sprawdzanie znanych podatności (CVE) |

**Nowy język:** skopiuj `lang/en.sh` do pliku nazwanego kodem języka i przetłumacz wartości — bez zmian
w kodzie.

Wersja skanera w Bashu (do v0.2.2) jest pod swoimi tagami; v0.3.0 daje ten sam raport, już w Pythonie.

### Użycie

```bash
./srvsscanner.py --lang pl
```

Serwer bez Pythona 3 (minimalny Debian): `sudo apt install python3` albo wersja w Bashu z tagu `v0.2.2`.

Uruchamiaj jako zwykły użytkownik, **nie przez sudo** (odmówi): skrypt sam startuje `collect-root.sh` przez `sudo`
(hasło raz), a resztę przetwarza bez uprawnień. `--no-root` pomija dane roota; `--from KATALOG` używa danych
z ręcznego `sudo ./collect-root.sh`. Po zalogowaniu wprost jako root całość działa jako root i wczytuje tylko pliki roota.

Opcje: `--lang KOD` język raportu (domyślnie z ustawień systemu, inaczej angielski), `-d KATALOG` dodatkowe
katalogi projektów (domyślnie `/var/www /srv /opt`), `-o PLIK` ścieżka raportu, `--format md|html|oba` format raportu,
`--no-containers` bez `docker exec`,
`-h` pomoc. Raport trafia do `~/srvsscanner-raporty/` (uprawnienia 600). Jeśli nie da się go zapisać, skaner to zgłasza
i kończy z kodem 1.

**Format raportu.** W terminalu skaner najpierw pyta: Markdown (Enter), HTML albo oba. Pyta przed hasłem sudo, więc
potem skan idzie już sam. Z crona, przez potok albo przez `ssh` bez `-t` o nic nie pyta i zapisuje Markdown. Pytanie
pomija `--format`, a także `-o`: nazwa z końcówką `.html` oznacza HTML. Strona HTML powstaje z gotowego Markdownu (po
filtrze maskującym i skróceniu nazw), więc nie zawiera nic, czego nie ma w `.md`. To jeden plik bez skryptów, który nic
nie pobiera z sieci: otworzysz go w każdej przeglądarce. Ma krótki spis i podsumowanie z odnośnikami do sekcji, w jasnym
albo ciemnym motywie.

### Testy

```bash
python3 -m unittest discover -s tests -t .   # wszystkie testy
python3 -m unittest tests.test_ssh           # tylko tests/test_ssh.py
```

Tylko biblioteka standardowa; część testów potrzebuje też `openssl`, `git`, `ssh-keygen` i `unshare -r` (bez nich
jest pomijana). Każda sekcja ma swój `tests/test_<nazwa>.py`, a do tego testy punktu startowego, raportu, strony HTML,
filtra maskującego i anonimizacji oraz `test_collector.py` dla collect-root.sh. Testy działają tylko na spreparowanych
danych — wyjściu collect-root.sh, atrapach komend (`docker`, `apt-get`, `getent`…) i plikach systemowych pod prefiksem
ścieżek ustawianym tylko przez testy — więc wynik nie zależy od komputera: scenariusze z testów wersji w Bashu, setki
wygenerowanych na sekcję, tysiące wygenerowanych linii dla filtra. Oczekiwane wyniki to wyniki wersji w Bashu v0.2.2,
zapisane w `tests/golden/` (jak je nagrać: `tests/golden.py`): wersja w Pythonie daje ten sam raport, bajt w bajt.
Oprócz znalezisk testy sprawdzają ataki z sekcji *Bezpieczeństwo*: podłożone nazwy, dowiązania, nazwane potoki i komendy
w repozytoriach, sekrety-pułapki, które nie mogą trafić do raportu.

### Bezpieczeństwo

- **Minimum uprawnień**: jako root działa tylko `collect-root.sh` — krótki, do przejrzenia, nie wczytuje innych plików
  i odmawia startu, jeśli ktoś inny mógł go zmienić. Pliki, którymi rządzą inne konta (np. `authorized_keys`), czyta
  tylko jako zwykłe pliki: dowiązanie nigdy nie prowadzi do plików jądra, a nazwany potok nie zawiesi skanu.
- **Tylko odczyt**: nic nie instaluje, nie restartuje i nie zmienia, nie łączy się z internetem. W kontenerach
  uruchamia przez `docker exec` tylko komendy do odczytu (wersje, listy pakietów); `--no-containers` to wyłącza.
  Wersje programów sprawdza z `/`, z wyłączonym automatycznym pobieraniem toolchainów (Go, rustup).
- **Nie uruchamia komend podłożonych w skanowanych katalogach**: konfiguracja repozytorium może kazać gitowi wykonać
  komendę, więc git działa tylko w repozytoriach, których nie może zmienić inne konto (i nawet tam bez fsmonitor
  i hooków); w pozostałych gałąź, commit i origin są czytane z `.git` jako zwykły tekst. Lockfile'y skaner czyta sam,
  jako dane. Uruchomiony jako root wczytuje tylko pliki roota i pomija zmienne środowiskowe Pythona oraz moduły
  z bieżącego katalogu.
- **Nigdy nie czyta**:
  - treści `.env` ani kluczy prywatnych (tylko uprawnienia),
  - zmiennych środowiskowych kontenerów,
  - linii poleceń procesów,
  - pełnych konfiguracji serwerów WWW i baz (tylko wybrane klucze; `debian.cnf` MySQL pomijany, hasło Redis tylko jako ustawione/nie).
- **Filtr maskujący** na cały raport: hasła, tokeny, klucze, dane logowania w URL-ach i opcjach komend, wrażliwe
  nagłówki serwerów WWW, webhooki komunikatorów, linki monitoringu crona. Usuwa tylko to, co wygląda na klucz, więc znacznik klucza w nazwie
  pliku nie ukryje reszty raportu.
- **Nazwy z zewnątrz**: to, co wybierają inne konta albo obrazy kontenerów (nazwy procesów i plików, USER, ścieżki
  VOLUME, etykiety, `os-release`), jest zawsze tylko danymi: nie uruchomi się jako komenda, nie przesunie kolumn raportu
  i nie doda do niego linków, obrazków ani HTML, a na twój terminal i do raportu trafia bez znaków sterujących.
  Strona HTML zabezpiecza każdy tekst, a jej CSP zabrania skryptów i pobierania czegokolwiek.
- **Crontaby** wszystkich kont wychodzą od roota bez zmian, do katalogu dostępnego tylko dla twojego konta (skaner
  usuwa go na końcu; po ręcznym `collect-root.sh` usuń go sam). Zmienne ustawione w nich są bez wartości (poza
  `SHELL`, `PATH`, `MAILTO` i podobnymi); sekrety w komendach maskuje filtr.
- **Skrócone identyfikatory**: IP (`203.0.113.x`, `2a01:4f8:x::`), hostname, konta osobiste i katalogi domowe
  (`dep***`), adresy e-mail (`jan***@exa***.com`), domeny (`shop.exa***.com`) — także te z linków, adresów e-mail
  i nazw obrazów; publiczne serwisy, np. github.com, zostają bez zmian.
- Raport zawiera wersje oprogramowania — nie publikuj go i nie zostawiaj na serwerze.

### Dlaczego nie Lynis?

[Lynis](https://github.com/CISOfy/lynis) to uznane narzędzie do audytu systemu — szersze i dojrzalsze; warto używać
obu. srvsscanner odpowiada na węższe pytanie — *co działa na tym serwerze WWW, w jakich wersjach i co jest wystawione
na zewnątrz* — a jego raport jest pomyślany tak, żeby można go było przekazać dalej (koledze, konsultantowi,
asystentowi AI): bez sekretów, ze skróconymi identyfikatorami, z wersjami oprogramowania także w kontenerach Dockera
i z lockfile'ami projektów, gotowy do sprawdzenia CVE.

### Licencja

srvsscanner jest udostępniony na licencji [PolyForm Shield License 1.0.0](LICENSE). Możesz go używać, zmieniać
i przekazywać dalej, także w pracy; nie możesz na jego podstawie dostarczać produktu, który konkuruje z nim albo
z produktami autora opartymi na nim. Wiążący jest tekst w [LICENSE](LICENSE).
