# srvsscanner

**English** · [Polski](#polski)

A Bash tool that produces a **security & inventory report** of a Linux server (Ubuntu/Debian)
as one Markdown file — **without secrets**.

It covers:
- OS support status, pending updates
- software versions, also **inside Docker containers**
- services, open ports, firewall
- SSH, accounts, fail2ban
- Docker
- web servers: nginx, Apache, TLS certificates
- databases on the host: PostgreSQL, MySQL/MariaDB, Redis, MongoDB
- projects (git, lockfiles, `.env`/key permissions)
- cron
- system hardening

The report starts with a summary: **CRITICAL / WARNING / INFO / OK**.

| Path | What |
|---|---|
| `offline/srvsscanner.sh` | entry point: options, language, root collector, run order (runs as a normal user) |
| `offline/lib/` | the engine — `core.sh` (helpers, redaction, anonymization), one file per section (`01-system.sh` … `14-hardening.sh`), `report.sh` |
| `offline/collect-root.sh` | the only part run as root (~130 lines): read-only commands, keeps only what the report needs |
| `offline/lang/en.sh`, `pl.sh` | report texts (English, Polish) |
| `online/` | planned: known-vulnerability (CVE) check |

**Adding a language:** copy `offline/lang/en.sh` to e.g. `de.sh` and translate the values — no code changes.

### Usage

```bash
./offline/srvsscanner.sh --lang en
```

Run it as a normal user, **not with sudo** (it refuses): it starts `collect-root.sh` with `sudo` itself (password asked
once) and processes everything else without privileges. `--no-root` skips root data; `--from DIR` uses data from
a manual `sudo ./collect-root.sh`. Logged in as root itself, it runs entirely as root and loads only files owned by root.

Options: `--lang CODE` report language (default: system locale, fallback English), `-d DIR` extra project
directories (default `/var/www /srv /opt`), `-o FILE` report path, `--no-containers` skip `docker exec`, `-h` help.
Report goes to `~/srvsscanner-reports/` (`~/srvsscanner-raporty/` in Polish), mode 600. If it can't be saved, srvsscanner
says so and exits with code 1.

### Tests

```bash
./tests/run.sh
```

Plain bash, no dependencies (one check renders a report with python3's `markdown-it` if it is installed). Covered so
far: `srvsscanner.sh` itself (options, PATH on Debian, refusing sudo, root loading only root's files — root is simulated in
a user namespace), `lib/core.sh` (secret redaction, anonymization, terminal control characters; a report full of names
that try to add links, images or HTML renders with none of them; a key marker in a file name can't cut off the rest of
the report; a report that can't be saved is an error), `lib/03-software.sh` (versions are read from `/`: a `go.mod`
where the scan starts can't make Go download a toolchain), `lib/05-network.sh` and `lib/06-ssh.sh` (scenarios on fake
root-collector data; firewall rules counted on real `nft`/`iptables` output; process names with `|` and control
characters; a named pipe in another account's `authorized_keys` is never opened), `collect-root.sh` (a link in
`authorized_keys` never leads root into kernel files), `lib/09-docker.sh` (a fake `docker` answers any request for
environment variables with a trap secret that must never reach the report, and plays an image that tries to hide
a privileged container behind `|` in its USER, VOLUME paths, labels and seccomp profile, and to run a command through
its `os-release`), `lib/12-projects.sh` (a planted `json.py` must not be imported, and every test repository carries
a trap command in its config that must never run), `lib/13-cron.sh` and `lib/14-hardening.sh`.

### Safety

- **Least privilege**: only `collect-root.sh` runs as root — short, auditable, sources no other files and refuses
  to start if anyone else could have modified it. Files other accounts control (e.g. `authorized_keys`) are read only
  as regular files: a link never leads into kernel files, a named pipe can't hang the scan.
- **Read-only**: installs, restarts and changes nothing, no network access. Inside containers it runs only read-only
  commands (versions, package lists) with `docker exec`; `--no-containers` turns that off. Program versions are checked
  from `/`, with automatic toolchain downloads (Go, rustup) off.
- **Never runs commands planted in scanned directories**: a repository's config can make git run commands, so git
  runs only in repositories no other account can modify (and even there with fsmonitor and hooks off); in all others
  branch, commit and origin are read from `.git` as plain text. Lockfiles are parsed by `python3 -I`, which ignores
  modules in the current directory.
- **Never reads**:
  - `.env` contents or private keys (permissions only),
  - container environment variables,
  - process command lines,
  - full web server or database configs (selected keys only; MySQL `debian.cnf` is skipped, Redis password only as set/not set).
- **Redaction filter** over the whole report: passwords, tokens, keys, credentials in URLs and command options,
  sensitive web-server headers, chat webhooks. It removes only what looks like a key, so a key marker in a file name
  can't hide the rest of the report.
- **Names from outside**: what other accounts or container images choose (process and file names, USER, VOLUME paths,
  labels, `os-release`) is only ever data: it can't run as a command, shift the report's columns or add links, images
  or HTML to the report, and it reaches your terminal and the report without control characters.
- **Crontabs** of all accounts leave root as they are, into a directory only your account can read (srvsscanner
  deletes it at the end; after a manual `collect-root.sh`, delete it yourself); secrets in them are masked by the filter.
- **Shortened identifiers**: IPs (`203.0.113.x`), domains, hostname, personal accounts (`dep***`).
- The report still lists software versions — don't publish it, don't leave it on the server.

### Why not Lynis?

[Lynis](https://github.com/CISOfy/lynis) is the established system auditor — broader and more mature; use it too.
srvsscanner answers a narrower question — *what runs on this web server, in which versions, and what is exposed* — and
its report is built to be handed over (to a colleague, a consultant or an AI assistant):
- no secrets and shortened identifiers, by design;
- software versions also inside Docker containers, plus project lockfiles — ready for a CVE check;
- only a short collector runs as root.

---

## Polski

Narzędzie w Bashu, które tworzy **raport bezpieczeństwa i inwentarza** serwera Linux (Ubuntu/Debian)
w jednym pliku Markdown — **bez sekretów**.

Zakres:
- wsparcie systemu, aktualizacje,
- wersje programów, także **w kontenerach Dockera**,
- usługi, porty, firewall,
- SSH, konta, fail2ban,
- Docker,
- serwery WWW: nginx, Apache, certyfikaty TLS,
- bazy danych na hoście: PostgreSQL, MySQL/MariaDB, Redis, MongoDB,
- projekty (git, lockfile'y, uprawnienia `.env` i kluczy),
- cron,
- utwardzenie systemu.

Na początku raportu jest podsumowanie: **KRYTYCZNE / UWAGA / INFO / OK**.

| Ścieżka | Co to |
|---|---|
| `offline/srvsscanner.sh` | punkt startowy: opcje, język, kolektor roota, kolejność sekcji (działa jako zwykły użytkownik) |
| `offline/lib/` | silnik — `core.sh` (pomocnicze, maskowanie, anonimizacja), plik na sekcję (`01-system.sh` … `14-hardening.sh`), `report.sh` |
| `offline/collect-root.sh` | jedyna część uruchamiana jako root (~130 linii): komendy tylko do odczytu, zostawia tylko to, czego potrzebuje raport |
| `offline/lang/en.sh`, `pl.sh` | teksty raportu (angielski, polski) |
| `online/` | w planach: sprawdzanie znanych podatności (CVE) |

**Nowy język:** skopiuj `offline/lang/en.sh` jako np. `de.sh` i przetłumacz wartości — bez zmian w kodzie.

### Użycie

```bash
./offline/srvsscanner.sh --lang pl
```

Uruchamiaj jako zwykły użytkownik, **nie przez sudo** (odmówi): skrypt sam startuje `collect-root.sh` przez `sudo`
(hasło raz), a resztę przetwarza bez uprawnień. `--no-root` pomija dane roota; `--from KATALOG` używa danych
z ręcznego `sudo ./collect-root.sh`. Po zalogowaniu wprost jako root całość działa jako root i wczytuje tylko pliki roota.

Opcje: `--lang KOD` język raportu (domyślnie z ustawień systemu, inaczej angielski), `-d KATALOG` dodatkowe
katalogi projektów (domyślnie `/var/www /srv /opt`), `-o PLIK` ścieżka raportu, `--no-containers` bez `docker exec`,
`-h` pomoc. Raport trafia do `~/srvsscanner-raporty/` (uprawnienia 600). Jeśli nie da się go zapisać, skaner to zgłasza
i kończy z kodem 1.

### Testy

```bash
./tests/run.sh
```

Zwykły bash, bez zależności (jeden test renderuje raport przez `markdown-it` z python3, jeśli jest zainstalowany).
Na razie: sam `srvsscanner.sh` (opcje, PATH na Debianie, odmowa startu przez sudo, root wczytuje tylko pliki roota — root
symulowany w przestrzeni nazw użytkownika), `lib/core.sh` (filtr sekretów, anonimizacja, znaki sterujące terminala;
raport pełen nazw, które próbują dodać linki, obrazki albo HTML, renderuje się bez żadnego z nich; znacznik klucza
w nazwie pliku nie ucina reszty raportu; raport, którego nie da się zapisać, to błąd), `lib/03-software.sh` (wersje
sprawdzane z `/`: `go.mod` w katalogu startu skanu nie każe Go pobierać toolchaina), `lib/05-network.sh`
i `lib/06-ssh.sh` (scenariusze na spreparowanych danych kolektora; reguły firewalla liczone na prawdziwym wyjściu
`nft`/`iptables`; nazwy procesów z `|` i znakami sterującymi; nazwany potok w `authorized_keys` innego konta nigdy nie
jest otwierany), `collect-root.sh` (dowiązanie w `authorized_keys` nigdy nie prowadzi roota do plików jądra),
`lib/09-docker.sh` (atrapa `docker` na każdą prośbę o zmienne środowiskowe odpowiada sekretem-pułapką, który nie może
trafić do raportu, i udaje obraz, który próbuje ukryć kontener uprzywilejowany za `|` w USER, ścieżkach VOLUME,
etykietach i profilu seccomp oraz uruchomić komendę przez swój `os-release`), `lib/12-projects.sh` (podłożony `json.py`
nie może zostać zaimportowany, a każde testowe repozytorium ma w konfiguracji komendę-pułapkę, która nie może się
wykonać), `lib/13-cron.sh` i `lib/14-hardening.sh`.

### Bezpieczeństwo

- **Minimum uprawnień**: jako root działa tylko `collect-root.sh` — krótki, do przejrzenia, nie wczytuje innych plików
  i odmawia startu, jeśli ktoś inny mógł go zmienić. Pliki, którymi rządzą inne konta (np. `authorized_keys`), czyta
  tylko jako zwykłe pliki: dowiązanie nigdy nie prowadzi do plików jądra, a nazwany potok nie zawiesi skanu.
- **Tylko odczyt**: nic nie instaluje, nie restartuje i nie zmienia, nie łączy się z internetem. W kontenerach
  uruchamia przez `docker exec` tylko komendy do odczytu (wersje, listy pakietów); `--no-containers` to wyłącza.
  Wersje programów sprawdza z `/`, z wyłączonym automatycznym pobieraniem toolchainów (Go, rustup).
- **Nie uruchamia komend podłożonych w skanowanych katalogach**: konfiguracja repozytorium może kazać gitowi wykonać
  komendę, więc git działa tylko w repozytoriach, których nie może zmienić inne konto (i nawet tam bez fsmonitor
  i hooków); w pozostałych gałąź, commit i origin są czytane z `.git` jako zwykły tekst. Lockfile'y czyta
  `python3 -I`, który pomija moduły z bieżącego katalogu.
- **Nigdy nie czyta**:
  - treści `.env` ani kluczy prywatnych (tylko uprawnienia),
  - zmiennych środowiskowych kontenerów,
  - linii poleceń procesów,
  - pełnych konfiguracji serwerów WWW i baz (tylko wybrane klucze; `debian.cnf` MySQL pomijany, hasło Redis tylko jako ustawione/nie).
- **Filtr maskujący** na cały raport: hasła, tokeny, klucze, dane logowania w URL-ach i opcjach komend, wrażliwe
  nagłówki serwerów WWW, webhooki komunikatorów. Usuwa tylko to, co wygląda na klucz, więc znacznik klucza w nazwie
  pliku nie ukryje reszty raportu.
- **Nazwy z zewnątrz**: to, co wybierają inne konta albo obrazy kontenerów (nazwy procesów i plików, USER, ścieżki
  VOLUME, etykiety, `os-release`), jest zawsze tylko danymi: nie uruchomi się jako komenda, nie przesunie kolumn raportu
  i nie doda do niego linków, obrazków ani HTML, a na twój terminal i do raportu trafia bez znaków sterujących.
- **Crontaby** wszystkich kont wychodzą od roota bez zmian, do katalogu dostępnego tylko dla twojego konta (skaner
  usuwa go na końcu; po ręcznym `collect-root.sh` usuń go sam); sekrety w nich maskuje filtr.
- **Skrócone identyfikatory**: IP (`203.0.113.x`), domeny, hostname, konta osobiste (`dep***`).
- Raport zawiera wersje oprogramowania — nie publikuj go i nie zostawiaj na serwerze.

### Dlaczego nie Lynis?

[Lynis](https://github.com/CISOfy/lynis) to uznane narzędzie do audytu systemu — szersze i dojrzalsze; warto używać
obu. srvsscanner odpowiada na węższe pytanie — *co działa na tym serwerze WWW, w jakich wersjach i co jest wystawione
na zewnątrz* — a jego raport jest pomyślany tak, żeby można go było przekazać dalej (koledze, konsultantowi,
asystentowi AI):
- bez sekretów i ze skróconymi identyfikatorami — z założenia;
- wersje oprogramowania także w kontenerach Dockera oraz lockfile'y projektów — gotowe do sprawdzenia CVE;
- jako root działa tylko krótki kolektor.
