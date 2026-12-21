# srvsscanner — Python version (in progress)

**English** · [Polski](#polski)

The offline scanner in Python, ported from the Bash version: **all 14 sections**, the options, the report in
Markdown and the HTML page, as the Bash version writes them. The Bash version in `../offline/` stays the real scanner
until the switch.

Laid out as the Bash version: `lib/` holds one file per section, numbered in the report's order (`lib/05-network.py`
beside `../offline/lib/05-network.sh`), and the shared parts.

| Path | What |
|---|---|
| `srvsscanner.py` | entry point: the options of `srvsscanner.sh`, sudo for the collector, the report (mode 600) |
| `lib/NN-name.py` | the sections, as `../offline/lib/NN-name.sh` |
| `lib/__init__.py` | the sections' order, as `main` in `../offline/srvsscanner.sh` |
| `lib/texts.py` | reads the report texts from `../offline/lang/*.sh` — one set of texts for both versions |
| `lib/report.py` | sections, tables, findings, summary, packages, the report (as `core.sh`, `report.sh`) |
| `lib/anon.py` | secret filter and anonymization: control characters, IPs, secrets, domains, host, accounts |
| `lib/sed.py` | runs the Bash version's sed rules word for word, matching as GNU sed does |
| `lib/shell.py` | reads text as Bash and its tools do: `read`, `$(…)`, `sort -n`, awk's numbers, GNU grep |
| `lib/context.py` | collect-root.sh's data, system files, commands with a time limit, network shares |
| `lib/helpers.py` | small helpers of `core.sh`: lists, versions, sizes, dates |
| `lib/html.py` | the HTML page made from the finished Markdown (as `html.sh`): no scripts, nothing loaded |
| `tests/` | unit tests, and the same input run through the Bash version: results must be identical |

Python 3.8 or newer, standard library only.

### Usage

As `srvsscanner.sh` (`--help` lists the options), as a normal user: only the collector, `../offline/collect-root.sh`,
runs as root, started with sudo (the password is asked once). The report goes to `~/srvsscanner-reports/`.

```bash
python3 offline-python/srvsscanner.py
```

```bash
python3 offline-python/srvsscanner.py --no-root --lang en -o report-python.md
```

### Tests

```bash
cd offline-python && python3 -m unittest discover -s tests -t .
```

They run the Bash engine too (`../tests/lib.sh`) and compare: every text in `en` and `pl`, IP shortening, table cells,
the helpers of `core.sh`, commands with a time limit, dates, network shares, section 5 on 11 scenarios from
`../tests/test_network.sh`, sections 1–4 and 6–14 on their Bash tests' scenarios and hundreds of generated ones each
(section 10 with real certificates made by openssl, section 12 with real git repositories), the package appendix,
the HTML page (real reports and thousands of generated documents),
the secret filter and the anonymization on thousands of generated lines (every rule fires), a whole report put
together by both, and the options, the format question and starting as root or with sudo (root simulated with
`unshare -r`) — byte for byte. Where the system's coreutils are not GNU's (Ubuntu 26.04: uutils), the Bash side uses
the GNU ones installed beside them (`gnucut`, `gnudate`…), as on the servers.

---

## Polski

Skaner offline w Pythonie, przeniesiony z wersji w Bashu: **wszystkie 14 sekcji**, opcje, raport w Markdown i strona
HTML, tak jak zapisuje je wersja w Bashu. Do przełączenia prawdziwym skanerem zostaje wersja w Bashu w `../offline/`.

Układ jak w wersji w Bashu: w `lib/` jest po jednym pliku na sekcję, ponumerowanym w kolejności raportu
(`lib/05-network.py` obok `../offline/lib/05-network.sh`), oraz części wspólne.

| Ścieżka | Co |
|---|---|
| `srvsscanner.py` | punkt wejścia: opcje `srvsscanner.sh`, sudo dla kolektora, raport (prawa 600) |
| `lib/NN-nazwa.py` | sekcje, jak `../offline/lib/NN-nazwa.sh` |
| `lib/__init__.py` | kolejność sekcji, jak `main` w `../offline/srvsscanner.sh` |
| `lib/texts.py` | czyta teksty raportu z `../offline/lang/*.sh` — jeden zestaw tekstów dla obu wersji |
| `lib/report.py` | sekcje, tabele, ustalenia, podsumowanie, pakiety, raport (jak `core.sh` i `report.sh`) |
| `lib/anon.py` | filtr sekretów i anonimizacja: znaki sterujące, IP, sekrety, domeny, host, konta |
| `lib/sed.py` | uruchamia reguły sed z wersji w Bashu słowo w słowo, dopasowując tak jak GNU sed |
| `lib/shell.py` | czyta tekst tak jak Bash i jego narzędzia: `read`, `$(…)`, `sort -n`, liczby w awk, GNU grep |
| `lib/context.py` | dane z collect-root.sh, pliki systemu, komendy z limitem czasu, udziały sieciowe |
| `lib/helpers.py` | drobne funkcje z `core.sh`: listy, wersje, rozmiary, daty |
| `lib/html.py` | strona HTML z gotowego raportu w Markdown (jak `html.sh`): bez skryptów, nic nie wczytuje |
| `tests/` | testy, a do tego te same dane przepuszczone przez wersję w Bashu: wyniki muszą być identyczne |

Python 3.8 lub nowszy, tylko biblioteka standardowa.

### Użycie

Jak `srvsscanner.sh` (`--help` wypisuje opcje), jako zwykły użytkownik: jako root działa tylko kolektor,
`../offline/collect-root.sh`, uruchamiany przez sudo (hasło raz). Raport trafia do `~/srvsscanner-raporty/`.

```bash
python3 offline-python/srvsscanner.py
```

```bash
python3 offline-python/srvsscanner.py --no-root --lang pl -o raport-python.md
```

### Testy

```bash
cd offline-python && python3 -m unittest discover -s tests -t .
```

Uruchamiają też silnik w Bashu (`../tests/lib.sh`) i porównują: wszystkie teksty `en` i `pl`, skracanie IP, komórki
tabel, funkcje pomocnicze z `core.sh`, komendy z limitem czasu, daty, udziały sieciowe, sekcję 5 na 11 scenariuszach z
`../tests/test_network.sh`, sekcje 1–4 i 6–14 na scenariuszach z ich testów w Bashu i setkach wygenerowanych (sekcję
10 z prawdziwymi certyfikatami z openssl, sekcję 12 z prawdziwymi repozytoriami git), załącznik pakietów, stronę
HTML (prawdziwe raporty i tysiące wygenerowanych dokumentów), filtr
sekretów i anonimizację na tysiącach wygenerowanych linii (każda reguła zadziała), cały raport złożony przez obie
wersje oraz opcje, pytanie o format i start jako root albo przez sudo (root symulowany przez `unshare -r`) — bajt
w bajt. Gdzie coreutils systemu nie są GNU (Ubuntu 26.04: uutils), strona Basha używa wersji GNU zainstalowanych obok
(`gnucut`, `gnudate`…), tak jak na serwerach.
