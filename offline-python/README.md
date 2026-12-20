# srvsscanner — Python version (in progress)

**English** · [Polski](#polski)

The offline scanner in Python, ported from the Bash version section by section. **Only section 5 (network &
firewall)** is ported so far; the Bash version in `../offline/` stays the real scanner until the switch.

| Path | What |
|---|---|
| `srvsscanner.py` | entry point: options, runs the sections, writes the report (mode 600) |
| `scanner/texts.py` | reads the report texts from `../offline/lang/*.sh` — one set of texts for both versions |
| `scanner/report.py` | sections, tables, findings, summary, putting the report together (as `core.sh`, `report.sh`) |
| `scanner/anon.py` | secret filter and anonymization: control characters, IPs, secrets, domains, host, accounts |
| `scanner/sed.py` | runs the Bash version's sed rules word for word, matching as GNU sed does |
| `scanner/context.py` | collect-root.sh's data, system files, commands with a time limit, network shares |
| `scanner/helpers.py` | small helpers of `core.sh`: lists, versions, sizes, dates |
| `scanner/sections/` | one file per section; `__init__.py` keeps the report's order |
| `tests/` | unit tests, and the same input run through the Bash version: results must be identical |

Python 3.8 or newer, standard library only.

### Usage

```bash
python3 offline-python/srvsscanner.py --lang en -o report-python.md
```

That is without root data (other accounts' processes are not visible). With root data, the Bash collector is used as
it is — only it runs as root:

```bash
D="$(sudo bash offline/collect-root.sh)"
python3 offline-python/srvsscanner.py --from "$D" -o report-python.md
rm -rf "$D"
```

### Tests

```bash
cd offline-python && python3 -m unittest discover -s tests -t .
```

They run the Bash engine too (`../tests/lib.sh`) and compare: every text in `en` and `pl`, IP shortening, table
cells, the helpers of `core.sh`, commands with a time limit, dates, network shares, section 5 on 11 scenarios from
`../tests/test_network.sh`, the secret filter and the anonymization on thousands of generated lines (every rule
fires), and a whole report put together by both — byte for byte. Where the system's coreutils are not GNU's (Ubuntu 26.04: uutils),
the Bash side uses the GNU ones installed beside them (`gnucut`, `gnudate`…), as on the servers.

### Not ported yet

The other 13 sections (so this report is for comparing, not for sharing), the appendix with packages, the HTML page,
starting the collector with sudo.

---

## Polski

Skaner offline w Pythonie, przenoszony z wersji w Bashu sekcja po sekcji. Na razie przeniesiona jest **tylko sekcja
5 (sieć i firewall)**; do przełączenia prawdziwym skanerem zostaje wersja w Bashu w `../offline/`.

| Ścieżka | Co |
|---|---|
| `srvsscanner.py` | punkt wejścia: opcje, uruchamia sekcje, zapisuje raport (prawa 600) |
| `scanner/texts.py` | czyta teksty raportu z `../offline/lang/*.sh` — jeden zestaw tekstów dla obu wersji |
| `scanner/report.py` | sekcje, tabele, ustalenia, podsumowanie, składanie raportu (jak `core.sh` i `report.sh`) |
| `scanner/anon.py` | filtr sekretów i anonimizacja: znaki sterujące, IP, sekrety, domeny, host, konta |
| `scanner/sed.py` | uruchamia reguły sed z wersji w Bashu słowo w słowo, dopasowując tak jak GNU sed |
| `scanner/context.py` | dane z collect-root.sh, pliki systemu, komendy z limitem czasu, udziały sieciowe |
| `scanner/helpers.py` | drobne funkcje z `core.sh`: listy, wersje, rozmiary, daty |
| `scanner/sections/` | po jednym pliku na sekcję; `__init__.py` trzyma kolejność raportu |
| `tests/` | testy, a do tego te same dane przepuszczone przez wersję w Bashu: wyniki muszą być identyczne |

Python 3.8 lub nowszy, tylko biblioteka standardowa.

### Użycie

```bash
python3 offline-python/srvsscanner.py --lang pl -o raport-python.md
```

To wersja bez danych roota (nie widać procesów innych kont). Z danymi roota używa kolektora z wersji w Bashu bez
zmian — tylko on działa jako root:

```bash
D="$(sudo bash offline/collect-root.sh)"
python3 offline-python/srvsscanner.py --from "$D" --lang pl -o raport-python.md
rm -rf "$D"
```

### Testy

```bash
cd offline-python && python3 -m unittest discover -s tests -t .
```

Uruchamiają też silnik w Bashu (`../tests/lib.sh`) i porównują: wszystkie teksty `en` i `pl`, skracanie IP, komórki
tabel, funkcje pomocnicze z `core.sh`, komendy z limitem czasu, daty, udziały sieciowe, sekcję 5 na 11 scenariuszach
z `../tests/test_network.sh`, filtr sekretów i anonimizację na tysiącach wygenerowanych linii (każda reguła
zadziała) oraz cały raport złożony przez obie wersje — bajt w bajt. Gdzie coreutils systemu nie są GNU (Ubuntu 26.04: uutils), strona Basha
używa wersji GNU zainstalowanych obok (`gnucut`, `gnudate`…), tak jak na serwerach.

### Jeszcze nieprzeniesione

Pozostałe 13 sekcji (dlatego ten raport służy do porównania, nie do przekazywania dalej), załącznik z pakietami,
strona HTML, uruchamianie kolektora przez sudo.
