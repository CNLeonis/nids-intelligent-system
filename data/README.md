# Dane lokalne

## Pochodzenie

Źródło: poprawione CIC-IDS2017, wydanie udostępnione przez autorów pracy Liu i in. (IEEE CNS 2022).
Strona pobierania: https://intrusion-detection.distrinet-research.be/CNS2022/Dataset_Download.html
Archiwum: `raw/CICIDS2017_improved.zip` (343 549 013 B).
SHA-256 archiwum: `97fdb91d339e2d8cf5627f981b831e5e7e400b981c58181c451a38fd03c48883`.
Data pobrania: 2026-11-09.

Archiwum zawiera pięć plików dziennych po 91 kolumn. Liczebności po audycie:

| Plik | Rekordy | Attempted → BENIGN |
|---|---:|---:|
| monday.csv | 371 624 | 0 |
| tuesday.csv | 322 078 | 39 |
| wednesday.csv | 496 641 | 5 876 |
| thursday.csv | 362 076 | 1 997 |
| friday.csv | 547 557 | 4 067 |
| **Razem** | **2 099 976** | **11 979** |

Audyt nie wykazał braków komórek, nieprawidłowej liczby pól w wierszach ani dokładnych duplikatów w obrębie poszczególnych plików. Wykrył 10 niefinitywnych wartości w kolumnach `Flow Bytes/s` i `Flow Packets/s`; w JSONL zapisano je jako `null`. Pełne raporty, w tym SHA-256 każdego CSV i rozkłady klas źródłowych, znajdują się w `audit/{dzień}.json`.

## Przetworzone pliki

`processed/{dzień}.jsonl` zawiera po jednym rekordzie JSON na wiersz. Zachowuje źródłowe pola `label` i `attempted_category`, a także dodaje `evaluation_label`. Zgodnie z zaleceniem autorów rekordy z `Attempted Category` różnym od `-1` otrzymują w tej dodatkowej kolumnie wartość `BENIGN`. W badanym wydaniu dotyczy to 11 979 rekordów. Etykieta źródłowa nie jest nadpisywana.

Do uruchomienia przetwarzania użyto parametru `--attempted-as-benign`, a do wskazania etykiety źródłowej `--label-column Label`. Raport i JSONL można odtworzyć poleceniem:

```powershell
python backend/data_ingestion.py data/raw/CICIDS2017_improved/tuesday.csv --label-column Label --attempted-as-benign --output data/audit/tuesday.json --processed-output data/processed/tuesday.jsonl
```

Surowe archiwum, CSV i JSONL są wykluczone z Git ze względu na rozmiar. Nie dodawać tych plików do commitów.

## Kontrola jakości eksportu

Eksport odrzuca niejednoznaczne nagłówki i źródło zmienione od audytu.
W trybie `--attempted-as-benign` brakujące lub niefinitywne Attempted Category
oraz brak etykiety źródłowej powodują błąd. Wynik jest publikowany dopiero po
udanym przetworzeniu, bez pozostawiania częściowego JSONL. Źródło, raport
i JSONL muszą wskazywać różne pliki.

Pominięte wiersze oznaczają niepełny kontekst dla reguł; przy dalszej predykcji
takiego pliku należy użyć `--incomplete-context`. Szczegółową interpretację
pól i ograniczenia opisuje [STAGE2.md](../STAGE2.md). Sprawdzenie zgodności
pierwszych 1000 rekordów każdego dnia i pełnych sum SHA-256 CSV można odtworzyć
przez `python -m backend.verify_perception`.

## Cytowanie

L. Liu, G. Engelen, T. Lynar, D. Essam, W. Joosen, “Error Prevalence in NIDS datasets: A Case Study on CIC-IDS-2017 and CSE-CIC-IDS-2018,” 2022 IEEE Conference on Communications and Network Security, s. 254–262.
