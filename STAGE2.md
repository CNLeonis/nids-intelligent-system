# Etap 2 — percepcja i pozyskiwanie informacji

Stan sprawdzenia: 14 grudnia 2026 r. Podstawa: punkt 2 dokumentu prowadzącego
„Modelowanie systemu inteligentnego — zakres projektu”, s. 1–2, przechowywanego
lokalnie w `docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Wymagany rezultat to działający moduł pozyskiwania i przetwarzania danych
oraz opis informacji o otoczeniu dostępnych dla systemu. Prowadzący dopuszcza
istniejący zbiór danych i nie wymaga fizycznych sensorów.

## Sprawdzenie wymagań

Wcześniejszy opis etapu znajduje się w rozdziale 4 pliku
`docs/etap_1_2/sprawozdanie_stage2.docx` oraz w [data/README.md](data/README.md).
Źródło i podstawowy moduł były gotowe. Uzupełniono opis interpretacji pól,
wpływu jakości danych na dalszą analizę oraz obsługę błędów w eksporcie.
Starszych sprawozdań i prezentacji nie zmieniono.

| Wymaganie prowadzącego | Realizacja i dowód |
| --- | --- |
| Źródła danych | Lokalne CSV z poprawionego CIC-IDS2017; udokumentowane pochodzenie, pięć dni i SHA-256 |
| Przetwarzanie danych | `backend/data_ingestion.py`: audyt, normalizacja nazw, typowanie, jawne braki, eksport JSONL i oddzielenie etykiet |
| Interpretacja danych | Tabela informacji o stanie otoczenia poniżej; rozdzielenie obserwacji przepływów od hipotez reguł i decyzji |
| Ograniczenia percepcji | Braki, błędy schematu, utrata rekordów, brak treści pakietów, historyczne scenariusze i wpływ na wynik |

## 1. Źródła danych

Źródłem jest poprawione wydanie CIC-IDS2017, udostępnione jako materiał
do pracy Liu i in., „Error Prevalence in NIDS datasets: A Case Study on
CIC-IDS-2017 and CSE-CIC-IDS-2018”, IEEE CNS 2022. Zgodnie z istniejącą
ewidencją projektu archiwum pobrano 9 listopada 2026 r. Szczegóły pochodzenia,
adres źródła, rozmiar i SHA-256 archiwum zawiera `data/README.md`.

Prototyp czyta lokalne pliki, nie przechwytuje pakietów z bieżącej sieci.
Zbiór zawiera już wyliczone statystyki przepływów. Moduł projektu nie odtwarza
tych cech z PCAP; sprawdza i przekształca dostarczone rekordy.

| Dzień | Rekordy w istniejącym audycie | Attempted → BENIGN |
| --- | ---: | ---: |
| Poniedziałek | 371 624 | 0 |
| Wtorek | 322 078 | 39 |
| Środa | 496 641 | 5 876 |
| Czwartek | 362 076 | 1 997 |
| Piątek | 547 557 | 4 067 |
| Razem | 2 099 976 | 11 979 |

Każdy plik ma 91 kolumn; obecny schemat wyróżnia 83 kandydatów na cechy ML.
Istniejące audyty nie wykazały brakujących komórek, błędnej szerokości wierszy
ani dokładnych duplikatów wewnątrz plików. Wykryły 10 wartości niefinitywnych
w `Flow Bytes/s` i `Flow Packets/s`, zapisanych w JSONL jako `null`.
Są to wyniki wcześniejszego pełnego audytu, a nie metryki wykrywania ataków.

## 2. Przetwarzanie danych

`audit_csv` i `export_jsonl` w `backend/data_ingestion.py` realizują kolejne
czynności:

1. Odczyt CSV w UTF-8/UTF-8 BOM i rozpoznanie separatora spośród przecinka,
   średnika, tabulatora i pionowej kreski. Jeśli rozpoznanie się nie powiedzie,
   używany jest przecinek; strukturę trzeba wtedy sprawdzić w audycie.
2. Sprawdzenie nagłówków, liczby pól, pustych komórek, typów i wartości
   niefinitywnych. Dokładne duplikaty są liczone z użyciem tymczasowej bazy
   SQLite, bez przechowywania wszystkich rekordów w pamięci.
3. Normalizacja nazw, np. `Flow Duration` → `flow_duration`. Audyt odnotowuje
   nazwy źródłowe, nazwy znormalizowane i role: `label`, `reference_label`,
   `metadata`, `candidate_feature`.
4. Oddzielenie etykiet i metadanych od kandydatów na cechy. Przy kilku
   rozpoznanych kolumnach referencyjnych można wybrać jedną przez
   `--label-column`; pozostałe nie stają się cechami modelu. Role są wskazówką
   audytu dla znanego schematu, nie gwarancją rozpoznania dowolnej nazwy etykiety.
5. Eksport prawidłowych wierszy do JSONL: liczby dla cech rozpoznanych jako
   numeryczne, tekst dla metadanych i pól tekstowych, `null` dla pustych
   wartości i niefinitywnych cech. Wiersze o błędnej szerokości są pomijane
   i liczone; duplikaty są raportowane, ale nie są automatycznie usuwane.
6. Opcjonalne utworzenie `evaluation_label` przez `--attempted-as-benign`.
   Skończona liczbowa wartość `Attempted Category` różna od −1 daje BENIGN,
   a −1 zachowuje klasę źródłową. Oryginalne `label` i `attempted_category`
   pozostają w rekordzie. Bez tej opcji moduł może przygotować dane bez etykiet
   do samej predykcji; nie tworzy automatycznie `evaluation_label`.
7. Zapis gotowego wyniku przez plik tymczasowy i podmianę po zakończeniu.
   Błąd eksportu nie pozostawia częściowego JSONL i nie niszczy poprzedniej
   wersji tego pliku. Raport jest zapisywany po udanym audycie/eksporcie.

Źródłowy CSV nie jest modyfikowany. Ścieżki źródła, raportu i JSONL muszą
wskazywać różne pliki. Kontrola uwzględnia aliasy istniejących plików.
Brakujące katalogi wynikowe są tworzone automatycznie. Przed eksportem
i po jego przetworzeniu sprawdzana jest zgodność SHA-256 źródła z audytem.

Eksport zostaje przerwany przy zduplikowanych, pustych lub kolidujących
nagłówkach, zmianie źródła od audytu albo błędzie składni CSV. Przy generowaniu
`evaluation_label` błędne/puste/niefinitywne `Attempted Category`, brak etykiety
źródłowej i kolizja z istniejącym polem `evaluation_label` również powodują
przerwanie, zamiast wymyślenia klasy BENIGN.

Nieprawidłowe wiersze nie wpływają na rozpoznawanie typów pozostałych danych
ani rozkład etykiet. Imputacja i ewentualne skalowanie nie są dopasowywane
w percepcji na całym zbiorze. Należą do pipeline uczenia dopasowanego na
części treningowej, używanego później przez `prediction.py`.

## 3. Interpretacja: co system wie o otoczeniu

| Pola lub grupa | Dostępna obserwacja | Znaczenie i granica interpretacji |
| --- | --- | --- |
| `flow_id`, `id` | Tożsamość rekordu/przepływu w źródle | Powiązanie wyniku z danymi; nie dowód tożsamości osoby |
| `src_ip`, `dst_ip`, `src_port`, `dst_port`, `protocol` | Para końców komunikacji, porty i protokół transportowy | Grupowanie hostów i usług; port nie dowodzi rzeczywistej aplikacji |
| `timestamp` | Znacznik czasu przypisany rekordowi | Okna minutowe dla reguł; nie oznacza bieżącej obserwacji sieci |
| `flow_duration` | Czas trwania przepływu w mikrosekundach | Możliwość wskazania długich połączeń; nie potwierdza niedostępności usługi |
| Liczby pakietów i bajtów, długości, flagi, odstępy czasowe | Statystyki ruchu w obu kierunkach | Materiał do ML; bez treści żądań, haseł i odpowiedzi aplikacji |
| `flow_bytes_s`, `flow_packets_s` | Wskaźniki natężenia zapisane w źródle | Wartości NaN/Inf są brakami, nie zerowym ruchem |
| Braki i raport jakości | Informacja o niepełnej lub potencjalnie błędnej obserwacji | Przesłanka ostrożnej oceny albo odrzucenia danych |
| `label`, `attempted_category`, `evaluation_label` | Historyczny opis referencyjny | Cel uczenia i późniejsza ocena; nie obserwacja używana przez reguły |

Percepcja dostarcza fakty o zarejestrowanych przepływach i ich jakości.
Dopiero `BehaviorKnowledge` agreguje je w hipotezy K1–K4, a `decide` łączy
hipotezy z ML w decyzję. Odczytanie źródłowej etykiety ataku nie jest
wykryciem ataku przez system.

## 4. Ograniczenia percepcji i wpływ na wynik

| Ograniczenie | Wpływ | Postępowanie w prototypie |
| --- | --- | --- |
| Nieczytelny plik, niepoprawne kodowanie lub składnia CSV | Brak wiarygodnego wejścia | Błąd z komunikatem; brak publikacji częściowego eksportu |
| Niejasne nagłówki lub zmiana schematu | Ryzyko przypisania wartości do niewłaściwego pola | Audyt zgłasza problem; niejednoznaczny eksport jest odrzucany |
| Błędna liczba pól w wierszu | Utrata części obserwacji po pominięciu wiersza | Raportuje się liczbę i przykłady; dalsza analiza wymaga `--incomplete-context` |
| Null, NaN, Inf lub niewłaściwy typ cechy | Model może korzystać z imputacji, a część wiedzy jest niedostępna | Braki są jawne; etap 5 oznacza niepewność, a przy braku wszystkich cech nie uruchamia ML |
| Błędny czas, adres, port lub protokół | Nie można poprawnie zbudować kontekstu reguł | Percepcja zachowuje metadane; `BehaviorContext` sprawdza pola potrzebne regułom i oznacza niedostępny kontekst |
| Niekompletna partia albo niezakończona minuta | Zaniżone liczności zachowań | Jawny tryb niepełnego kontekstu; brak dopasowania nie jest traktowany jako wynik pełnej analizy |
| Brak treści pakietów i wyników uwierzytelnienia | Nie można potwierdzić SQL Injection, XSS ani udanego brute force z samej treści | Rodziny zachowań są hipotezami wymagającymi weryfikacji |
| Dane historyczne z kontrolowanych scenariuszy | Wyniki nie opisują każdej współczesnej sieci | Ocena eksploracyjna; potrzebne niezależne dane do oceny przenoszenia |
| Potencjalnie błędne etykiety referencyjne | Zniekształcenie uczenia i metryk | Zachowanie etykiet źródłowych i jawnej polityki Attempted |

Sam audyt nie potwierdza znaczenia każdego adresu i portu ani poprawności
wszystkich statystyk. Walidacja pól kontekstu sprawdza wymagane formaty,
zakresy i obecność, nie tożsamość hostów w rzeczywistej sieci. Żaden moduł
nie widzi ruchu, którego brakuje w dostarczonym pliku.

## 5. Sprawdzenie działania i dowody

`tests/test_data_ingestion.py` obejmuje separator i BOM, typowanie, null,
duplikaty, kolizje nagłówków, oddzielenie etykiet, błędne Attempted, zmianę
pliku od audytu, utratę wierszy, bezpieczne ścieżki i zachowanie poprzedniego
wyniku przy błędzie. `tests/test_system_pipeline.py` sprawdza przejście od
CSV przez przygotowane dane do ML, reguł i decyzji dla użytkownika.

Ponownie sprawdzono SHA-256 całych pięciu lokalnych CSV względem istniejących
audytów. Z każdego dnia wyeksportowano pierwszych 1000 rekordów do plików
tymczasowych i porównano obiekty JSON z dotychczasowymi plikami przetworzonymi.
Wszystkie 5000 rekordów były zgodne; schemat zachował 91 kolumn i 83 kandydatów
na cechy. Wynik zapisano w `models/stage2_verification.json`.

To sprawdzenie zgodności próbek po poprawkach, nie ponowny audyt wszystkich
2 099 976 przetworzonych rekordów. Pełne wcześniejsze raporty pozostają
w `data/audit/`; oryginalnych CSV, przygotowanych JSONL i modeli nie nadpisano.

```powershell
python -m unittest discover -s tests -v
python -m mypy --strict backend
python -m pylint backend --errors-only
python -m backend.verify_perception
```

Ostatnie polecenie odtwarza sprawdzenie pięciu lokalnych plików i zapisuje
raport zgodności. Wymaga obecności CSV, dotychczasowych audytów i JSONL.

Przykład audytu i eksportu do nowych plików:

```powershell
python -m backend.data_ingestion data/raw/CICIDS2017_improved/tuesday.csv --label-column Label --attempted-as-benign --output data/audit/recheck/tuesday.json --processed-output data/processed/recheck/tuesday.jsonl
```

Pliki źródłowe i duże dane przetworzone pozostają lokalne. Do Git trafiają
kod, testy, dokumentacja i niewielki raport sprawdzenia.
