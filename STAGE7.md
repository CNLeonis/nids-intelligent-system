# Etap 7 — ocena systemu, bezpieczeństwo i ograniczenia

Sprawdzenie: 17 grudnia 2026 r. Podstawa: punkt 7 lokalnego dokumentu
`docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Ocena dotyczy prototypu offline, który komunikuje zalecenia. Nie oznacza
dopuszczenia systemu do automatycznej ochrony rzeczywistej sieci.

## Pokrycie wymagań

| Wymaganie | Realizacja |
| --- | --- |
| Testowanie całego rozwiązania | `test_system_pipeline.py`, `test_stage6.py`: CSV → normalizacja → ML i reguły → decyzja → JSON/HTML |
| Analiza błędów | Wyniki rodzin ataków i przypadki FP/FN poniżej; regresje w `test_stage7.py` |
| Bezpieczeństwo | Granice zaufania, zagrożenia i istniejące zabezpieczenia opisane poniżej |
| Etyka | Prywatność, nierówne pokrycie ataków, przejrzystość i konsekwencje alarmów |
| Nadzór człowieka | Jawne reguły obsługi alarmów, niepewności i zmian modelu |
| Ograniczenia | Warunki niedopuszczalnego zastosowania i brakujące zabezpieczenia produkcyjne |
| Demonstracja końcowa | `frontend/index.html`, generator `backend.report_html` i instrukcja na końcu |

## Wyniki i analiza błędów

Źródło liczb: istniejący `models/thursday_stage5.json`; 362 076 przepływów,
290 169 BENIGN i 71 907 ataków. Wszystkie trzy ścieżki oceniono na tych samych
rekordach. Nie przeprowadzano ponownego treningu podczas tego przeglądu.

| Wariant | Czułość | Precyzja | F1 | FP | FN |
| --- | ---: | ---: | ---: | ---: | ---: |
| ML | 54,65% | 99,78% | 70,62% | 88 | 32 613 |
| Reguły | 99,17% | 100,00% | 99,58% | 0 | 600 |
| Hybryda | 99,31% | 99,88% | 99,59% | 88 | 493 |

Hybryda wygenerowała 71 502 alarmy, 290 548 zaleceń obserwacji i 26 wyników
do weryfikacji. Wśród tych 26 było 20 ataków oraz 6 przepływów BENIGN.
W metrykach binarnych wynik `review` pozostaje brakiem alarmu; nie jest
uznawany za potwierdzenie bezpieczeństwa. Reguły dodały 32 120 wykrytych
ataków i nie dodały FP w tym konkretnym eksperymencie.

| Rodzina ataku | Wykryte / wszystkie, hybryda | Pominięte |
| --- | ---: | ---: |
| Infiltration - Portscan | 71 413 / 71 767 | 354 |
| Infiltration | 0 / 36 | 36 |
| Web Attack - Brute Force | 0 / 73 | 73 |
| Web Attack - SQL Injection | 1 / 13 | 12 |
| Web Attack - XSS | 0 / 18 | 18 |

Wysoki wynik ogólny jest zdominowany przez skanowanie portów. Wszystkie
71 307 przepływów dopasowanych przez reguły tego dnia wskazywały K1.
Nie jest to dowód podobnej skuteczności K2–K4 ani ochrony przed atakami WWW.
Małe liczności rzadkich rodzin nie pozwalają wiarygodnie szacować ich jakości
w innych sieciach. Progi reguł dobrano po obejrzeniu zbioru, więc ocena hybrydy
jest retrospektywna i eksploracyjna, a nie niezależnym testem generalizacji.

Przypadki błędnego lub niepożądanego działania:

| Sytuacja | Skutek | Obsługa i granica rozwiązania |
| --- | --- | --- |
| Autoryzowany skan administratora, 50 portów w minucie | K1 wywołuje fałszywy alarm mimo niskiego wyniku ML | Weryfikacja uprawnień i logów przez człowieka; brak automatycznej blokady. Test syntetyczny `test_authorized_scan...` |
| Skan 50 portów rozłożony po 25 na dwie minuty i niski wynik ML | K1 nie reaguje, system zaleca obserwację mimo ataku | Udokumentowana luka; test `test_slow_scan...`. Dłuższe okna wymagałyby osobnego strojenia i oceny FP |
| Atak WWW bez cech objętych K1–K4 | ML może go pominąć, reguły nie uzupełniają wyniku | Rzeczywiste FN w tabeli rodzin; brak analizy treści HTTP i sygnatur aplikacyjnych |
| Benign w oknie spełniającym regułę | Dziedziczy podejrzenie pary hostów/usługi | Sprawdzić całe okno, nie interpretować hipotezy jako udowodnionej winy pojedynczego przepływu |
| Brak cech, kontekstu lub wynik blisko progu | Wynik nierozstrzygnięty albo alarm z flagą niepewności | Uzupełnienie danych lub weryfikacja; testy etapu 5 |
| Błędny JSON albo awaria modelu | Brak nowego raportu; stary może pozostać na dysku | Polecenie kończy się błędem bez komunikatu sukcesu. Test etapu 7 potwierdza zachowanie poprzedniego pliku |

## Bezpieczeństwo i granice zaufania

Przepływ zaufania: plik CSV/JSONL → parser → model i reguły → tekst raportu →
analityk. Artefakt modelu jest osobnym wejściem wykonywanym lokalnie.

| Zagrożenie | Istniejące zabezpieczenie | Pozostałe ryzyko / zasada użycia |
| --- | --- | --- |
| Kod w identyfikatorze przepływu lub polach logu | Kodowanie wartości przez `html.escape`, CSP, brak JavaScript i zasobów zewnętrznych; test wstrzyknięcia HTML | Raport nadal zawiera treść niezaufanego logu; nie traktować jej jako instrukcji administratora |
| Złośliwy model joblib | Model projektu powstaje w lokalnych skryptach treningowych | Samo ładowanie joblib może wykonać kod; brak piaskownicy i podpisów. Używać wyłącznie zaufanych artefaktów |
| Ujawnienie IP, czasu i identyfikatorów ruchu | Praca offline, brak wysyłania danych; `reports/` ignorowany przez Git | Brak szyfrowania i kontroli dostępu w aplikacji. Chronić katalog uprawnieniami systemu; do publicznego pokazu używać demonstracji syntetycznej |
| Uszkodzone/zmienione dane wejściowe | Audyt CSV, kontrola schematu, SHA-256 podczas eksportu, walidacja cech i jawna niepewność | JSONL jest czytany w dwóch przebiegach bez blokady pliku. Analizować nieruchomą kopię, nie plik dopisywany na żywo |
| Nadpisanie źródła | Eksport CSV i generator HTML sprawdzają kolizje ścieżek, testy ochrony wejścia | Inne skrypty zapisują pod wskazanymi ścieżkami. Rozdzielać źródła, modele i wyniki; brak transakcyjności całego projektu |
| Wyczerpanie pamięci lub czasu | Limit widocznych wyników HTML | Kontekst nadal wymaga całego pliku i pamięci na okna. Brak limitów zasobów, izolacji użytkowników i testu odporności na DoS |
| Zatrucie danych i fałszywe oceny analityka | Etykiety nie uczestniczą w predykcji; trening odbywa się osobno | Brak systemu weryfikacji pochodzenia ocen. Nowe dane wymagają audytu i kontrolowanego eksperymentu z etapu 4 |

Jest to analiza zagrożeń poparta testami wybranych mechanizmów, nie audyt
penetracyjny, audyt zależności ani certyfikacja bezpieczeństwa.

## Etyka i nadzór człowieka

- **Prywatność:** adresy i znaczniki czasu mogą ujawniać aktywność hostów.
  Ograniczyć zakres udostępnianych raportów i usunąć zbędne kopie po zakończeniu
  pracy. Publiczny demonstrator korzysta wyłącznie ze sztucznych adresów i danych.
- **Stronniczość danych:** jeden historyczny zbiór, konkretne scenariusze i nierówne
  liczności rodzin wpływają na wynik. Nie przenosić wyniku 99,31% na dowolną sieć.
- **Przejrzystość:** raport oddziela wynik ML, wniosek i zalecenie. Uzasadnienie
  opisuje zastosowaną politykę, nie pełne wewnętrzne wyjaśnienie klasyfikatora.
- **Konsekwencje błędów:** FP zwiększa pracę analityka i może prowadzić do
  nieuzasadnionej ingerencji; FN może opóźnić wykrycie ataku. System sam nie blokuje.

Alarm, konflikt ML–reguły i wynik nierozstrzygnięty wymagają weryfikacji
analityka. To człowiek potwierdza incydent i decyduje o ewentualnej ingerencji
w sieć poza prototypem. Brak wskazań oznacza kontynuację obserwacji, a nie
zatwierdzenie bezpieczeństwa. Zmiana progów lub modelu wymaga osobnego
porównania na odłożonych danych i akceptacji wyniku przez zespół.
Prototyp nie przechowuje zatwierdzeń, tożsamości analityków ani historii ich
decyzji; nie należy przedstawiać zaleceń jako wykonanych działań.

## Warunki, w których nie stosować prototypu

Nie używać jako jedynej ochrony sieci, do automatycznego blokowania,
do podejmowania decyzji o odpowiedzialności użytkowników ani jako detektora
czasu rzeczywistego. Nie stosować na niezgodnym schemacie cech, z nieznanym
modelem, z aktywnie modyfikowanym plikiem lub bez możliwości oceny alarmów
przez człowieka. Raport z limitem nie stanowi oceny całego dnia.

Brakuje produkcyjnej kontroli dostępu, rejestru audytowego, bezpiecznego
wdrażania modeli, monitorowania zmiany rozkładu danych i obsługi strumienia.
Nie wykonano testów wydajnościowych z limitami zasobów ani badań użyteczności.
Automatyczny podgląd Chrome w etapie 6 nie zadziałał w środowisku roboczym;
wygląd raportu wymaga jeszcze ręcznego obejrzenia w przeglądarce.

## Odtworzenie testów i demonstracja końcowa

```powershell
.venv/Scripts/python.exe -m unittest discover -s tests -v
.venv/Scripts/python.exe -m mypy --strict backend
.venv/Scripts/python.exe -m pylint backend --errors-only
.venv/Scripts/python.exe -m backend.report_html --demo --output reports/demo.html
```

Otwórz `reports/demo.html` lub gotowy `frontend/index.html`. Pokaż obserwację,
alarm ML, zgodność ML i reguł, konflikt, niepewność i brak danych. Dla każdej
karty wskaż osobno wynik modelu, wniosek, decyzję i kolejność zaleceń.
Wyniki ML w demonstracji są jawnie symulowane.

Do pokazu istniejącego modelu na rzeczywistych danych projektu:

```powershell
.venv/Scripts/python.exe -m backend.report_html --input data/processed/thursday.jsonl --model models/selected_model.joblib --limit 50 --output reports/thursday.html
```

Testy całego cyklu korzystają z syntetycznego CSV i małego wytrenowanego
modelu, bez zależności od lokalnego CIC-IDS2017. Testy etapów 2–6 sprawdzają
także błędne dane, niezależność etykiet, izolację próbek treningowych,
niepewność, format wyniku i kodowanie HTML. Testy etapu 7 utrwalają znane
ograniczenia; ich przejście nie oznacza usunięcia opisanych FP/FN.

Wynik sprawdzenia z 17 grudnia 2026 r.: **59 testów zakończonych poprawnie**,
mypy strict bez błędów w 16 plikach backendu, pylint errors-only bez błędów
oraz poprawnie wygenerowany `reports/demo.html` z 10 scenariuszami.
Nie powtarzano pełnej ewaluacji czwartku; jej liczby powyżej pochodzą
z zapisanego raportu, a nie z nowych testów syntetycznych.
