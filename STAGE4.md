# Etap 4 — uczenie się i adaptacja

Sprawdzenie: 17 grudnia 2026 r. Podstawa: punkt 4 lokalnego dokumentu
`docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Wymagany jest działający mechanizm uczenia lub adaptacji, jego ocena i opis
wykorzystania wyniku. Punkt o adaptacji wymaga wskazania możliwości rozwoju,
nie obowiązkowego automatycznego ponownego uczenia.

| Wymaganie | Realizacja |
| --- | --- |
| Cel uczenia | Nadzorowana klasyfikacja pojedynczego przepływu: BENIGN (0) lub atak (1) |
| Wybór metody | Porównanie Random Forest, HistGradientBoosting i regresji logistycznej |
| Uczenie i konfiguracja | `train_baseline.py`, `tune_models.py`, `evaluate_pooled.py`; zapisane modele joblib |
| Ocena | Walidacja kandydatów, test odłożonego dnia, eksperyment 80/20 oraz raport hybrydy |
| Adaptacja | Opisany poniżej proces nowych danych, oceny analityka, walidacji i wersjonowania |

## Cel i metoda

Model uczy się związku 83 cech liczbowych z `evaluation_label`. Wszystkie
etykiety inne niż BENIGN oznaczają klasę ataku. Nie jest to uczenie rodzin
ataków ani dowód wykrywania nowych zagrożeń. Wiedza K1–K4 dostarcza oddzielne
hipotezy zachowań i nie jest trenowana przez ten klasyfikator.

Uczenie nadzorowane jest uzasadnione dostępnością etykiet referencyjnych.
Random Forest stanowi punkt odniesienia, HGB pozwala porównać wzmacnianie
gradientowe, a regresja logistyczna stanowi prostszy model liniowy. Kod
porównuje 10 konfiguracji, w tym wpływ skalowania. Lista w `candidate_specs`
jest skończonym eksperymentem, nie poszukiwaniem globalnego optimum.

## Konfiguracja i podziały

`tune_models.py` odkłada cały czwartek. Pozostałe dni dzieli stabilnym hashem
Flow ID w proporcji około 80/20 na trening i walidację. Identyczny Flow ID
w tych dniach trafia do tej samej części. Odłożenie dnia nie gwarantuje
niezależności wszystkich scenariuszy ani globalnej unikalności Flow ID między
dniami. To retrospektywne eksperymenty na jednym znanym zbiorze.

Domyślne próby to 40 000 rekordów każdej klasy treningowej, 25 000 rekordów
walidacyjnych i 30 000 czwartkowych rekordów testowych. Walidacja i test
zachowują naturalne proporcje w granicach losowania. Liczności można ustawić
przez `--train-per-class`, `--validation-size` i `--test-size`.

Imputer mediany oraz opcjonalny StandardScaler są dopasowywane tylko na
treningu. `select_model` przyjmuje wyłącznie trening i walidację. Wybiera
najwyższe F1 klasy ataku, przy remisie czułość, następnie precyzję; pełny remis
zachowuje pierwszego kandydata. Próg wynosi 0,5. Dopiero po wyborze oceniany
jest test. Historycznie wybrano HGB: 150 iteracji, 15 liści, learning rate 0,1,
bez skalowania i bez early stopping, random_state=42.

W ramach przeglądu rozdzielono generatory losowania: trening 42, walidacja 43,
test 44. Baseline używa osobnych generatorów treningu 42 i testu 43.
Rozmiar lub zawartość testu nie zmienia już losowanej próby treningowej.
Raporty nowych uruchomień zapisują `sampling_rng_policy` i `sampling_seeds`.
Dotychczasowe raporty i artefakty pochodzą ze wcześniejszego wspólnego
generatora; po poprawce ponowny trening może dać inne wartości. Historycznych
modeli ani ich wyników nie nadpisano podczas tego sprawdzenia.

`model_inputs.py` wspólnie sprawdza listy cech w treningu i predykcji:
odrzuca duplikaty, etykiety, metadane i nieznormalizowane nazwy. Brakująca,
pusta lub niepoprawnego typu etykieta nie jest automatycznie uznawana za atak.

## Ocena i wykorzystanie wyników

| Eksperyment | Raport | Znaczenie |
| --- | --- | --- |
| Porównanie 10 konfiguracji | `models/tuning_results.json` | Wybór według walidacji; test to próbka czwartku |
| Wybrany HGB na całym czwartku | `models/thursday_full_day.json` | 362 076 przepływów, 54,65% czułości, 88 fałszywych alarmów |
| HGB trenowany ponownie na połączonych dniach 80/20 | `models/pooled_80_20_hgb.json` | 423 129 testowych przepływów, 99,96% czułości, 48 fałszywych alarmów |
| ML i reguły na całym czwartku | `models/thursday_stage5.json` | 99,31% czułości, 88 fałszywych alarmów, 26 przypadków do weryfikacji |

Te wyniki nie opisują jednego identycznego testu. Model pooled był trenowany
osobno i widział scenariusze z każdego dnia po stronie treningowej. Wynik
hybrydy obejmuje reguły dobrane po obejrzeniu danych oraz pełne okna minutowe.
Nie należy przedstawiać go jako niezależnej skuteczności samego ML.

Raporty zawierają czułość, precyzję, F1, accuracy, balanced accuracy i macierz
pomyłek; eksperymenty uczące dodatkowo average precision. Analiza według
rodziny ujawnia błędy ukryte przez średnią: pooled HGB wykrył tylko 1 z 8
testowych SQL Injection. Wysoka czułość ogólna nie potwierdza pokrycia rzadkich
ataków. Wynik predict_proba nie jest skalibrowaną gwarancją prawdopodobieństwa.

Wybrany artefakt zawiera pipeline i kolejność cech. `prediction.py` korzysta
z niego do wyliczenia wyniku ML; `decide` łączy wynik z wiedzą i niepewnością.
Raporty służą wyborowi i porównaniu modeli, nie są odczytywane jako odpowiedź
podczas predykcji. Do jawnego użycia HGB należy przekazać
`--model models/selected_model.joblib`; domyślny CLI predykcji wskazuje baseline.

## Koncepcja adaptacji

1. Zbierać nowe przepływy wraz z wersją modelu, wynikiem, wskazaniami reguł
   i czasem obserwacji. Alarm sam w sobie nie jest etykietą treningową.
2. Uzyskać ocenę analityka: potwierdzony atak, potwierdzony benign lub brak
   rozstrzygnięcia. Zapisać autora, czas, źródło oceny i powiązanie z przepływem.
   Przypadki nierozstrzygnięte wyłączyć z uczenia nadzorowanego.
3. Audytować dane i utworzyć osobny wersjonowany zbiór. Podział ustalić przed
   strojeniem; odłożyć późniejszy okres jako test, kontrolować powtórzenia
   Flow ID i podobieństwo scenariuszy. Uwzględnić stare rodziny, by wykrywać regresje.
4. Wytrenować kandydata w nowym katalogu, dopasowując imputację i skalowanie
   tylko na treningu. Dobierać konfigurację i próg wyłącznie na walidacji.
5. Porównać kandydata i model obecny na tej samej odłożonej próbie: czułość,
   precyzja, F1, FP/FN, wyniki rodzin oraz koszt weryfikacji przez człowieka.
   Przed eksperymentem ustalić akceptowalny spadek czułości i budżet fałszywych
   alarmów odpowiedni dla sieci; aktualne wyniki nie wyznaczają tych limitów.
6. Po akceptacji wyniku przez zespół wybrać nowy artefakt przez `--model`,
   zachować poprzednią wersję i monitorować błędy. Progi K1–K4 walidować osobno,
   a następnie ocenić całą hybrydę. Powrót do poprzedniego artefaktu umożliwia rollback.

Jest to opis przyszłego procesu wymagany w etapie 4. Zapis ocen analityka,
automatyczne wykrywanie zmiany rozkładu, harmonogram ponownego treningu i
automatyczna publikacja modelu nie są obecnie zaimplementowane. Działający
mechanizm uczenia stanowią istniejące skrypty treningowe.

## Odtworzenie i testy

```powershell
python -m unittest discover -s tests -v
python -m mypy --strict backend
python -m pylint backend --errors-only
python -m backend.tune_models --output-dir models/stage4_retrain
python -m backend.evaluate_day data/processed/thursday.jsonl --model models/stage4_retrain/selected_model.joblib --output models/stage4_retrain/thursday_hybrid.json
```

Trening wymaga pięciu lokalnych JSONL i audytu schematu. Nowy katalog chroni
historyczne wyniki porównawcze. Nie uruchomiono ponownie pełnego strojenia
w ramach tego przeglądu. Testy `test_stage4.py` sprawdzają niezależność prób
od wielkości walidacji i zawartości testu, wybór modelu, dopasowanie imputacji
i skalowania tylko na treningu oraz odrzucanie niepoprawnych etykiet i cech.
