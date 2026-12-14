# Etap 5 — rozumowanie, wnioskowanie i podejmowanie decyzji

Implementacja odpowiada kolejno punktom etapu 5 z lokalnego dokumentu
`docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Prezentacja etapów 3 i 4 pozostaje bez zmian.

## 1. Wnioskowanie: połączenie danych, modelu i wiedzy

`backend/prediction.py::predict_records` sprawdza cechy przepływu i uruchamia
model. `backend/inference.py::BehaviorContext` ocenia kompletność kontekstu
oraz dopasowanie K1–K4, a `decide` wyprowadza wniosek i wybiera działanie.
Obie ścieżki uruchamiania — predykcja CLI i ewaluacja dnia — korzystają z tych
samych funkcji.

Reguły działają na pełnych oknach minutowych tej samej pary hostów. K1 dotyczy
tej pary, K2–K4 odpowiedniej usługi TCP. Ich progi nie zostały zmienione.
Etykiety historyczne nie są przesłankami decyzji. Lista cech modelu jest
sprawdzana, aby nie dopuścić do niej etykiet ani metadanych identyfikujących ruch.

## 2. Mechanizm rozumowania

Jest to mechanizm hybrydowy: wynik klasyfikatora oraz reguły zachowania K1–K4
stanowią przesłanki reguł decyzyjnych D1–D4. Reguły decyzyjne są sprawdzane
w podanej kolejności; pierwsza spełniona określa wynik.

| Reguła | Warunek | Wniosek | Decyzja | Priorytet |
| --- | --- | --- | --- | --- |
| D1 | ML wskazuje atak i pasuje reguła zachowania | `suspected_attack` | `alert` | wysoki |
| D2 | Tylko jedno ze źródeł wskazuje atak | `suspected_attack` | `alert` | wysoki |
| D3 | Brak wskazania ataku, ale dane/wynik są niepełne lub niepewne | `inconclusive` | `review` | średni |
| D4 | ML poniżej strefy niepewności, kompletne dane i brak pasujących reguł | `no_attack_indication` | `observe` | niski |

D2 obejmuje także konflikt „ML: benign, reguła: podejrzenie ataku”. Konflikt
jest jawnie oznaczony jako `model_rule_conflict`; obowiązuje alarm do
weryfikacji. Brak dopasowania reguły nie jest sprzeciwem wobec ML, ponieważ
reguły obejmują tylko wybrane zachowania.

Każdy wynik zawiera `policy_version`, identyfikator D1–D4, przesłanki K1–K4,
polskie uzasadnienie oraz `reasoning_trace`: zapis etapów model → wiedza →
wniosek → decyzja. Jest to ślad wykonania polityki systemu.

## 3. Podejmowanie decyzji

Wyraźnie rozdzielone pola JSON:

| Warstwa | Pola | Przykład konfliktu |
| --- | --- | --- |
| Wynik modelu | `attack_probability`, `model_prediction` | wynik 0,1; `benign` |
| Wiedza | `matched_rules`, `rule_findings` | K1: 50 portów docelowych w minucie |
| Wniosek systemu | `inference.conclusion`, `inference.policy_rule` | `suspected_attack`, D2 |
| Decyzja | `decision`, `priority` | `alert`, `high` |
| Zalecane czynności | `action_plan` | sprawdzenie przesłanek → weryfikacja ataku → zapis oceny |

`attack_probability` zachowuje dotychczasową nazwę dla zgodności z wcześniejszym
formatem. `score_interpretation` zaznacza, że jest to nieskalibrowany wynik ML,
a nie oszacowane prawdopodobieństwo decyzji hybrydowej. Reguły nie zmieniają
wartości tego wyniku. `final_prediction` może teraz przyjąć także wartość
`inconclusive`; nie należy automatycznie utożsamiać jej z `benign`.

## 4. Kolejność działań

`action_plan` zawiera uporządkowane zalecenia:

- Alarm: sprawdzenie przesłanek → weryfikacja ataku → zapis oceny.
- Niepełne dane: uzupełnienie danych → ponowne wnioskowanie → zapis oceny.
- Wynik bliski progowi: sprawdzenie przesłanek → weryfikacja ruchu → zapis oceny.
- Brak wskazań: dalsza obserwacja.

Priorytet pozwala odróżnić alarm od zwykłej weryfikacji. Prototyp nie zarządza
zasobami ani harmonogramem analityków, więc nie wymaga osobnego algorytmu
optymalizacji. `action_execution=recommendation_only` oznacza, że czynności
są zaleceniami. System nie wykonuje blokowania, nie zapisuje jeszcze oceny
analityka i nie prowadzi ponownego treningu.

## 5. Niepewność i niepełne dane

Domyślny próg ML to 0,5. Umowna strefa niepewności to przedział [0,4; 0,6],
łącznie z granicami. Jest to jawne ustawienie polityki, nie przedział ufności
ani próg wyznaczony eksperymentem. Można je zmienić przez `--threshold` i
`--uncertainty-margin`. Wynik co najmniej równy progowi nadal powoduje alarm;
flaga niepewności pozostaje w wyniku. Wynik poniżej progu, ale w tej strefie,
bez wskazania reguły trafia do weryfikacji.

Brakujące, niefinitywne i nienumeryczne cechy ML są przekazywane jako NaN do
wytrenowanego mechanizmu imputacji. Nazwy takich cech są zapisane w
`uncertainty.missing_features`. Przy braku wszystkich cech ML nie jest
uruchamiany; wynik to `unavailable`. Nieprawidłowy wynik pojedynczej predykcji
również oznacza niedostępny ML. Błędna konfiguracja artefaktu lub awaria
pipeline kończy się błędem, zamiast pozorować prawidłowy wynik.

Brak wymaganych pól reguł unieważnia ocenę reguł dla danej pary hostów i minuty.
Jeżeli uszkodzonego przepływu nie można przypisać do okna, cały kontekst partii
jest uznawany za niekompletny. To zachowawcza polityka: nie wolno wówczas
przedstawiać braku reguły jako wyniku pełnej analizy. Pozostałe poprawne okna
działają normalnie, gdy uszkodzony przepływ da się przypisać do konkretnego okna.

Plik JSONL jest domyślnie traktowany jako kompletna partia. Dla fragmentu ruchu
należy przekazać `--incomplete-context`; w API odpowiada temu `complete=False`.
Wtedy reguły mają status `unavailable`. Nieprawidłowy JSON lub rekord niebędący
obiektem jest błędem wejścia. `--limit` ogranicza tylko liczbę wyświetlanych
wyników, bez obcinania kontekstu.

## Demonstracja i testy

```powershell
python -m backend.demo_stage5 --output models/stage5_demo.json
python -m backend.predict_baseline data/processed/thursday.jsonl --model models/selected_model.joblib --limit 3
python -m backend.evaluate_day data/processed/thursday.jsonl --output models/thursday_stage5.json
python -m unittest discover -s tests -v
python -m mypy --strict backend
python -m pylint backend --errors-only
```

Demonstrator pokazuje 10 scenariuszy: obserwację, alarm ML, zgodność ML i K1,
konflikt, wynik bliski progowi, brak kontekstu, brak modelu, regułę przy braku
modelu, imputowaną cechę oraz niezakończone okno. Przepływy są syntetyczne,
a wyniki ML podane jawnie do demonstracji decyzji. Nie są to pomiary jakości ML.

`tests/test_stage5.py` sprawdza scenariusze wymagań, granice progów, izolację
uszkodzonych okien, zakaz użycia etykiet jako cech, kolejność klas modelu,
imputację i zgodność CLI z ewaluacją. Dotychczasowe testy K1–K4 i integracji
pozostają częścią `make check`.

Raport ewaluacji zawiera liczbę alarmów, obserwacji i przypadków do weryfikacji,
liczniki niepewności oraz odsetek rozstrzygniętych przypadków. Metryki binarne
mierzą **alarm względem braku alarmu**. Przypadek nierozstrzygnięty nie znika
z mianownika i jest liczony jako brak alarmu, ale nie jest opisywany jako
potwierdzony ruch benign. Dzięki temu wstrzymanie decyzji nie zawyża czułości.

Sprawdzenie na całym czwartku (362 076 przepływów, `selected_model.joblib`)
zapisano w `models/thursday_stage5.json`. Zachowano czułość 99,31%, 493 ataki
bez alarmu i 88 fałszywych alarmów. Nowa polityka wyodrębniła 26 przypadków
do weryfikacji; są one nadal uwzględnione w metrykach binarnych. Wcześniejszy
raport `models/thursday_hybrid.json` pozostaje bez zmian.

Reguły nadal wymagają zakończonych okien, a ich progi dobierano po obejrzeniu
CIC-IDS2017. Ocena pozostaje retrospektywna i eksploracyjna. Alarm jest
podejrzeniem wymagającym weryfikacji, a brak wskazań nie dowodzi bezpieczeństwa.
