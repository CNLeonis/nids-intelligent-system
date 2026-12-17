# Etap 1 — definicja problemu i architektura systemu

Stan opisu: 17 grudnia 2026 r. Podstawa: punkt 1 dokumentu prowadzącego
„Modelowanie systemu inteligentnego — zakres projektu”, s. 1, dostępnego
lokalnie w `docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Dokument opisuje obecny prototyp i oznacza elementy planowane.

## Sprawdzenie wymagań prowadzącego

W sprawozdaniach `docs/etap_1_2/sprawozdanie_projektowe.docx` (rozdział 2)
i `sprawozdanie_stage2.docx` (rozdział 3) opisano wszystkie pięć obszarów
etapu 1. Opis wejść, wyjść i kryteriów był jednak ogólny, a architektura
przedstawiała plan sprzed integracji ML i reguł. Niniejszy dokument uzupełnia
te elementy i wiąże je z aktualnym kodem. Starszych sprawozdań i prezentacji
nie zmieniono. Katalog `docs/` jest ignorowany przez Git; aktualny opis etapu
jest dlatego przechowywany w katalogu głównym repozytorium.

| Wymaganie | Stan przed sprawdzeniem | Uzupełnienie i miejsce poniżej |
| --- | --- | --- |
| Problem i cel systemu | Opisane w sprawozdaniu | Doprecyzowano cel i granice działającego prototypu — sekcja 1 |
| Otoczenie systemu | Administrator i pliki danych wskazane | Rozdzielono użytkowników, źródło, środowisko i planowane integracje — sekcja 2 |
| Wejścia i wyjścia | Opisane ogólnie, szczegóły pozostawione na później | Określono formaty, pola, konfigurację i wynik decyzji — sekcja 3 |
| Architektura | Ogólny diagram planowanego systemu | Dodano aktualny diagram od CSV do działania oraz mapę modułów — sekcja 4 |
| Kryteria działania | Kryteria jakościowe, bez sposobu sprawdzenia | Dodano obserwowalne warunki akceptacji i dowody — sekcja 5 |

Rezultat etapu 1 stanowią opis problemu, otoczenia i diagram przepływu od
danych do decyzji oraz zalecenia. Zostały one zawarte poniżej. Ukończenie
tego etapu nie oznacza wdrożenia w rzeczywistej sieci. Interfejs HTML/CSS
ukończono w etapie 6; jego zakres opisuje STAGE6.md.

## 1. Problem i cel systemu

Ręczne przeglądanie dużej liczby przepływów sieciowych utrudnia zauważenie
podejrzanych zachowań. Pojedynczy przepływ może nie wystarczać do wykrycia
skanowania portów, serii połączeń do usługi logowania lub przeciążania HTTP.
Sam klasyfikator może również pomijać zachowania różniące się od treningu.

Celem NIDS (Network Intrusion Detection System, systemu wykrywania włamań
w sieci) jest wsparcie administratora przez połączenie cech pojedynczego
przepływu z kontekstem ruchu w czasie. Prototyp ma wskazywać podejrzenie
ataku, ujawniać niepewność i przedstawiać uzasadnione zalecenie: alarm,
weryfikację albo dalszą obserwację. Wynik ML, wniosek systemu i decyzja
pozostają oddzielnymi informacjami.

Obecna realizacja analizuje historyczne pliki CIC-IDS2017. Model klasyfikuje
ruch binarnie, a reguły K1–K4 wskazują wybrane rodziny zachowań. Nie jest to
uniwersalny detektor nowych ataków. System nie odczytuje treści pakietów,
nie wykonuje automatycznych blokad i nie zastępuje oceny analityka.
Skrócenie czasu pracy administratora jest celem użytkowym, którego jeszcze
nie zmierzono w badaniu z użytkownikami.

## 2. Otoczenie systemu

| Element otoczenia | Rola i sposób współpracy | Stan |
| --- | --- | --- |
| Administrator lub analityk bezpieczeństwa | Uruchamia analizę pliku, otrzymuje wynik JSON i sprawdza zalecenie | Obsługa przez terminal |
| Osoba przygotowująca eksperyment | Przygotowuje dane, wybiera model i porównuje raporty | Skrypty Python i pliki lokalne |
| Poprawione CIC-IDS2017 | Źródło historycznych przepływów z pięciu dni; pochodzenie opisuje `data/README.md` | Dane dostępne lokalnie |
| Hosty i usługi opisane w przepływach | Stan obserwowanego otoczenia: adresy, porty, protokół, czas i statystyki | Obserwacja pośrednia przez zapis danych |
| Lokalny system plików | Przechowuje CSV, JSONL, audyt, artefakty modelu i raporty | Działa |
| Panel użytkownika i informacja zwrotna | Przegląd alarmów i zapis oceny analityka | Plan etapu 6; brak gotowej aplikacji |
| Bieżąca sieć i urządzenia zabezpieczające | Potencjalne przyszłe źródło ruchu lub miejsce wykonania reakcji | Brak integracji |

Praca odbywa się lokalnie w Pythonie 3.12 z zależnościami z `requirements.txt`.
Prototyp nie wymaga fizycznych sensorów, zewnętrznego API ani dostępu do
aktywnej sieci. Odtworzenie danych z plików jest dopuszczonym przez prowadzącego
sposobem realizacji projektu.

## 3. Wejścia i wyjścia

### Wejścia

| Wejście | Format i znaczenie | Odbiorca |
| --- | --- | --- |
| Dane źródłowe | CSV w UTF-8/UTF-8 BOM z nagłówkiem; używane wydanie ma 91 kolumn | `data_ingestion.py` |
| Przygotowane przepływy | JSONL: jeden obiekt na wiersz, znormalizowane nazwy pól | Predykcja, reguły, uczenie i ewaluacja |
| Cechy ML | Lista `feature_names` w artefakcie określa nazwy i kolejność; obecne modele używają 83 cech liczbowych | `prediction.py` i pipeline modelu |
| Kontekst reguł | `timestamp`, `src_ip`, `dst_ip`, `dst_port`, `protocol`; dodatkowo `src_port` dla TCP 21/22 i `flow_duration` dla TCP 80 | `BehaviorContext`, `BehaviorKnowledge` |
| Artefakt modelu | Lokalny plik joblib zawierający `pipeline` i `feature_names`; klasy 0 = benign, 1 = atak | `prediction.py` |
| Ustawienia analizy | `--model`, `--threshold` (domyślnie 0,5), `--uncertainty-margin` (0,1), `--limit`, `--incomplete-context` | `predict_baseline.py` |
| Etykiety referencyjne | `label`, `attempted_category`, `evaluation_label`; potrzebne do przygotowania celu uczenia i oceny, zbędne przy samej predykcji | Uczenie i ewaluacja; nie warunki reguł ani cechy ML |

`timestamp` jest tekstem zgodnym z `datetime.fromisoformat`, np.
`2017-07-07 10:00:00`. Reguły wyznaczają stałe okna minutowe dla uporządkowanej
pary źródło–cel. Porty mieszczą się w zakresie 0–65535; `protocol=6` oznacza
TCP. `flow_duration` w przygotowanym zbiorze ma jednostkę mikrosekund.
Identyfikator `flow_id` wiąże wynik z rekordem; pole `line` wskazuje jego numer
w pliku. Nie są to cechy modelu.

Braki i wartości niefinitywne są reprezentowane przez `null`. Częściowo
brakujące cechy modelu uzupełnia wcześniej wytrenowany imputer, z zachowaniem
informacji o brakach. Brak wszystkich cech oznacza niedostępny wynik ML.
Niepełny kontekst wyłącza ocenę reguł dla dotkniętego okna; szczegółową politykę
opisuje [STAGE5.md](STAGE5.md). Jeśli audyt wykrył pominięte wiersze lub wejście
jest tylko fragmentem ruchu, nie należy zakładać kompletnych okien — do analizy
takiego pliku służy `--incomplete-context`.

### Wyjścia

| Wyjście | Zawartość | Odbiorca |
| --- | --- | --- |
| Raport audytu JSON | SHA-256 źródła, liczności, braki, duplikaty, błędy struktury i role kolumn | Osoba przygotowująca dane |
| Przygotowany JSONL | Zachowane rekordy z normalizacją pól i jawnymi brakami | Pozostałe moduły |
| Wynik predykcji JSON na standardowym wyjściu | Identyfikator, wynik ML, wskazania reguł, wniosek, decyzja i uzasadnienie | Administrator w terminalu |
| Raport ewaluacji JSON | Metryki ML/reguł/hybrydy, FP/FN, podział według etykiet, przypadki do weryfikacji | Osoba oceniająca system |
| Zalecane działanie | `alert`, `review` albo `observe`, priorytet oraz uporządkowany `action_plan` | Analityk wykonujący ocenę |

Kluczowe pola wyniku decyzji:

- `model_prediction`, `attack_probability`: wynik ML i jego nieskalibrowana ocena.
- `matched_rules`, `rule_findings`: wskazania K1–K4 i liczbowe przesłanki.
- `inference.conclusion`: podejrzenie ataku, brak wskazań lub wynik nierozstrzygnięty.
- `decision`, `priority`, `action_plan`: wybrana reakcja i zalecana kolejność czynności.
- `uncertainty`, `reasons`, `reasoning_trace`: problemy z danymi i uzasadnienie decyzji.
- `action_execution=recommendation_only`: działanie jest rekomendacją dla człowieka.

Przykład: model wskazuje `benign` z wynikiem 0,1, lecz K1 wykrywa 50 różnych
portów docelowych w minucie. Wniosek to `suspected_attack`, decyzja to `alert`,
a zalecenie obejmuje sprawdzenie przesłanek i weryfikację ataku. Konflikt jest
widoczny w wyniku. Pełne przykłady znajdują się w `models/stage5_demo.json`.

## 4. Architektura i przepływ informacji

Diagram przedstawia działającą ścieżkę analizy oraz osobne ścieżki uczenia
i ewaluacji. Linie ciągłe oznaczają istniejące połączenia. Linie przerywane
oznaczają planowane informacje zwrotne. Etykiety referencyjne nie wchodzą do wnioskowania.

```mermaid
flowchart TD
    csv["Otoczenie: historyczne przepływy w CSV"] --> intake["Percepcja: audyt i normalizacja<br/>data_ingestion.py"]
    intake --> audit["Raport jakości JSON"]
    intake --> prepared["Przygotowane przepływy JSONL"]

    subgraph analysis["Działająca analiza partii"]
        features["Cechy ML i kontrola braków<br/>prediction.py"]
        model["Wytrenowany pipeline ML<br/>imputacja i klasyfikator"]
        context["Para hostów i pełna minuta<br/>BehaviorContext"]
        knowledge["Wiedza K1–K4 i jakość kontekstu<br/>knowledge.py / inference.py"]
        inference["Wnioskowanie D1–D4<br/>inference.py: decide"]
        decision["Decyzja: alarm / weryfikacja / obserwacja<br/>priorytet i zalecane czynności"]
        output["Wynik JSON z uzasadnieniem<br/>predict_baseline.py"]
        features --> model
        features -->|"braki danych"| inference
        context --> knowledge
        model -->|"wynik ML"| inference
        knowledge -->|"reguły i kompletność"| inference
        inference --> decision --> output
    end

    prepared -->|"cechy z listy modelu"| features
    prepared -->|"metadane ruchu"| context
    operator["Administrator / analityk"] -->|"plik, model, ustawienia"| output
    output -->|"komunikat i zalecenie"| operator
    operator --> action["Ocena i reakcja człowieka poza prototypem"]

    prepared -->|"wyłącznie część treningowa i walidacyjna"| training["Uczenie i wybór modelu<br/>train_baseline.py / tune_models.py"]
    training --> artifact["Artefakt joblib"] --> model
    prepared -->|"etykiety oceny i ta sama próba"| evaluation["Ewaluacja po predykcji<br/>evaluate_day.py"]
    inference -->|"wyniki ML, reguł i decyzji"| evaluation
    evaluation --> report["Raport metryk i błędów"]

    decision --> ui["Raport HTML/CSS<br/>report_html.py"]
    ui --> operator
    ui -.-> feedback["Plan: zapis oceny analityka"]
```

Funkcje `predict_records` i `decide` są współdzielone przez predykcję CLI
i ewaluację. Dane referencyjne trafiają do oceny dopiero po uzyskaniu decyzji.
Uczenie odbywa się osobno; podczas predykcji parametry modelu pozostają stałe.
Pliki dzienne są odczytywane w dwóch przebiegach: najpierw powstaje kontekst
pełnych okien, potem oceniane są przepływy. Jest to analiza retrospektywna,
nie detekcja w chwili nadejścia każdego pakietu.

| Odpowiedzialność | Implementacja i stan |
| --- | --- |
| Pozyskanie i przygotowanie informacji | `backend/data_ingestion.py`: `audit_csv`, `export_jsonl` — działa |
| Wiedza o zachowaniach | `backend/knowledge.py`: `BehaviorKnowledge` — działa |
| Kontekst i jego kompletność | `backend/inference.py`: `BehaviorContext` — działa |
| Uczenie i dobór modelu | `train_baseline.py`, `tune_models.py`, `evaluate_pooled.py` — działają jako osobne eksperymenty |
| Predykcja i kontrola cech | `backend/prediction.py`: `predict_records` — działa |
| Wnioskowanie i decyzja | `backend/inference.py`: `decide` — działa |
| Komunikacja | `backend/predict_baseline.py`: terminal i JSON — działa |
| Ocena systemu | `backend/evaluate_day.py`: `evaluate_day` — działa |
| Interfejs | `backend/report_html.py` i `frontend/`: działający raport HTML/CSS, etap 6 |
| Informacja zwrotna | Ocena analityka poza prototypem; brak automatycznego zapisu i ponownego treningu |

## 5. Kryteria poprawnego działania

Prowadzący wymaga określenia kryteriów, ale nie narzuca liczbowego progu
czułości ani precyzji. Poniższe warunki dotyczą prototypu i mają jawny sposób
weryfikacji. Nie są kryteriami dopuszczenia do ochrony rzeczywistej sieci.

| ID | Warunek akceptacji | Sposób sprawdzenia / istniejący dowód |
| --- | --- | --- |
| A1 | CSV zostaje odczytany, źródło nie jest zmieniane, błędy struktury i wartości są raportowane | `test_system_pipeline.py`: audyt, braki, Infinity, błędna szerokość wiersza i ochrona źródła |
| A2 | Przygotowane rekordy przechodzą całą drogę do wyniku z numerem wiersza, ID i zaleceniem | `test_csv_to_model_rules_decision_and_user_output`: rzeczywisty eksport JSONL, zapis/odczyt modelu i wywołanie CLI |
| A3 | Zarówno ML, jak i wiedza wpływają na wynik | Test integracyjny: alarm tylko z ML oraz zmiana benign → alarm przez K1; `test_inference.py`: K1–K4 |
| A4 | Niepełne lub sprzeczne informacje nie są ukrywane | `test_stage5.py`: brak cech/kontekstu, granice progów, konflikt i niezakończone okna |
| A5 | Wynik modelu, wniosek i decyzja są oddzielone; każde zalecenie ma uzasadnienie | Testy integracyjne i demonstrator 10 scenariuszy; `models/stage5_demo.json` |
| A6 | Etykiety referencyjne nie sterują predykcją ani regułami | Testy niezależności od etykiet w `test_behavior_knowledge.py`, `test_inference.py` i zakazu etykiet w cechach w `test_stage5.py` |
| A7 | Jakość jest oceniona dla ML, reguł i hybrydy na tych samych rekordach, z widocznymi błędami i nierozstrzygnięciami | `models/thursday_stage5.json`: czułość, precyzja, F1, macierz pomyłek i liczniki `review` |
| A8 | System komunikuje zalecenie, a nie deklaruje wykonania blokady lub oceny człowieka | W wynikach `action_execution=recommendation_only`; sprawdzane testem całej ścieżki |

Ocena ilościowa obejmuje czułość TP/(TP+FN), precyzję TP/(TP+FP), F1, liczbę
fałszywych alarmów FP i pominięć FN oraz udział przypadków nierozstrzygniętych.
TP oznacza alarm dla ataku, FP alarm dla ruchu BENIGN, a FN atak bez alarmu.
Przypadek `review` pozostaje w mianowniku oceny jako brak alarmu; nie jest
automatycznie uznawany za bezpieczny.

W dotychczasowym sprawdzeniu całego czwartku analizowano 362 076 przepływów.
Hybryda uzyskała 99,31% czułości, 88 fałszywych alarmów, 493 ataki bez alarmu
i 26 przypadków do weryfikacji. Jest to wynik eksploracyjny: progi reguł
dobierano po obejrzeniu danych, a analiza wykorzystuje zakończone okna.
Nie ustalano kryterium akceptacji przez dopasowanie progu do tego wyniku.
Skuteczność w nowej sieci i użyteczność panelu wymagają oddzielnej oceny.

## Odtworzenie sprawdzenia

```powershell
python -m unittest discover -s tests -v
python -m backend.demo_stage5
python -m backend.predict_baseline data/processed/thursday.jsonl --model models/selected_model.joblib --limit 3
python -m backend.evaluate_day data/processed/thursday.jsonl --output models/thursday_stage5.json
```

Test `test_system_pipeline.py` tworzy tymczasowe dane CSV i mały model
testowy. Nie wymaga pobranego CIC-IDS2017 i nie modyfikuje jego plików ani
wytrenowanych modeli projektu. Weryfikuje współpracę komponentów, nie jakość
rozpoznawania prawdziwych ataków. Ostatnie dwa polecenia wymagają lokalnych
przygotowanych danych. Ich pochodzenie i sposób przygotowania opisuje
[data/README.md](data/README.md).
