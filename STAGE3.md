# Etap 3 — reprezentacja wiedzy

Stan sprawdzenia: 14 grudnia 2026 r. Podstawa: punkt 3 dokumentu prowadzącego
„Modelowanie systemu inteligentnego — zakres projektu”, s. 2, dostępnego
lokalnie w `docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Wymagany rezultat to model wiedzy oraz implementacja lub demonstracja jego
wykorzystania podczas działania systemu. Prowadzący nie wymaga rozbudowanej
ontologii ani osobnego systemu ekspertowego.

## Sprawdzenie wymagań

Reguły zachowania K1–K4 były już zaimplementowane i połączone z decyzją
hybrydową. Opis wiedzy i dawny diagram znajdowały się w lokalnym, ignorowanym
przez Git katalogu `docs/etap_3_4/`; diagram przedstawiał jeszcze integrację
jako plan. Poniżej zapisano aktualny model i jego powiązanie z kodem.
Dotychczasowych sprawozdań i prezentacji nie zmieniono.

| Wymaganie | Realizacja |
| --- | --- |
| Wiedza domenowa | Jawne założenia o skanowaniu, seriach połączeń do usług logowania i przeciążaniu HTTP; opis granic wiedzy |
| Model wiedzy | Pojęcia, relacje, stany i diagram poniżej; struktury `_HostWindow`, `_ServiceWindow` i `BehaviorContext` |
| Sposób reprezentacji | Wykonywalne reguły IF–THEN K1–K4 w `backend/knowledge.py`, z liczbowymi przesłankami |
| Wykorzystanie wiedzy | `BehaviorContext` → `decide` → alarm, weryfikacja lub obserwacja; osiem scenariuszy w `demo_stage3.py` |

W trakcie sprawdzenia ujednolicono wymagania wejściowe samodzielnego silnika
i integracji hybrydowej, normalizację portów/protokołu i znaczenie czasu
z podaną strefą. Ewaluacja reguł usługowych liczy wyłącznie właściwą usługę TCP.
Progi i rodziny zachowań K1–K4 pozostały bez zmian.

## 1. Wiedza domenowa poza samymi danymi

System potrzebuje wiedzy, jak interpretować współwystępujące obserwacje:

- Wiele różnych portów docelowych tej samej pary hostów w krótkim czasie
  może wskazywać skanowanie. Pojedynczy przepływ tego nie dowodzi.
- Serie połączeń TCP do portu 21 lub 22 mogą oznaczać próby logowania do
  FTP/SSH. Zróżnicowanie portów źródłowych wzmacnia tę hipotezę. Statystyki
  przepływów nie ujawniają hasła, liczby rzeczywistych prób uwierzytelnienia
  ani wyniku logowania.
- Bardzo wiele przepływów TCP do portu 80 może wskazywać intensywne
  przeciążanie HTTP. Mniejsze natężenie przy wielu długich przepływach może
  wskazywać powolny wariant DoS. System nie mierzy dostępności usługi.
- Numer portu jest wskazówką dotyczącą usługi, nie dowodem protokołu aplikacji.
  Reguły dla portu 80 nie są automatycznie przenoszone na HTTPS lub inne porty.
- Brak pasującej reguły oznacza brak przesłanki z tej ograniczonej bazy wiedzy,
  a nie dowód bezpieczeństwa. Brak danych nie jest równoważny brakowi zachowania.

Są to heurystyki zaimplementowane przez autorów projektu. Progi wybrano po
obejrzeniu CIC-IDS2017; nie są uniwersalnymi wartościami wynikającymi ze
standardu ani parametrami wyuczonymi przez model ML. Ich źródłem w projekcie
jest lokalny opis `docs/etap_3_4/reguly_behawioralne.md` i eksperymenty zapisane
w `models/behavior_rule_evaluation.json`.

## 2. Model pojęć, obiektów i zależności

| Pojęcie | Znaczenie i tożsamość | Reprezentacja w kodzie |
| --- | --- | --- |
| Host | Źródło lub cel komunikacji opisany w rekordzie | `src_ip`, `dst_ip` |
| Para hostów | Uporządkowana para źródło → cel; kierunki nie są łączone | Dwa ostatnie elementy klucza okna |
| Przepływ | Jeden przygotowany rekord obserwacji | Obiekt JSON; dla wiedzy używane są wyłącznie pola ruchu |
| Okno | Jedna minuta dla jednej pary hostów | `behavior_window_key`, `_HostWindow` |
| Usługa | Port docelowy TCP w danym oknie; K2–K4 używają 21, 22 i 80 | `_ServiceWindow`, `behavior_service` |
| Fakt zagregowany | Liczba przepływów, zbiór portów, liczba długich przepływów | Pola struktur okna i usługi |
| Reguła wiedzy | Warunek IF nad faktami oraz wniosek THEN | Warunki w `BehaviorKnowledge.findings` |
| Wskazanie | Hipoteza konkretnej reguły z przesłankami i zakresem | `rule`, `candidate_family`, `evidence`, klucz okna i opcjonalny port |
| Stan kontekstu | Możliwość oceny reguł lub powód jej braku | `BehaviorContext.assess`: `complete` / `unavailable` |
| Wniosek i decyzja | Połączenie wskazania z wynikiem ML | `decide`; reguły D1–D4 opisane w `STAGE5.md` |

```mermaid
flowchart LR
    source["Host źródłowy"] -->|"src_ip"| pair["Uporządkowana para hostów"]
    target["Host docelowy"] -->|"dst_ip"| pair
    pair -->|"ma okna czasu"| window["Okno jednej minuty"]
    flow["Przepływ"] -->|"para hostów i timestamp"| window
    window -->|"agreguje"| facts["Fakty: przepływy i różne porty"]
    window -->|"zawiera"| service["Usługa TCP: port 21, 22 lub 80"]
    service -->|"agreguje"| servicefacts["Przepływy, porty źródłowe, długie przepływy"]
    facts -->|"przesłanki"| rules["Reguły IF–THEN K1–K4"]
    servicefacts -->|"przesłanki"| rules
    quality["Kompletność i poprawność kontekstu"] -->|"warunkuje użycie"| rules
    rules -->|"wyprowadza"| finding["Hipoteza zachowania i dowody liczbowe"]
    finding -->|"wiedza"| inference["Wniosek systemu i decyzja D1–D4"]
    ml["Wynik modelu ML"] -->|"niezależna przesłanka"| inference
    inference --> action["Alarm / weryfikacja / obserwacja"]
```

Okno ma rozmiar 60 s i jest stałe, nie przesuwne. Rekordy nie muszą być
uporządkowane w pliku. Zapis czasu ze strefą jest normalizowany do UTC:
`10:00+02:00` i `08:00Z` należą do tej samej minuty. Znacznik bez strefy
zachowuje czas zapisany w źródle i nie jest łączony ze znacznikiem strefowym.
System nie zgaduje strefy historycznego zbioru.

Porty i protokół zapisane liczbą albo równoważnym ciągiem cyfr mają to samo
znaczenie, np. `22` i `"00022"`. `behavior_service` normalizuje je przed
agregacją, dopasowaniem i oceną. `behavior_input_issues` stanowi wspólne
źródło wymagań pól dla wiedzy i integracji hybrydowej.

### Stany wiedzy o rekordzie

| Stan | Znaczenie | Zastosowanie |
| --- | --- | --- |
| `complete` + pasujące wskazanie | Warunki reguły są spełnione w dostępnym pełnym oknie | `rule_prediction=attack`; hipoteza trafia do decyzji |
| `complete` + brak wskazania | Żadna reguła z K1–K4 nie pasuje | `rule_prediction=no_match`; model nadal może zgłosić atak |
| `unavailable` | Brak wymaganych pól, nieznane okno lub niekompletna partia | Reguły nie wydają oceny; niepewność jest jawna |

`BehaviorKnowledge.add_flow` odrzuca wadliwy rekord przed zmianą agregatów.
W aplikacji `BehaviorContext` zamiast uznawać taki przypadek za `no_match`
oznacza odpowiednie okno jako niedostępne. Jeśli nie da się ustalić okna,
dotyczy to całej partii. Samodzielny CLI wiedzy przerywa analizę z komunikatem
o wadliwym rekordzie. Pełność partii jest założeniem wywołania, a nie cechą
możliwą do udowodnienia na podstawie samego pliku.

## 3. Sposób reprezentacji: reguły IF–THEN

Wybrano reguły, ponieważ zależności są nieliczne, dotyczą policzalnych
obserwacji i powinny być łatwe do wyjaśnienia administratorowi. Warunki są
wykonywalnymi wyrażeniami Pythona, a dane robocze reprezentują struktury
okien i zbiorów portów. Rozbudowana ontologia nie jest konieczna dla tego zakresu.

Wszystkie poniższe warunki dotyczą tej samej pary hostów i tej samej minuty.
Progi są stałymi w `backend/knowledge.py`.

| Reguła | IF — warunek | THEN — hipoteza | Zakres wskazania |
| --- | --- | --- | --- |
| K1 | Co najmniej 50 różnych portów docelowych | `port_scanning` | Cała para hostów w oknie |
| K2 | Najwyżej 3 porty docelowe; co najmniej 20 przepływów TCP do portu 21 albo 22 z co najmniej 10 różnych portów źródłowych | `brute_force` | Osobno port 21 albo 22, wyłącznie TCP |
| K3 | Najwyżej 3 porty docelowe; co najmniej 500 przepływów TCP do portu 80 | `denial_of_service` | TCP do portu 80 |
| K4 | Najwyżej 3 porty docelowe; mniej niż 500 przepływów TCP do portu 80 i co najmniej 30 z czasem trwania ≥30 000 000 μs | `slow_http_denial_of_service` | TCP do portu 80 |

K2 liczy każdą usługę oddzielnie: 10 przepływów FTP i 10 SSH nie oznacza
spełnienia progu 20 dla którejkolwiek z nich. Liczba różnych portów dla
ograniczenia „najwyżej 3” dotyczy całego okna, także innych protokołów.
K3 i K4 są rozłączne przez warunek natężenia. Przy spełnieniu K1 reguły
usługowe nie zachodzą, ponieważ ich limit liczby portów jest przekroczony.

Pole `connections` w implementacji liczy rekordy przepływów, a nie potwierdzone
sesje TCP ani rzeczywiste próby logowania. Rozdzielone rekordy tej samej sesji
lub duplikaty mogą zwiększyć liczności. Percepcja raportuje duplikaty, ale
nie usuwa ich automatycznie. Wiedza nie agreguje wielu adresów źródłowych
w jednego rozproszonego napastnika.

Wskazanie zawiera identyfikator reguły, rodzinę kandydującą, źródło i cel,
początek okna, opcjonalny port usługi, polskie uzasadnienie i `evidence`.
Przesłanki to m.in. `distinct_dst_ports`, `connections`, `distinct_src_ports`
i `long_connections`. Nie są to prawdopodobieństwa ataku.

## 4. Wykorzystanie wiedzy przez pozostałe komponenty

1. Percepcja dostarcza przygotowane fakty o ruchu; etykiety pozostają poza
   warunkami wiedzy.
2. `BehaviorKnowledge` agreguje pełne okna i wyprowadza wskazania.
3. `BehaviorContext` dopasowuje wskazanie do konkretnego przepływu. K1 dotyczy
   pary hostów, a K2–K4 wymagają tej samej usługi TCP. Wynik innego portu lub
   protokołu nie jest przenoszony na analizowany przepływ.
4. `decide` korzysta z ML i wskazania reguły. Pasująca reguła może zmienić
   `benign` z ML na alarm; konflikt jest widoczny. Brak reguły nie unieważnia
   alarmu modelu. Niedostępne dane prowadzą do jawnej niepewności.
5. CLI `predict_baseline.py` zwraca decyzję i jej uzasadnienie, a
   `evaluate_day.py` porównuje ML, reguły i hybrydę na tych samych rekordach.
   Etykieta referencyjna jest odczytywana na potrzeby oceny po decyzji.

Reguły zachowania K1–K4 reprezentują wiedzę domenową etapu 3. Reguły D1–D4
wybierają reakcję w etapie 5. Szczegóły decyzji i niepewności opisuje
[STAGE5.md](STAGE5.md); nie należy utożsamiać hipotezy K1–K4 z potwierdzeniem
ataku ani z wykonaniem blokady ruchu.

## 5. Demonstracja i sprawdzenie

```powershell
python -m backend.demo_stage3 --output models/stage3_demo.json
python -m backend.knowledge data/processed/wednesday.jsonl --rule K4 --limit 1
python -m backend.evaluate_behavior_rules --output models/stage3_rule_evaluation.json
python -m unittest discover -s tests -v
python -m mypy --strict backend
python -m pylint backend --errors-only
```

Demonstrator działa bez pobranego zbioru. Pokazuje po dwa przypadki dla każdej
reguły: jeden przepływ poniżej progu i dokładnie na progu. W obu przypadkach
wynik ML wynosi umownie 0,1. Poniżej progu otrzymujemy obserwację, a po
spełnieniu reguły alarm z przesłankami. Model nie jest w tym demonstratorze
trenowany ani oceniany; jego wynik jest jawną symulacją. Kontekst nie zawiera
etykiet historycznych.

Ponowna ocena reguł na wszystkich pięciu dniach objęła 2 099 976 przepływów.
Raport `models/stage3_rule_evaluation.json` jest zgodny z dotychczasowym
`models/behavior_rule_evaluation.json`:

| Reguła | Wskazane okna | Okna z właściwą rodziną historyczną | Okna wyłącznie BENIGN |
| --- | ---: | ---: | ---: |
| K1 | 64 | 60 | 4 |
| K2 | 123 | 123 | 0 |
| K3 | 50 | 50 | 0 |
| K4 | 23 | 23 | 0 |

Raport zawiera przykłady rzeczywistych okien i liczbowe przesłanki każdej
reguły. Etykiety są sprawdzane po fakcie. Brak okien wyłącznie BENIGN dla
K2–K4 nie oznacza braku fałszywych wskazań na poziomie przepływów: okna mogą
zawierać jednocześnie ataki i ruch benign. K4 obejmuje m.in. 2040 przepływów
BENIGN współwystępujących z atakami w oznaczonych oknach.

`tests/test_behavior_knowledge.py`, `tests/test_inference.py` i
`tests/test_stage3.py` sprawdzają granice reguł, zakres pary/minuty/usługi,
niezależność od etykiet i wyniku ML, zgodność walidacji, równoważność zapisu
liczb, strefy czasowe oraz rzeczywisty wpływ wszystkich K1–K4 na decyzję.
Ewaluacja pełnego zbioru wymaga obecności wszystkich pięciu plików; brak pliku
nie kończy się pozornie poprawnym, niepełnym raportem.

Wyniki są retrospektywne i eksploracyjne. Stałe okna mogą podzielić zachowanie
na granicy minut; ocena po zamknięciu okna nie jest detekcją na żywo. Progi
wymagają niezależnej kalibracji w innej sieci. Reguły nie rozpoznają wszystkich
rodzin ataków, a ich hipotezy wymagają oceny człowieka.
