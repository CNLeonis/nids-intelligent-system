# Etap 6 — interakcja z użytkownikiem i otoczeniem

Podstawa: punkt 6 dokumentu `docs/Modelowanie systemu inteligentnego zakres projektu.pdf`.
Interfejs jest napisany wyłącznie w HTML-u i CSS. Python generuje dokument
z rzeczywistych wyników wspólnego modułu predykcji; przeglądarka nie wymaga
JavaScript, Reacta, serwera ani dostępu do Internetu.

| Wymaganie prowadzącego | Realizacja |
| --- | --- |
| Prezentacja wyników | Liczniki i karty przepływów: wynik ML, wniosek D1–D4, decyzja, przesłanki i zalecenia |
| Działanie | Przekazanie użytkownikowi alarmu, prośby o weryfikację lub zalecenia obserwacji |
| Interfejs | Responsywny raport HTML/CSS, rozwijane uzasadnienia, nawigacja klawiaturą i styl wydruku |
| Informacja zwrotna, jeżeli uzasadniona | Ocena analityka jest zaleceniem do wykonania poza raportem. Automatyczny obieg informacji zwrotnej nie jest częścią prototypu; koncepcję adaptacji opisuje STAGE4.md |
| Symulacja | Gotowy raport `frontend/index.html` przedstawia 10 jawnie syntetycznych scenariuszy; nie udaje rzeczywistych pomiarów |

## Uruchomienie

Otwórz `frontend/index.html` w przeglądarce, aby obejrzeć demonstrację.
Szablon `frontend/report.html` i `frontend/styles.css` są źródłami interfejsu.
Wygenerowany dokument zawiera CSS, więc można go przenieść jako jeden plik.
Istniejące szkice JSX nie są używane przez ten interfejs.

Analiza danych z przygotowanego JSONL i lokalnie wytrenowanego modelu:

```powershell
.venv/Scripts/python.exe -m backend.report_html --input data/processed/thursday.jsonl --model models/selected_model.joblib --limit 50 --output reports/thursday.html
```

Następnie otwórz `reports/thursday.html`. Dane CSV wymagają wcześniejszego
przygotowania modułem `backend.data_ingestion`, zgodnie z STAGE2.md.
Pełny cykl to CSV → audyt i JSONL → model + kontekst reguł → wniosek → decyzja
→ zalecenia w HTML. Test integracyjny etapu 6 wykonuje ten cykl na syntetycznym
CSV i niewielkim, rzeczywiście wytrenowanym modelu.

Limit dotyczy pierwszych N analizowanych i prezentowanych przepływów.
Liczniki opisują wyłącznie te wyniki, nie cały dzień. Kontekst reguł pochodzi
z całego pliku, także z rekordów poza limitem. Nie jest to podgląd ruchu na żywo.
Dla pliku będącego fragmentem ruchu dodaj `--incomplete-context`.
Niepełny kontekst pozostaje widoczny jako powód niepewności.

Odtworzenie demonstracji:

```powershell
.venv/Scripts/python.exe -m backend.report_html --demo --output frontend/index.html
.venv/Scripts/python.exe -m unittest discover -s tests
.venv/Scripts/python.exe -m mypy --strict backend
.venv/Scripts/python.exe -m pylint backend --errors-only
```

## Zakres działania i ograniczenia

Alarm nie potwierdza ataku i nie blokuje ruchu. Uzasadnienie jest śladem
zastosowania polityki systemu, a nie wyjaśnieniem wewnętrznych parametrów ML.
Brak wskazań nie jest gwarancją bezpieczeństwa. Wynik nierozstrzygnięty trafia
do weryfikacji, a brakujący wynik ML jest opisany jako niedostępny.

Raport nie zawiera pozornie działających przycisków zatwierdzania ani formularzy
oceny. Informacja zwrotna nie wpływa obecnie na następne predykcje. Analizę
nowych danych uruchamia się z terminala; HTML jest interfejsem odczytu wyników.
Wydruk lub zapis do PDF odbywa się przez funkcję przeglądarki.

Wartości wejściowe są kodowane jako tekst HTML, bez wykonywania kodu z logów.
Strona nie pobiera zewnętrznych fontów, skryptów ani obrazów. Raport rzeczywistych
danych zawiera adresy hostów i identyfikatory przepływów, więc należy traktować
go tak samo jak źródłowe logi. Artefakt joblib musi pochodzić z zaufanego treningu.
Przy błędzie wejścia lub modelu generator kończy się błędem przed zapisem raportu.
Istniejący raport może wtedy pozostać na dysku — należy sprawdzić wynik polecenia.

Testy etapu 6 obejmują cały cykl CSV → HTML, brak cech, niepełny kontekst,
pełne okno reguły mimo limitu, zabezpieczenie tekstu przed interpretacją jako
HTML oraz ochronę wejścia przed nadpisaniem. Demonstracja nie jest pomiarem
skuteczności ML; historyczne raporty i prezentacje pozostają bez zmian.

Sprawdzenie z 17 grudnia 2026 r.: 56 testów, mypy strict i pylint errors-only
zakończyły się poprawnie. Wygenerowano także `reports/thursday.html` dla
pierwszych 50 przepływów z rzeczywistym `selected_model.joblib` i kontekstem
całego czwartku. Katalog `reports/` jest pomijany przez Git; raporty użytkownika
nie trafiają automatycznie do repozytorium.
