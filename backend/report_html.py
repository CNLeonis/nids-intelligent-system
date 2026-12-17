"""Generate an offline HTML/CSS interface from the shared decision pipeline."""

from __future__ import annotations

import argparse
from collections import Counter
from html import escape
import json
from pathlib import Path
from string import Template
from typing import Any

import joblib

from backend.demo_stage5 import scenarios
from backend.inference import BehaviorContext
from backend.prediction import predict_records


FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
ACTIONS = {
    "inspect_evidence": "Sprawdź przesłanki w logach źródłowych.",
    "verify_attack": "Zweryfikuj podejrzenie ataku.",
    "record_verdict": "Zapisz ocenę analityka poza raportem.",
    "complete_data": "Uzupełnij dane i kontekst przepływu.",
    "repeat_inference": "Uruchom analizę ponownie po uzupełnieniu danych.",
    "verify_traffic": "Zweryfikuj charakter ruchu.",
    "continue_observation": "Kontynuuj obserwację ruchu.",
}
DECISIONS = {"alert": "Alarm", "review": "Do weryfikacji", "observe": "Obserwacja"}
CONCLUSIONS = {
    "suspected_attack": "Podejrzenie ataku", "inconclusive": "Brak rozstrzygnięcia",
    "no_attack_indication": "Brak wskazań ataku",
}


def html_text(value: Any) -> str:
    """All record/model text is untrusted HTML content."""
    return escape(str(value), quote=True)


def analyze(path: Path, artifact: dict[str, Any], *, limit: int = 50,
            complete: bool = True) -> list[dict[str, Any]]:
    """Analyze a bounded prefix using context from the entire input file."""
    if limit < 1:
        raise ValueError("Limit must be positive")
    context = BehaviorContext.from_jsonl(path, complete=complete)
    records = []
    with path.open(encoding="utf-8") as source:
        for line in source:
            records.append(json.loads(line))
            if len(records) == limit:
                break
    if not records:
        raise ValueError("Cannot report an empty input")
    results = predict_records(records, artifact, context)
    return [{"name": record.get("flow_id", f"Przepływ {index}"),
             "input_flow": record, "result": result}
            for index, (record, result) in enumerate(zip(records, results), 1)]


def render_report(items: list[dict[str, Any]], scope: str) -> str:
    """Keep the model score, inference and chosen action visibly separate."""
    counts = Counter(item["result"]["decision"] for item in items)
    summary = "".join(
        f'<div class="metric"><strong>{count}</strong><span>{label}</span></div>'
        for label, count in [("Widoczne przepływy", len(items)), ("Alarmy", counts["alert"]),
                             ("Do weryfikacji", counts["review"]), ("Obserwacja", counts["observe"])])
    cards = []
    for index, item in enumerate(items, 1):
        result, record = item["result"], item["input_flow"]
        decision = result["decision"]
        decision_label = DECISIONS[decision]
        score = result["attack_probability"]
        score_text = "Niedostępny" if score is None else f"{score:.4f} / próg {result['model_threshold']:g}"
        actions = "".join(f"<li>{html_text(ACTIONS[action])}</li>" for action in result["action_plan"])
        reasons = "".join(f"<li>{html_text(reason)}</li>" for reason in result["reasons"])
        rules = ", ".join(result["matched_rules"]) or "Brak dopasowania"
        if result["rule_prediction"] == "unavailable":
            rules = "Kontekst reguł niedostępny"
        missing = ", ".join(result["uncertainty"]["missing_features"]) or "Brak"
        cards.append(f'''<article class="result {decision}" aria-labelledby="flow-{index}">
<div class="card-heading"><h3 id="flow-{index}">{index:02d} · {html_text(item['name'])}</h3><span class="badge">{decision_label}</span></div>
<p class="flow">{html_text(record.get('src_ip', '—'))} → {html_text(record.get('dst_ip', '—'))} · port {html_text(record.get('dst_port', '—'))} · {html_text(record.get('timestamp', '—'))}</p>
<dl class="chain"><div><dt>01 / Wynik ML</dt><dd>{score_text}</dd></div><div><dt>02 / Wniosek · {html_text(result['inference']['policy_rule'])}</dt><dd>{CONCLUSIONS[result['inference']['conclusion']]}</dd></div><div><dt>03 / Decyzja</dt><dd>{decision_label}</dd></div></dl>
<ol class="actions">{actions}</ol>
<details open><summary>Przesłanki i ograniczenia decyzji</summary><div class="evidence"><p>Reguły: {html_text(rules)}. Brakujące cechy ML: {html_text(missing)}.</p><ul>{reasons}</ul><p>Polityka: {html_text(result['policy_version'])}. Czynności są zaleceniami, nie zostały wykonane przez system.</p></div></details>
</article>''')
    template = Template((FRONTEND / "report.html").read_text(encoding="utf-8"))
    return template.substitute(styles=(FRONTEND / "styles.css").read_text(encoding="utf-8"),
                               scope=html_text(scope), summary=summary, cards="\n".join(cards))


def main() -> None:
    """Write a portable report; never overwrite input, model or UI source files."""
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--input", type=Path, help="Prepared JSONL flows")
    source.add_argument("--demo", action="store_true", help="Synthetic stage-5 scenarios")
    parser.add_argument("--model", type=Path, default=Path("models/selected_model.joblib"))
    parser.add_argument("--output", type=Path, default=Path("reports/analysis.html"))
    parser.add_argument("--limit", type=int, default=50)
    parser.add_argument("--incomplete-context", action="store_true")
    args = parser.parse_args()
    protected = [args.model, FRONTEND / "report.html", FRONTEND / "styles.css"]
    if args.input is not None:
        protected.append(args.input)
    if args.output.suffix.lower() != ".html" or args.output.resolve() in {p.resolve() for p in protected}:
        parser.error("Output must be an HTML file distinct from input, model and UI sources")
    if args.limit < 1:
        parser.error("Limit must be positive")
    if args.demo:
        items = scenarios()
        scope = "DEMONSTRACJA · 10 scenariuszy syntetycznych. Wyniki ML są symulowane; raport nie mierzy skuteczności detekcji."
    else:
        # Only load trusted, locally trained joblib artifacts.
        items = analyze(args.input, joblib.load(args.model), limit=args.limit,
                        complete=not args.incomplete_context)
        scope = (f"Źródło: {args.input.name}. Model: {args.model.name}. "
                 f"Wyniki dla pierwszych {len(items)} przepływów (limit {args.limit}); "
                 "liczniki dotyczą tylko tych wyników. Kontekst reguł z całego pliku. "
                 + ("Partia oznaczona jako niekompletna." if args.incomplete_context else
                    "Plik zadeklarowany jako kompletna partia; analiza retrospektywna."))
    content = render_report(items, scope)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(content, encoding="utf-8")
    print(f"HTML report: {args.output} ({len(items)} results)")


if __name__ == "__main__":
    main()
