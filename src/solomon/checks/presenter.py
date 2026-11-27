"""Terminal table and JSON output for a check run."""

from typing import Any

from solomon import __version__
from solomon.core.evidence import Evidence, evidence_digest
from solomon.core.redaction import Redactor
from solomon.reporting import serializable

from .engine import CheckRun
from .model import CheckResult, Status
from .scoring import gain_if_fixed

ORDER = {
    Status.FAIL: 0,
    Status.WARN: 1,
    Status.ERROR: 2,
    Status.NOT_VERIFIED: 3,
    Status.OK: 4,
    Status.NOT_APPLICABLE: 5,
}
COLORS = {
    Status.FAIL: "\033[91m",
    Status.WARN: "\033[93m",
    Status.OK: "\033[92m",
    Status.ERROR: "\033[95m",
}
AMBER = "\033[38;5;214m"
DIM = "\033[2m"
BOLD = "\033[1m"
RESET = "\033[0m"


def ordered(results: list[CheckResult]) -> list[CheckResult]:
    return sorted(
        results,
        key=lambda r: (ORDER[r.status], -r.definition.severity.weight, r.definition.id),
    )


def seal_evidence(evidence: Evidence) -> dict[str, Any]:
    """Serialize, redact secrets, then hash: the stored/exported form of an evidence."""
    sealed: dict[str, Any] = Redactor.redact_data(serializable(evidence))
    sealed["sha256"] = evidence_digest(sealed)
    return sealed


def to_dict(run: CheckRun) -> dict[str, Any]:
    results = []
    for result in ordered(run.results):
        check = result.definition
        evidence = seal_evidence(result.evidence) if result.evidence is not None else None
        results.append(
            {
                "id": check.id,
                "title": check.title,
                "category": check.category,
                "severity": check.severity.value,
                "status": result.status.value,
                "observed": result.observed,
                "expected": check.expected,
                "reason": result.reason,
                "gain_if_fixed": gain_if_fixed(run.results, check.id),
                "why": check.why,
                "fix": {
                    "steps": list(check.fix_steps),
                    "command": check.fix_command,
                    "requires_admin": check.fix_requires_admin,
                },
                "references": list(check.references),
                "limitations": check.limitations,
                "evidence": evidence,
            }
        )
    return {
        "schema_version": 1,
        "kind": "check",
        "solomon_version": __version__,
        "platform": run.platform,
        "host": run.host,
        "started_at": run.started_at,
        "duration_ms": run.duration_ms,
        "score": {
            "value": run.score.value,
            "verified": run.score.verified,
            "applicable": run.score.applicable,
            "counts": run.score.counts,
        },
        "results": results,
    }


def render_table(run: CheckRun, privilege: str, color: bool, width: int = 120) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    s = run.score
    value = f"{s.value}/100" if s.value is not None else "sem nota"
    counts = s.counts
    lines = [
        paint("SOLOMON · POSTURA DE SEGURANÇA", AMBER + BOLD)
        + paint(f"  {run.platform} · {privilege} · {run.duration_ms / 1000:.1f} s", DIM),
        "",
        paint(f"NOTA {value}", AMBER + BOLD)
        + f"   COBERTURA {s.coverage}   "
        + f"OK {counts['OK']} · ATENÇÃO {counts['WARN']} · FALHA {counts['FAIL']}"
        + f" · NÃO VERIF. {counts['NOT_VERIFIED']} · ERRO {counts['ERROR']}"
        + (f" · N/A {counts['NOT_APPLICABLE']}" if counts["NOT_APPLICABLE"] else ""),
        "",
        paint(f"{'ESTADO':<11}{'ID':<13}{'VERIFICAÇÃO':<42}OBSERVADO", DIM),
    ]
    observed_width = max(20, width - 66)
    for result in ordered(run.results):
        label = f"{result.status.label:<11}"
        title = _cut(result.definition.title, 40)
        detail = result.reason if result.status in (Status.ERROR, Status.NOT_VERIFIED) else ""
        observed = _cut(detail or result.observed, observed_width)
        lines.append(
            paint(label, COLORS.get(result.status, DIM))
            + f"{result.definition.id:<13}{title:<42}{observed}"
        )

    todo = [r for r in run.results if r.status in (Status.FAIL, Status.WARN)]
    todo.sort(key=lambda r: (-gain_if_fixed(run.results, r.definition.id), ORDER[r.status]))
    if todo:
        lines += ["", paint("O QUE CORRIGIR PRIMEIRO", AMBER + BOLD)]
        for result in todo[:5]:
            gain = gain_if_fixed(run.results, result.definition.id)
            lines.append(
                paint(f"+{gain:<3}", COLORS[Status.OK])
                + f" {result.definition.id:<13}{_cut(result.definition.title, max(20, width - 19))}"
            )
        lines.append(paint("Detalhes e comando de correção: solomon check --explain <ID>", DIM))
    return "\n".join(lines)


def render_explain(run: CheckRun, color: bool) -> str:
    def paint(text: str, code: str) -> str:
        return f"{code}{text}{RESET}" if color else text

    result = run.results[0]
    check = result.definition
    lines = [
        paint(f"{check.id} · {check.title}", AMBER + BOLD),
        paint(result.status.label, COLORS.get(result.status, DIM))
        + f" · gravidade {check.severity.value} · categoria {check.category}",
        "",
        f"Observado: {result.observed}",
        f"Esperado:  {check.expected}",
    ]
    if result.reason:
        lines.append(f"Motivo:    {result.reason}")
    lines += ["", paint("POR QUE IMPORTA", DIM), check.why, "", paint("COMO CORRIGIR", DIM)]
    lines += [f"{n}. {step}" for n, step in enumerate(check.fix_steps, start=1)]
    if check.fix_command:
        admin = " (como administrador)" if check.fix_requires_admin else ""
        lines += ["", f"Comando{admin}:", f"  {check.fix_command}"]
    if check.limitations:
        lines += ["", paint("LIMITAÇÕES", DIM), check.limitations]
    if result.evidence is not None:
        evidence = seal_evidence(result.evidence)
        lines += ["", paint(f"Evidência {evidence['evidence_id']} · sha256", DIM)]
        lines.append(evidence["sha256"])
    return "\n".join(lines)


def _cut(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"
