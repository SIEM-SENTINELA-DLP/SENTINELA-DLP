"""Motor de correlação.

Tipos de regra (config/rules.yaml):
  match      — um evento que satisfaz `when`.
  threshold  — `count` eventos que satisfazem `when` (ou `distinct` valores de um campo)
               no mesmo `group_by` dentro de `window` segundos.
  sequence   — eventos que satisfazem `steps[0]`, `steps[1]`, ... nessa ordem, no mesmo
               `group_by`, dentro de `window` segundos (a regra dispara no último passo).

Condições (`when`): {campo: valor}. Campo aceita caminho com ponto (details.remote_url).
Valor: escalar (igualdade), lista (qualquer um), ou operador:
  {in: [...]}, {not: x}, {regex: "..."}, {contains: x}, {exists: true}, {gte|gt|lte|lt: n}
  (gte/gt/... em `severity` comparam pela ordem info<low<medium<high<critical)
  Chaves especiais: any: [cond, cond], all: [cond, cond].
"""
from __future__ import annotations

import logging
import re
import time
from typing import Any, Optional

from ..detectors import SEVERITY_ORDER, max_severity

log = logging.getLogger("sentinela.rules")
_MISSING = object()


def get_path(obj: Any, path: str) -> Any:
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


def _cmp_val(field: str, v: Any) -> Any:
    if field.endswith("severity") and isinstance(v, str):
        return SEVERITY_ORDER.get(v, 0)
    return v


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, str) and isinstance(b, str):
        return a.lower() == b.lower()
    return a == b


def match_value(field: str, actual: Any, expected: Any) -> bool:
    if isinstance(expected, dict):
        for op, arg in expected.items():
            if op == "exists":
                if (actual is not _MISSING) != bool(arg):
                    return False
                continue
            if actual is _MISSING:
                return False
            if op == "in" and not any(_eq(actual, x) for x in arg):
                return False
            if op == "not" and (any(_eq(actual, x) for x in arg) if isinstance(arg, list) else _eq(actual, arg)):
                return False
            if op == "regex" and not re.search(arg, str(actual), re.I):
                return False
            if op == "contains":
                if isinstance(actual, (list, tuple, set)):
                    if not any(_eq(x, arg) for x in actual):
                        return False
                elif isinstance(actual, dict):
                    if arg not in actual:
                        return False
                elif str(arg).lower() not in str(actual).lower():
                    return False
            if op in ("gte", "gt", "lte", "lt"):
                try:
                    a, b = _cmp_val(field, actual), _cmp_val(field, arg)
                    ok = {"gte": a >= b, "gt": a > b, "lte": a <= b, "lt": a < b}[op]
                except TypeError:
                    return False
                if not ok:
                    return False
        return True
    if actual is _MISSING:
        return False
    if isinstance(expected, list):
        return any(_eq(actual, x) for x in expected)
    return _eq(actual, expected)


def matches(event: dict, cond: Optional[dict]) -> bool:
    if not cond:
        return True
    for key, expected in cond.items():
        if key == "any":
            if not any(matches(event, c) for c in expected):
                return False
        elif key == "all":
            if not all(matches(event, c) for c in expected):
                return False
        elif not match_value(key, get_path(event, key), expected):
            return False
    return True


class RuleEngine:
    def __init__(self, store, rules: list[dict]):
        self.store = store
        self.rules = [r for r in rules if r.get("enabled", True)]

    def evaluate(self, event: dict) -> list[dict]:
        """Retorna lista de alertas NOVOS (dicts com id) — alertas repetidos só incrementam contagem."""
        new_alerts = []
        for rule in self.rules:
            try:
                hit = self._check(rule, event)
            except Exception:
                log.exception("erro avaliando regra %s", rule.get("id"))
                continue
            if not hit:
                continue
            related_ids, extra = hit
            alert = self._raise(rule, event, related_ids, extra)
            if alert:
                new_alerts.append(alert)
        return new_alerts

    def _group(self, rule: dict, event: dict) -> tuple[str, str]:
        field = rule.get("group_by", "host")
        val = get_path(event, field)
        return field, "" if val is _MISSING else str(val)

    def _check(self, rule: dict, event: dict) -> Optional[tuple[list[str], str]]:
        t = rule.get("type", "match")
        if t == "match":
            return ([event["id"]], "") if matches(event, rule.get("when")) else None
        field, gval = self._group(rule, event)
        window = float(rule.get("window", 600))
        now = float(event.get("ts", time.time()))
        if t == "threshold":
            if not matches(event, rule.get("when")):
                return None
            evs = [e for e in self.store.events_in_window(field, gval, now - window, now + 1) if matches(e, rule.get("when"))]
            if rule.get("distinct"):
                vals = {str(get_path(e, rule["distinct"])) for e in evs if get_path(e, rule["distinct"]) is not _MISSING}
                if len(vals) >= int(rule.get("count", 5)):
                    return [e["id"] for e in evs][:50], f"{len(vals)} valores distintos de {rule['distinct']}"
                return None
            if len(evs) >= int(rule.get("count", 5)):
                return [e["id"] for e in evs][:50], f"{len(evs)} eventos em {int(window)}s"
            return None
        if t == "sequence":
            steps = rule.get("steps", [])
            if not steps or not matches(event, steps[-1]):
                return None
            evs = sorted(self.store.events_in_window(field, gval, now - window, now + 1), key=lambda e: e["ts"])
            chain = [event]
            limit_ts = event["ts"]
            for step in reversed(steps[:-1]):
                cand = [e for e in evs if e["ts"] <= limit_ts and e["id"] not in {c["id"] for c in chain} and matches(e, step)]
                if not cand:
                    return None
                chain.append(cand[-1])
                limit_ts = cand[-1]["ts"]
            return [c["id"] for c in reversed(chain)], "sequência completa"
        return None

    def _raise(self, rule: dict, event: dict, related: list[str], extra: str) -> Optional[dict]:
        field, gval = self._group(rule, event)
        group_key = f"{field}={gval}"
        suppress = float(rule.get("suppress", rule.get("window", 900)))
        sev = rule.get("severity") or event.get("severity", "medium")
        if rule.get("severity_from_event"):
            sev = max_severity([sev, event.get("severity", "info")])
        existing = self.store.find_open_alert(rule["id"], group_key, time.time() - suppress)
        if existing:
            self.store.bump_alert(existing["id"], event["id"], max_severity([existing["severity"], sev]))
            return None
        summary = rule.get("summary") or rule["name"]
        summary = render(summary, {"event": event, "rule": rule})
        if extra:
            summary += f" ({extra})"
        alert = {
            "rule_id": rule["id"], "rule_name": rule["name"], "severity": sev, "host": event.get("host", ""),
            "user": event.get("user", ""), "group_key": group_key, "event_ids": related, "summary": summary,
            "mitre": rule.get("mitre", []), "playbooks": rule.get("playbooks", []),
        }
        alert["id"] = self.store.create_alert(alert)
        return alert


_TPL = re.compile(r"\{\{\s*([\w.]+)\s*\}\}")


def render(template: Any, ctx: dict) -> Any:
    """Substitui {{ a.b.c }} usando o contexto. Aplica recursivamente em dicts/listas."""
    if isinstance(template, str):
        def rep(m):
            v = get_path(ctx, m.group(1))
            return "" if v is _MISSING else str(v)
        return _TPL.sub(rep, template)
    if isinstance(template, dict):
        return {k: render(v, ctx) for k, v in template.items()}
    if isinstance(template, list):
        return [render(v, ctx) for v in template]
    return template
