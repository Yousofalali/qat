"""Claim-register validation and claim-surface scanning for QAT Bench v0.

The register (`claims/CLAIMS.json`) is the single source of truth.  This module
checks that every claim is evidence-backed, re-hashes the run evidence, verifies
each structured assertion against `summary.json` / `config.json`, ensures the
numbers in the claim text are backed by assertions, and scans the claim surfaces
for unsupported superlatives or unbacked numbers.

Rules implemented (mirrors docs/CLAIMS.md and the QATT claim policy):
* only L0/L1 claims are allowed for QAT Bench v0.0;
* L1 claims require a recorded n>=5 passing run, a matching summary hash and
  passing assertions; L0 claims require at least one hashed artifact;
* superlatives require L3; none is valid at L0/L1;
* any quantitative token in a claim text must be covered by its assertions;
* scan lines: fenced code is skipped; a line references a claim id -> numbers are
  backed by that claim, superlatives still require that claim to be L3+;
  `<!-- claims:ignore -->` skips one line and
  `<!-- claims:ignore:start -->` ... `<!-- claims:ignore:end -->` skips a block.
"""

from __future__ import annotations

import html as html_lib
import json
import re
from datetime import date
from pathlib import Path
from typing import Any

from .suite import repo_root, sha256_file

CLAIM_ID_RE = re.compile(r"\bQATT-\d{4}\b")
LEVEL_ORDER = {"L0": 0, "L1": 1, "L2": 2, "L3": 3, "L4": 4}
ALLOWED_STATUSES = {"draft", "valid", "expired", "retracted", "superseded"}

SUPERLATIVE_PATTERNS = [
    r"#\s*1\b",
    r"\bnumber[\s-]one\b",
    r"\bworld'?s\s+(?:first|fastest|best|leading|most)\b",
    r"\bstate[-\s]of[-\s]the[-\s]art\b",
    r"\bbest\b",
    r"\bfastest\b",
    r"\bmost accurate\b",
    r"\bunprecedented\b",
    r"\bunhackable\b",
    r"\bunbeatable\b",
    r"\bworld[-\s]class\b",
    r"\bworld record\b",
    r"\bproduction[-\s]ready\b",
    r"\benterprise[-\s]ready\b",
    r"\bmilitary[-\s]grade\b",
    r"\bzero[-\s]trust\b",
    r"\bair[-\s]gapped\b",
    r"\bsecure by design\b",
    r"\bprompt[-\s]injection[-\s]proof\b",
    r"\b(?:beats|leads)\s+(?:everything|all|every)\b",
    r"\b10\s*[×x]\s*faster\b",
]

_QUANT_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b\d+(?:\.\d+)?\s*/\s*\d+\b"), "ratio"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*%"), "percent"),
    (re.compile(r"\bn\s*=\s*\d+\b"), "n_eq"),
    (re.compile(r"\b\d+(?:\.\d+)?\s*[×x]\b"), "times"),
    (
        re.compile(
            r"(?<![\d/])\b\d[\d,]*(?:\.\d+)?\s*(?:ms|milliseconds?|s|sec|seconds?|min|minutes?|h|hours?|days?|"
            r"trials?|tasks?|records?|cases?|steps?|anchors?|positions?|requests?|nodes?|edges?|runs?|"
            r"workers?|events?|models?|files?|commands?)\b",
            re.IGNORECASE,
        ),
        "count",
    ),
]

DEFAULT_SCAN_PATHS = [
    "docs/CLAIMS.md",
    "docs/BENCHMARKS.md",
    "bench/qat-bench-v0/README.md",
]

# HTML site pages, the enterprise brief, and the changelog.  Pre-existing
# violations on these surfaces are listed in SITE_SCAN_BASELINE and do not fail
# the default check.  A new violation does.  Explicit --paths scans skip the
# baseline so a reviewer can see every hit.
SITE_SCAN_BASELINE = "claims/SITE_SCAN_BASELINE.json"
_STYLE_OR_SCRIPT = re.compile(r"<(style|script)\b[^>]*>.*?</\1>", re.IGNORECASE | re.DOTALL)
_HTML_COMMENT = re.compile(r"<!--.*?-->", re.DOTALL)
_HTML_TAG = re.compile(r"<[^>]+>")
# Inline tags do not create a word boundary in the rendered page.  Replacing
# them with a space would hide a restricted term split as un<span>hackable</span>.
_INLINE_HTML_TAG = re.compile(
    r"</?(?:a|abbr|b|code|em|i|label|mark|small|span|strong|sub|sup|time|u)\b[^>]*>",
    re.IGNORECASE,
)


def _today() -> date:
    return date.today()


def superlative_hits(text: str) -> list[str]:
    hits: list[str] = []
    for pattern in SUPERLATIVE_PATTERNS:
        for match in re.finditer(pattern, text, flags=re.IGNORECASE):
            hits.append(match.group(0))
    return hits


def numeric_tokens(text: str) -> list[str]:
    """Extract normalized quantitative tokens from prose."""
    tokens: list[str] = []
    for pattern, kind in _QUANT_PATTERNS:
        for match in pattern.finditer(text):
            raw = match.group(0).strip()
            if kind == "ratio":
                value = re.sub(r"\s+", "", raw)
            elif kind == "percent":
                value = re.sub(r"\s+", "", raw)
            elif kind == "n_eq":
                value = "n=" + raw.split("=", 1)[1].strip()
            elif kind == "times":
                value = raw.split()[0].rstrip("x×") + "x"
            else:
                number = raw.split()[0].replace(",", "").rstrip(".")
                value = number
            tokens.append(value)
    return tokens


def load_claims(root: Path | None = None) -> dict[str, Any]:
    base = Path(root) if root else repo_root()
    return json.loads((base / "claims" / "CLAIMS.json").read_text(encoding="utf-8"))


def _allowed_tokens_for_assertions(assertions: list[dict[str, Any]]) -> set[str]:
    allowed: set[str] = set()

    def add(value: Any) -> None:
        if value is None:
            return
        if isinstance(value, bool):
            return
        if isinstance(value, (int, float)):
            if isinstance(value, float) and value.is_integer():
                allowed.add(str(int(value)))
            else:
                allowed.add(str(value))
            return
        text = str(value).strip()
        if not text:
            return
        allowed.add(text)
        for token in numeric_tokens(text):
            allowed.add(token)

    for assertion in assertions:
        kind = assertion.get("kind")
        if kind in {"task_trials", "criterion_trials", "suite_score"}:
            num, den = assertion.get("numerator"), assertion.get("denominator")
            add(num)
            add(den)
            if num is not None and den is not None:
                add(f"{num}/{den}")
        elif kind == "tta_ms":
            for key in ("min", "median", "max"):
                add(assertion.get(key))
        elif kind == "trial_metric_all":
            add(assertion.get("value"))
    return allowed


def _check_assertion(assertion: dict[str, Any], summary: dict[str, Any], config: dict[str, Any], root: Path) -> str | None:
    kind = assertion.get("kind")
    task_id = assertion.get("task")
    if kind == "task_trials":
        task = summary.get("tasks", {}).get(task_id)
        if not task:
            return f"assertion references unknown measured task {task_id!r}"
        if task.get("trials_passed") != assertion.get("numerator") or task.get("trials_run") != assertion.get("denominator"):
            return (
                f"{task_id}: summary trials_passed/trials_run is {task.get('trials_passed')}/{task.get('trials_run')}, "
                f"assertion says {assertion.get('numerator')}/{assertion.get('denominator')}"
            )
        return None
    if kind == "criterion_trials":
        task = summary.get("tasks", {}).get(task_id)
        if not task:
            return f"criterion assertion references unknown task {task_id!r}"
        criterion = task.get("criteria", {}).get(assertion.get("criterion"))
        if not criterion:
            return f"{task_id}: criterion {assertion.get('criterion')!r} is absent from the summary"
        if criterion.get("trials_passed") != assertion.get("numerator") or criterion.get("trials_run") != assertion.get("denominator"):
            return (
                f"{task_id}/{assertion.get('criterion')}: summary criterion is "
                f"{criterion.get('trials_passed')}/{criterion.get('trials_run')}, assertion says "
                f"{assertion.get('numerator')}/{assertion.get('denominator')}"
            )
        return None
    if kind == "tta_ms":
        task = summary.get("tasks", {}).get(task_id)
        if not task:
            return f"tta assertion references unknown task {task_id!r}"
        tta = task.get("tta_ms", {})
        for key in ("min", "median", "max"):
            if tta.get(key) != assertion.get(key):
                return f"{task_id}: TTA {key} is {tta.get(key)}, assertion says {assertion.get(key)}"
        return None
    if kind == "trial_metric_all":
        task = summary.get("tasks", {}).get(task_id)
        if not task:
            return f"metric assertion references unknown task {task_id!r}"
        trials = task.get("trials", [])
        if not trials:
            return f"{task_id}: no trials in summary"
        metric = assertion.get("metric")
        for trial in trials:
            if trial.get("metrics", {}).get(metric) != assertion.get("value"):
                return (
                    f"{task_id}: trial {trial.get('trial')} metric {metric!r} is "
                    f"{trial.get('metrics', {}).get(metric)!r}, assertion says {assertion.get('value')!r}"
                )
        return None
    if kind == "suite_score":
        score = summary.get("suite_score", {})
        if score.get("passed") != assertion.get("numerator") or score.get("registered") != assertion.get("denominator"):
            return (
                f"suite_score is {score.get('passed')}/{score.get('registered')}, assertion says "
                f"{assertion.get('numerator')}/{assertion.get('denominator')}"
            )
        return None
    if kind == "task_status":
        registered = {item["id"]: item for item in config.get("registered_tasks", [])}
        item = registered.get(task_id)
        if not item:
            return f"task_status assertion references unknown registered task {task_id!r}"
        if item.get("status") != assertion.get("status"):
            return f"{task_id}: registered status is {item.get('status')!r}, assertion says {assertion.get('status')!r}"
        return None
    if kind == "artifact_contains":
        rel = str(assertion.get("path", ""))
        path = root / rel
        if not path.is_file():
            return f"artifact does not exist: {rel}"
        if sha256_file(path) != assertion.get("sha256"):
            return f"artifact hash mismatch: {rel}"
        text = path.read_text(encoding="utf-8", errors="replace")
        for needle in assertion.get("contains", []):
            if needle not in text:
                return f"artifact {rel} does not contain {needle!r}"
        return None
    return f"unknown assertion kind: {kind!r}"


def validate_claims(
    root: Path | None = None,
    claims_doc: dict[str, Any] | None = None,
    *,
    max_level: str = "L1",
    today: date | None = None,
) -> dict[str, Any]:
    root = (Path(root) if root else repo_root()).resolve()
    today = today or _today()
    violations: list[str] = []
    if claims_doc is None:
        try:
            claims_doc = load_claims(root)
        except (OSError, json.JSONDecodeError) as error:
            return {"ok": False, "violations": [f"cannot load claims/CLAIMS.json: {error}"], "claims_checked": 0}
    claims = claims_doc.get("claims", [])
    if not isinstance(claims, list):
        return {"ok": False, "violations": ["claims/CLAIMS.json has no claims list"], "claims_checked": 0}

    max_rank = LEVEL_ORDER.get(max_level, 1)
    seen: set[str] = set()
    for index, claim in enumerate(claims):
        label = claim.get("id", f"claims[{index}]")
        for key in ("id", "text", "level", "status", "assertions", "evidence", "scope", "caveats", "expires_on"):
            if key not in claim:
                violations.append(f"{label}: missing required key {key!r}")
        cid = str(claim.get("id", ""))
        if not re.fullmatch(r"QATT-\d{4}", cid):
            violations.append(f"{label}: id must match QATT-####")
        if cid in seen:
            violations.append(f"{label}: duplicate claim id")
        seen.add(cid)
        level = claim.get("level")
        if level not in LEVEL_ORDER:
            violations.append(f"{label}: invalid level {level!r}")
            continue
        if LEVEL_ORDER[level] > max_rank:
            violations.append(f"{label}: level {level} exceeds the allowed maximum {max_level} for this gate")
        status = claim.get("status")
        if status not in ALLOWED_STATUSES:
            violations.append(f"{label}: invalid status {status!r}")
        elif status != "valid":
            violations.append(f"{label}: status is {status!r}; only 'valid' claims may be cited")
        text = str(claim.get("text", ""))
        hits = superlative_hits(text)
        if hits and LEVEL_ORDER[level] < LEVEL_ORDER["L3"]:
            violations.append(f"{label}: superlative {hits} in a {level} claim requires L3")
        assertions = claim.get("assertions", [])
        evidence = claim.get("evidence", {})
        if not isinstance(assertions, list) or not isinstance(evidence, dict):
            violations.append(f"{label}: assertions must be a list and evidence an object")
            continue

        allowed_tokens = _allowed_tokens_for_assertions(assertions)
        unbacked = [token for token in numeric_tokens(text) if token not in allowed_tokens]
        if unbacked:
            violations.append(f"{label}: numeric token(s) not backed by any assertion: {unbacked}")

        expires_on = claim.get("expires_on")
        try:
            expiry = date.fromisoformat(str(expires_on))
            if expiry < today:
                violations.append(f"{label}: claim expired on {expires_on}")
        except ValueError:
            violations.append(f"{label}: invalid expires_on {expires_on!r}")

        run_dir_rel = evidence.get("run_dir")
        summary: dict[str, Any] | None = None
        config: dict[str, Any] | None = None
        if run_dir_rel:
            run_dir = root / run_dir_rel
            summary_path = run_dir / "summary.json"
            config_path = run_dir / "config.json"
            env_path = run_dir / "env.json"
            for path in (summary_path, config_path, env_path):
                if not path.is_file():
                    violations.append(f"{label}: missing evidence file {path.relative_to(root).as_posix()}")
            if summary_path.is_file() and config_path.is_file():
                summary = json.loads(summary_path.read_text(encoding="utf-8"))
                config = json.loads(config_path.read_text(encoding="utf-8"))
                if sha256_file(summary_path) != evidence.get("summary_sha256"):
                    violations.append(f"{label}: summary_sha256 does not match {summary_path.name}")
                if summary.get("commit") != evidence.get("commit"):
                    violations.append(f"{label}: evidence commit does not match summary commit")
                if summary.get("binary_sha256") != evidence.get("binary_sha256"):
                    violations.append(f"{label}: evidence binary_sha256 does not match summary")
                if summary.get("run_id") != evidence.get("run_id"):
                    violations.append(f"{label}: evidence run_id does not match summary")
                if summary.get("trials_requested") != evidence.get("n_trials"):
                    violations.append(f"{label}: evidence n_trials does not match summary trials_requested")
                if evidence.get("n_trials") != 5:
                    violations.append(f"{label}: L1 evidence requires n_trials == 5")
                if evidence.get("commit") != config.get("commit"):
                    violations.append(f"{label}: evidence commit does not match config commit")
        else:
            if level == "L1":
                violations.append(f"{label}: L1 claim has no evidence.run_dir")

        # evidence artifacts (L0 path)
        if "artifacts" in evidence:
            artifacts = evidence["artifacts"]
            if not isinstance(artifacts, list) or not artifacts:
                violations.append(f"{label}: evidence.artifacts must be a non-empty list")
            else:
                for item in artifacts:
                    rel = str(item.get("path", ""))
                    path = root / rel
                    if not path.is_file():
                        violations.append(f"{label}: artifact does not exist: {rel}")
                    elif sha256_file(path) != item.get("sha256"):
                        violations.append(f"{label}: artifact hash mismatch: {rel}")

        if level == "L0" and not evidence.get("artifacts"):
            violations.append(f"{label}: L0 claim needs at least one hashed artifact path in evidence.artifacts")
        if level == "L1" and summary is not None:
            if not any(
                isinstance(item, dict) and item.get("kind") in {"task_trials", "suite_score"}
                for item in assertions
            ):
                violations.append(f"{label}: L1 claim needs a task_trials or suite_score assertion")
            for task_id in claim.get("task_ids", []):
                task = summary.get("tasks", {}).get(task_id)
                if not task:
                    violations.append(f"{label}: task_ids contains {task_id!r} which is not a measured task in the run")
                elif task.get("status") != "pass":
                    violations.append(f"{label}: task {task_id} status is {task.get('status')!r}, not pass")
            for assertion in assertions:
                if isinstance(assertion, dict):
                    problem = _check_assertion(assertion, summary, config or {}, root)
                    if problem:
                        violations.append(f"{label}: assertion failed: {problem}")
                else:
                    violations.append(f"{label}: assertion is not an object")
        else:
            for assertion in assertions:
                if isinstance(assertion, dict) and assertion.get("kind") == "artifact_contains":
                    problem = _check_assertion(assertion, summary or {}, config or {}, root)
                    if problem:
                        violations.append(f"{label}: assertion failed: {problem}")

    return {
        "ok": not violations,
        "claims_checked": len(claims),
        "max_level": max_level,
        "claim_ids": sorted(seen),
        "violations": violations,
    }


def scan_text(text: str, claim_levels: dict[str, str], source: str = "<text>") -> list[str]:
    """Scan one Markdown text line by line; return human-readable violations."""
    violations: list[str] = []
    in_fence = False
    ignore_block = False
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        if "<!-- claims:ignore:start -->" in line:
            ignore_block = True
            continue
        if "<!-- claims:ignore:end -->" in line:
            ignore_block = False
            continue
        if ignore_block or "<!-- claims:ignore -->" in line:
            continue

        claim_ids = CLAIM_ID_RE.findall(line)
        valid_ids = [cid for cid in claim_ids if cid in claim_levels]
        for cid in claim_ids:
            if cid not in claim_levels:
                violations.append(f"{source}:{number}: references unknown claim id {cid}")
        hits = superlative_hits(line)
        if hits:
            backed = any(LEVEL_ORDER.get(claim_levels.get(cid, "L0"), 0) >= LEVEL_ORDER["L3"] for cid in valid_ids)
            if not backed:
                violations.append(
                    f"{source}:{number}: unsupported superlative {sorted(set(hits))} (needs an L3+ claim; no L1 claim can back it)"
                )
        tokens = numeric_tokens(line)
        if tokens and not valid_ids:
            violations.append(f"{source}:{number}: unbacked number(s) {tokens} without a claim id")
    return violations


def site_scan_paths(root: Path) -> list[str]:
    """HTML pages under docs/, the enterprise brief, and CHANGELOG.md."""
    paths = sorted(
        path.relative_to(root).as_posix()
        for path in (root / "docs").glob("*.html")
        if path.is_file()
    )
    for extra in ("docs/ENTERPRISE.md", "CHANGELOG.md"):
        if (root / extra).is_file():
            paths.append(extra)
    return paths


def _blank_style_and_script(text: str) -> str:
    def blank(match: re.Match[str]) -> str:
        return re.sub(r"[^\n]", " ", match.group(0))

    return _STYLE_OR_SCRIPT.sub(blank, text)


def visible_html_line(line: str) -> str:
    """Visible text of one HTML line, with tags and comments removed.

    Inline tags are removed without inserting a space, so a restricted term
    split across those tags is still one word.  Other tags become spaces.
    """
    without_comments = _HTML_COMMENT.sub("", line)
    without_inline = _INLINE_HTML_TAG.sub("", without_comments)
    without_tags = _HTML_TAG.sub(" ", without_inline)
    return html_lib.unescape(without_tags)


def scan_html(text: str, claim_levels: dict[str, str], source: str = "<html>") -> list[str]:
    """Scan visible HTML text.  Style and script bodies are ignored.

    ``claims:ignore`` comments are honoured on the raw line, before tags are
    stripped, so a marked line can carry a price or a cited third-party figure.
    """
    cleaned = _blank_style_and_script(text)
    violations: list[str] = []
    ignore_block = False
    for number, line in enumerate(cleaned.splitlines(), start=1):
        if "<!-- claims:ignore:start -->" in line:
            ignore_block = True
            continue
        if "<!-- claims:ignore:end -->" in line:
            ignore_block = False
            continue
        if ignore_block or "<!-- claims:ignore -->" in line:
            continue
        visible = visible_html_line(line)
        if not visible.strip():
            continue
        for item in scan_text(visible, claim_levels, source):
            violations.append(item.replace(f"{source}:1:", f"{source}:{number}:", 1))
    return violations


def _scan_path(path: Path, claim_levels: dict[str, str], rel: str) -> list[str]:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in {".html", ".htm"}:
        return scan_html(text, claim_levels, rel)
    return scan_text(text, claim_levels, rel)


def scan_claim_docs(
    root: Path | None = None,
    claim_levels: dict[str, str] | None = None,
    paths: list[str] | None = None,
) -> dict[str, Any]:
    root = (Path(root) if root else repo_root()).resolve()
    if claim_levels is None:
        try:
            claims_doc = load_claims(root)
            claim_levels = {str(c["id"]): str(c["level"]) for c in claims_doc.get("claims", [])}
        except (OSError, json.JSONDecodeError):
            claim_levels = {}
    selected = paths if paths is not None else DEFAULT_SCAN_PATHS
    violations: list[str] = []
    scanned: list[str] = []
    for rel in selected:
        path = root / rel
        if not path.is_file():
            continue
        scanned.append(rel)
        violations.extend(_scan_path(path, claim_levels, rel))
    return {"ok": not violations, "scanned": scanned, "violations": violations}


def _violation_line_key(root: Path, violation: str) -> tuple[str, str] | None:
    """Match a violation to its source line text, ignoring the line number."""
    match = re.match(r"^(?P<path>.+):(?P<line>\d+): ", violation)
    if not match:
        return None
    rel = match.group("path")
    path = root / rel
    if not path.is_file():
        return None
    lines = path.read_text(encoding="utf-8").splitlines()
    index = int(match.group("line")) - 1
    if index < 0 or index >= len(lines):
        return None
    return rel, lines[index]


def load_site_baseline(root: Path) -> list[dict[str, str]]:
    path = root / SITE_SCAN_BASELINE
    if not path.is_file():
        return []
    doc = json.loads(path.read_text(encoding="utf-8"))
    entries = doc.get("lines", [])
    if not isinstance(entries, list):
        return []
    return [entry for entry in entries if isinstance(entry, dict)]


def site_violations_outside_baseline(
    root: Path,
    violations: list[str],
    baseline: list[dict[str, str]],
) -> list[str]:
    """Drop site violations whose source line is already in the baseline."""
    remaining: dict[tuple[str, str], int] = {}
    for entry in baseline:
        key = (str(entry.get("path", "")), str(entry.get("line", "")))
        remaining[key] = remaining.get(key, 0) + 1
    fresh: list[str] = []
    for violation in violations:
        key = _violation_line_key(root, violation)
        if key is not None and remaining.get(key, 0) > 0:
            remaining[key] -= 1
            continue
        fresh.append(violation)
    return fresh


def check_claims(
    root: Path | None = None,
    *,
    max_level: str = "L1",
    paths: list[str] | None = None,
    today: date | None = None,
) -> dict[str, Any]:
    root = (Path(root) if root else repo_root()).resolve()
    registry = validate_claims(root, max_level=max_level, today=today)
    levels = {}
    try:
        levels = {str(c["id"]): str(c["level"]) for c in load_claims(root).get("claims", [])}
    except (OSError, json.JSONDecodeError):
        pass
    docs = scan_claim_docs(root, levels, paths)
    site: dict[str, Any] | None = None
    if paths is None:
        site_paths = site_scan_paths(root)
        site_scan = scan_claim_docs(root, levels, site_paths)
        baseline = load_site_baseline(root)
        fresh = site_violations_outside_baseline(root, site_scan["violations"], baseline)
        site = {
            "scanned": site_scan["scanned"],
            "violations": fresh,
            "baselined": len(site_scan["violations"]) - len(fresh),
            "ok": not fresh,
        }
        docs = {
            "ok": docs["ok"] and site["ok"],
            "scanned": docs["scanned"] + site["scanned"],
            "violations": docs["violations"] + fresh,
            "site": site,
        }
    return {
        "ok": registry["ok"] and docs["ok"],
        "max_level": max_level,
        "registry": registry,
        "docs": docs,
        "violations": registry["violations"] + docs["violations"],
    }
