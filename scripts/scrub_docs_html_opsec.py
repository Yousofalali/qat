#!/usr/bin/env python3
"""Remove location, GPS, and outdated public-name strings from docs HTML."""

from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"

REPLACEMENTS = [
    ("Yousof Almalkawi", "Yousof Al-Ali Al-Malkawi"),
    ("From Aqaba, with proof.", "Agents act. QAT proves."),
    ("Built in Aqaba, Jordan", "Built by SteadyWrk"),
    ("built in Aqaba, Jordan", "built by SteadyWrk"),
    ("Aqaba, Jordan", "SteadyWrk"),
    ("from Aqaba", "from SteadyWrk"),
    ("AQABA – PETRA", "FIELD – LEDGER"),
    ("AQABA · 20 DEC 2026", "QAT · 20 DEC 2026"),
    ("AQABA · 2026-12-20", "QAT · 2026-12-20"),
    ("AQABA − / PETRA +", "GATE − / LEDGER +"),
    ("AQABA <i>−</i> / PETRA <i>+</i>", "GATE <i>−</i> / LEDGER <i>+</i>"),
    ("AQABA / BATHYMETRY", "BASIN / CONTOUR"),
    ("PETRA / CANTON", "RIDGE / CONTOUR"),
    ("29.532°N / 35.006°E", "schematic"),
    ("30.322°N / 35.445°E", "schematic"),
    ("29.532°N 35.006°E — Aqaba bathymetry / 30.322°N 35.445°E — Petra canton", "QAT Shield · offline verification"),
    ("29.532°N 35.006°E — Aqaba · 30.322°N 35.445°E — Petra", "QAT Shield · offline verification"),
    ("29.532°N 35.006°E", "offline"),
    ("35.006°E", ""),
    ("35.007", ""),
    ("29°31′46″N", "LOCAL"),
    ("35°00′18″E", "VERIFY"),
    ("Aqaba bathymetry", "basin contours"),
    ("Aqaba/Petra terrain", "schematic terrain"),
    ("Aqaba bathymetry (cyan) meets the Petra", "basin contours (cyan) meet the"),
    ("Negative = Aqaba basin, positive = Petra plateau.", "Negative = basin, positive = ridge."),
    ("// Aqaba — bathymetry, cyan.", "// Basin contours, cyan."),
    ("Aqaba and Petra contour lines", "basin and ridge contour lines"),
    ("coordinates for Aqaba and Petra", "schematic contour marks"),
    ("stylised Aqaba bathymetry → Petra contours", "stylised basin → ridge contours"),
    ("the evidence path: Aqaba → Petra, hidden behind the seal", "the evidence path, hidden behind the seal"),
    ("AQABA 29.532°N · PETRA 30.322°N · ", "QAT SHIELD · OFFLINE VERIFY · "),
    ("Fig. 01 — Aqaba 29.532°N 35.006°E meets Petra 30.322°N 35.445°E · stylised proof seal, not survey data", "Fig. 01 — stylised proof seal, not survey data"),
    ("A Jordanian founder shipping the trust layer for AI agents, from Aqaba.", "Yousof Al-Ali Al-Malkawi shipping the trust layer for AI agents."),
    ("STEADYWORK · Aqaba, Jordan", "SteadyWrk"),
    ("STEADYWORK", "STEADYWRK"),
]


def main() -> None:
    for path in sorted(DOCS.glob("*.html")):
        text = path.read_text(encoding="utf-8")
        original = text
        for old, new in REPLACEMENTS:
            text = text.replace(old, new)
        if text != original:
            path.write_text(text, encoding="utf-8")
            print(f"scrubbed {path.name}")
        else:
            print(f"clean {path.name}")


if __name__ == "__main__":
    main()
