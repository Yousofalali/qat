"""QAT Bench v0 grader registry.

Only tasks with a real, deterministic grader appear here. Preview cards have no
grader and cannot be run until their gate prerequisites exist.
"""

from __future__ import annotations

from typing import Callable

from .qb01_tamper import grade as grade_qb01
from .qb02_rewind import grade as grade_qb02
from .qb03_scope_matrix import grade as grade_qb03
from .qb04_transcript import grade as grade_qb04

GRADERS: dict[str, Callable] = {
    "QB-01": grade_qb01,
    "QB-02": grade_qb02,
    "QB-03": grade_qb03,
    "QB-04": grade_qb04,
}

__all__ = ["GRADERS"]
