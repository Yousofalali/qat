"""QAT Bench: deterministic, reproducible contract tests for the QAT CLI.

Every test invokes the real `qat` binary against an isolated `QAT_HOME`.
No external network target, API key or fabricated fixture is used.
"""

from .runner import QatRunner, find_qat_binary

__all__ = ["QatRunner", "find_qat_binary"]
__version__ = "1.0.0"
