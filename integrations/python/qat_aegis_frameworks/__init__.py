"""Framework adaptation patterns built on :mod:`qat_aegis_guard`.

Every module in this package separates two layers:

* a framework-independent handler core that calls the real :mod:`qat_aegis_guard`
  and is exercised by ``integrations/python/tests/test_adapters.py``;
* a thin framework wiring function that imports the external framework lazily.

The framework wiring is **not** executed against the external frameworks on the
build host because those frameworks are not installed there. See each module's
docstring for its exact status and ``docs/INTEGRATIONS.md`` for the matrix.
"""

from .common import (
    build_write_doc_action,
    format_guard_result,
    guard_result_payload,
    run_guarded_write_doc,
)

__all__ = [
    "build_write_doc_action",
    "format_guard_result",
    "guard_result_payload",
    "run_guarded_write_doc",
]
