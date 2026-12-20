"""Allow `python -m qat_bench ...` / `uv run python -m qat_bench ...`."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
