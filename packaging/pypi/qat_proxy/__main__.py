"""Allow ``python -m qat_proxy``."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
