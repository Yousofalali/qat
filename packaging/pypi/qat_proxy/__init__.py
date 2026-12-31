"""qat-proxy — thin launcher for the official QAT release binary.

This package contains no QAT policy logic. It resolves an existing ``qat``
binary (or downloads the official release asset), then runs ``qat proxy``.
"""

from .cli import __version__

__all__ = ["__version__"]
