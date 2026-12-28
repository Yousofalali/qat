"""Shared error type carrying a stable machine-readable rejection code."""

from __future__ import annotations


class AuthorityError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


class DpopError(AuthorityError):
    pass


class WagError(AuthorityError):
    pass


class DelegationError(AuthorityError):
    pass
