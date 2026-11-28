"""Shared authentication errors for AEAD constructions."""


class AuthenticationError(ValueError):
    """Raised when authentication data does not match."""
