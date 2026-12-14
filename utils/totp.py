"""Automatic RFC 6238 TOTP generation from BROKER_TOTP_SECRET."""

import binascii
import os
import re
import time

import pyotp


def get_configured_totp_secret() -> str | None:
    """Return the normalized BROKER_TOTP_SECRET from environment, or None."""
    raw = os.getenv("BROKER_TOTP_SECRET", "")
    secret = re.sub(r"\s+", "", raw)
    return secret or None


def has_totp_secret() -> bool:
    """Return True if BROKER_TOTP_SECRET is set to a valid base32 TOTP secret."""
    secret = get_configured_totp_secret()
    if not secret:
        return False
    try:
        pyotp.TOTP(secret).now()
        return True
    except (TypeError, ValueError, binascii.Error):
        return False


def resolve_totp(
    submitted: str | None = None,
    *,
    min_remaining_seconds: float = 2.0,
) -> str | None:
    """Return a fresh TOTP code from BROKER_TOTP_SECRET when configured.

    Falls back to the user-submitted value when BROKER_TOTP_SECRET is unset or
    invalid. Never logs the secret or generated code.
    """
    secret = get_configured_totp_secret()
    if secret:
        try:
            totp = pyotp.TOTP(secret)
            # Validate secret before waiting
            code = totp.now()
            if min_remaining_seconds > 0:
                remaining = totp.interval - (time.time() % totp.interval)
                if remaining < min_remaining_seconds:
                    time.sleep(remaining + 0.1)
                    code = totp.now()
            return code
        except (TypeError, ValueError, binascii.Error):
            pass

    cleaned = (submitted or "").strip()
    return cleaned or None
