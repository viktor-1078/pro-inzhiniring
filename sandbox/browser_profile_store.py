from __future__ import annotations

import base64
import json
import os
import re
import secrets
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


FORMAT_NAME = "cloud-sandbox-browser-storage-state"
FORMAT_VERSION = 1
ALGORITHM = "AES-256-GCM"
PROFILE_ID_PATTERN = re.compile(r"^[A-Za-z0-9._-]{1,80}$")


class ProfileStateError(RuntimeError):
    """Raised when an encrypted browser profile state cannot be validated."""


def generate_key() -> str:
    """Generate a URL-safe 32-byte AES-256 key encoded as Base64."""
    return base64.urlsafe_b64encode(secrets.token_bytes(32)).decode("ascii")


def decode_key(encoded_key: str) -> bytes:
    if not isinstance(encoded_key, str) or not encoded_key.strip():
        raise ProfileStateError("Browser profile encryption key is missing.")
    value = encoded_key.strip()
    value += "=" * ((4 - len(value) % 4) % 4)
    try:
        key = base64.urlsafe_b64decode(value.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        raise ProfileStateError("Browser profile encryption key is not valid URL-safe Base64.") from None
    if len(key) != 32:
        raise ProfileStateError("Browser profile encryption key must decode to exactly 32 bytes.")
    return key


def _validate_profile_id(profile_id: str) -> str:
    if not isinstance(profile_id, str) or not PROFILE_ID_PATTERN.fullmatch(profile_id):
        raise ProfileStateError("profile_id must contain 1–80 letters, digits, dot, underscore or hyphen.")
    return profile_id


def _associated_data(profile_id: str) -> bytes:
    return f"{FORMAT_NAME}:{FORMAT_VERSION}:{profile_id}".encode("utf-8")


def _validate_storage_state(plain: bytes) -> dict[str, Any]:
    try:
        payload = json.loads(plain.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProfileStateError("Decrypted browser storage state is not valid UTF-8 JSON.") from None
    if not isinstance(payload, dict):
        raise ProfileStateError("Browser storage state must be a JSON object.")
    if not isinstance(payload.get("cookies", []), list):
        raise ProfileStateError("Browser storage state 'cookies' must be an array.")
    if not isinstance(payload.get("origins", []), list):
        raise ProfileStateError("Browser storage state 'origins' must be an array.")
    return payload


def encrypt_storage_state(
    plaintext: bytes,
    *,
    profile_id: str,
    encoded_key: str,
) -> bytes:
    profile_id = _validate_profile_id(profile_id)
    _validate_storage_state(plaintext)
    key = decode_key(encoded_key)
    nonce = os.urandom(12)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _associated_data(profile_id))
    envelope = {
        "format": FORMAT_NAME,
        "version": FORMAT_VERSION,
        "algorithm": ALGORITHM,
        "profile_id": profile_id,
        "created_at_utc": datetime.now(timezone.utc).isoformat(),
        "nonce": base64.urlsafe_b64encode(nonce).decode("ascii"),
        "ciphertext": base64.urlsafe_b64encode(ciphertext).decode("ascii"),
    }
    return (json.dumps(envelope, ensure_ascii=False, indent=2) + "\n").encode("utf-8")


def decrypt_storage_state(
    encrypted: bytes,
    *,
    expected_profile_id: str,
    encoded_key: str,
) -> bytes:
    profile_id = _validate_profile_id(expected_profile_id)
    key = decode_key(encoded_key)
    try:
        envelope = json.loads(encrypted.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise ProfileStateError("Encrypted browser profile envelope is not valid UTF-8 JSON.") from None
    if not isinstance(envelope, dict):
        raise ProfileStateError("Encrypted browser profile envelope must be a JSON object.")
    if envelope.get("format") != FORMAT_NAME or envelope.get("version") != FORMAT_VERSION:
        raise ProfileStateError("Unsupported browser profile storage format or version.")
    if envelope.get("algorithm") != ALGORITHM:
        raise ProfileStateError("Unsupported browser profile encryption algorithm.")
    if envelope.get("profile_id") != profile_id:
        raise ProfileStateError("Encrypted browser state belongs to a different profile_id.")

    try:
        nonce = base64.urlsafe_b64decode(envelope["nonce"])
        ciphertext = base64.urlsafe_b64decode(envelope["ciphertext"])
    except (KeyError, ValueError, TypeError):
        raise ProfileStateError("Encrypted browser profile envelope contains invalid Base64 data.") from None
    if len(nonce) != 12:
        raise ProfileStateError("AES-GCM nonce must be exactly 12 bytes.")

    try:
        plaintext = AESGCM(key).decrypt(nonce, ciphertext, _associated_data(profile_id))
    except InvalidTag:
        raise ProfileStateError("Browser profile authentication failed: wrong key or modified data.") from None

    _validate_storage_state(plaintext)
    return plaintext


def encrypt_storage_state_file(
    source: str | Path,
    destination: str | Path,
    *,
    profile_id: str,
    encoded_key: str | None = None,
) -> Path:
    source_path = Path(source).expanduser().resolve()
    if not source_path.is_file():
        raise FileNotFoundError(f"Browser storage state was not found: {source_path}")
    key_text = encoded_key if encoded_key is not None else os.environ.get("BROWSER_PROFILE_ENCRYPTION_KEY", "")
    envelope = encrypt_storage_state(
        source_path.read_bytes(),
        profile_id=profile_id,
        encoded_key=key_text,
    )
    target = Path(destination).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_bytes(envelope)
    temporary.replace(target)
    return target


def decrypt_storage_state_file(
    source: str | Path,
    destination: str | Path,
    *,
    expected_profile_id: str,
    encoded_key: str | None = None,
) -> Path:
    source_path = Path(source).expanduser().resolve()
    if not source_path.is_file():
        raise FileNotFoundError(f"Encrypted browser storage state was not found: {source_path}")
    key_text = encoded_key if encoded_key is not None else os.environ.get("BROWSER_PROFILE_ENCRYPTION_KEY", "")
    plaintext = decrypt_storage_state(
        source_path.read_bytes(),
        expected_profile_id=expected_profile_id,
        encoded_key=key_text,
    )
    target = Path(destination).expanduser().resolve()
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_bytes(plaintext)
    temporary.replace(target)
    return target
