from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, os.environ["CLOUD_SANDBOX_HELPERS"])
from browser_profile_store import (
    ProfileStateError,
    decrypt_storage_state,
    decrypt_storage_state_file,
    encrypt_storage_state,
    encrypt_storage_state_file,
    generate_key,
)


def expect_profile_error(callback, label: str) -> None:
    try:
        callback()
    except ProfileStateError:
        return
    raise RuntimeError(f"Expected ProfileStateError for {label}.")


def main() -> int:
    key = generate_key()
    plaintext = json.dumps(
        {
            "cookies": [
                {
                    "name": "session",
                    "value": "dummy-auth-token-alpha-not-a-real-credential",
                    "domain": "mock.example",
                    "path": "/",
                    "expires": -1,
                    "httpOnly": True,
                    "secure": True,
                    "sameSite": "Lax",
                }
            ],
            "origins": [{"origin": "https://mock.example", "localStorage": []}],
        },
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")

    encrypted = encrypt_storage_state(
        plaintext,
        profile_id="mock-account-a",
        encoded_key=key,
    )
    if b"dummy-auth-token-alpha" in encrypted:
        raise RuntimeError("Plaintext cookie value was found in the encrypted envelope.")

    restored = decrypt_storage_state(
        encrypted,
        expected_profile_id="mock-account-a",
        encoded_key=key,
    )
    if restored != plaintext:
        raise RuntimeError("AES-GCM round-trip changed the storage-state bytes.")

    expect_profile_error(
        lambda: decrypt_storage_state(
            encrypted,
            expected_profile_id="mock-account-b",
            encoded_key=key,
        ),
        "wrong profile ID",
    )
    wrong_key = generate_key()
    expect_profile_error(
        lambda: decrypt_storage_state(
            encrypted,
            expected_profile_id="mock-account-a",
            encoded_key=wrong_key,
        ),
        "wrong encryption key",
    )

    envelope = json.loads(encrypted.decode("utf-8"))
    ciphertext = bytearray(base64.urlsafe_b64decode(envelope["ciphertext"]))
    ciphertext[-1] ^= 0x01
    envelope["ciphertext"] = base64.urlsafe_b64encode(ciphertext).decode("ascii")
    tampered = json.dumps(envelope).encode("utf-8")
    expect_profile_error(
        lambda: decrypt_storage_state(
            tampered,
            expected_profile_id="mock-account-a",
            encoded_key=key,
        ),
        "modified ciphertext",
    )

    with tempfile.TemporaryDirectory(prefix="browser-profile-encryption-test-") as temp:
        root = Path(temp)
        source = root / "plain-storage-state.json"
        encrypted_path = root / "profile.enc.json"
        restored_path = root / "restored-storage-state.json"
        source.write_bytes(plaintext)

        encrypt_storage_state_file(
            source,
            encrypted_path,
            profile_id="mock-account-a",
            encoded_key=key,
        )
        decrypt_storage_state_file(
            encrypted_path,
            restored_path,
            expected_profile_id="mock-account-a",
            encoded_key=key,
        )
        if restored_path.read_bytes() != plaintext:
            raise RuntimeError("Encrypted file helper failed to restore exact storage-state bytes.")

        encrypted_file_contains_token = b"dummy-auth-token-alpha" in encrypted_path.read_bytes()
        if encrypted_file_contains_token:
            raise RuntimeError("Encrypted file contains the original mock session token.")

    result = {
        "status": "success",
        "algorithm": "AES-256-GCM",
        "key_length_bytes": 32,
        "round_trip": True,
        "wrong_key_rejected": True,
        "wrong_profile_id_rejected": True,
        "tampered_ciphertext_rejected": True,
        "plaintext_token_absent_from_envelope": True,
        "file_encrypt_decrypt_round_trip": True,
        "dummy_test_data_only": True,
        "real_profile_secret_used": False,
    }
    output = Path(os.environ["CLOUD_TASK_ARTIFACTS"]) / "browser-profile-encryption-test.json"
    output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
    print("BROWSER_PROFILE_ENCRYPTION_TEST=SUCCESS")
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
