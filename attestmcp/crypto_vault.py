"""Cryptographic Vault & Ed25519 Signing Engine for AttestMCP.

Master KEK (Key Encryption Key) storage:
- Primary: OS credential store via `keyring` (Windows Credential Manager,
  macOS Keychain, or Linux Secret Service) under service `attestmcp`.
- Fallback for headless containers/CI: `ATTESTMCP_MASTER_KEY` env var
  (base64-encoded 256-bit key).
- No raw `master.key` file is written next to `attestmcp.db`.

Note on memory handling: Python `str` objects are immutable and managed by the
CPython garbage collector, so deterministic memory zeroization is not guaranteed
in pure Python. AttestMCP minimizes secret exposure by decrypting credentials
only just-in-time for an authorized call and enforcing short-lived TTLs.
"""

from __future__ import annotations

import base64
import hashlib
import os
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Iterator, Optional

import keyring
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from keyring.errors import KeyringError
from pydantic import BaseModel

from attestmcp.config import AttestConfig

KEYRING_SERVICE = "attestmcp"
ENV_MASTER_KEY = "ATTESTMCP_MASTER_KEY"


class SecretMetadata(BaseModel):
    """Metadata for a stored secret (never includes the plaintext value)."""

    name: str
    version: int
    created_at: str
    updated_at: str
    expires_at: Optional[str] = None
    revoked: bool
    description: str = ""


class SecretVersionRecord(BaseModel):
    """Historical version entry for a vault secret."""

    name: str
    version: int
    created_at: str
    expires_at: Optional[str] = None
    revoked: bool


def _restrict_permissions(path: Path, is_dir: bool = False) -> None:
    """Apply restrictive file/directory permissions where supported."""
    try:
        if os.name == "posix":
            os.chmod(path, 0o700 if is_dir else 0o600)
    except OSError:
        pass


class CryptoVault:
    """AES-256-GCM encrypted credential vault and Ed25519 signer."""

    def __init__(self, config: Optional[AttestConfig] = None) -> None:
        self.config = config or AttestConfig()
        self._master_key: Optional[bytes] = None
        self._signing_key: Optional[Ed25519PrivateKey] = None
        self._verify_key: Optional[Ed25519PublicKey] = None

    @property
    def _keyring_account(self) -> str:
        home_digest = hashlib.sha256(str(self.config.home_dir.resolve()).encode("utf-8")).hexdigest()[:12]
        return f"master_kek:{home_digest}"

    def _store_kek(self, key_bytes: bytes) -> str:
        """Persist base64-encoded 256-bit KEK in OS keyring (or env if explicitly configured)."""
        b64_key = base64.b64encode(key_bytes).decode("ascii")
        if os.environ.get(ENV_MASTER_KEY):
            os.environ[ENV_MASTER_KEY] = b64_key
            return f"env:{ENV_MASTER_KEY}"
        try:
            keyring.set_password(KEYRING_SERVICE, self._keyring_account, b64_key)
            return f"keyring:{KEYRING_SERVICE}/{self._keyring_account}"
        except KeyringError as exc:
            raise RuntimeError(
                f"OS keyring unavailable ({exc}). Set {ENV_MASTER_KEY} for headless environments."
            ) from exc

    def _retrieve_kek_b64(self) -> Optional[str]:
        """Retrieve base64-encoded KEK from env fallback or OS keyring."""
        env_val = os.environ.get(ENV_MASTER_KEY)
        if env_val:
            return env_val.strip()
        try:
            return keyring.get_password(KEYRING_SERVICE, self._keyring_account)
        except KeyringError:
            return None

    def initialize(self, overwrite: bool = False) -> dict[str, str]:
        """Initialize ~/.attestmcp/, store KEK in OS keyring/env, Ed25519 keypair, and DB schema."""
        self.config.home_dir.mkdir(parents=True, exist_ok=True)
        _restrict_permissions(self.config.home_dir, is_dir=True)

        existing_kek = self._retrieve_kek_b64()
        if overwrite or not existing_kek:
            master_key = AESGCM.generate_key(bit_length=256)
            kek_location = self._store_kek(master_key)
        else:
            kek_location = (
                f"env:{ENV_MASTER_KEY}"
                if os.environ.get(ENV_MASTER_KEY)
                else f"keyring:{KEYRING_SERVICE}/{self._keyring_account}"
            )

        if overwrite or not self.config.signing_key_path.exists():
            priv = Ed25519PrivateKey.generate()
            pub = priv.public_key()
            priv_pem = priv.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=serialization.NoEncryption(),
            )
            pub_pem = pub.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            self.config.signing_key_path.write_bytes(priv_pem)
            self.config.verify_key_path.write_bytes(pub_pem)
            _restrict_permissions(self.config.signing_key_path)
            _restrict_permissions(self.config.verify_key_path)

        self._init_db()
        self._load_keys()
        return {
            "home_dir": str(self.config.home_dir),
            "db_path": str(self.config.db_path),
            "master_key_location": kek_location,
            "signing_key_path": str(self.config.signing_key_path),
        }

    def is_initialized(self) -> bool:
        return (
            self._retrieve_kek_b64() is not None
            and self.config.signing_key_path.exists()
            and self.config.db_path.exists()
        )

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.config.db_path, timeout=10.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        return conn

    @contextmanager
    def _db(self) -> Iterator[sqlite3.Connection]:
        conn = self._connect()
        try:
            with conn:
                yield conn
        finally:
            conn.close()

    def _init_db(self) -> None:
        with self._db() as conn:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS vault_secrets (
                    name TEXT PRIMARY KEY,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    version INTEGER NOT NULL DEFAULT 1,
                    description TEXT NOT NULL DEFAULT '',
                    expires_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS vault_secret_versions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT NOT NULL,
                    version INTEGER NOT NULL,
                    nonce BLOB NOT NULL,
                    ciphertext BLOB NOT NULL,
                    created_at TEXT NOT NULL,
                    expires_at TEXT,
                    revoked INTEGER NOT NULL DEFAULT 0,
                    UNIQUE(name, version)
                );
                """
            )
            # Migrate older DBs missing expires_at column if needed
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(vault_secrets)").fetchall()}
            if "expires_at" not in cols:
                conn.execute("ALTER TABLE vault_secrets ADD COLUMN expires_at TEXT;")

    def _load_keys(self) -> None:
        kek_b64 = self._retrieve_kek_b64()
        if not kek_b64 or not self.config.signing_key_path.exists():
            raise RuntimeError(
                f"AttestMCP is not initialized in {self.config.home_dir}. Run `attestmcp init` first."
            )
        self._master_key = base64.b64decode(kek_b64)
        if len(self._master_key) != 32:
            raise RuntimeError("Invalid master KEK length; expected 256-bit key.")

        priv_pem = self.config.signing_key_path.read_bytes()
        loaded_priv = serialization.load_pem_private_key(priv_pem, password=None)
        if not isinstance(loaded_priv, Ed25519PrivateKey):
            raise RuntimeError("Signing key is not an Ed25519 private key.")
        self._signing_key = loaded_priv
        self._verify_key = loaded_priv.public_key()

    def _ensure_loaded(self) -> None:
        if self._master_key is None or self._signing_key is None:
            self._load_keys()

    def set_secret(
        self,
        name: str,
        value: str,
        description: str = "",
        ttl_seconds: Optional[int] = None,
    ) -> SecretMetadata:
        """Encrypt and store a secret using AES-256-GCM with AAD bound to secret name & version."""
        self._ensure_loaded()
        assert self._master_key is not None
        if not name or not name.replace("_", "").replace("-", "").isalnum():
            raise ValueError("Secret name must be alphanumeric with '_' or '-'.")

        aesgcm = AESGCM(self._master_key)
        nonce = os.urandom(12)
        now_dt = datetime.now(timezone.utc)
        now = now_dt.isoformat()
        expires_at = (
            (now_dt + timedelta(seconds=ttl_seconds)).isoformat() if ttl_seconds is not None else None
        )

        with self._db() as conn:
            existing = conn.execute(
                "SELECT version, created_at FROM vault_secrets WHERE name = ?", (name,)
            ).fetchone()
            if existing:
                version = int(existing["version"]) + 1
                created_at = str(existing["created_at"])
                aad = f"{name}:v{version}".encode("utf-8")
                ciphertext = aesgcm.encrypt(nonce, value.encode("utf-8"), aad)
                conn.execute(
                    "UPDATE vault_secret_versions SET revoked = 1 WHERE name = ? AND revoked = 0",
                    (name,),
                )
                conn.execute(
                    """
                    UPDATE vault_secrets
                    SET nonce = ?, ciphertext = ?, version = ?, description = ?,
                        expires_at = ?, revoked = 0, updated_at = ?
                    WHERE name = ?
                    """,
                    (nonce, ciphertext, version, description, expires_at, now, name),
                )
            else:
                version = 1
                created_at = now
                aad = f"{name}:v{version}".encode("utf-8")
                ciphertext = aesgcm.encrypt(nonce, value.encode("utf-8"), aad)
                conn.execute(
                    """
                    INSERT INTO vault_secrets
                    (name, nonce, ciphertext, version, description, expires_at, revoked, created_at, updated_at)
                    VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
                    """,
                    (name, nonce, ciphertext, version, description, expires_at, created_at, now),
                )

            conn.execute(
                """
                INSERT INTO vault_secret_versions
                (name, version, nonce, ciphertext, created_at, expires_at, revoked)
                VALUES (?, ?, ?, ?, ?, ?, 0)
                """,
                (name, version, nonce, ciphertext, now, expires_at),
            )

        return SecretMetadata(
            name=name,
            version=version,
            created_at=created_at,
            updated_at=now,
            expires_at=expires_at,
            revoked=False,
            description=description,
        )

    def get_secret(
        self,
        name: str,
        version: Optional[int] = None,
        now_override: Optional[datetime] = None,
    ) -> str:
        """Decrypt and return a secret if it exists, is not revoked, and is not expired."""
        self._ensure_loaded()
        assert self._master_key is not None
        now = now_override or datetime.now(timezone.utc)

        with self._db() as conn:
            if version is not None:
                row = conn.execute(
                    "SELECT version, nonce, ciphertext, expires_at, revoked "
                    "FROM vault_secret_versions WHERE name = ? AND version = ?",
                    (name, version),
                ).fetchone()
            else:
                row = conn.execute(
                    "SELECT version, nonce, ciphertext, expires_at, revoked "
                    "FROM vault_secrets WHERE name = ?",
                    (name,),
                ).fetchone()

        if not row:
            raise KeyError(f"Secret '{name}' not found in vault.")
        if row["revoked"]:
            raise PermissionError(f"Secret '{name}' (v{row['version']}) has been revoked.")
        if row["expires_at"] is not None and now >= datetime.fromisoformat(row["expires_at"]):
            raise PermissionError(f"Secret '{name}' (v{row['version']}) has expired.")

        aesgcm = AESGCM(self._master_key)
        aad = f"{name}:v{row['version']}".encode("utf-8")
        plaintext = aesgcm.decrypt(row["nonce"], row["ciphertext"], aad)
        return plaintext.decode("utf-8")

    def list_secrets(self) -> list[SecretMetadata]:
        """List metadata for all stored secrets (no plaintext values)."""
        self._ensure_loaded()
        with self._db() as conn:
            rows = conn.execute(
                "SELECT name, version, created_at, updated_at, expires_at, revoked, description "
                "FROM vault_secrets ORDER BY name"
            ).fetchall()
        return [
            SecretMetadata(
                name=r["name"],
                version=int(r["version"]),
                created_at=r["created_at"],
                updated_at=r["updated_at"],
                expires_at=r["expires_at"],
                revoked=bool(r["revoked"]),
                description=r["description"],
            )
            for r in rows
        ]

    def get_secret_history(self, name: str) -> list[SecretVersionRecord]:
        """Return version history for a secret (without plaintext values)."""
        self._ensure_loaded()
        with self._db() as conn:
            rows = conn.execute(
                "SELECT name, version, created_at, expires_at, revoked "
                "FROM vault_secret_versions WHERE name = ? ORDER BY version ASC",
                (name,),
            ).fetchall()
        return [
            SecretVersionRecord(
                name=r["name"],
                version=int(r["version"]),
                created_at=r["created_at"],
                expires_at=r["expires_at"],
                revoked=bool(r["revoked"]),
            )
            for r in rows
        ]

    def revoke_secret(self, name: str) -> bool:
        """Revoke a secret and all its historical versions so future JIT releases fail closed."""
        self._ensure_loaded()
        now = datetime.now(timezone.utc).isoformat()
        with self._db() as conn:
            cur = conn.execute(
                "UPDATE vault_secrets SET revoked = 1, updated_at = ? WHERE name = ?",
                (now, name),
            )
            conn.execute("UPDATE vault_secret_versions SET revoked = 1 WHERE name = ?", (name,))
            return cur.rowcount > 0

    def rotate_master_key(self) -> int:
        """Generate a new 256-bit KEK, store it in keyring/env, and re-encrypt active secrets."""
        self._ensure_loaded()
        assert self._master_key is not None
        old_aes = AESGCM(self._master_key)
        new_key = AESGCM.generate_key(bit_length=256)
        new_aes = AESGCM(new_key)
        now = datetime.now(timezone.utc).isoformat()

        count = 0
        with self._db() as conn:
            rows = conn.execute(
                "SELECT name, nonce, ciphertext, version, expires_at, revoked FROM vault_secrets"
            ).fetchall()
            for row in rows:
                if row["revoked"]:
                    continue
                name = row["name"]
                old_ver = int(row["version"])
                new_ver = old_ver + 1
                old_aad = f"{name}:v{old_ver}".encode("utf-8")
                new_aad = f"{name}:v{new_ver}".encode("utf-8")
                pt = old_aes.decrypt(row["nonce"], row["ciphertext"], old_aad)
                new_nonce = os.urandom(12)
                new_ct = new_aes.encrypt(new_nonce, pt, new_aad)

                conn.execute(
                    "UPDATE vault_secret_versions SET revoked = 1 WHERE name = ? AND revoked = 0",
                    (name,),
                )
                conn.execute(
                    "UPDATE vault_secrets SET nonce = ?, ciphertext = ?, version = ?, updated_at = ? WHERE name = ?",
                    (new_nonce, new_ct, new_ver, now, name),
                )
                conn.execute(
                    """
                    INSERT INTO vault_secret_versions
                    (name, version, nonce, ciphertext, created_at, expires_at, revoked)
                    VALUES (?, ?, ?, ?, ?, ?, 0)
                    """,
                    (name, new_ver, new_nonce, new_ct, now, row["expires_at"]),
                )
                count += 1

        self._store_kek(new_key)
        self._master_key = new_key
        return count

    def sign(self, payload: bytes) -> str:
        """Sign arbitrary bytes with the Ed25519 private key and return base64 signature."""
        self._ensure_loaded()
        assert self._signing_key is not None
        sig = self._signing_key.sign(payload)
        return base64.b64encode(sig).decode("ascii")

    def verify(self, payload: bytes, signature_b64: str) -> bool:
        """Verify an Ed25519 base64 signature against payload."""
        self._ensure_loaded()
        assert self._verify_key is not None
        try:
            sig = base64.b64decode(signature_b64)
            self._verify_key.verify(sig, payload)
            return True
        except (InvalidSignature, ValueError):
            return False
