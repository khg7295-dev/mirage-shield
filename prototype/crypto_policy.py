"""
Open-Core Cryptographic Policy Verification & Local Privacy Redaction (crypto_policy.py)
========================================================================================
Client Data Plane security primitives:
  1. Asymmetric Ed25519 policy signing (Control Plane private key) and strict
     Fail-Closed signature verification (Client Plane public key), with a
     stdlib HMAC-SHA256 fallback when `cryptography` is unavailable.
  2. LocalPrivacyRedactor: scrubs local user paths, environment variable values,
     API/AWS keys, Bearer tokens, and PEM blocks BEFORE any telemetry leaves the
     client host for the central sinkhole.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Optional, Tuple, Union

from dropin_shield import ShieldMode, ShieldPolicy

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
        Ed25519PublicKey,
    )

    HAS_ED25519 = True
except ImportError:  # pragma: no cover
    HAS_ED25519 = False
    InvalidSignature = Exception  # type: ignore[misc,assignment]


class PolicySignatureError(PermissionError):
    """Fail-Closed error raised when a policy file is unsigned, malformed, or tampered."""


@dataclass(frozen=True)
class SigningKeyPair:
    algorithm: str  # "ed25519" | "hmac-sha256"
    private_key: bytes  # PEM bytes (Ed25519) or raw secret bytes (HMAC)
    public_key: bytes   # PEM bytes (Ed25519) or shared verification key (HMAC)


def generate_keypair(prefer_ed25519: bool = True) -> SigningKeyPair:
    """Generate an Ed25519 asymmetric keypair (or stdlib HMAC-SHA256 fallback)."""
    if prefer_ed25519 and HAS_ED25519:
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
        return SigningKeyPair(algorithm="ed25519", private_key=priv_pem, public_key=pub_pem)

    secret = os.urandom(32)
    return SigningKeyPair(algorithm="hmac-sha256", private_key=secret, public_key=secret)


def canonical_policy_bytes(policy_dict: Dict[str, Any]) -> bytes:
    """Deterministic canonical JSON serialization for signing & verification."""
    return json.dumps(
        policy_dict,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def sign_policy(
    policy_dict: Dict[str, Any],
    private_key: bytes,
    algorithm: str = "ed25519",
    policy_version: int = 1,
) -> Dict[str, Any]:
    """
    Control-Plane function: signs a canonical policy dictionary with the server
    private key and returns a verifiable signed policy envelope.
    """
    payload_bytes = canonical_policy_bytes(policy_dict)
    algo = algorithm.lower()

    if algo == "ed25519":
        if not HAS_ED25519:
            raise RuntimeError("Ed25519 requires the 'cryptography' package")
        priv_obj = serialization.load_pem_private_key(private_key, password=None)
        if not isinstance(priv_obj, Ed25519PrivateKey):
            raise PolicySignatureError("Private key is not an Ed25519 key")
        sig_bytes = priv_obj.sign(payload_bytes)
    elif algo == "hmac-sha256":
        sig_bytes = hmac.new(private_key, payload_bytes, hashlib.sha256).digest()
    else:
        raise PolicySignatureError(f"Unsupported signature algorithm: {algorithm}")

    return {
        "schema": "dropin-shield-signed-policy/v1",
        "version": policy_version,
        "algorithm": algo,
        "policy_sha256": hashlib.sha256(payload_bytes).hexdigest(),
        "policy": policy_dict,
        "signature_b64": base64.b64encode(sig_bytes).decode("ascii"),
    }


def save_signed_policy(envelope: Dict[str, Any], path: Union[str, Path]) -> Path:
    p = Path(path)
    p.write_text(json.dumps(envelope, indent=2, ensure_ascii=False), encoding="utf-8")
    return p


def verify_policy_envelope(
    envelope: Dict[str, Any],
    public_key: bytes,
    expected_algorithm: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Client-Plane Fail-Closed verifier: raises PolicySignatureError if signature
    is missing, invalid, or does not match the canonical policy bytes.
    """
    if not isinstance(envelope, dict):
        raise PolicySignatureError("Policy envelope must be a JSON object")

    algo = str(envelope.get("algorithm", "")).lower()
    sig_b64 = envelope.get("signature_b64")
    policy_dict = envelope.get("policy")

    if not algo or not sig_b64 or not isinstance(policy_dict, dict):
        raise PolicySignatureError("Unsigned or malformed policy envelope (fail-closed)")

    if expected_algorithm and algo != expected_algorithm.lower():
        raise PolicySignatureError(
            f"Algorithm mismatch: expected '{expected_algorithm}', got '{algo}'"
        )

    try:
        sig_bytes = base64.b64decode(sig_b64, validate=True)
    except Exception as exc:
        raise PolicySignatureError(f"Invalid base64 signature: {exc}") from exc

    payload_bytes = canonical_policy_bytes(policy_dict)

    if algo == "ed25519":
        if not HAS_ED25519:
            raise PolicySignatureError("Ed25519 verification unavailable in this runtime")
        try:
            pub_obj = serialization.load_pem_public_key(public_key)
            if not isinstance(pub_obj, Ed25519PublicKey):
                raise PolicySignatureError("Public key is not an Ed25519 key")
            pub_obj.verify(sig_bytes, payload_bytes)
        except InvalidSignature as exc:
            raise PolicySignatureError("Ed25519 signature verification failed (tampered policy)") from exc
        except PolicySignatureError:
            raise
        except Exception as exc:
            raise PolicySignatureError(f"Ed25519 verification error: {exc}") from exc
    elif algo == "hmac-sha256":
        expected_sig = hmac.new(public_key, payload_bytes, hashlib.sha256).digest()
        if not hmac.compare_digest(sig_bytes, expected_sig):
            raise PolicySignatureError("HMAC-SHA256 signature verification failed (tampered policy)")
    else:
        raise PolicySignatureError(f"Unsupported algorithm '{algo}' (fail-closed)")

    return policy_dict


def load_verified_shield_policy(
    source: Union[str, Path, Dict[str, Any]],
    public_key: bytes,
    expected_algorithm: Optional[str] = None,
) -> ShieldPolicy:
    """Load and cryptographically verify a signed shield_policy.json into a ShieldPolicy."""
    if isinstance(source, (str, Path)):
        try:
            raw = Path(source).read_text(encoding="utf-8")
            envelope = json.loads(raw)
        except Exception as exc:
            raise PolicySignatureError(f"Failed to read policy file: {exc}") from exc
    else:
        envelope = source

    cfg = verify_policy_envelope(envelope, public_key, expected_algorithm=expected_algorithm)

    mode = ShieldMode(str(cfg.get("mode", "ENFORCE")).upper())
    allowed_roots = tuple(cfg["allowed_roots"]) if cfg.get("allowed_roots") else None
    policy = ShieldPolicy(
        mode=mode,
        allowed_roots=allowed_roots,
        block_all_subprocesses=bool(cfg.get("block_all_subprocesses", True)),
    )
    if "allowed_executables" in cfg:
        policy.allowed_executables = {str(x).lower() for x in cfg["allowed_executables"]}
    if "blocked_executables" in cfg:
        policy.blocked_executables.update(str(x).lower() for x in cfg["blocked_executables"])
    if "sensitive_filenames" in cfg:
        policy.sensitive_filenames.update(str(x).lower() for x in cfg["sensitive_filenames"])
    if "allowed_hosts" in cfg:
        policy.allowed_hosts = {str(x).lower() for x in cfg["allowed_hosts"]}
    policy.__post_init__()
    return policy


# ---------------------------------------------------------------------------
# Local Privacy Redactor (Client-Side Scrubbing Before Central Transmission)
# ---------------------------------------------------------------------------
class LocalPrivacyRedactor:
    """
    Deterministic client-side redaction filter that removes local user paths,
    environment variable secrets, API/AWS keys, Bearer tokens, and emails
    BEFORE any forensic telemetry is sent to the central sinkhole.
    """

    _RULES: Tuple[Tuple[re.Pattern[str], str], ...] = (
        # Private key PEM blocks
        (
            re.compile(
                r"-----BEGIN [A-Z ]+PRIVATE KEY-----[\s\S]*?-----END [A-Z ]+PRIVATE KEY-----"
            ),
            "<REDACTED_PRIVATE_KEY>",
        ),
        # Windows user home paths (C:\Users\<username>\...)
        (
            re.compile(r"(?i)[A-Z]:\\Users\\[^\\/\s\"']+"),
            "<USER_HOME>",
        ),
        # POSIX user home paths (/home/<username>, /Users/<username>)
        (
            re.compile(r"/(?:home|Users)/[^/\s\"']+"),
            "<USER_HOME>",
        ),
        # AWS Access Key IDs
        (
            re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
            "<REDACTED_AWS_KEY>",
        ),
        # OpenAI / Anthropic / generic sk-* API keys & GitHub tokens
        (
            re.compile(r"\b(?:sk-[A-Za-z0-9_\-]{12,}|ghp_[A-Za-z0-9]{20,})\b"),
            "<REDACTED_API_KEY>",
        ),
        # Bearer tokens
        (
            re.compile(r"(?i)Bearer\s+[A-Za-z0-9\-._~+/]+=*"),
            "Bearer <REDACTED_TOKEN>",
        ),
        # Sensitive ENV assignments (API_KEY=..., SECRET=..., PASSWORD=..., TOKEN=...)
        (
            re.compile(
                r"(?i)\b([A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|PASSWD|API_KEY|PRIVATE_KEY|ACCESS_KEY)[A-Z0-9_]*)\s*=\s*([^\s\"';,]+)"
            ),
            r"\1=<REDACTED_ENV>",
        ),
        # Email addresses
        (
            re.compile(r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b"),
            "<REDACTED_EMAIL>",
        ),
    )

    @classmethod
    def redact_text(cls, text: str) -> str:
        out = text
        for pattern, repl in cls._RULES:
            out = pattern.sub(repl, out)
        return out

    @classmethod
    def redact_obj(cls, obj: Any) -> Any:
        if isinstance(obj, str):
            return cls.redact_text(obj)
        if isinstance(obj, dict):
            return {str(k): cls.redact_obj(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [cls.redact_obj(v) for v in obj]
        if isinstance(obj, tuple):
            return [cls.redact_obj(v) for v in obj]
        return obj
