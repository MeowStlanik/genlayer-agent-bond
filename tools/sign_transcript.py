"""Create AgentBond-compatible secp256k1 transcript signatures.

Install: python -m pip install cryptography
The canonicalization below intentionally mirrors contracts/agent_bond.py.
"""
from __future__ import annotations
import argparse
import hashlib
from pathlib import Path
import unicodedata
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils

N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MAX_CHALLENGE_CHARS = 2_000
MAX_RESPONSE_CHARS = 7_000


def canonical_text(value: str, limit: int) -> str:
    canonical = " ".join(unicodedata.normalize("NFC", value).strip().split())
    if not canonical or len(canonical) > limit:
        raise ValueError(f"canonical text must contain 1..{limit} characters")
    return canonical


def sha256_text(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def transcript_digest(agent_id: str, nonce: int, challenge: str, response: str) -> bytes:
    c = canonical_text(challenge, MAX_CHALLENGE_CHARS)
    r = canonical_text(response, MAX_RESPONSE_CHARS)
    payload = "\n".join(("AGENTBOND/1", agent_id, str(nonce), sha256_text(c), sha256_text(r)))
    return hashlib.sha256(payload.encode("utf-8")).digest()


def _read(text: str | None, file_path: str | None, label: str) -> str:
    if bool(text) == bool(file_path):
        raise ValueError(f"provide exactly one of --{label} or --{label}-file")
    return text if text is not None else Path(file_path).read_text(encoding="utf-8")


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("--private-key", required=True, help="32-byte hex secp256k1 key")
    p.add_argument("--agent-id", required=True)
    p.add_argument("--nonce", required=True, type=int)
    p.add_argument("--challenge")
    p.add_argument("--challenge-file")
    p.add_argument("--response")
    p.add_argument("--response-file")
    args = p.parse_args()
    challenge = _read(args.challenge, args.challenge_file, "challenge")
    response = _read(args.response, args.response_file, "response")
    private_value = int(args.private_key.removeprefix("0x"), 16)
    if not 1 <= private_value < N:
        raise ValueError("private key is outside the secp256k1 scalar range")
    key = ec.derive_private_key(private_value, ec.SECP256K1())
    digest = transcript_digest(args.agent_id, args.nonce, challenge, response)
    der = key.sign(digest, ec.ECDSA(utils.Prehashed(hashes.SHA256())))
    r, s = utils.decode_dss_signature(der)
    if s > N // 2:
        s = N - s
    numbers = key.public_key().public_numbers()
    print(f"pubkey_hex=04{numbers.x:064x}{numbers.y:064x}")
    print(f"digest_hex={digest.hex()}")
    print(f"signature_hex={r:064x}{s:064x}")


if __name__ == "__main__":
    main()
