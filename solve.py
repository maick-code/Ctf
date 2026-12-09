#!/usr/bin/env python3
"""Reconstruct and decrypt the Congo mempool CTF chain.

The JSON exposes the transaction ordering, but AES-256-CTR still requires the
correct key (or the exact passphrase/KDF inputs). This script supports a raw
AES key, a passphrase, a password field from each transaction, or a wordlist.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Callable, Iterable

GENESIS = "congo-mempool-genesis"
HEX_FIELDS = {"prev_hash", "nonce", "iv", "ciphertext"}
SALT_FIELDS = ("prev_hash", "nonce", "iv", "gas_price")
KDFS = ("pbkdf2-sha256", "pbkdf2-sha1", "pbkdf2-sha512")
FLAG_RE = re.compile(rb"CONGO\{[^}\r\n]{1,300}\}")


def tx_hash(tx: dict) -> str:
    """Hash format used by this file: SHA-256 of Python's sorted JSON."""
    encoded = json.dumps(tx, sort_keys=True).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def order_chain(txs: list[dict], genesis: str) -> list[tuple[int, dict]]:
    """Return (original-array-index, transaction) pairs in chain order."""
    by_prev: dict[str, tuple[int, dict]] = {}
    for index, tx in enumerate(txs):
        prev = tx.get("prev_hash")
        if not isinstance(prev, str):
            raise ValueError(f"txs[{index}] has no string prev_hash")
        if prev in by_prev:
            raise ValueError(f"duplicate prev_hash at txs[{index}]")
        by_prev[prev] = (index, tx)

    wanted = hashlib.sha256(genesis.encode("utf-8")).hexdigest()
    ordered: list[tuple[int, dict]] = []
    seen: set[int] = set()
    while wanted in by_prev:
        index, tx = by_prev[wanted]
        if index in seen:
            raise ValueError("cycle detected in transaction chain")
        ordered.append((index, tx))
        seen.add(index)
        wanted = tx_hash(tx)

    if len(ordered) != len(txs):
        missing = sorted(set(range(len(txs))) - seen)
        raise ValueError(
            f"chain stopped after {len(ordered)}/{len(txs)} transactions; "
            f"unlinked original indexes: {missing[:20]}"
        )
    return ordered


def field_bytes(tx: dict, field: str, encoding: str) -> bytes:
    """Encode a transaction field for KDF input or salt."""
    if field == "genesis":
        return GENESIS.encode("utf-8")
    if field not in tx:
        raise ValueError(f"transaction has no field {field!r}")

    value = tx[field]
    if encoding == "auto":
        if field in HEX_FIELDS:
            return bytes.fromhex(value)
        return str(value).encode("utf-8")
    if encoding == "ascii":
        return str(value).encode("utf-8")
    if encoding == "decimal":
        number = int(value, 16) if isinstance(value, str) and field in HEX_FIELDS else int(value)
        return str(number).encode("ascii")
    if encoding in ("hex", "be", "le"):
        if isinstance(value, str):
            raw = bytes.fromhex(value.removeprefix("0x"))
            if encoding == "hex":
                return raw
            number = int.from_bytes(raw, "big")
            width = len(raw)
        else:
            number = int(value)
            width = 4  # gas_price is a 32-bit integer in this dataset
            raw = number.to_bytes(width, "big")
            if encoding == "hex":
                return raw
        return number.to_bytes(width, "big" if encoding == "be" else "little")
    raise ValueError(f"unsupported field encoding: {encoding}")


def derive_key(password: bytes, salt: bytes, kdf: str, iterations: int) -> bytes:
    if kdf not in KDFS:
        raise ValueError(f"unsupported KDF: {kdf}")
    digest = kdf.removeprefix("pbkdf2-")
    return hashlib.pbkdf2_hmac(digest, password, salt, iterations, dklen=32)


def decrypt_ctr(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 32:
        raise ValueError(f"AES-256 key must be 32 bytes, got {len(key)}")
    if len(iv) != 16:
        raise ValueError(f"CTR IV must be 16 bytes, got {len(iv)}")
    try:
        from Crypto.Cipher import AES
    except ImportError as exc:
        raise RuntimeError(
            "Missing dependency. Install it with: python -m pip install -r requirements.txt"
        ) from exc
    cipher = AES.new(
        key,
        AES.MODE_CTR,
        nonce=b"",
        initial_value=int.from_bytes(iv, "big"),
    )
    return cipher.decrypt(ciphertext)


def decrypt_chain(
    ordered: list[tuple[int, dict]],
    key_for_tx: Callable[[dict], bytes],
) -> list[bytes]:
    plaintexts = []
    for _, tx in ordered:
        plaintexts.append(
            decrypt_ctr(
                bytes.fromhex(tx["ciphertext"]),
                key_for_tx(tx),
                bytes.fromhex(tx["iv"]),
            )
        )
    return plaintexts


def find_flags(plaintexts: Iterable[bytes]) -> list[bytes]:
    chunks = list(plaintexts)
    candidates = chunks + [b"".join(chunks)]
    found: list[bytes] = []
    for data in candidates:
        for match in FLAG_RE.findall(data):
            if match not in found:
                found.append(match)
    return found


def report_plaintexts(
    label: str,
    ordered: list[tuple[int, dict]],
    plaintexts: list[bytes],
    dump: bool,
    output_path: Path | None,
) -> bool:
    flags = find_flags(plaintexts)
    if flags:
        for flag in flags:
            print(f"[{label}] FLAG: {flag.decode('ascii', errors='replace')}")
    else:
        print(f"[{label}] no CONGO{{...}} flag found")

    if dump:
        for chain_pos, ((source_index, _), plaintext) in enumerate(zip(ordered, plaintexts)):
            print(f"[{chain_pos:03d} | source txs[{source_index}]] {plaintext!r}")
    if output_path is not None:
        output_path.write_bytes(b"".join(plaintexts))
        print(f"Wrote concatenated plaintext bytes to {output_path}")
    return bool(flags)


def get_static_salt(args: argparse.Namespace) -> bytes:
    if args.salt_hex is not None:
        try:
            return bytes.fromhex(args.salt_hex)
        except ValueError as exc:
            raise ValueError("--salt-hex must be valid hexadecimal") from exc
    return args.salt.encode("utf-8")


def kdf_names(requested: str) -> tuple[str, ...]:
    return KDFS if requested == "all" else (requested,)


def scopes(requested: str) -> tuple[str, ...]:
    return ("global", "per-tx") if requested == "both" else (requested,)


def probe_public_fields(
    ordered: list[tuple[int, dict]],
    genesis: str,
    iterations: int,
    dump: bool,
    output_path: Path | None,
) -> bool:
    """Try standard public-field KDF recipes; this does not guess a secret password."""
    found = False
    encodings = ("auto", "ascii")
    for password_field in SALT_FIELDS:
        for salt_field in SALT_FIELDS:
            for encoding in encodings:
                for kdf in KDFS:
                    keys = [
                        derive_key(
                            field_bytes(tx, password_field, encoding),
                            field_bytes(tx, salt_field, encoding),
                            kdf,
                            iterations,
                        )
                        for _, tx in ordered
                    ]
                    plaintexts = [
                        decrypt_ctr(
                            bytes.fromhex(tx["ciphertext"]),
                            key,
                            bytes.fromhex(tx["iv"]),
                        )
                        for (_, tx), key in zip(ordered, keys)
                    ]
                    if find_flags(plaintexts):
                        found = report_plaintexts(
                            f"public KDF: {password_field}/{salt_field}, {encoding}, {kdf}",
                            ordered,
                            plaintexts,
                            dump,
                            output_path,
                        ) or found

    genesis_bytes = genesis.encode("utf-8")
    for salt_field in SALT_FIELDS:
        for encoding in encodings:
            for kdf in KDFS:
                keys = [
                    derive_key(
                        genesis_bytes,
                        field_bytes(tx, salt_field, encoding),
                        kdf,
                        iterations,
                    )
                    for _, tx in ordered
                ]
                plaintexts = [
                    decrypt_ctr(
                        bytes.fromhex(tx["ciphertext"]),
                        key,
                        bytes.fromhex(tx["iv"]),
                    )
                    for (_, tx), key in zip(ordered, keys)
                ]
                if find_flags(plaintexts):
                    found = report_plaintexts(
                        f"public KDF: genesis/{salt_field}, {encoding}, {kdf}",
                        ordered,
                        plaintexts,
                        dump,
                        output_path,
                    ) or found

    # A 32-byte prev_hash is also a plausible (though insecure) direct AES key.
    for field in SALT_FIELDS:
        for encoding in encodings:
            try:
                keys = [field_bytes(tx, field, encoding) for _, tx in ordered]
                if any(len(key) != 32 for key in keys):
                    continue
                plaintexts = [
                    decrypt_ctr(
                        bytes.fromhex(tx["ciphertext"]),
                        key,
                        bytes.fromhex(tx["iv"]),
                    )
                    for (_, tx), key in zip(ordered, keys)
                ]
                if find_flags(plaintexts):
                    found = report_plaintexts(
                        f"direct public key: {field}/{encoding}",
                        ordered,
                        plaintexts,
                        dump,
                        output_path,
                    ) or found
            except ValueError:
                continue

    if not found:
        print(
            "No flag found with the tested public-field recipes. "
            "This does not brute-force an unknown AES-256 key or passphrase."
        )
    return found


def candidate_keys_for_phrase(
    ordered: list[tuple[int, dict]],
    password: bytes,
    kdf: str,
    iterations: int,
    scope: str,
    static_salt: bytes,
    salt_field: str | None,
    encoding: str,
) -> list[bytes]:
    if scope == "global":
        key = derive_key(password, static_salt, kdf, iterations)
        return [key] * len(ordered)
    if salt_field:
        return [
            derive_key(password, field_bytes(tx, salt_field, encoding), kdf, iterations)
            for _, tx in ordered
        ]
    key = derive_key(password, static_salt, kdf, iterations)
    return [key] * len(ordered)


def parse_args() -> argparse.Namespace:
    default_file = Path(__file__).with_name("mempool (1).json")
    parser = argparse.ArgumentParser(
        description="Order the Congo mempool chain and try AES-256-CTR decryption."
    )
    parser.add_argument("--file", type=Path, default=default_file, help="input JSON file")
    parser.add_argument("--genesis", default=GENESIS, help=f"genesis string (default: {GENESIS})")
    parser.add_argument("--show-order", action="store_true", help="print chain order and original array indexes")
    parser.add_argument("--probe-public", action="store_true", help="test common PBKDF2/direct-hash keys made only from public fields")
    parser.add_argument("--dump", action="store_true", help="print every decrypted transaction as bytes")
    parser.add_argument("--out", type=Path, help="write concatenated decrypted bytes to this file")

    source = parser.add_mutually_exclusive_group()
    source.add_argument("--key", help="raw AES-256 key as 64 hex characters")
    source.add_argument("--passphrase", help="try one passphrase with the selected KDF")
    source.add_argument("--password-field", choices=SALT_FIELDS, help="use a public transaction field as the KDF password")
    source.add_argument("--wordlist", type=Path, help="one UTF-8 passphrase candidate per line")

    parser.add_argument("--kdf", choices=(*KDFS, "all"), default="pbkdf2-sha256", help="KDF digest")
    parser.add_argument("--iterations", type=int, help="PBKDF2 rounds (default: JSON kdf_iterations)")
    parser.add_argument("--salt", default="", help="static salt as UTF-8 text")
    parser.add_argument("--salt-hex", help="static salt as hexadecimal bytes")
    parser.add_argument("--salt-field", choices=SALT_FIELDS, default="prev_hash", help="per-transaction salt field")
    parser.add_argument(
        "--field-encoding",
        choices=("auto", "hex", "ascii", "decimal", "be", "le"),
        default="auto",
        help="encoding used for a transaction field in the KDF (default: auto)",
    )
    parser.add_argument(
        "--scope",
        choices=("global", "per-tx", "both"),
        default="both",
        help="use one key for all transactions, a key per transaction, or both",
    )
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        data = json.loads(args.file.read_text(encoding="utf-8"))
        txs = data["txs"]
        if not isinstance(txs, list):
            raise ValueError("JSON field 'txs' must be a list")
        ordered = order_chain(txs, args.genesis)
    except (OSError, json.JSONDecodeError, KeyError, TypeError, ValueError) as exc:
        print(f"Input error: {exc}", file=sys.stderr)
        return 2

    print(f"Chain reconstructed: {len(ordered)}/{len(txs)} transactions")
    print(f"Genesis: {args.genesis}")
    if args.show_order:
        for chain_pos, (source_index, tx) in enumerate(ordered):
            print(
                f"{chain_pos:03d}: txs[{source_index:03d}] "
                f"prev_hash={tx['prev_hash']} nonce={tx['nonce']}"
            )

    if args.iterations is None:
        args.iterations = int(data.get("kdf_iterations", 1))
    if args.iterations < 1:
        print("--iterations must be >= 1", file=sys.stderr)
        return 2
    try:
        static_salt = get_static_salt(args)
    except ValueError as exc:
        print(f"Argument error: {exc}", file=sys.stderr)
        return 2

    if args.probe_public:
        try:
            found = probe_public_fields(
                ordered,
                args.genesis,
                args.iterations,
                args.dump,
                args.out,
            )
        except (ValueError, RuntimeError) as exc:
            print(f"Public-key probe failed: {exc}", file=sys.stderr)
            return 2
        return 0 if found else 1

    if args.key is None and args.passphrase is None and args.password_field is None and args.wordlist is None:
        print(
            "No decryption key/passphrase supplied. The file lets us recover the order, "
            "but AES-256-CTR cannot be decrypted from the ciphertext and IV alone. "
            "Use --key, --passphrase, --password-field, or --wordlist."
        )
        return 0

    if args.key is not None:
        try:
            key = bytes.fromhex(args.key.removeprefix("0x"))
            if len(key) != 32:
                raise ValueError("--key must decode to exactly 32 bytes (64 hex characters)")
            plaintexts = decrypt_chain(ordered, lambda _tx: key)
        except (ValueError, RuntimeError) as exc:
            print(f"Decryption error: {exc}", file=sys.stderr)
            return 2
        return 0 if report_plaintexts("raw-key", ordered, plaintexts, args.dump, args.out) else 1

    if args.password_field is not None:
        try:
            for kdf in kdf_names(args.kdf):
                plaintexts = decrypt_chain(
                    ordered,
                    lambda tx, kdf=kdf: derive_key(
                        field_bytes(tx, args.password_field, args.field_encoding),
                        field_bytes(tx, args.salt_field, args.field_encoding),
                        kdf,
                        args.iterations,
                    ),
                )
                if report_plaintexts(
                    f"password-field={args.password_field}, salt-field={args.salt_field}, {kdf}",
                    ordered,
                    plaintexts,
                    args.dump,
                    args.out,
                ):
                    return 0
        except (ValueError, RuntimeError) as exc:
            print(f"Decryption error: {exc}", file=sys.stderr)
            return 2
        return 1

    if args.passphrase is not None:
        try:
            for kdf in kdf_names(args.kdf):
                for scope in scopes(args.scope):
                    keys = candidate_keys_for_phrase(
                        ordered,
                        args.passphrase.encode("utf-8"),
                        kdf,
                        args.iterations,
                        scope,
                        static_salt,
                        args.salt_field if scope == "per-tx" else None,
                        args.field_encoding,
                    )
                    plaintexts = [
                        decrypt_ctr(
                            bytes.fromhex(tx["ciphertext"]),
                            key,
                            bytes.fromhex(tx["iv"]),
                        )
                        for (_, tx), key in zip(ordered, keys)
                    ]
                    if report_plaintexts(
                        f"passphrase, scope={scope}, {kdf}",
                        ordered,
                        plaintexts,
                        args.dump,
                        args.out,
                    ):
                        return 0
        except (ValueError, RuntimeError) as exc:
            print(f"Decryption error: {exc}", file=sys.stderr)
            return 2
        return 1

    # Wordlist search: selected KDF, salt field, and scope are deliberately
    # explicit so a large wordlist does not multiply into an accidental
    # all-fields/all-digests search.
    try:
        with args.wordlist.open("r", encoding="utf-8", errors="replace") as word_file:
            count = 0
            for line in word_file:
                password = line.rstrip("\r\n").encode("utf-8")
                if not password:
                    continue
                count += 1
                for kdf in kdf_names(args.kdf):
                    for scope in scopes(args.scope):
                        keys = candidate_keys_for_phrase(
                            ordered,
                            password,
                            kdf,
                            args.iterations,
                            scope,
                            static_salt,
                            args.salt_field if scope == "per-tx" else None,
                            args.field_encoding,
                        )
                        plaintexts = [
                            decrypt_ctr(
                                bytes.fromhex(tx["ciphertext"]),
                                key,
                                bytes.fromhex(tx["iv"]),
                            )
                            for (_, tx), key in zip(ordered, keys)
                        ]
                        flags = find_flags(plaintexts)
                        if flags:
                            print(f"Found candidate passphrase on wordlist line {count}: {password.decode('utf-8', errors='replace')}")
                            report_plaintexts(
                                f"wordlist line {count}, scope={scope}, {kdf}",
                                ordered,
                                plaintexts,
                                args.dump,
                                args.out,
                            )
                            return 0
                if count % 10000 == 0:
                    print(f"Tried {count} passphrases...", file=sys.stderr)
    except OSError as exc:
        print(f"Could not read wordlist: {exc}", file=sys.stderr)
        return 2

    print(f"No flag found after trying {count} passphrases.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
