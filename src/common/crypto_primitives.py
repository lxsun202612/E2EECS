"""Cryptographic primitive wrappers used by E2EECS experiments."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from typing import Any, Callable, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from src.common.parameters import E2EECSParameters
from src.common.serialization import to_bytes


HashFactory = Callable[[bytes], "hashlib._Hash"]


def random_bytes(length: int) -> bytes:
    """Return cryptographically random bytes."""

    if length < 0:
        raise ValueError("length must be non-negative.")
    return os.urandom(length)


def _sample_profile_exponent(params: E2EECSParameters) -> int:
    """Sample a non-zero exponent using the profile exponent length."""

    if params.group_prime <= 3:
        raise ValueError("group_prime must be greater than 3.")
    return 1 + secrets.randbelow(scalar_modulus(params) - 1)


def random_scalar(params: E2EECSParameters) -> int:
    """Draw uniformly from the nonzero subgroup scalars."""

    return _sample_profile_exponent(params)


def scalar_modulus(params: E2EECSParameters) -> int:
    """Order of the quadratic-residue subgroup of the safe-prime field."""

    return (params.group_prime - 1) // 2


def random_invertible_scalar(params: E2EECSParameters) -> int:
    """Every nonzero scalar modulo the prime subgroup order is invertible."""
    return random_scalar(params)


def scalar_inv(x: int, params: E2EECSParameters) -> int:
    """Return the multiplicative inverse modulo the subgroup order."""

    modulus = scalar_modulus(params)
    try:
        return pow(x, -1, modulus)
    except ValueError as exc:
        raise ValueError("x is not invertible modulo scalar modulus.") from exc


def is_group_member(value: int, params: E2EECSParameters) -> bool:
    return (type(value) is int and 1 < value < params.group_prime - 1
            and pow(value, scalar_modulus(params), params.group_prime) == 1)


def group_pow(base: int, exponent: int, params: E2EECSParameters) -> int:
    """Compute modular exponentiation in the configured group."""

    return pow(base, exponent, params.group_prime)


def group_mul(a: int, b: int, params: E2EECSParameters) -> int:
    """Compute modular multiplication in the configured group."""

    return (a * b) % params.group_prime


def group_inv(a: int, params: E2EECSParameters) -> int:
    """Compute the modular inverse in the configured group."""

    if a % params.group_prime == 0:
        raise ValueError("zero has no inverse modulo group_prime.")
    return pow(a, -1, params.group_prime)


def int_to_bytes(x: int, params: E2EECSParameters) -> bytes:
    """Convert an integer to fixed-length big-endian bytes."""

    if x < 0:
        raise ValueError("x must be non-negative.")
    return x.to_bytes(params.group_element_length_bytes, "big")


def bytes_to_int(data: bytes) -> int:
    """Convert big-endian bytes to an integer."""

    return int.from_bytes(data, "big")


def _hash_factory(algorithm: str) -> Callable[[], "hashlib._Hash"]:
    normalized = algorithm.replace("_", "-").upper()
    if normalized == "SHA-256":
        return hashlib.sha256
    if normalized == "SHA-512":
        return hashlib.sha512
    raise ValueError(f"unsupported hash algorithm: {algorithm}")


def _hash_digest_size(algorithm: str) -> int:
    return _hash_factory(algorithm)().digest_size


def hash_bytes(*items: object, digest_size: int = 32, algorithm: str = "SHA-256") -> bytes:
    """Hash serialized items to a fixed byte length."""

    if digest_size <= 0:
        raise ValueError("digest_size must be positive.")

    data = b"".join(to_bytes(item) for item in items)
    hash_constructor = _hash_factory(algorithm)
    digest = hash_constructor(data).digest()
    if digest_size <= len(digest):
        return digest[:digest_size]

    output = bytearray()
    counter = 0
    while len(output) < digest_size:
        counter_bytes = counter.to_bytes(4, "big")
        output.extend(hash_constructor(counter_bytes + data).digest())
        counter += 1
    return bytes(output[:digest_size])


def H(*items: object, params: E2EECSParameters) -> bytes:
    """Map arbitrary input to the profile derived-key length."""

    return hash_bytes(
        *items,
        digest_size=params.derived_key_length_bytes,
        algorithm=params.hash_algorithm,
    )


def h1_to_group(*items: object, params: E2EECSParameters) -> int:
    """Hash to a nonidentity quadratic residue by rejection and squaring."""
    field = params.group_prime
    counter = 0
    while True:
        digest = hash_bytes(b"E2EECS-h1-QR-v1", counter.to_bytes(4, "big"),
                            *(len(v).to_bytes(8, "big") + v for v in map(to_bytes, items)),
                            digest_size=params.group_element_length_bytes,
                            algorithm=params.hash_algorithm)
        candidate = bytes_to_int(digest)
        if 1 < candidate < field - 1:
            return candidate * candidate % field
        counter += 1


def h2_to_key(*items: object, params: E2EECSParameters) -> bytes:
    """Derive an h2 key-sized digest."""

    return hash_bytes(
        *items,
        digest_size=params.derived_key_length_bytes,
        algorithm=params.hash_algorithm,
    )


def h3_to_key(group_element: int, params: E2EECSParameters) -> bytes:
    """Derive an h3 key from a group element."""

    return hash_bytes(
        group_element,
        digest_size=params.derived_key_length_bytes,
        algorithm=params.hash_algorithm,
    )


def _hmac_digest(key: bytes, message: bytes, algorithm: str) -> bytes:
    return hmac.new(key, message, _hash_factory(algorithm)).digest()


def prf(key: bytes, label: object, params: E2EECSParameters) -> bytes:
    """Evaluate the profile-selected HMAC PRF."""

    if not key:
        raise ValueError("key must not be empty.")
    output = bytearray()
    counter = 0
    label_bytes = to_bytes(("E2EECS-PRF", label))
    while len(output) < params.prf_output_length_bytes:
        msg = counter.to_bytes(4, "big") + label_bytes
        output.extend(_hmac_digest(key, msg, params.prf_hash_algorithm))
        counter += 1
    return bytes(output[: params.prf_output_length_bytes])


def hkdf_derive(
    key_material: bytes,
    context: object,
    params: E2EECSParameters,
    length: Optional[int] = None,
    purpose: str = "E2EECS-HKDF",
) -> bytes:
    """Derive profile-sized key material with HKDF-Extract/HKDF-Expand."""

    if not key_material:
        raise ValueError("key_material must not be empty.")
    output_length = params.derived_key_length_bytes if length is None else length
    if output_length <= 0:
        raise ValueError("length must be positive.")

    digest_size = _hash_digest_size(params.hkdf_hash_algorithm)
    max_length = 255 * digest_size
    if output_length > max_length:
        raise ValueError(f"HKDF output length exceeds {max_length} bytes for {params.hkdf_hash_algorithm}.")

    salt = b"\x00" * digest_size
    prk = _hmac_digest(salt, key_material, params.hkdf_hash_algorithm)
    info = to_bytes((purpose, context, params.profile_name))
    output = bytearray()
    previous = b""
    counter = 1
    while len(output) < output_length:
        previous = _hmac_digest(prk, previous + info + bytes([counter]), params.hkdf_hash_algorithm)
        output.extend(previous)
        counter += 1
    return bytes(output[:output_length])


def derive_aes_key(
    key_material: bytes,
    context: object = b"",
    params: Optional[E2EECSParameters] = None,
) -> bytes:
    """Derive an AES-GCM subkey from scheme key material."""

    if not key_material:
        raise ValueError("key_material must not be empty.")
    if params is None:
        # Legacy fallback for direct callers outside the E2EECS profile path.
        return hmac.new(key_material, to_bytes(context), hashlib.sha256).digest()
    key = hkdf_derive(
        key_material=key_material,
        context=context,
        params=params,
        length=params.aes_key_length_bytes,
        purpose="E2EECS-AES-GCM",
    )
    if len(key) != params.aes_key_length_bytes:
        raise ValueError("derived AES key length does not match the active security profile.")
    if len(key) not in (16, 24, 32):
        raise ValueError("AES-GCM key length must be 16, 24, or 32 bytes.")
    return key


def mac_tag(key: bytes, message: object, params: E2EECSParameters) -> bytes:
    """Compute a profile-selected HMAC tag for a serialized message."""

    if not key:
        raise ValueError("key must not be empty.")
    full_tag = _hmac_digest(key, to_bytes(("E2EECS-MAC", message)), params.hmac_hash_algorithm)
    return full_tag[: params.hmac_tag_length_bytes]


def mac_verify(key: bytes, message: object, tag: bytes, params: E2EECSParameters) -> bool:
    """Verify a MAC tag in constant time."""

    expected = mac_tag(key, message, params)
    return hmac.compare_digest(expected, tag)


def senc_encrypt(key: bytes, plaintext: bytes, nonce: bytes, aad: object, params: E2EECSParameters) -> bytes:
    """Encrypt bytes with the profile-selected AES-GCM key length."""

    if len(nonce) != params.nonce_length_bytes:
        raise ValueError("nonce length does not match params.nonce_length_bytes.")
    aes_key = derive_aes_key(key, aad, params)
    ciphertext = AESGCM(aes_key).encrypt(nonce, plaintext, to_bytes(aad))
    if len(ciphertext) < params.aes_gcm_tag_length_bytes:
        raise ValueError("AES-GCM ciphertext is shorter than the configured tag length.")
    return ciphertext


def senc_decrypt(key: bytes, ciphertext: bytes, nonce: bytes, aad: object, params: E2EECSParameters) -> bytes:
    """Decrypt bytes with the profile-selected AES-GCM key length."""

    if len(nonce) != params.nonce_length_bytes:
        raise ValueError("nonce length does not match params.nonce_length_bytes.")
    aes_key = derive_aes_key(key, aad, params)
    return AESGCM(aes_key).decrypt(nonce, ciphertext, to_bytes(aad))


def enc_encrypt(key: bytes, plaintext_obj: object, params: E2EECSParameters, aad: object = b"") -> dict:
    """Encrypt a serialized Python object with a random nonce."""

    nonce = random_bytes(params.nonce_length_bytes)
    ciphertext = senc_encrypt(key, to_bytes(plaintext_obj), nonce, aad, params)
    return {"nonce": nonce.hex(), "ciphertext": ciphertext.hex()}


def enc_decrypt(key: bytes, ciphertext_obj: dict, params: E2EECSParameters, aad: object = b"") -> bytes:
    """Decrypt an Enc ciphertext object and return plaintext bytes."""

    try:
        nonce = bytes.fromhex(ciphertext_obj["nonce"])
        ciphertext = bytes.fromhex(ciphertext_obj["ciphertext"])
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError("ciphertext_obj must contain hex nonce and ciphertext fields.") from exc
    return senc_decrypt(key, ciphertext, nonce, aad, params)


def xor_bytes(a: bytes, b: bytes) -> bytes:
    """Return the XOR of two equal-length byte strings."""

    if len(a) != len(b):
        raise ValueError("a and b must have the same length.")
    return bytes(left ^ right for left, right in zip(a, b))


def pad_list(values: list, target_length: int, pad_value: object) -> list:
    """Pad a list to a target length for BuildEncIndex inputs."""

    if target_length < 0:
        raise ValueError("target_length must be non-negative.")
    if len(values) > target_length:
        raise ValueError("values length exceeds target_length.")
    return values + [pad_value] * (target_length - len(values))
