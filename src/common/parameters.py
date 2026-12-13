"""Common E2EECS experiment parameter profiles.

The configured profiles are benchmark profiles, not a claim that every module
achieves the named end-to-end security strength. MODP constants are the fixed
RFC 3526 groups and are never generated at runtime.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict


DEFAULT_SECURITY_PARAMETERS = [128, 256, 512]
PARAMETER_INTERPRETATION = (
    "Configured cryptographic benchmark profile; not a claim of end-to-end lambda-bit security."
)


def _hex_to_int(value: str) -> int:
    return int("".join(value.split()), 16)


RFC3526_MODP_2048 = _hex_to_int(
    """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AACAA68 FFFFFFFF FFFFFFFF
    """
)

RFC3526_MODP_3072 = _hex_to_int(
    """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64
    ECFB8504 58DBEF0A 8AEA7157 5D060C7D B3970F85 A6E1E4C7
    ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B
    F12FFA06 D98A0864 D8760273 3EC86A64 521F2B18 177B200C
    BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31
    43DB5BFC E0FD108E 4B82D120 A93AD2CA FFFFFFFF FFFFFFFF
    """
)

RFC3526_MODP_4096 = _hex_to_int(
    """
    FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1
    29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD
    EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245
    E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED
    EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D
    C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F
    83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D
    670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B
    E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9
    DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510
    15728E5A 8AAAC42D AD33170D 04507A33 A85521AB DF1CBA64
    ECFB8504 58DBEF0A 8AEA7157 5D060C7D B3970F85 A6E1E4C7
    ABF5AE8C DB0933D7 1E8C94E0 4A25619D CEE3D226 1AD2EE6B
    F12FFA06 D98A0864 D8760273 3EC86A64 521F2B18 177B200C
    BBE11757 7A615D6C 770988C0 BAD946E2 08E24FA0 74E5AB31
    43DB5BFC E0FD108E 4B82D120 A9210801 1A723C12 A787E6D7
    88719A10 BDBA5B26 99C32718 6AF4E23C 1A946834 B6150BDA
    2583E9CA 2AD44CE8 DBBBC2DB 04DE8EF9 2E8EFC14 1FBECAA6
    287C5947 4E6BC05D 99B2964F A090C3A2 233BA186 515BE7ED
    1F612970 CEE2D7AF B81BDD76 2170481C D0069127 D5B05AA9
    93B4EA98 8D8FDDC1 86FFB7DC 90A6C08F 4DF435C9 34063199
    FFFFFFFF FFFFFFFF
    """
)


@dataclass(frozen=True)
class SecurityProfile:
    """One configured cryptographic benchmark profile."""

    security_parameter: int
    profile_name: str
    aes_algorithm: str
    aes_key_length_bytes: int
    aes_nonce_length_bytes: int
    aes_gcm_tag_length_bytes: int
    hash_algorithm: str
    hkdf_hash_algorithm: str
    prf_hash_algorithm: str
    hmac_hash_algorithm: str
    derived_key_length_bytes: int
    prf_output_length_bytes: int
    hmac_tag_length_bytes: int
    group_modulus: int
    group_modulus_bits: int
    group_generator: int
    exponent_length_bits: int
    sas_capacity_bits: int
    sas_length_bytes: int


@dataclass(frozen=True)
class E2EECSParameters:
    """Compatibility wrapper shared by existing E2EECS benchmark components."""

    profile: SecurityProfile
    identifier_length_bytes: int = 16

    @property
    def security_parameter(self) -> int:
        return self.profile.security_parameter

    @property
    def profile_name(self) -> str:
        return self.profile.profile_name

    @property
    def key_length_bytes(self) -> int:
        return self.profile.derived_key_length_bytes

    @property
    def derived_key_length_bytes(self) -> int:
        return self.profile.derived_key_length_bytes

    @property
    def prf_output_length_bytes(self) -> int:
        return self.profile.prf_output_length_bytes

    @property
    def mac_length_bytes(self) -> int:
        return self.profile.hmac_tag_length_bytes

    @property
    def hmac_tag_length_bytes(self) -> int:
        return self.profile.hmac_tag_length_bytes

    @property
    def nonce_length_bytes(self) -> int:
        return self.profile.aes_nonce_length_bytes

    @property
    def aes_key_length_bytes(self) -> int:
        return self.profile.aes_key_length_bytes

    @property
    def aes_nonce_length_bytes(self) -> int:
        return self.profile.aes_nonce_length_bytes

    @property
    def aes_gcm_tag_length_bytes(self) -> int:
        return self.profile.aes_gcm_tag_length_bytes

    @property
    def hash_algorithm(self) -> str:
        return self.profile.hash_algorithm

    @property
    def hkdf_hash_algorithm(self) -> str:
        return self.profile.hkdf_hash_algorithm

    @property
    def prf_hash_algorithm(self) -> str:
        return self.profile.prf_hash_algorithm

    @property
    def hmac_hash_algorithm(self) -> str:
        return self.profile.hmac_hash_algorithm

    @property
    def group_prime(self) -> int:
        return self.profile.group_modulus

    @property
    def group_modulus(self) -> int:
        return self.profile.group_modulus

    @property
    def group_modulus_bits(self) -> int:
        return self.profile.group_modulus_bits

    @property
    def group_generator(self) -> int:
        return self.profile.group_generator

    @property
    def exponent_length_bits(self) -> int:
        return self.profile.exponent_length_bits

    @property
    def sas_capacity_bits(self) -> int:
        return self.profile.sas_capacity_bits

    @property
    def sas_length_bytes(self) -> int:
        return self.profile.sas_length_bytes

    @property
    def group_element_length_bytes(self) -> int:
        return (self.group_modulus_bits + 7) // 8


_PROFILES: Dict[int, SecurityProfile] = {
    128: SecurityProfile(
        security_parameter=128,
        profile_name="lambda128-aes128-sha256-modp2048",
        aes_algorithm="AES-128-GCM",
        aes_key_length_bytes=16,
        aes_nonce_length_bytes=12,
        aes_gcm_tag_length_bytes=16,
        hash_algorithm="SHA-256",
        hkdf_hash_algorithm="SHA-256",
        prf_hash_algorithm="SHA-256",
        hmac_hash_algorithm="SHA-256",
        derived_key_length_bytes=16,
        prf_output_length_bytes=16,
        hmac_tag_length_bytes=16,
        group_modulus=RFC3526_MODP_2048,
        group_modulus_bits=2048,
        group_generator=2,
        exponent_length_bits=2047,
        sas_capacity_bits=32,
        sas_length_bytes=4,
    ),
    256: SecurityProfile(
        security_parameter=256,
        profile_name="lambda256-aes256-sha256-modp3072",
        aes_algorithm="AES-256-GCM",
        aes_key_length_bytes=32,
        aes_nonce_length_bytes=12,
        aes_gcm_tag_length_bytes=16,
        hash_algorithm="SHA-256",
        hkdf_hash_algorithm="SHA-256",
        prf_hash_algorithm="SHA-256",
        hmac_hash_algorithm="SHA-256",
        derived_key_length_bytes=32,
        prf_output_length_bytes=32,
        hmac_tag_length_bytes=32,
        group_modulus=RFC3526_MODP_3072,
        group_modulus_bits=3072,
        group_generator=2,
        exponent_length_bits=3071,
        sas_capacity_bits=32,
        sas_length_bytes=4,
    ),
    512: SecurityProfile(
        security_parameter=512,
        profile_name="lambda512-aes256-sha512-modp4096",
        aes_algorithm="AES-256-GCM",
        aes_key_length_bytes=32,
        aes_nonce_length_bytes=12,
        aes_gcm_tag_length_bytes=16,
        hash_algorithm="SHA-512",
        hkdf_hash_algorithm="SHA-512",
        prf_hash_algorithm="SHA-512",
        hmac_hash_algorithm="SHA-512",
        derived_key_length_bytes=64,
        prf_output_length_bytes=64,
        hmac_tag_length_bytes=64,
        group_modulus=RFC3526_MODP_4096,
        group_modulus_bits=4096,
        group_generator=2,
        exponent_length_bits=4095,
        sas_capacity_bits=32,
        sas_length_bytes=4,
    ),
}


def get_security_profile(security_parameter: int) -> SecurityProfile:
    """Return the configured security profile for a supported parameter."""

    try:
        return _PROFILES[int(security_parameter)]
    except (KeyError, ValueError) as exc:
        raise ValueError("security_parameter must be one of 128, 256, or 512.") from exc


def make_parameters(security_parameter: int) -> E2EECSParameters:
    """Create an E2EECS parameter wrapper for a supported profile."""

    profile = get_security_profile(security_parameter)
    _validate_profile(profile)
    return E2EECSParameters(profile=profile)


def profile_metadata(params: E2EECSParameters) -> Dict[str, object]:
    """Return non-secret profile metadata for manifests and device checks."""

    return {
        "security_parameter": params.security_parameter,
        "profile_name": params.profile_name,
        "aes_algorithm": params.profile.aes_algorithm,
        "aes_key_bits": params.aes_key_length_bytes * 8,
        "aes_nonce_bits": params.aes_nonce_length_bytes * 8,
        "aes_gcm_tag_bits": params.aes_gcm_tag_length_bytes * 8,
        "hash_algorithm": params.hash_algorithm,
        "hkdf_hash_algorithm": params.hkdf_hash_algorithm,
        "prf_hash_algorithm": params.prf_hash_algorithm,
        "hmac_hash_algorithm": params.hmac_hash_algorithm,
        "derived_key_length_bytes": params.derived_key_length_bytes,
        "prf_output_length_bytes": params.prf_output_length_bytes,
        "hmac_tag_length_bytes": params.hmac_tag_length_bytes,
        "group_modulus_bits": params.group_modulus_bits,
        "group_generator": params.group_generator,
        "exponent_length_bits": params.exponent_length_bits,
        "sas_capacity_bits": params.sas_capacity_bits,
        "sas_value_bytes": params.sas_length_bytes,
        "parameter_interpretation": PARAMETER_INTERPRETATION,
    }


def device_profile_payload(params: E2EECSParameters) -> Dict[str, object]:
    """Return the profile fields that the phone Device service must verify."""

    return {
        "security_parameter": params.security_parameter,
        "profile_name": params.profile_name,
        "hash_algorithm": params.hash_algorithm,
        "group_modulus_bits": params.group_modulus_bits,
        "group_generator": params.group_generator,
        "exponent_length_bits": params.exponent_length_bits,
        "sas_length_bytes": params.sas_length_bytes,
    }


def _validate_profile(profile: SecurityProfile) -> None:
    if profile.security_parameter not in DEFAULT_SECURITY_PARAMETERS:
        raise ValueError("unsupported security parameter in profile.")
    if profile.group_modulus.bit_length() != profile.group_modulus_bits:
        raise ValueError("profile group modulus bit length does not match configuration.")
    if profile.group_generator != 2:
        raise ValueError("E2EECS profiles require the standard generator 2.")
    if not 1 < profile.group_generator < profile.group_modulus - 1:
        raise ValueError("profile group generator is outside the valid range.")
    if profile.aes_nonce_length_bytes != 12:
        raise ValueError("AES-GCM profiles require a 12-byte nonce.")
    if profile.aes_gcm_tag_length_bytes != 16:
        raise ValueError("AES-GCM profiles require a 16-byte authentication tag.")
    if profile.sas_capacity_bits != 32 or profile.sas_length_bytes != 4:
        raise ValueError("SAS capacity must remain 32 bit / 4 bytes.")


for _profile in _PROFILES.values():
    _validate_profile(_profile)
