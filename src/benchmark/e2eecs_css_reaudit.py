"""Audited computation scopes and logical fields for E2EECS versus CSS."""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Dict, Iterable, List, Mapping

from src.common.parameters import E2EECSParameters, make_parameters


SECURITY_PARAMETERS = (128, 256, 512)
MODULES = ("AccountRegister", "PRFKeyRec", "KeyGenerate")


@dataclass(frozen=True)
class CommunicationFieldAudit:
    """One transmitted logical protocol field and its deterministic width."""

    scheme: str
    security_parameter: int
    module: str
    message_order: int
    message_name: str
    sender: str
    receiver: str
    channel: str
    field_name: str
    field_kind: str
    field_bytes: int
    counted: bool
    derivation: str
    source_file: str
    source_lines: str
    accounting_mode: str = "normalized_logical_fields"
    deterministic: bool = True

    def as_row(self) -> Dict[str, object]:
        row = asdict(self)
        row.update(
            {
                "message_index": self.message_order,
                "field_semantics": _field_semantics(self.field_name),
                "included_in_total": self.counted,
                "source_function": _source_function(self.scheme, self.module),
                "source_line": self.source_lines,
                "formula_term": _formula_term(self.field_name),
                "notes": self.derivation,
            }
        )
        return row


@dataclass(frozen=True)
class ComputationScopeAudit:
    """One protocol operation and whether it is inside a party timer."""

    scheme: str
    module: str
    party: str
    operation: str
    timing_status: str
    source_file: str
    source_lines: str
    note: str

    def as_row(self) -> Dict[str, object]:
        return asdict(self)


def _field_semantics(field_name: str) -> str:
    semantics = {
        "AID": "account identifier",
        "Cmk": "AES-GCM encrypted master key payload including its authentication tag",
        "Nmk": "AES-GCM nonce for the encrypted master key",
        "Kmac": "registration MAC/PRF key material",
        "PW_prime": "blinded password group element",
        "Com": "SAS commitment digest",
        "RDV": "Device random SAS value",
        "RCT": "Client random SAS value",
        "s": "commitment salt",
        "SumCT": "Client aggregate RCT XOR RDV",
        "U_prime": "password-derived group element returned by Device or Server",
        "SID": "server or session identifier",
        "K1": "User ephemeral group element",
        "K2": "Server ephemeral group element",
        "T1": "User authentication MAC tag",
        "T2": "Server authentication MAC tag",
        "Cmk_prime": "session-encrypted Cmk/Nmk response including nonce and tag",
        "k": "CSS server-held password exponent",
    }
    return semantics.get(field_name, field_name)


def _formula_term(field_name: str) -> str:
    terms = {
        "AID": "|AID|",
        "Cmk": "|Cmk|",
        "Nmk": "|Nmk|",
        "Kmac": "|Kmac|",
        "PW_prime": "|G|",
        "Com": "lambda",
        "RDV": "kappa",
        "RCT": "kappa",
        "s": "lambda",
        "SumCT": "kappa",
        "U_prime": "|G|",
        "SID": "|SID|",
        "K1": "|G|",
        "K2": "|G|",
        "T1": "|MAC|",
        "T2": "|MAC|",
        "Cmk_prime": "|Cmk_prime|",
        "k": "|k|",
    }
    return terms.get(field_name, f"|{field_name}|")


def _source_function(scheme: str, module: str) -> str:
    if scheme == "E2EECS":
        return {
            "AccountRegister": "_run_account_register",
            "PRFKeyRec": "_run_prf_key_recovery",
            "KeyGenerate": "_run_key_generate",
        }[module]
    return {
        "AccountRegister": "account_register",
        "PRFKeyRec": "prf_key_rec",
        "KeyGenerate": "key_generate",
    }[module]


def _field(
    scheme: str,
    security_parameter: int,
    module: str,
    message_order: int,
    message_name: str,
    sender: str,
    receiver: str,
    channel: str,
    field_name: str,
    field_kind: str,
    field_bytes: int,
    derivation: str,
    source_file: str,
    source_lines: str,
) -> CommunicationFieldAudit:
    if field_bytes < 0:
        raise ValueError(f"negative field length for {scheme}/{module}/{field_name}")
    return CommunicationFieldAudit(
        scheme=scheme,
        security_parameter=security_parameter,
        module=module,
        message_order=message_order,
        message_name=message_name,
        sender=sender,
        receiver=receiver,
        channel=channel,
        field_name=field_name,
        field_kind=field_kind,
        field_bytes=field_bytes,
        counted=True,
        derivation=derivation,
        source_file=source_file,
        source_lines=source_lines,
    )


def _profile_lengths(params: E2EECSParameters) -> Mapping[str, int]:
    key_bytes = params.derived_key_length_bytes
    nonce_bytes = params.aes_nonce_length_bytes
    tag_bytes = params.aes_gcm_tag_length_bytes
    return {
        "key": key_bytes,
        "group": params.group_element_length_bytes,
        "exponent": (params.exponent_length_bits + 7) // 8,
        "mac": params.hmac_tag_length_bytes,
        "nonce": nonce_bytes,
        "tag": tag_bytes,
        "sas": params.sas_length_bytes,
        "cmk": key_bytes + tag_bytes,
        # Cmk' encrypts the raw (Cmk, Nmk) pair and carries an outer nonce/tag.
        "cmk_prime": nonce_bytes + (key_bytes + tag_bytes) + nonce_bytes + tag_bytes,
    }


def communication_field_audit(
    security_parameters: Iterable[int] = SECURITY_PARAMETERS,
    aid: str = "alice@example.com",
    e2_sid: str = "CS",
) -> List[CommunicationFieldAudit]:
    """Build the field-level accounting used by the corrected communication plot."""

    aid_bytes = len(aid.encode("utf-8"))
    e2_sid_bytes = len(e2_sid.encode("utf-8"))
    rows: List[CommunicationFieldAudit] = []
    e2_source = "src/benchmark/ours_party_cost.py"
    css_source = "src/related_work/css.py"

    for security_parameter in security_parameters:
        params = make_parameters(security_parameter)
        length = _profile_lengths(params)

        e2_specs = (
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "AID", "utf8", aid_bytes, "len(AID.encode('utf-8'))", "417-426"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Cmk", "aes_gcm_ciphertext", length["cmk"], "|Kmk| + AES-GCM tag", "417-426"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Nmk", "nonce", length["nonce"], "profile AES nonce", "417-426"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Kmac", "prf_output", length["key"], "profile PRF output", "417-426"),
            ("PRFKeyRec", 1, "PW_prime_Com", "User", "Device", "normal", "PW_prime", "group_element", length["group"], "MODP element width", "452-485"),
            ("PRFKeyRec", 1, "PW_prime_Com", "User", "Device", "normal", "Com", "hash_output", length["key"], "profile derived/hash output", "452-485"),
            ("PRFKeyRec", 2, "RDV", "Device", "User", "normal", "RDV", "sas_value", length["sas"], "kappa / 8", "486-495"),
            ("PRFKeyRec", 3, "RCT_s", "User", "Device", "normal", "RCT", "sas_value", length["sas"], "kappa / 8", "501-520"),
            ("PRFKeyRec", 3, "RCT_s", "User", "Device", "normal", "s", "profile_key", length["key"], "configured lambda-length key material", "501-520"),
            ("PRFKeyRec", 4, "SumCT", "User", "Device", "sas", "SumCT", "sas_value", length["sas"], "kappa / 8; RCT XOR RDV", "522-542"),
            ("PRFKeyRec", 5, "U_prime", "Device", "User", "normal", "U_prime", "group_element", length["group"], "MODP element width", "543-552"),
            ("KeyGenerate", 1, "AID", "User", "Server", "normal", "AID", "utf8", aid_bytes, "len(AID.encode('utf-8'))", "576-585"),
            ("KeyGenerate", 2, "SID", "Server", "User", "normal", "SID", "utf8", e2_sid_bytes, "len(CloudServer.sid.encode('utf-8'))", "587-594"),
            ("KeyGenerate", 3, "K1", "User", "Server", "normal", "K1", "group_element", length["group"], "MODP element width", "596-600"),
            ("KeyGenerate", 4, "K2", "Server", "User", "normal", "K2", "group_element", length["group"], "MODP element width", "602-606"),
            ("KeyGenerate", 5, "T1", "User", "Server", "normal", "T1", "mac_tag", length["mac"], "profile HMAC tag", "608-612"),
            ("KeyGenerate", 6, "T2", "Server", "User", "normal", "T2", "mac_tag", length["mac"], "profile HMAC tag", "614-630"),
            ("KeyGenerate", 7, "Cmk_prime", "Server", "User", "normal", "Cmk_prime", "encrypted_pair", length["cmk_prime"], "outer nonce + Cmk + Nmk + outer AES-GCM tag", "614-630"),
        )
        for spec in e2_specs:
            rows.append(_field("E2EECS", security_parameter, *spec[:-1], e2_source, spec[-1]))

        css_specs = (
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "AID", "utf8", aid_bytes, "len(AID.encode('utf-8'))", "541-570"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "k", "exponent", length["exponent"], "profile exponent width", "541-570"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Cmk", "aes_gcm_ciphertext", length["cmk"], "|Kmk| + AES-GCM tag", "541-570"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Nmk", "nonce", length["nonce"], "profile AES nonce", "541-570"),
            ("AccountRegister", 1, "RI", "User", "Server", "normal", "Kmac", "prf_output", length["key"], "profile PRF output", "541-570"),
            ("PRFKeyRec", 1, "AID_PW_prime", "User", "Server", "normal", "AID", "utf8", aid_bytes, "len(AID.encode('utf-8'))", "587-616"),
            ("PRFKeyRec", 1, "AID_PW_prime", "User", "Server", "normal", "PW_prime", "group_element", length["group"], "MODP element width", "587-616"),
            ("PRFKeyRec", 2, "SID_U_prime", "Server", "User", "normal", "SID", "session_identifier", params.identifier_length_bytes, "CSS sidl is the fixed identifier width, independent of k1/lambda", "617-627"),
            ("PRFKeyRec", 2, "SID_U_prime", "Server", "User", "normal", "U_prime", "group_element", length["group"], "MODP element width", "617-627"),
            ("KeyGenerate", 1, "T1", "User", "Server", "normal", "T1", "mac_tag", length["mac"], "profile HMAC tag", "638-663"),
            ("KeyGenerate", 2, "Cmk_Nmk", "Server", "User", "normal", "Cmk", "aes_gcm_ciphertext", length["cmk"], "|Kmk| + AES-GCM tag", "664-671"),
            ("KeyGenerate", 2, "Cmk_Nmk", "Server", "User", "normal", "Nmk", "nonce", length["nonce"], "profile AES nonce", "664-671"),
        )
        for spec in css_specs:
            rows.append(_field("CSS", security_parameter, *spec[:-1], css_source, spec[-1]))

    validate_communication_fields(rows)
    return rows


def validate_communication_fields(rows: Iterable[CommunicationFieldAudit]) -> None:
    """Enforce the field formulas that matter to the corrected Figure 9."""

    values = list(rows)
    for security_parameter in SECURITY_PARAMETERS:
        params = make_parameters(security_parameter)
        selected = [row for row in values if row.security_parameter == security_parameter]
        sumct = [row for row in selected if row.scheme == "E2EECS" and row.field_name == "SumCT"]
        if len(sumct) != 1 or sumct[0].field_bytes != params.sas_length_bytes:
            raise ValueError(f"E2EECS SumCT is missing or has the wrong width at lambda={security_parameter}")
        sas_fields = {
            row.field_name
            for row in selected
            if row.scheme == "E2EECS" and row.module == "PRFKeyRec" and row.field_kind == "sas_value"
        }
        if sas_fields != {"RCT", "RDV", "SumCT"}:
            raise ValueError(f"E2EECS SAS fields differ at lambda={security_parameter}: {sas_fields}")


def aggregate_communication_fields(
    rows: Iterable[CommunicationFieldAudit],
) -> List[Dict[str, object]]:
    """Aggregate field rows to one deterministic row per scheme/module/profile."""

    grouped: Dict[tuple[str, int, str], List[CommunicationFieldAudit]] = {}
    for row in rows:
        grouped.setdefault((row.scheme, row.security_parameter, row.module), []).append(row)

    output: List[Dict[str, object]] = []
    for scheme in ("E2EECS", "CSS"):
        for security_parameter in SECURITY_PARAMETERS:
            for module in MODULES:
                selected = grouped[(scheme, security_parameter, module)]
                module_bytes = sum(row.field_bytes for row in selected if row.counted)
                messages = len({(row.message_order, row.message_name) for row in selected})
                formula = _module_formula(scheme, module)
                output.append(
                    {
                        "scheme": scheme,
                        "security_parameter": security_parameter,
                        "module": module,
                        "module_bytes": module_bytes,
                        "message_count": messages,
                        "field_count": len(selected),
                        "field_formula": formula,
                        "accounting_mode": "normalized_logical_fields",
                        "deterministic": True,
                    }
                )
    return output


def _module_formula(scheme: str, module: str) -> str:
    formulas = {
        ("E2EECS", "AccountRegister"): "|AID| + |Cmk| + |Nmk| + |Kmac|",
        ("E2EECS", "PRFKeyRec"): "2|G| + |Com| + |s| + |RCT| + |RDV| + |SumCT| = 2|G| + 2lambda + 3kappa",
        ("E2EECS", "KeyGenerate"): "|AID| + |SID| + 2|G| + 2|MAC| + |Cmk_prime|",
        ("CSS", "AccountRegister"): "|AID| + |k| + |Cmk| + |Nmk| + |Kmac|",
        ("CSS", "PRFKeyRec"): "|AID| + |PW_prime| + |SID| + |U_prime|",
        ("CSS", "KeyGenerate"): "|T1| + |Cmk| + |Nmk|",
    }
    return formulas[(scheme, module)]


def computation_scope_audit() -> List[ComputationScopeAudit]:
    """Return the source-level scope audit used by the report."""

    specs = (
        ("E2EECS", "AccountRegister", "User", "sample k; HashG; ExpG; h2; 2 PRF; random Kmk/Nmk; AES-GCM; form RI", "timed", "src/benchmark/ours_party_cost.py", "399-422", "User state writes, phone secret initialization, and message accounting are outside."),
        ("CSS", "AccountRegister", "User", "sample k; HashG; ExpG; h2; 2 PRF; random Kmk/Nmk; AES-GCM; form request", "timed", "src/related_work/css.py", "338-355,548-552", "Persistent User state writes are outside, matching E2EECS."),
        ("E2EECS", "PRFKeyRec", "User", "sample r/RCT/s; HashG; blind ExpG; commitment H; SumCT XOR; inverse; unblind ExpG; h2", "timed", "src/benchmark/ours_party_cost.py", "452-462,497-499,554-560", "HTTP/network waits and Device work are excluded."),
        ("E2EECS", "PRFKeyRec", "Device", "sample RDV; recompute commitment; SumDV XOR; verify; U'=PW'^k", "device_local_timed", "device_service/protocol.py", "33-114", "Only smartphone-returned active device_elapsed_ns is counted."),
        ("CSS", "PRFKeyRec", "User", "sample r; HashG; blind ExpG; inverse; unblind ExpG; h2; session state", "timed", "src/related_work/css.py", "404-454,594-605", "Server U'=PW'^k is excluded from User."),
        ("CSS", "PRFKeyRec", "Server", "AR lookup; U'=PW'^k; SID generation; session creation/store", "timed", "src/related_work/css.py", "415-436,598-600", "Lookup/SID/state are protocol steps, not wrapper overhead."),
        ("E2EECS", "KeyGenerate", "User", "3 PRF; sample r1; K1; T1; verify T2; DH ExpG; h3; Dec; SDec; state", "timed", "src/benchmark/ours_party_cost.py", "576-663", "The implementation derives kek, mac, and verify keys; performance prose lists 2 PRF."),
        ("E2EECS", "KeyGenerate", "Server", "lookup; sample r2; K2 ExpG; T2; verify T1; DH ExpG; h3; store; Enc", "timed", "src/benchmark/ours_party_cost.py", "587-630", "Both exponentiations and all response cryptography are included."),
        ("CSS", "KeyGenerate", "User", "2 PRF; T1; SDec; state", "timed", "src/related_work/css.py", "457-474,501-518,645-655", "Server verification is excluded from User."),
        ("CSS", "KeyGenerate", "Server", "session/account lookup; rebuild transcript; verify T1; mark authenticated; response", "timed", "src/related_work/css.py", "477-498,649-651", "No Device and no server exponentiation in this module."),
    )
    return [ComputationScopeAudit(*spec) for spec in specs]
