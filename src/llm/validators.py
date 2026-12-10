import logging
import re
import ipaddress
import unicodedata
from pydantic import ValidationError
from pathlib import PureWindowsPath, PurePosixPath
from typing import Dict, List, Any
from llm.reasoner import (
    PriviledgedReasonerInput,
    Destination_network_observables,
    Valid_Target_Roster,
    TriageVerdict,
)

logger = logging.getLogger("endpoint_arbiter.validators")

XML_TAGS_OR_CONTROL_DIRECTIVES = re.compile(
    r"""
    </?untrusted_telemetry> |
    \b(?:system|assistant): |
    ignore\s+previous\s+instructions
    """,
    flags=re.IGNORECASE | re.VERBOSE,
)

RE_SHELL_INJECTION = re.compile(r"[;|&`><\n\r\x00]|\$\(")

RE_RESIDUAL_BASE64_BLOBS = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")


def assert_no_control_or_xml_injection(value: str, field_name: str) -> str:
    categories = [unicodedata.category(ch) for ch in value]
    if "Cc" in categories or "Cf" in categories:
        raise ValueError
    if XML_TAGS_OR_CONTROL_DIRECTIVES.search(value):
        raise ValueError
    else:
        return value


def assert_no_shell_metacharacters(value: str, field_name: str) -> str:
    if RE_SHELL_INJECTION.search(value):
        raise ValueError
    else:
        return value


def validate_isolated_binary_leaf(binary_name: str) -> str:
    separators = ["..", "/", "\\", ":"]
    if any(x in binary_name for x in separators):
        raise ValueError
    if (
        PureWindowsPath(binary_name).name == binary_name
        and PurePosixPath(binary_name).name == binary_name
    ):
        return binary_name
    else:
        raise ValueError


def validate_sanitized_targets(target: List[Destination_network_observables]) -> None:
    for x in target:
        assert_no_shell_metacharacters(value=str(x.FQDN), field_name="FQDN")
        if x.IP_ADDRESS:
            assert str(x.IP_ADDRESS) != "0.0.0.0"
            assert not (x.IP_ADDRESS.is_multicast)


def validate_target_roster(roster: Valid_Target_Roster) -> None:
    for x in roster.IPS:
        ipaddress.ip_address(x)
    for y in roster.HOSTS:
        assert_no_control_or_xml_injection(y, field_name="host_address")
        assert_no_shell_metacharacters(y, field_name="host_address")
    for z in roster.USERS:
        assert_no_shell_metacharacters(z, field_name="user_address")
        assert_no_control_or_xml_injection(z, field_name="user_address")


def validate_reasoner_boundary(candidate_payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        valid_input = PriviledgedReasonerInput.model_validate(
            candidate_payload, extra="forbid"
        )
        validate_isolated_binary_leaf(
            binary_name=valid_input.atomic_tokens.normalized_target_binaries.PROCESS_BINARY_NAME
        )
        if valid_input.atomic_tokens.normalized_target_binaries.PARENT_BINARY_NAME:
            validate_isolated_binary_leaf(
                binary_name=valid_input.atomic_tokens.normalized_target_binaries.PARENT_BINARY_NAME
            )
        validate_sanitized_targets(valid_input.atomic_tokens.sanitized_targets)
        for x in valid_input.evidence_refs:
            assert_no_control_or_xml_injection(x, field_name="evidence_str")
            assert_no_shell_metacharacters(x, field_name="evidence_str")
        return {
            "state": "valid",
            "validated_input": valid_input.model_dump(mode="json"),
        }
    except (ValidationError, ValueError) as e:
        logger.warning("Boundary validation failed: %s", e)
        return {
            "state": "degraded",
            "verdict": TriageVerdict.NEEDS_REVIEW.value,
            "risk_score": 50,
            "confidence_score": 0,
            "tier_trace": [
                {
                    "tier": "boundary_validator",
                    "role": "validator",
                    "status": "validation_failed",
                }
            ],
        }
