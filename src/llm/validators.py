import ipaddress
import logging
import re
import unicodedata
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Dict, List

from pydantic import ValidationError

from llm.reasoner import (
    Destination_network_observables,
    PriviledgedReasonerInput,
    TriageVerdict,
    Valid_Target_Roster,
)

logger = logging.getLogger("endpoint_arbiter.validators")

XML_TAGS_OR_CONTROL_DIRECTIVES = re.compile(
    r"""
    </?untrusted_telemetry> |
    \b(?:system|assistant)\s*: |
    ignore\s+previous\s+instructions
    """,
    flags=re.IGNORECASE | re.VERBOSE,
)

RE_SHELL_INJECTION = re.compile(r"[;|&`><\n\r\x00]|\$\(")

RE_RESIDUAL_BASE64_BLOBS = re.compile(r"^[A-Za-z0-9+/]{32,}={0,2}$")


def assert_no_control_or_xml_injection(value: str, field_name: str) -> str:
    categories = [unicodedata.category(ch) for ch in value]
    if "Cc" in categories or "Cf" in categories:
        raise ValueError(
            f"Field '{field_name}' contains disallowed control or format characters."
        )
    if XML_TAGS_OR_CONTROL_DIRECTIVES.search(value):
        raise ValueError(
            f"Field '{field_name}' contains prompt or XML boundary injection patterns."
        )
    return value


def assert_no_residual_base64(value: str, field_name: str) -> str:
    if RE_RESIDUAL_BASE64_BLOBS.search(value):
        raise ValueError(f"Field '{field_name}' contains a residual Base64 blob.")
    return value


def assert_no_shell_metacharacters(value: str, field_name: str) -> str:
    if RE_SHELL_INJECTION.search(value):
        raise ValueError(
            f"Field '{field_name}' contains disallowed shell metacharacters."
        )
    return value


def validate_isolated_binary_leaf(binary_name: str, field_name: str) -> str:
    separators = ["..", "/", "\\", ":"]
    if any(sep in binary_name for sep in separators):
        raise ValueError(
            f"Field '{field_name}' contains path separators or traversal tokens: '{binary_name}'."
        )
    if (
        PureWindowsPath(binary_name).name == binary_name
        and PurePosixPath(binary_name).name == binary_name
        and binary_name not in ("", ".", "..")
    ):
        return binary_name
    raise ValueError(
        f"Field '{field_name}' is not an isolated binary leaf name: '{binary_name}'."
    )


def validate_sanitized_targets(targets: List[Destination_network_observables]) -> None:
    for idx, target in enumerate(targets):
        if target.FQDN is not None:
            assert_no_shell_metacharacters(
                value=target.FQDN, field_name=f"sanitized_targets[{idx}].FQDN"
            )
            assert_no_control_or_xml_injection(
                value=target.FQDN, field_name=f"sanitized_targets[{idx}].FQDN"
            )
        if target.IP_ADDRESS is not None:
            if str(target.IP_ADDRESS) == "0.0.0.0" or target.IP_ADDRESS.is_multicast:
                raise ValueError(
                    f"Field 'sanitized_targets[{idx}].IP_ADDRESS' uses disallowed unspecified or multicast IP: '{target.IP_ADDRESS}'."
                )


def validate_target_roster(roster: Valid_Target_Roster) -> None:
    for idx, ip_str in enumerate(roster.IPS):
        try:
            ipaddress.ip_address(ip_str)
        except ValueError as exc:
            raise ValueError(
                f"Field 'target_roster.IPS[{idx}]' has invalid IP address: '{ip_str}'."
            ) from exc

    for idx, host in enumerate(roster.HOSTS):
        field = f"target_roster.HOSTS[{idx}]"
        assert_no_control_or_xml_injection(host, field_name=field)
        assert_no_shell_metacharacters(host, field_name=field)
        assert_no_residual_base64(host, field_name=field)

    for idx, user in enumerate(roster.USERS):
        field = f"target_roster.USERS[{idx}]"
        assert_no_control_or_xml_injection(user, field_name=field)
        assert_no_shell_metacharacters(user, field_name=field)
        assert_no_residual_base64(user, field_name=field)


def _degraded_response(candidate_payload: Any) -> Dict[str, Any]:
    payload: Dict[str, Any] = {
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
    if isinstance(candidate_payload, dict) and "provenance_block" in candidate_payload:
        payload["provenance_block"] = candidate_payload["provenance_block"]
    return payload


def validate_reasoner_boundary(candidate_payload: Dict[str, Any]) -> Dict[str, Any]:
    try:
        valid_input = PriviledgedReasonerInput.model_validate(candidate_payload)

        proc_bin = (
            valid_input.atomic_tokens.normalized_target_binaries.PROCESS_BINARY_NAME
        )
        validate_isolated_binary_leaf(
            binary_name=proc_bin,
            field_name="atomic_tokens.normalized_target_binaries.PROCESS_BINARY_NAME",
        )
        assert_no_residual_base64(
            value=proc_bin,
            field_name="atomic_tokens.normalized_target_binaries.PROCESS_BINARY_NAME",
        )

        parent_bin = (
            valid_input.atomic_tokens.normalized_target_binaries.PARENT_BINARY_NAME
        )
        if parent_bin is not None:
            validate_isolated_binary_leaf(
                binary_name=parent_bin,
                field_name="atomic_tokens.normalized_target_binaries.PARENT_BINARY_NAME",
            )
            assert_no_residual_base64(
                value=parent_bin,
                field_name="atomic_tokens.normalized_target_binaries.PARENT_BINARY_NAME",
            )

        validate_sanitized_targets(valid_input.atomic_tokens.sanitized_targets)

        for idx, ref in enumerate(valid_input.evidence_refs):
            field = f"evidence_refs[{idx}]"
            assert_no_control_or_xml_injection(ref, field_name=field)
            assert_no_shell_metacharacters(ref, field_name=field)
            assert_no_residual_base64(ref, field_name=field)

        validate_target_roster(valid_input.target_roster)

        return {
            "state": "valid",
            "validated_input": valid_input.model_dump(mode="json"),
        }
    except (ValidationError, ValueError) as e:
        logger.warning("Boundary validation failed: %s", e)
        return _degraded_response(candidate_payload)
