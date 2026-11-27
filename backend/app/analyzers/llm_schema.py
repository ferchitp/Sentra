import re
from collections.abc import Sequence
from typing import Literal, TypedDict, get_args

from .models import Finding


FindingLevel = Literal["LOW", "MEDIUM", "HIGH"]


class LLMFindingCandidate(TypedDict):
    vulnerability_name: str
    description: str
    severity: FindingLevel
    confidence: FindingLevel
    line_number: int
    cwe_id: str | None
    evidence: str


_CANDIDATE_PROPERTIES = {
    "vulnerability_name": {"type": "string"},
    "description": {"type": "string"},
    "severity": {"type": "string", "enum": list(get_args(FindingLevel))},
    "confidence": {"type": "string", "enum": list(get_args(FindingLevel))},
    "line_number": {"type": "integer"},
    "cwe_id": {"type": ["string", "null"]},
    "evidence": {"type": "string"},
}


# Pass as the Responses API's text.format value.
LLM_REVIEW_FORMAT = {
    "type": "json_schema",
    "name": "sentra_llm_review",
    "strict": True,
    "schema": {
        "type": "object",
        "properties": {
            "findings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "properties": _CANDIDATE_PROPERTIES,
                    "required": list(_CANDIDATE_PROPERTIES),
                    "additionalProperties": False,
                },
            },
        },
        "required": ["findings"],
        "additionalProperties": False,
    },
}



def validate_and_convert_finding(
    candidate: LLMFindingCandidate, source_lines: Sequence[str]
) -> Finding:
    """Return a validated finding or raise ValueError for an invalid candidate."""

    # Step 0: Validate candidate structure
    if not isinstance(candidate, dict):
        raise ValueError("Candidate must be a dictionary")

    if set(candidate.keys()) != set(_CANDIDATE_PROPERTIES):
        raise ValueError("Candidate contains missing or unexpected fields")

    # Step 1: Extract candidate fields
    name = candidate["vulnerability_name"]
    description = candidate["description"]
    severity = candidate["severity"]
    confidence = candidate["confidence"]
    line_number = candidate["line_number"]
    cwe_id = candidate["cwe_id"]
    evidence = candidate["evidence"]

    # Step 2: Validate name and description
    if not isinstance(name, str) or not name.strip():
        raise ValueError("Invalid vulnerability name")

    if not isinstance(description, str) or not description.strip():
        raise ValueError("Invalid description")

    # Step 3: Validate severity and confidence
    allowed_levels = get_args(FindingLevel)

    if severity not in allowed_levels:
        raise ValueError("Invalid severity")

    if confidence not in allowed_levels:
        raise ValueError("Invalid confidence")

        # Step 4: Validate line number
    if type(line_number) is not int:
        raise ValueError("Line number must be an integer")

    if not 1 <= line_number <= len(source_lines):
        raise ValueError("Line number out of range")

    # Step 5: Validate CWE identifier
    if cwe_id is not None:
        if not isinstance(cwe_id, str) or not re.fullmatch(
            r"CWE-[1-9][0-9]*", cwe_id
        ):
            raise ValueError("Invalid CWE identifier")

    # Step 6: Validate evidence 
    # We're checking the AI's claims against the original code.
    if not isinstance(evidence, str) or not evidence.strip():
        raise ValueError("Invalid evidence")

    original_line = source_lines[line_number - 1]

    if evidence not in original_line:
        raise ValueError("Evidence does not match source line")

    # Step 7: Construct validated Finding
    return Finding(
        vulnerability_name=name,
        description=description,
        severity=severity,
        confidence=confidence,
        line_number=line_number,
        cwe_id=cwe_id,
        analysis_source="llm",
    )
