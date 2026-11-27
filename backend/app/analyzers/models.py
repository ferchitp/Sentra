from dataclasses import dataclass


@dataclass(frozen=True)
class Finding:
    vulnerability_name: str
    description: str
    severity: str
    confidence: str
    line_number: int
    cwe_id: str | None
    analysis_source: str
