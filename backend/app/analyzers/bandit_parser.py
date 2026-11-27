
from .models import Finding

# Translater information
def parse_bandit_finding(result: dict[str, object]) -> Finding:

    # Extract security information
    name = result["test_name"]
    description = result["issue_text"]
    severity = result["issue_severity"]
    confidence = result["issue_confidence"]
    line_number = result["line_number"]

    # Handle optional CWE information, issue_cwe is a dictionary
    # inside another dictionary, and sometimes it might not exist
    cwe = result.get("issue_cwe")
    cwe_id = None

    if isinstance(cwe, dict) and cwe.get("id") is not None:
        cwe_id = f"CWE-{cwe['id']}"

    # Create Sentra's standardized finding
    # Actually converting Bandit's information 
    # into Sentra's standardized format.
    return Finding(
        vulnerability_name=name,
        description=description,
        severity=severity,
        confidence=confidence,
        line_number=line_number,
        cwe_id=cwe_id,
        analysis_source="bandit"
    )
