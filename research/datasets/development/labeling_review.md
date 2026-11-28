# Development labeling review

Cinthia's revised annotations agreed with all four reference labels. These
teaching cases are excluded from the held-out dataset and formal metrics.

| Case | Initial disposition | Validated disposition | CWE under test or expected | Expected span |
|---|---|---|---|---|
| DEV-01 | Negative | Negative | CWE-328 | None |
| DEV-02 | Vulnerable | Negative | CWE-259 | None |
| DEV-03 | Vulnerable | Vulnerable | CWE-259 | 6–6 |
| DEV-04 | Negative | Vulnerable | CWE-328 | 7–9 |

- **DEV-01.** The digest selects a cache bucket where collisions are allowed.
  The nonsecurity context supports the negative label for CWE-328.
- **DEV-02.** The literal names an environment variable. The deployment
  provides the password, and absent or empty configuration denies access.
- **DEV-03.** Line 6 embeds the password. Line 7 establishes its role in
  authentication and belongs in the rationale. CWE-259 identifies the
  password-specific weakness within the broader CWE-798 category.
  [MITRE CWE-259](https://cwe.mitre.org/data/definitions/259.html)
- **DEV-04.** The hash is used in an integrity decision. Authentication of
  the manifest establishes the origin of the expected digest. The hash
  expression on lines 7–9 still needs to meet that decision's security
  requirements. Line 10 supplies supporting context.
  [MITRE CWE-328](https://cwe.mitre.org/data/definitions/328.html)

Carry forward the distinction between the statement to annotate and the
surrounding lines that explain its security role. Negative cases retain
the CWE under test and rationale with no expected vulnerability span.
