# Real-world advisory screening

These six public advisories were screened for a Python source pair and
remain outside the held-out manifest. Release identifiers below are
published advisory evidence. Except where noted, source revisions, applicable licenses,
hashes, exact classification, and scoring spans still need verification
for each pending pair. No label authority is assigned yet.

| Advisory | Published evidence | Status and remaining evidence |
|---|---|---|
| [Flask CVE-2023-30861](https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq) | The maintainer documents a session response header issue. Flask's changelog records the fix in 2.3.2. | Pending. A useful pair must preserve the session access and response context plus the documented cache assumptions. |
| [Flask GHSA-68rp-wp8r-4726](https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726) | The maintainer describes a later session response header issue. | Pending. Compare with the first Flask advisory before selecting either pair to avoid counting substantially overlapping source twice. |
| [Django CVE-2016-2513](https://www.djangoproject.com/weblog/2016/mar/01/security-releases/) | The maintainer describes a password-hasher timing discrepancy and fixed releases 1.8.10 and 1.9.3. | Pending. The evidence depends on behavior across hasher versions and stored password state. Establish whether a paired input preserves that context and parses under 3.11. |
| [OAuthLib CVE-2026-49265](https://github.com/advisories/GHSA-xpv3-w29h-x7cv) | The advisory assigns CWE-208 and lists 4.0.0 as patched. | Pending. Confirm affected and fixed source revisions and review whether each independently supported occurrence fits the same 16 KiB input scope. |
| [certifi CVE-2022-23491](https://github.com/certifi/python-certifi/security/advisories/GHSA-43fp-rhv2-5gv8) | The maintainer documents a trust-store removal in 2022.12.07. | Excluded. The changed artifact is certificate data, without a corresponding Python statement to score. |
| [certifi CVE-2023-37920](https://github.com/certifi/python-certifi/security/advisories/GHSA-xqr8-7jwr-rhp7) | The advisory documents another trust-store removal. | Excluded for the same source-annotation constraint. |

For an admitted pair, record immutable revisions, source license evidence
at both revisions, input hashes and byte counts, CWE and inclusive span
for each supported occurrence, and a scoped rationale for the fixed
negative. Keep the two revisions in one group. The real-world target
remains six admitted pairs and these screening results count as zero.

For CVE-2023-30861, the upstream annotated release tags resolve to
`721abdc3810057269503a72d2db80fb826f3c85c` (2.3.1) and
`f3b8f570545200c87465d18386f3fc9f2258307a` (2.3.2).
These are candidate source revisions. Paired source hashes, licenses,
and annotation spans remain unverified.
[Flask 2.3.2 release](https://github.com/pallets/flask/releases/tag/2.3.2)
