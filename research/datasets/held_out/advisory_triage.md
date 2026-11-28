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

## Deeper verification · Flask CVE-2023-30861

The reviewed GitHub advisory lists releases earlier than 2.2.5 as affected
on the 2.2 branch and 2.2.5 as fixed. Use 2.2.3 and 2.2.5 for this
investigation. These releases avoid the discrepancy between the two
advisory pages about the 2.3 range. The reviewed advisory classifies the
issue as CWE-539. The maintainer's advisory page gives no CWE.
[Maintainer advisory](https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq) · [Reviewed advisory](https://github.com/advisories/GHSA-m2qf-hxjv-5gpq)

| Release | Commit | Source bytes | SHA-256 of `src/flask/sessions.py` |
|---|---|---:|---|
| Affected 2.2.3 | `41d4f62909bb426c84e9d057151f7d734695320a` | 15,847 | `ebaa06944faff6269cf9e6f9e2d14ddc82c08c9d4579eb871d6c3df1455aa317` |
| Fixed 2.2.5 | `47af817c8fe01045c641b97f8fb784c7ad864eee` | 15,927 | `69d58246725811325c8e386572f520651e52d0332a29072d4b49f3918f60f54b` |

Both release files fit Sentra's byte limit and parse under Python 3.11.
Both revisions carry the same BSD-3-Clause `LICENSE.rst` with SHA-256
`489a8e1108509ed98a37bb983e11e0f7e1d31f0bd8f99a79c8448e7ff37d07ea`.
The files were read from Git without checkout or execution.
[Affected release license](https://github.com/pallets/flask/blob/41d4f62909bb426c84e9d057151f7d734695320a/LICENSE.rst) · [Fixed release license](https://github.com/pallets/flask/blob/47af817c8fe01045c641b97f8fb784c7ad864eee/LICENSE.rst)

Static comparison confirms the documented fix. In the affected file,
lines 402–403 add the response header only on session access along
this path, while lines 410–419 set the cookie without adding the header.
The fixed file adds the header at line 421 after writing the cookie
and at line 402 after deleting it. It also moves the access check to
lines 387–388. These are source review anchors. A scoring span has
not been approved.
[Fixed release changelog](https://github.com/pallets/flask/blob/47af817c8fe01045c641b97f8fb784c7ad864eee/CHANGES.rst)

**Pending admission.** The root cause is an omitted response header and
the reported disclosure depends on application and cache behavior. Decide
whether the file is a fair input for all three analyzers and whether a
single accepted span or multiple locations would represent the same
occurrence. Keep the pair outside the manifest until those decisions and
its potential overlap with the later Flask advisory are reviewed.
