# Real-world advisory screening

Six public advisories were screened for paired Python inputs. Release
identifiers below are published advisory evidence. Only the admitted
OAuthLib pair has independently verified real-world label authority.

| Advisory | Published evidence | Status and remaining evidence |
|---|---|---|
| [Flask CVE-2023-30861](https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq) | The maintainer documents a session response header issue. Flask's changelog records the fix in 2.3.2. | Verified and excluded from the current source-only evaluation. See the review below. |
| [Flask GHSA-68rp-wp8r-4726](https://github.com/pallets/flask/security/advisories/GHSA-68rp-wp8r-4726) | The maintainer describes a later session response header issue. | Screened out for the current study. The missing header also depends on application session access and shared-cache behavior. |
| [Django CVE-2016-2513](https://www.djangoproject.com/weblog/2016/mar/01/security-releases/) | The maintainer describes a password-hasher timing discrepancy and fixed releases 1.8.10 and 1.9.3. | Screened out for the current study. The timing discrepancy depends on comparing paths with different stored work factors and account states. A single comparison statement would misrepresent the defect. |
| [OAuthLib CVE-2026-49265](https://github.com/advisories/GHSA-xpv3-w29h-x7cv) | The advisory assigns CWE-208 and lists 4.0.0 as patched. | Admitted after independent review. Both release files exceed the limit, so the admitted pair uses matched, syntax-checked excerpts. |
| [certifi CVE-2022-23491](https://github.com/certifi/python-certifi/security/advisories/GHSA-43fp-rhv2-5gv8) | The maintainer documents a trust-store removal in 2022.12.07. | Excluded. The changed artifact is certificate data, without a corresponding Python statement to score. |
| [certifi CVE-2023-37920](https://github.com/certifi/python-certifi/security/advisories/GHSA-xqr8-7jwr-rhp7) | The advisory documents another trust-store removal. | Excluded for the same source-annotation constraint. |

For an admitted pair, record immutable revisions, source license evidence
at both revisions, input hashes and byte counts, CWE and inclusive span
for each supported occurrence, and a scoped rationale for the fixed
negative. Keep the two revisions in one group. The real-world target
was originally six pairs. This screening produced one admitted pair.

For CVE-2023-30861, the upstream annotated release tags resolve to
`721abdc3810057269503a72d2db80fb826f3c85c` (2.3.1) and
`f3b8f570545200c87465d18386f3fc9f2258307a` (2.3.2).
These are candidate source revisions. Paired source hashes, licenses,
and annotation spans remain unverified.
[Flask 2.3.2 release](https://github.com/pallets/flask/releases/tag/2.3.2)

## Verified and excluded · Flask CVE-2023-30861

The reviewed GitHub advisory lists releases earlier than 2.2.5 as affected
on the 2.2 branch and 2.2.5 as fixed. Use 2.2.3 and 2.2.5 for this
investigation. These releases avoid the discrepancy between the two
advisory pages about the 2.3 range. GitHub's CNA entry in the official CVE record assigns CWE-539 (Use of
Persistent Cookies Containing Sensitive Information). The maintainer's
advisory page gives no CWE.
[Maintainer advisory](https://github.com/pallets/flask/security/advisories/GHSA-m2qf-hxjv-5gpq) · [Official CVE record](https://www.cve.org/CVERecord?id=CVE-2023-30861)

| Release | Commit | Source bytes | SHA-256 of `src/flask/sessions.py` |
|---|---|---:|---|
| [Affected 2.2.3](https://github.com/pallets/flask/blob/41d4f62909bb426c84e9d057151f7d734695320a/src/flask/sessions.py#L402-L419) | `41d4f62909bb426c84e9d057151f7d734695320a` | 15,847 | `ebaa06944faff6269cf9e6f9e2d14ddc82c08c9d4579eb871d6c3df1455aa317` |
| [Fixed 2.2.5](https://github.com/pallets/flask/blob/47af817c8fe01045c641b97f8fb784c7ad864eee/src/flask/sessions.py#L386-L421) | `47af817c8fe01045c641b97f8fb784c7ad864eee` | 15,927 | `69d58246725811325c8e386572f520651e52d0332a29072d4b49f3918f60f54b` |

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

**Decision: excluded from the current evaluation.** The defect omits a
response header, so the cookie write and the earlier header guard are two
reasonable anchors for one occurrence. The application and proxy behavior
needed to establish disclosure is outside the submitted file. Requiring
exact CWE-539 and one source location would conflate detecting the omission,
inferring deployment context, and matching the advisory's classification.
Retain the pair for a potential context-aware or omission-detection study
that gives all modes equivalent context and defines anchor rules in
advance.

## Admitted pair · OAuthLib CVE-2026-49265

GitHub's CNA record assigns CWE-208 (Observable Timing Discrepancy), lists
3.3.1 within the affected range, and identifies 4.0.0 as fixed. Both PKCE
helpers replace ordinary string equality with `hmac.compare_digest`.
The proposed positive reports two occurrences at the two comparison
statements. The fixed negative is scoped to these two comparisons.
The advisory treats this as defense in depth and does not establish
practical remote account takeover.
[Official CVE record](https://www.cve.org/CVERecord?id=CVE-2026-49265) · [Reviewed advisory](https://github.com/advisories/GHSA-xpv3-w29h-x7cv)

Source path at both commits:
`oauthlib/oauth2/rfc6749/grant_types/authorization_code.py`.

| Revision | Whole file bytes | Whole file SHA-256 |
|---|---:|---|
| [Affected 3.3.1](https://github.com/oauthlib/oauthlib/blob/a2779c65b3e961f1b49c05a2417c0ae819f3f8c4/oauthlib/oauth2/rfc6749/grant_types/authorization_code.py#L1-L61) | 26,086 | `0d6931601c4e88a078fb3ccf5f052c035ad6a4bb2171efb9c218e088a7272dc6` |
| [Fixed 4.0.0](https://github.com/oauthlib/oauthlib/blob/145a9a4690cb4d9de30d15fcc2984e34c49df741/oauthlib/oauth2/rfc6749/grant_types/authorization_code.py#L1-L63) | 24,817 | `0ec8f0acda8399c04fa054c70020d5f59e303f68f94d21eb7959dd769e0c3212` |

Both revisions use BSD-3-Clause. The `LICENSE` blobs match with SHA-256
`0028aa4763a8a0b09ca4c68d585263474cf9aaa6ec69ffbef3a31a9eccdd3b91`.
[Affected license](https://github.com/oauthlib/oauthlib/blob/a2779c65b3e961f1b49c05a2417c0ae819f3f8c4/LICENSE) · [Fixed license](https://github.com/oauthlib/oauthlib/blob/145a9a4690cb4d9de30d15fcc2984e34c49df741/LICENSE)

Proposed excerpts include the original module header, imports, and both
complete helpers. They omit the surrounding grant implementation. They
are raw contiguous prefixes with no rewriting, so original and excerpt
line numbers coincide. Whole files and excerpts were checked with the
Python 3.11 AST parser.

| Proposed excerpt | Bytes | SHA-256 | Proposed ground truth |
|---|---:|---|---|
| 3.3.1, lines 1–61 | 1,843 | `abd44e1570d2ac4b6fc48b84915eb54aa76944ba9ca6994b688eda5957459dbd` | CWE-208 at 47–49 (S256) and 61–61 (plain). |
| 4.0.0, lines 1–63 | 1,907 | `f9c8bcbe385919c9efeddab5820ffd534540d5dd7d0c862e08d8383bf7108eac` | Scoped negative, no expected span. The corrected comparisons are on lines 51 and 63. |

The researcher's independent review confirmed both comparisons and
corrected the S256 anchor. The equality operator is on line 49. Lines
47–49 are the smallest inclusive span covering the complete multiline
return expression. The exact matcher can therefore credit a report
anchored at the start of the statement or at the operator. Line 61
contains the complete plain comparison. The fixed helper docstring
still describes protocol-level equality. Its executable return is the
evidence for the scoped negative.

The researcher approved **one affected case with two ground-truth
findings** and **one fixed case with no ground-truth findings**. Both share
group ID `oauthlib-cve-2026-49265` in the held-out split. Their authority is
independently verified real-world, reported separately from
benchmark-defined results under the existing protocol. These annotations
cover the reviewed timing discrepancy in the two helpers. They give no
security verdict for other code or deployments.

The opt-in offline test validates the exact excerpt bytes through
`ScanRequest` for all three modes, checks whole-file, excerpt, and
license hashes, and compares each helper's AST and line locations against
the original. Each excerpt starts at original line 1, so submitted line
numbers equal the original numbers through its final line. The separate
scorer fixture checks that an extra report for one occurrence counts as
a false positive, even when another occurrence in the same case is
missed. No scanner or upstream code is run by these tests.

The exact UTF-8 source bytes and upstream license are preserved as text
under [real_world](real_world/oauthlib-cve-2026-49265). The pair is included in the frozen pilot.
