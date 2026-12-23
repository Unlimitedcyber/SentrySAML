# Changelog

## 0.7.0 — 2026-12-18

### Diagnostic correctness and adversarial hardening

- Added report `samlprobe-report/v6` and profile `sentrysaml-diagnostic-v2`. Reports separate schema, signature, profile-coverage, and session-policy dimensions; the overall green label is `DIAGNOSTIC_PASS`, and Web SSO authentication is explicitly `NOT_EVALUATED`.
- Added conservative handling for polymorphic statements, nested status codes, Issuer/NameID formats and qualifiers, unsupported condition/confirmation extensions, AuthnInstant, and SessionNotOnOrAfter. Unevaluated security-relevant content no longer produces an unqualified PASS.
- Disabled all XMLSec document key-data classes. Document KeyName/KeyValue/X509Data/retrieval content is reported but cannot override the caller-pinned certificate.
- Added streaming pre-tree XML byte/node/depth/attribute/text/comment/PI/CDATA/Assertion/Signature/Reference limits, bounded reference caches, per-source and total deadlines, and cancellation polling.
- Reworked local history around no-follow dirfd opens, bounded DB/WAL snapshots, digest revalidation, hardlink rejection, cooperating-process locking, and atomic snapshot installation. Added symlink, hardlink, WAL, threaded and multiprocess-writer, and replacement-race regressions.
- Hardened local report and official-reference opening with a fixed-path, no-shell opener that ignores `PATH`/`BROWSER`; reference URLs must exactly match the compiled-in allowlist. Normalized typed paths at the worker IPC boundary. Added structured internal worker errors and distinct CLI exit codes 3 (internal/worker) and 4 (report I/O).

### Release and verification

- Launchers no longer install on first use. Installer preflight validates release files and builds a wheel before removing an existing installation. Explicit `--uninstall` removes only the app environment and installer-owned desktop entries while retaining local state. The supplied PNG is used without fabricating the missing SVG.
- Removed the unverified MIT/license-file metadata rather than inventing legal text; `LICENSING.md` records the authoritative licensing step still required before redistribution.
- Added a deterministic PEP 517 container backend honoring `SOURCE_DATE_EPOCH` and permanent adversarial regression tests for the confirmed findings.
- Added exact tested runtime/build wheel hashes, a validated CycloneDX SBOM, a scoped pip-audit result, and a native dependency inventory. Added explicit Consent/status/policy-attribute coverage and native runtime version reporting.

---

## 0.6.0 — 2026-11-23

### Diagnostic correctness and containment

- Added the named `sentrysaml-diagnostic-v1` profile and report format `samlprobe-report/v5`; known unevaluated SAML constructs produce coverage warnings.
- Require an explicit SSO flow for conclusive correlation results. Overall aggregation now refuses `PASS` for malformed, unknown, duplicate, missing, or incomplete check sets.
- Warn on rejected, multiple, or unbounded bearer confirmation alternatives rather than silently treating one acceptable candidate as an unambiguous result.
- Made local history off by default, added read-only `check` and explicit `record-inspected` modes, and scoped hashes to caller-trusted issuer plus the SHA-256 of the exact PEM file bytes used for verification. Legacy unscoped observations are ambiguous and reported as such. This is not ACS replay prevention.
- Bounded certificate reads to 1 MB and reused the exact read bytes for fingerprinting and signature verification. Full signature XML/SignatureValue is omitted by default, with a separate forensic opt-in.
- Routed CLI/GUI document inspection through a disposable, resource-limited worker. Parent-side stdout/stderr are now bounded while streaming; timeout and output overflow terminate the worker process group. Documented that the worker is not a complete no-network or filesystem sandbox.
- Reject `DOCTYPE` at an Expat preflight callback before lxml tree construction or entity processing.
- Separate verified Response-signature scope from Assertion-only signatures. Assertion-only signatures are reported as cryptographically verified but inconclusive (`WARN`) because Response status/routing fields remain unsigned; signature `PASS` requires a verified Response signature covering every plaintext Assertion.
- Reject unhandled bearer `SubjectConfirmation` / `SubjectConfirmationData` attributes, text, or child content at the candidate check; profile coverage also warns on such content.
- Make read-only history checks operate on a bounded private copy of the database and WAL, without opening SQLite on the operator's DB or touching its `-shm` sidecar; detect concurrent source-file changes.
- Reject ambiguous PEM bundles and other multi-object PEM input; exactly one X.509 `CERTIFICATE` block is required.
- Normalize surrounding whitespace on caller-supplied expected values, report the normalized strings, and retain exact matching without URI/entity-ID canonicalization. Initialize the GUI history controls from the default `off` mode.
- Preserved SentrySAML branding, `samlprobe` compatibility aliases/state paths, the visible **RUN INSPECTION** action, and operator-selected response/certificate workflow.

### Verification

- Dependency-enabled regression suite: **88 passed, 6 skipped**; all skips require a desktop/Xvfb display, which was unavailable in this environment. Ruff, Python compilation, and shell syntax checks pass.
- Fresh wheel/sdist were built and inspected; the installed wheel runs `sentrysaml`, `samlprobe`, and `python -m samlprobe` at 0.6.0, and a malformed-input worker smoke test produced the expected v5 FAIL report/exit code. The installer was smoke-tested from an isolated source tree with its non-editable installation, CLI/GUI entry points, desktop file, and SVG/PNG icons.
- Automated synthetic fixtures are distinct from the separate ten-response operator test pack; passing synthetic tests are not presented as test-pack results, and the pack was not bundled in the release archive.

---

## 0.5.6 — 2026-11-23

### Product rename

- Renamed the desktop application, icon, installer menu entry, Python distribution, and primary CLI to **SentrySAML**.
- Added `sentrysaml` / `sentrysaml-gui` commands and launchers while keeping `samlprobe` command/module aliases for compatibility.
- Preserved existing local replay/reference state directories and the `samlprobe-report/v4` report-format identifier.
- Updated report metadata, default report filename, and current documentation to the new brand.

### Verification

- Added regression checks for the SentrySAML report identity and CLI program name.
- Inspection behavior and the existing operator-selected response/certificate workflow are unchanged.

---


## 0.5.5 — 2026-11-23

### Polished inspection action

- Moved **Run Inspection** to the upper-right header, replacing the removed sample action.
- Added a layered cyan glow and raised bevel to the primary action while keeping the shield icon and SAMLProbe name.
- Kept the response form scrollable and the status/progress strip fixed at the bottom.

### Verification

- GUI regression test covers the always-visible action and confirms the old sample control is absent.

---

## 0.5.4 — 2026-11-23

### Test-focused inspection workflow

- Removed the built-in sample action and its promotional labels so selected response files remain under the operator's control.
- Reserved a fixed footer row so **Run Inspection** remains visible while the Inspect form scrolls.
- Replaced first-run instructions with the manual response/certificate workflow.
- Added a GUI regression test for the visible inspection action and absence of the sample action.

---

## 0.5.3 — 2026-11-23

### Three-dimensional cyber-console pass

- Added raised, pressed, and inset control states with cyan/magenta bevel highlights.
- Added layered shadow-backed inspection cards to give the panels visible depth while keeping fields and report tables legible.
- Kept the custom Cyber Shield icon, one-click fresh demo, privacy defaults, and local-only analysis behavior.

### Verification

- Ruff and compile checks pass; the full GUI-backed test suite passes under Xvfb, including the synthetic demo flow and small-screen layout.

---

## 0.5.2 — 2026-11-23

### Identity and polish

- Replaced the placeholder shield with a custom neon SAMLProbe Cyber Shield icon in scalable SVG and 256 px PNG formats.
- Added the icon to the window title bar, in-app brand header, and per-user desktop launcher installation.
- Retained the cyan/magenta cyber-console palette and one-click fresh synthetic demo from 0.5.1.

### Verification

- Ruff and compile checks pass; all 70 tests pass under Xvfb. Headless runs pass 65 and skip only the 5 display-dependent tests.
- The packaged PNG icon loads in the window, and screen-fit, scroll, and one-click demo tests pass at 1366×900, 800×600, and 640×480 Xvfb sizes.

---

## 0.5.1 — 2026-11-23

### First-run experience and visual refresh

- Added a neon cyber-console visual theme with cyan/magenta accents, fixed-width telemetry labels, and a clear local-only banner.
- Added a one-click **Run synthetic demo** action that generates a fresh short-lived signed sample, fills every matching policy field, and immediately runs the local inspection.
- Demo signing keys exist only in memory; generated certificate, response, and private report use user-only file permissions. Demo IDs are unique between runs to avoid replay-cache collisions.
- Added automated tests for the generated signed fixture and the GUI's one-click demo flow.

### Verification

- Ruff and compile checks pass; all 70 tests pass under Xvfb. Headless runs pass 65 and skip only the 5 display-dependent tests.
- The synthetic demo produces an overall PASS through the GUI event loop; screen-fit and scroll tests pass at 1366×900, 800×600, and 640×480 Xvfb sizes.

---

## 0.5.0 — 2026-11-23

### Linux desktop app and references

- Added a native Tk desktop GUI for local response inspection, report review, redaction controls, and the existing strict SSO-flow policy.
- Added a per-user Linux installer that creates a desktop-menu entry and app icon; the command-line interface remains available.
- Added an explicit, user-triggered check of allowlisted official OWASP, OASIS, W3C, and python-xmlsec references. HTTPS downloads are size-bounded and reduced to digests; changes are surfaced for manual review only.
- Kept SAML responses, certificates, user-entered expectations, and replay identifiers local. Online checks never update bundled schemas or affect an inspection result.

### Verification

- Added Xvfb-backed window, scroll, run-button, and mocked reference-panel smoke tests plus cross-distro prerequisite-hint tests. All 67 tests pass under Xvfb; normal headless runs pass 63 and skip only the 4 display-dependent tests. Tests never require live network access.
- Added the desktop entry point and packaged Linux launchers and icon.

---

## 0.4.0 — 2026-11-23

### Security and correctness

- Added offline validation using bundled OASIS SAML 2.0 protocol/assertion schemas and local XMLDSig/XML Encryption schemas. The message cannot select or download schemas; XMLDSig verification is stopped when local schema validation fails.
- Required XMLSec 1.3.18 or later and restricted verification to approved signature/canonicalization/digest algorithms, approved transforms, and same-document references at both preflight and XMLSec-context levels.
- Added checks for SAML 2.0 `Version`, unique/non-empty message/assertion IDs, and timezone-aware `IssueInstant` values.
- Added explicit `unspecified`, `sp-initiated`, and `idp-initiated` flow policy. IdP-initiated mode rejects `InResponseTo`; SP-initiated mode requires the expected request ID.
- Bound bearer Recipient, request correlation, and expiry to one `SubjectConfirmationData` candidate per assertion.
- Changed subject redaction to the default and added `--show-subjects` as an explicit opt-in.
- Bounded replay-cache retention by signed `NotOnOrAfter` values plus clock skew, pruned expired rows, migrated older cache databases, and made duplicate detection atomic across a response.
- Enforced a hard 16 MB input ceiling and blocked the report writer from overwriting the response, certificate, or active replay DB.
- Added runtime dependency versions to JSON reports and tightened X.509 key parameter and optional KeyUsage checks.

### Release and tests

- Updated the report format to `samlprobe-report/v4`.
- Expanded local regression coverage from 21 to 29 tests.
- Updated package metadata and included schema files/checksums in wheels, source distributions, and the source archive.
