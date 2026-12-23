# SentrySAML
# SentrySAML

**SentrySAML 0.7.0** is a Linux desktop GUI and command-line tool for defensive, local inspection of SAML 2.0 Response XML or standard Base64. The GUI and CLI share a named diagnostic profile, bundled offline schemas, strict XML Signature diagnostics, local inspection-history controls, privacy-safe report defaults, and hard resource limits.

> **Diagnostic only—not an ACS or login verifier.** `DIAGNOSTIC_PASS` means only that every mandatory check passed within `sentrysaml-diagnostic-v2`; it is not a complete Web SSO authentication or authorization decision. SentrySAML does not contact an IdP or SP, send assertions anywhere, test live targets, or generate attacks. Use it only with lab material you own or are authorized to inspect. Never rely on it alone to accept a login.

## Linux desktop install

The desktop interface uses Python's built-in Tk GUI toolkit; it adds no third-party GUI dependency. Python 3.10 or later is required. Tkinter and virtual-environment support are installed through your distribution's package manager, not pip. Examples:

| Distribution family | Tkinter / Python prerequisite example |
|---|---|
| Debian, Ubuntu, Kali | `sudo apt install python3 python3-venv python3-tk python3-pip` |
| Fedora / RHEL family | `sudo dnf install python3 python3-pip python3-tkinter` |
| Arch / Manjaro | `sudo pacman -S python python-pip tk` |
| openSUSE | `sudo zypper install python3 python3-pip python3-tk` |
| Alpine | `sudo apk add python3 py3-pip python3-tkinter` |

The installer detects common Linux families and prints a matching prerequisite hint if Tkinter or `venv` is missing. It does not run a package manager or use `sudo` itself. Package names can vary by release, and a custom-built Python must have Tk support compiled for that same interpreter.

Extract the SentrySAML project archive, open a terminal in the extracted project folder, and run the one-time per-user installer:
## Install on Linux

Python 3.10 or later is required. On Debian, Ubuntu, or Kali, install the prerequisites:

```bash
sudo apt update
sudo apt install python3 python3-venv python3-tk python3-pip
```

Download the source archive and checksum file, then run:

```bash
sha256sum -c SentrySAML-0.7.0-patched.sha256
tar -xzf SentrySAML-0.7.0-patched.tar.gz
cd sentrysaml-0.7.0
./install-linux.sh
```

The installer creates a project-local `.venv` and may download Python dependencies from PyPI.

Verify and launch:

```bash
./sentrysaml.sh --version
./sentrysaml-gui.sh
```

You can also launch **SentrySAML** from the Applications menu.

To uninstall while retaining saved reports and local history:

```bash
./install-linux.sh --uninstall
```

The installer validates the complete release, creates a project-local `.venv`, and builds a wheel **before** removing any existing installation. It then installs the application as a regular (non-editable) package with its XML security dependencies and registers the supplied PNG icon in the user's Applications menu. The old `samlprobe` CLI command and Python import package remain available as compatibility aliases. The existing `samlprobe` local state directories are retained for compatibility; local inspection history is **off by default**, so no history database is touched unless you explicitly select a history mode. After setup, launch **SentrySAML** from the desktop Applications menu; analysis does not require a terminal. No `sudo` is used by the installer. If you move the project folder later, run the installer again to refresh the menu entry and installed package.

The shell launchers only run an existing installation; they never create a venv or install on first use. The reviewed bundle did not include its declared SVG, so this release uses the authentic supplied PNG and does not fabricate a replacement. The installer may contact Python's package index to install dependencies or build tools during setup. The normal inspection code path makes no network request; the optional official-reference check is user-triggered and described below. The isolated inspection worker is a resource-containment measure, **not a network or filesystem sandbox**; see [Worker process boundary](#worker-process-boundary-not-a-sandbox).

To remove the application, run `./install-linux.sh --uninstall`. Uninstall needs neither Python nor the other release files; it removes the project-local `.venv` and only installer-owned SentrySAML/samlprobe desktop and icon entries. It retains local inspection history, reference caches, saved reports, and unrelated desktop entries.

## Desktop GUI

The cyber-console themed, 3D-inspired **Inspect** tab uses raised controls and layered shadow cards with SentrySAML's custom neon shield icon. It lets you select a response file and trusted PEM certificate, configure expected audience/recipient/issuer and SSO flow, set the evaluation time and safety limits, choose local history behavior and privacy options, and select a private JSON report destination. **Results** shows the overall outcome, individual checks, evidence, and a button to open the report. **Official references** can check fixed OWASP, OASIS, W3C, and python-xmlsec source URLs when explicitly requested.

To inspect a response, use **Browse** to choose the local XML/Base64 file and its trusted PEM certificate, enter expected trust anchors and flow policy, then click the raised, cyan-glow **Run Inspection** button in the upper-right header. The action stays visible while the form scrolls. The test-response bundle is separate; its self-signed test certificate is not a production trust anchor.

- NameID/BaseID values are redacted by default. Showing plaintext subjects is an explicit privacy-sensitive opt-in.
- Local inspection history defaults to **off**. `check` reads prior local observations without creating or modifying the database; `record-inspected` is an explicit write action that records only after all required checks pass. Neither mode prevents replay at an ACS.
- The existing default state path is retained under the user's `samlprobe` state directory for compatibility. It is not read or written while history is off.
- Full XML signature material is omitted from reports by default. Including it is a separate, explicit sensitive-data opt-in.
- The GUI will not write a report over the selected response, certificate, or active history database, and asks before replacing an existing report.
- Inputs and inspection results are processed locally. The GUI's optional internet panel does not upload the response, certificate, local paths, expected issuer/audience/recipient, or assertion identifiers.

## Worker process boundary (not a sandbox)

The CLI and GUI dispatch XML parsing, certificate handling, and XML Signature work into a disposable Python worker. On POSIX systems the worker has CPU, address-space, and file-descriptor limits and core dumps are disabled; the parent also applies a 60-second wall-clock timeout and bounds the worker request/report sizes. This helps contain crashes and resource exhaustion.

**The worker is not an OS sandbox.** It runs as the same user, with access to files and other resources that user can access, and the operating system does not prevent it from opening network connections. `lxml` is configured not to fetch external entities, DTDs, or schemas from the network, and ordinary SentrySAML inspection code does not make network requests; neither fact is a security boundary against a compromised native parser or XML security library. For highly hostile files or stronger isolation requirements, use a disposable, low-privilege account or an externally isolated virtual machine with network access disabled.

## Internet use: official references only

The optional reference check is **manual and opt-in**. Clicking **Check official sources now** sends bounded HTTPS GET requests only to these fixed official references:

- OWASP SAML Security Cheat Sheet
- OASIS SAML 2.0 protocol and assertion schemas
- W3C XML Signature and XML Encryption schemas
- Official python-xmlsec release history

The client verifies TLS certificates, accepts redirects only to HTTPS on the allowlisted official hosts, uses a 10-second per-source timeout and a 30-second whole-request deadline, and caps each response at 2 MB. Cancellation is polled between sources; a third-party fetcher already blocked inside a synchronous call cannot be interrupted mid-call. It displays HTTP status, size, and SHA-256 digests. A local cache capped at 1 MB under the user's XDG cache directory remembers the last checked digests so a later check can flag content changes; oversized or unreadable caches produce warnings rather than unbounded reads.

A digest change is a **review signal only**: it is compared with the previous online check, not proof that the bundled schema is obsolete or compromised. SentrySAML does not install or execute downloaded content, replace its checksum-listed bundled schemas, or change a validation result based on a remote page. Use **Open selected source in browser** to review the official page yourself. Report and reference opening use a fixed system `xdg-open` path with an argument list and no shell; they ignore `PATH` and `BROWSER`. Reference opening additionally requires an exact match to the compiled-in HTTPS URL allowlist. The application does not self-update and does not perform live IdP/SP, ACS, login, or target tests.

## Command-line use

The CLI remains available after installation. For a local SP-initiated lab response:

```bash
sentrysaml response.xml \
  --certificate lab-idp.crt \
  --expected-audience 'urn:example:sp' \
  --expected-recipient 'https://sp.example.test/acs' \
  --expected-issuer 'https://idp.example.test/metadata' \
  --flow sp-initiated \
  --expected-request-id '_lab-request-123' \
  --report sentrysaml-report.json
```

For an explicitly IdP-initiated lab flow, choose `--flow idp-initiated` and leave out `--expected-request-id`. The default `--flow unspecified` is always inconclusive (`WARN`), even if a request ID happens to match. Read from standard input with `-`; input may be XML or strict standard Base64. Run `sentrysaml --help` for all options.

Local inspection history is separate from ACS replay prevention. It is off by default and has two explicit modes:

```bash
# Read-only lookup; does not create or modify the selected database.
sentrysaml response.xml --certificate lab-idp.crt \
  --expected-issuer 'https://idp.example.test/metadata' \
  --history-mode check --history-cache ./inspection-history.sqlite3

# Explicitly record that this operator inspected the assertion(s).
# Recording proceeds only when every required diagnostic check passes.
sentrysaml response.xml --certificate lab-idp.crt \
  --expected-audience 'urn:example:sp' \
  --expected-recipient 'https://sp.example.test/acs' \
  --expected-issuer 'https://idp.example.test/metadata' \
  --flow idp-initiated --history-mode record-inspected \
  --history-cache ./inspection-history.sqlite3
```

History stores hashes of assertion IDs, scoped by the caller-supplied trusted issuer and the exact SHA-256 fingerprint of the verification certificate. Old unscoped records are reported as ambiguous. A local match means only that a record exists in this local database; it does **not** prove that an assertion was consumed, replayed, or rejected by any Service Provider.

On POSIX, history parents and files are opened relative to directory descriptors with `O_NOFOLLOW`; symlinks, non-regular files, and record-mode hardlinks are rejected. Database/WAL copies and digest checks are size-bounded, cooperating processes serialize on a parent-directory `flock`, and recording installs a private snapshot by atomic directory-entry replacement. Other platforms fail closed rather than using a symlink-following fallback. A deliberate attacker racing after the final check can still cause availability/lost-update impact, but atomic replacement cannot redirect the write through a swapped symlink; the lock is not a security boundary against processes that ignore it.

To install for command-line use from a source checkout:

```bash
python3 -m venv .venv
. .venv/bin/activate
python -m pip install .
```

For the test environment:

```bash
python -m pip install '.[test]'
python -m pytest -q -rs
```

For an actual widget/layout smoke test in a headless Linux CI runner, install `xvfb` and run:

```bash
xvfb-run -a python -m pytest tests/test_gui.py -q
```

That test constructs the window, checks all three tabs and the scrollable form, runs a local inspection through the GUI event loop, and exercises the reference-results screen using mocked network results. Automated regression fixtures are synthetic, locally constructed XML; their results are separate from the ten-response operator test pack and do not claim that the pack was run.

## Checks performed

- **Named profile and aggregation:** report profile `sentrysaml-diagnostic-v2` version `2.0`; a conclusive overall `PASS` requires exactly one recognized result for every mandatory check. Empty, malformed, unknown, duplicate, missing, or incomplete check sets cannot produce `PASS`.
- **Input/parser safety:** strict Base64 decoding, configurable source/decoded size limit, hard 16 MB ceiling, default 120-second clock skew with a 900-second hard cap, and a streaming Expat preflight **before lxml tree construction**. Byte, node, depth, attribute, text, comment, processing-instruction, CDATA, Assertion, Signature, and Reference limits are enforced during that preflight; DOCTYPE and entity declarations/references are prohibited. Existing post-parse checks remain as defense in depth.
- **Offline schema validation:** bundled, checksum-listed OASIS SAML protocol/assertion XSDs and local XMLDSig/XML Encryption schemas. Schema locations from the message are ignored; no network schema fetch occurs during analysis.
- **Required SAML fields and flow:** SAML `Version=2.0`, non-empty Response/Assertion IDs, timezone-aware `IssueInstant`, and explicit SP-initiated or IdP-initiated policy for conclusive correlation results.
- **Structure and profile coverage:** response root and complete nested status tree, assertion placement/count, encrypted assertions, duplicate/empty ID-like values, comments/processing instructions, and ambiguous identity/policy text. Abstract/polymorphic `xsi:type` content is resolved only for the three standard statement types; unknown types and extensions warn. Attribute and authorization statements are inventoried but not enforced as application policy. Encrypted, unsupported, or unevaluated SAML constructs prevent an unqualified PASS.
- **XMLDSig:** narrow same-document signature profile; exact signed-element binding; approved signature, digest, canonicalization, and transform algorithms; no remote references, XSLT, or extra references. Document `KeyName`, `KeyValue`, `X509Data`, and retrieval key data are reported but cryptographically ignored by disabling all XMLSec document key-data classes; only the caller-supplied pinned certificate is trusted. A verified Response signature binds its wrapper fields and plaintext assertions; verified Assertion-only signatures are explicitly reported but yield `WARN` because Response status/routing fields remain unsigned. A cryptographic signature `PASS` requires a verified Response signature and coverage of every plaintext Assertion.
- **Certificate:** exactly one unambiguous PEM X.509 `CERTIFICATE` block is accepted; bundles and other PEM objects are rejected. Validity dates, RSA strength/exponent, approved elliptic curves, and `KeyUsage.digitalSignature` when present are checked. Reads are capped at 1 MB; the exact bytes fingerprinted in the report are also used for XMLDSig verification. The certificate is a pinned verification key; the tool does not build a chain, validate metadata trust, or check revocation.
- **Assertion context:** conditions times, bearer confirmation expiry, expected audience, ACS recipient and Response `Destination`, trusted issuer, and flow-aware `InResponseTo` correlation. Issuer text must match exactly and its Format must be the SAML entity format or omitted; qualifiers and unrecognized NameID formats/qualifiers warn because no trusted comparison policy was supplied. Recognized NameID formats are treated as opaque identifiers, not proof of an application identity. Recipient, correlation, and expiry are checked together on the same bearer confirmation candidate. Unhandled confirmation attributes, text, or child content are rejected and/or downgrade profile coverage.
- **Authentication-session bounds:** when an AuthnStatement is present (including a recognized polymorphic `Statement`), `AuthnInstant` is required and checked, and `SessionNotOnOrAfter` is parsed and enforced. An absent session expiry warns; an absent statement is not itself a failure because this diagnostic does not claim to implement every Web SSO profile requirement. Authentication-context class, SessionIndex correlation, attributes, and authorization decisions remain outside application policy.
- **Local inspection history:** off by default; `check` reads a bounded private snapshot of the database and any WAL, without opening the operator's database through SQLite or accessing its `-shm` sidecar. `record-inspected` writes only after all required checks pass and retains observations through the latest condition, bearer, or authentication-session expiry plus skew. History is scoped to trusted issuer, assertion-ID hash, and the SHA-256 of the exact PEM file bytes used for verification. It is not a replay-control mechanism for a Service Provider.

## Output and limitations

JSON reports use `samlprobe-report/v6`, identify the named diagnostic profile, include runtime library versions, and are written atomically with owner-only POSIX permissions. `result_dimensions` separately reports `schema_valid`, `signature_valid`, `profile_fully_evaluated`, and `session_policy_evaluated`; `web_sso_authentication_decision` is always `NOT_EVALUATED`. NameID/BaseID values are redacted by default. Full signature XML and SignatureValue are omitted by default (their hashes remain available); `--include-signature-material` explicitly opts into storing that forensic material. Reports can still contain issuer, audience, recipient, local paths, certificate metadata, and diagnostic evidence; treat every report as sensitive.

CLI exit codes are `0` = diagnostic PASS; `1` = document FAIL (or WARN with `--fail-on-warn`); `2` = WARN/inconclusive; `3` = internal/worker error; and `4` = report-save I/O error. Internal/worker errors include a category and a structured JSON line on stderr. An optional local-history `SKIP` does not prevent an overall PASS; a skipped mandatory check does.

SentrySAML cannot prove that an AuthnRequest is pending or unused; enforce every profile, partner-specific, or application authorization rule; decrypt encrypted assertions; validate IdP metadata trust, certificate chains, or revocation; or prove how a different application parser will consume a document. `DIAGNOSTIC_PASS` must never be used by itself to create an authenticated session. Local history records operator inspections only and cannot prevent or reliably detect actual ACS replay.

Use only owned or explicitly authorized lab material. Never submit, replay, or analyze a real user's SAML response from a system you do not own or administer. The optional reference feature only fetches official reference pages; it is not a live-target or authentication test.

## Reproducible builds and licensing

The PEP 517 backend wraps setuptools and normalizes wheel/sdist entry order, timestamps, ownership, and modes without changing archived file bytes. Set `SOURCE_DATE_EPOCH` to the authoritative release timestamp; if it is unset, the backend uses 1980-01-01 UTC so ZIP timestamps remain representable.

```bash
SOURCE_DATE_EPOCH=1797552000 python -m build
sha256sum dist/*
```

Run the same command twice in clean build directories and compare the hashes. The backend module is included in the sdist so the same behavior applies when building from that archive.

The reviewed source bundle did not include an authoritative license/copyright grant or its declared SVG. This patch does not invent either one. See [LICENSING.md](LICENSING.md) for the unresolved redistribution-licensing step; the release uses the supplied PNG icon only.

Exact tested Python/build wheel hashes are in [`requirements/`](requirements/README.md), with a validated CycloneDX SBOM and point-in-time pip-audit result in [`release/`](release/NATIVE-DEPENDENCIES.md). The lock is specific to Linux x86_64/CPython 3.13; other targets need separately reviewed hashes. The audit covers five Python runtime distributions, not native/static wheel code or OS packages. Artifact signing/provenance still requires a maintainer-controlled key.

## Design references

- [OWASP SAML Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/SAML_Security_Cheat_Sheet.html)
- [OASIS SAML 2.0 schemas](https://docs.oasis-open.org/security/saml/v2.0/)
- [W3C XML Signature schema](https://www.w3.org/TR/2002/REC-xmldsig-core-20020212/xmldsig-core-schema.xsd)
- [W3C XML Encryption schema](https://www.w3.org/TR/2002/REC-xmlenc-core-20021210/xenc-schema.xsd)
- Bundled schema provenance and checksums: [`samlprobe/schemas/MANIFEST.txt`](samlprobe/schemas/MANIFEST.txt)
