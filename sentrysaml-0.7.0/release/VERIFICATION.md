# 0.7.0 verification record

Verification date: 2026-12-18. All test documents and keys are synthetic local
fixtures. Final artifact SHA-256 values are supplied separately in
`SentrySAML-0.7.0-patched.sha256`; this file intentionally contains no
self-referential sdist hash.

**Diagnostic boundary:** `DIAGNOSTIC_PASS` means every mandatory check passed
within `sentrysaml-diagnostic-v2`; it is not a complete Web SSO authentication
or authorization decision. Reports retain
`web_sso_authentication_decision.status = NOT_EVALUATED`.

## Product regression suite

```bash
xvfb-run -a python -m pytest -q
# 165 passed; no skips
```

Ruff reported `All checks passed` for the application and changed/new
adversarial/release tests. Coverage includes real Tk windows under Xvfb,
signed-response record/check execution, enabled GUI history modes, symlink and
hardlink races, WAL consolidation, eight threads and eight independent OS
processes writing history, installer uninstall/state preservation, and
fixed-path report/reference opening. This is not a claim that historical
whole-tree strict-mypy debt has been eliminated.

## Independent adversarial rechecks

The separate harnesses imported `/home/user/sentrysaml-fixed`, not the reviewed
baseline. Compact machine-readable results are in `campaign-results.json` and
`evidence/`.

| Campaign | Final result |
|---|---|
| Signature/semantic | **52 cases**; 19 PASS, 24 FAIL, 9 WARN; zero oracle violations or execution errors |
| KeyInfo | **16 cases**; zero oracle violations, attacker-key substitution under the trusted pin, network hits, or canary leaks |
| Weak algorithms | **13/13 executed**; one positive control PASS and 12 negative cases FAIL; zero setup errors or oracle violations |
| Fuzz | **400 arbitrary-byte + 600 structured-XML + 300 Base64 examples**; zero recorded failures |
| Directed parser differential | **38 cases** across SentrySAML, Python ElementTree, and Java |
| Filesystem/report/reference | **13/13 expectations passed**, including the intentional 1 MB reference-cache ceiling |

The independent Java sources were compiled with OpenJDK 21 before these final
runs. An earlier candidate run whose Java results contained
`ClassNotFoundException` was discarded as cross-engine evidence; the final
signature, KeyInfo, weak-algorithm, and parser results have no Java
class-loading errors. SignXML and Java remain narrow XMLDSig/parser oracles,
not complete independent SAML Service Provider stacks.

### Differential classification

- `keyinfo_attacker_keyvalue_injected`: the document was signed by the trusted
  key. SentrySAML and Java used the pinned key; strict SignXML rejected ambiguous
  KeyInfo. This is an interoperability difference, not key substitution.
- `xsw_assertion_signed_plus_unsigned_direct`: SignXML/Java validated the
  assertion signature only. SentrySAML correctly failed overall coverage because
  another assertion and the Response wrapper were unsigned.
- `_signature_object`: narrower XMLDSig oracles validated the core signature;
  SentrySAML's deliberate narrow-profile preflight rejected unsupported
  `Signature/Object` and failed overall.
- RSA-1024/exponent-3 and SHA-224 differences reflect certificate-key policy or
  SentrySAML's deliberately narrow algorithm allowlist. Test-only legacy
  SignXML/Java modes accepted some SHA-1/SHA-224 fixtures; those modes are not
  recommended configurations. SentrySAML rejected every negative weak-algorithm
  case, and MD5 was not accepted by the tested engines.
- Java accepted the directed UTF-32LE/BE inputs while SentrySAML's safe preflight
  and Python ElementTree rejected them. This is a conservative interoperability
  limitation, not an accepted-root or accepted-text mismatch. Python
  ElementTree accepted and expanded an internal DTD entity that SentrySAML and
  Java rejected; no SentrySAML entity or canary exposure occurred.
- No accepted-root or accepted-text differential was found in the 38-case parser
  corpus. Directed network/filesystem cases produced no HTTP hits or canary
  leaks. Resource-limit cases failed closed; a depth-126 synthetic document's
  overall FAIL came from other SAML checks, not a claimed resource-limit pass.

These differences do not make a narrower XMLDSig PASS equivalent to full SAML
profile acceptance. Fuzzing and zero recorded failures are not proof of parser
safety; timing values are observations, not benchmarks.

## Installer and desktop checks

Disposable-copy tests confirmed:

- First-use launchers exit **1** with guidance and do not create a venv or
  install implicitly.
- A missing required PNG fails release preflight with exit **1** before environment
  changes.
- A full isolated per-user install completed; both `sentrysaml` and `samlprobe`
  reported **0.7.0**, and the desktop entry/PNG were installed.
- `install-linux.sh --uninstall` removed the app venv and installer-owned
  desktop/icon entries while preserving local history and an unrelated desktop
  file. Unknown options exit **2** without removing anything.
- Report/reference opener tests ignore `PATH` and `BROWSER`, use no shell,
  resolve leading-dash report paths to absolute paths, and enforce the exact
  compiled-in official HTTPS reference allowlist.

## Installed-wheel and locked-environment checks

A fresh CPython **3.13.18** Linux venv installed both runtime and build locks
with `--require-hashes --only-binary=:all:`. It then installed the candidate
wheel with `--no-deps`; `pip check` reported **No broken requirements found**.
The installed package imported from that venv's `site-packages`, not the source
checkout. Runtime versions were lxml **6.1.3**, python-xmlsec **1.3.18**, and
cryptography **51.0.1**.

The wheel used for these installed checks has SHA-256
`2389ff7331c0680f81456387bb262087fe35b241aa72a9303a8520e5b0254b2a`.
The final reproducibility step reproduced this exact wheel. Using relative
input/certificate/history/report paths from a separate caller directory:

- CLI `record-inspected`: exit **0**, overall **PASS** / `DIAGNOSTIC_PASS`.
- CLI subsequent `check`: exit **2**, overall **WARN**, with matching local-history
  WARN. This is not proof of ACS replay.
- CLI malformed input: exit **1**, overall **FAIL**.
- Installed GUI validation/execution helpers and a real Tk window both completed
  `record-inspected` as PASS and subsequent `check` as WARN; saved JSON exactly
  matched returned reports.
- Reports used `samlprobe-report/v6`, tool version **0.7.0**, history mode
  **0600**, and Web SSO authentication **NOT_EVALUATED**.

This regression previously caught and fixed a real installed-worker bug:
relative certificate/history paths were resolved after the worker changed cwd.
The IPC boundary now resolves child-opened paths in the parent cwd before
dispatch.

## Reproducible artifacts

Two clean final builds with `SOURCE_DATE_EPOCH=1797552000` were compared
byte-for-byte. The final wheel also equals the installed wheel hash above.
Archive inspection checked normalized timestamps, uid/gid/uname/gname, modes,
required modules/schemas/PNG/scripts/tests/release evidence, entry points, and
the absence of generated caches or fabricated LICENSE/SVG files. External
SHA-256 manifests identify the delivered files; a checksum manifest is not an
artifact signature or provenance attestation.

## Supply-chain scope

`release/sentrysaml-0.7.0.cdx.json` validates as CycloneDX 1.4 and records the
five exact Python runtime wheels and their hashes. pip-audit reported no known
vulnerabilities for those five Python distributions at the verification time.
This does **not** cover native/static wheel code, OS packages, future
disclosures, artifact signing, or provenance. See `NATIVE-DEPENDENCIES.md`.
The worker is process isolation, not an OS or network sandbox.

## Original-integrity check

SHA-256 manifests created before patching were rechecked from their own
directories after all work: **29/29 files in `/home/user/uploads`** and **69/69
files in `/home/user/sentrysaml-adversarial/base`** matched. Neither original
tree was used as the patch destination.

## Remaining explicitly unresolved release steps

- The original authoritative license/copyright grant was not supplied; see
  `LICENSING.md`. No legal text or MIT grant was fabricated.
- The missing original SVG was not fabricated; installation uses the supplied
  PNG only.
- Artifact signing/provenance requires a maintainer-controlled key and release
  process.
- Other platforms need separately reviewed dependency-wheel hashes and native
  inventories. Native/static and OS vulnerability coverage remains incomplete.
