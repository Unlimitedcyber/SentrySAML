# Tested runtime and native-dependency inventory

Scope: the 0.7.0 verification environment on 2026-12-18, Linux x86_64 with
CPython 3.13.18. This is evidence about that environment, not a universal
cross-platform dependency list or a native vulnerability audit.

## Python and native versions queried at runtime

| Component | Tested version / observation |
|---|---|
| Python | 3.13.18 |
| lxml Python wheel | 6.1.3 |
| lxml libxml2 compiled / runtime | 2.14.6 / 2.14.6 |
| python-xmlsec binding | 1.3.18 |
| xmlsec1 native runtime reported by the binding | 1.3.13 |
| xmlsec1 libxml2 compiled / runtime | 2.14.6 / 2.14.6 |
| cryptography wheel | 51.0.1 |
| cryptography OpenSSL backend | OpenSSL 4.1.1, 1 Dec 2026 |
| cffi / pycparser | 2.1.1 / 3.12 |
| Python `ssl` module | OpenSSL 3.5.10, 1 Dec 2026; reported separately and **not** attributed to xmlsec1 or cryptography |

The python-xmlsec binding version and xmlsec1 native version are different and
must not be conflated. The binding exposed no separate xmlsec1 compiled-version
query, so no compiled native xmlsec1 version is invented in reports or this
inventory. SentrySAML report runtime metadata now includes the available native
xmlsec1/libxml2 runtime fields alongside Python package versions.

Exact Python wheel filenames and SHA-256 hashes are in `requirements/` and
`release/sentrysaml-0.7.0.cdx.json`. The CycloneDX 1.4 SBOM was generated from
the hash-checked runtime requirements and validated with cyclonedx-python-lib
11.14.0. It covers the five Python runtime distributions; native libraries are
only partially represented by the inventory above.

## Dynamic-link inspection

`ldd` on the tested xmlsec1 and lxml extension modules showed only the normal
C runtime/math/realtime/thread dependencies in this environment. The
cryptography Rust extension showed `libgcc_s` and `libc`. This is consistent
with substantial native code being bundled inside the wheels, but `ldd` does
not identify every statically linked component, its version, or its security
patch level. No claim of a complete native SBOM is made.

## Vulnerability monitoring and remaining release work

On 2026-12-18, pip-audit 2.10.1 reported **no known vulnerabilities** for the
five exact Python runtime distributions in `release/pip-audit-runtime.json`.
That point-in-time result does not cover native/static wheel code, OpenSSL,
libxml2, xmlsec1, OS packages, or future disclosures.

Re-run the Python audit and update the lock/SBOM deliberately:

```bash
python -m pip install pip-audit
pip-audit --require-hashes \
  -r requirements/runtime-linux-cpython313-x86_64.txt \
  --cache-dir .cache/pip-audit
```

Use an OS vulnerability scanner and native-library vendor advisories for the
actual deployment image. Artifact signing and provenance remain undone: they
require a maintainer-controlled release key and an authoritative release
process. No signature, provenance attestation, or licensing grant is fabricated
by this patch.
