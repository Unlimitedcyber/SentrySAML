# Reviewed dependency locks

These files pin the **exact wheels used for the 0.7.0 verification environment**:
Linux x86_64, CPython 3.13. They are not a claim that the same wheel hashes are
valid for other operating systems, architectures, Python versions, or source
builds. Other release targets need separately downloaded and reviewed hashes.

```bash
python3.13 -m venv .venv
.venv/bin/python -m pip install \
  --require-hashes --only-binary=:all: \
  -r requirements/runtime-linux-cpython313-x86_64.txt \
  -r requirements/build-linux-cpython313-x86_64.txt
.venv/bin/python -m pip install --no-deps --no-build-isolation .
```

The second command uses the reviewed local build tools instead of creating an
isolated environment and downloading unpinned build dependencies. The normal
`install-linux.sh` remains convenient for other platforms and therefore uses the
ranges in `pyproject.toml`; it does not claim to enforce this platform-specific
lock automatically.

`pip-audit` results apply only to the Python distributions explicitly audited.
They do not cover static/native code inside wheels, OS packages, or the complete
supply chain. See `release/NATIVE-DEPENDENCIES.md` for the tested native runtime
inventory and its limitations. Artifact signing/provenance still requires a
maintainer-controlled release key and is not fabricated by this patch.
