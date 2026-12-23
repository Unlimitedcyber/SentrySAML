# Licensing status of this patched working copy

The reviewed SentrySAML source bundle did not contain a `LICENSE` file, a
copyright notice, or an accessible upstream repository from which the original
licensing grant could be verified. Although an earlier `pyproject.toml` said
`MIT`, that metadata alone is not enough for this patch to reconstruct the
original copyright notice or licensing terms.

This patched copy therefore **does not add, infer, or relicense** the original
work. The unverified MIT declaration and the broken `license-files = ["LICENSE"]`
reference were removed rather than replaced with fabricated legal text.

Before redistributing this work as a release, the original authors or maintainer
must supply the authoritative license and copyright notice. Those authoritative
terms can then be restored to `LICENSE` and `pyproject.toml`. This note is a
packaging-integrity record, not a new license grant or legal advice.

Third-party bundled schemas retain their respective upstream notices and terms;
see `samlprobe/schemas/MANIFEST.txt` for their sources. Python and native
dependencies have their own licenses, installed separately by the package
manager.
