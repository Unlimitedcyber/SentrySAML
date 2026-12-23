# Security policy

## Intended use and trust boundary

SentrySAML is a defensive diagnostic for SAML 2.0 Response documents supplied by the operator. Its ordinary response-analysis path is local and does not intentionally make network requests. It is not a Service Provider, ACS, login verifier, penetration-testing framework, or live-target client. Never use a diagnostic `PASS` by itself to authenticate or authorize a user.

Use only lab material you generated or material from systems and accounts you own or are explicitly authorized to administer. Do not submit, replay, or retain real user assertions unnecessarily. Treat reports as sensitive even when subject redaction is enabled.

## Inspection worker: resource limits, not a sandbox

The CLI and GUI send bounded JSON requests to a disposable Python worker for XML parsing and XML Signature/certificate work. On POSIX systems the worker limits CPU time, address space, and open file descriptors and disables core dumps; the parent streams stdout/stderr into bounded buffers, applies a 60-second wall-clock timeout, and terminates the worker process group on timeout or output overflow. This reduces the impact of some crashes and resource-exhaustion conditions.

**This process boundary is not an OS sandbox.** The worker runs as the same OS user and retains that user's file permissions. It is not isolated by a network namespace, seccomp profile, container, or separate account; a compromised parser/native library could read or modify accessible files, launch other processes, or open network connections. `lxml` is configured with DTD loading, external entity resolution, and network schema retrieval disabled, but those parser flags do not prevent arbitrary network access by compromised native code. If the input is highly hostile or the host contains sensitive data, inspect it in a disposable, low-privilege account or an externally isolated VM with network access disabled.

The GUI's optional official-reference panel is a separate, explicit network feature and is not part of response inspection.

Before lxml tree construction, an Expat preflight rejects `DOCTYPE` declarations. XML Signature results distinguish a verified Response signature (which binds wrapper status/routing fields) from Assertion-only signatures; an Assertion-only cryptographic verification is reported as inconclusive because the Response wrapper remains unsigned. Unhandled bearer `SubjectConfirmation`/`SubjectConfirmationData` content is not treated as evaluated policy. Certificate input must contain exactly one PEM X.509 certificate block; ambiguous bundles are rejected.

## Local inspection history

Local history is off by default; no history database is read or written in that mode. `check` copies an existing database and any WAL into a private temporary snapshot, opens only that snapshot in SQLite read-only mode, and does not access the operator's `-shm` sidecar, create, migrate, or prune the original database. Snapshot inputs are size-bounded and checked for concurrent modification. `record-inspected` is an explicit write action and proceeds only if all required diagnostic checks pass. It stores hashes of assertion IDs scoped by the operator-supplied trusted issuer and the SHA-256 of the exact PEM file bytes used for signature verification. Old unscoped records can only be reported as ambiguous observations.

This feature records a local inspection, not assertion consumption. It cannot determine whether an ACS accepted, consumed, or previously saw an assertion and does not prevent actual replay. Do not use it as an application replay cache or login control.

## Reports and private information

NameID/BaseID values are redacted by default. Full XML signature data is omitted by default and requires an explicit forensic-material opt-in. Even without those values, reports may disclose source paths, message and assertion IDs or their hashes, issuers, audiences, recipients, certificate metadata, timestamps, signature hashes, and other diagnostic evidence. Protect reports and delete them when no longer needed. On POSIX systems report files are written with owner-only permissions.

The supplied certificate is treated as a pinned verification key. SentrySAML does not validate IdP metadata provenance, certificate chains, or revocation. The tool is not a complete SAML service-provider implementation and does not decide application authorization policy.

## Online reference checks

The GUI has an explicit, user-triggered check of fixed OWASP, OASIS, W3C, and python-xmlsec reference URLs. It sends ordinary HTTPS GET requests to those allowlisted hosts. The destination can observe the network client's IP address, and a configured network proxy may also observe the requests. The request does **not** include a SAML response, certificate, local path, replay identifier, or user-entered issuer/audience/recipient value.

TLS verification is enabled, redirects are limited to HTTPS on the allowlist, each source has a timeout and response-size cap, and downloaded data is never executed or installed. Digests are stored locally for comparison with the user's previous online check. A changed digest is only a review signal; it does not modify bundled schemas or affect an inspection result. No reference request occurs automatically during SAML analysis.

## Reporting a vulnerability

Please do not publish unpatched vulnerabilities or include real SAML responses, certificates containing private keys, credentials, or personal data in a report. Share a minimal synthetic reproduction with the project maintainer through the project's chosen private contact channel. Include the SentrySAML version, Python/lxml/XMLSec versions from the JSON report, operating system, and the smallest lab-only fixture that reproduces the issue.
