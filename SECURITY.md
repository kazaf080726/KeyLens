# Security policy

## Do not commit real keyboxes

This repository **must not contain** real Android keybox files, private keys,
certificates, reference samples, or exported reports from a device.

The public source tree intentionally excludes:

- `有效密钥参考/`
- `无效密钥参考/`
- `验收截图/`
- `验收输出/`
- `site/downloads/`
- `dist/`
- `private-release/`

If you find any of these committed by accident, treat the affected keyboxes as
exposed and rotate/replace them. Do not open a public issue containing the
private material; contact the maintainer privately.

## Reporting a vulnerability

Please avoid posting exploitable details or private key material in a public
issue. Open a minimal issue asking for a private contact channel, or use the
repository's private security advisory feature if available.

## Scope

KeyLens is a local, read-only analysis tool. It does not generate, sign, forge,
flash, or bypass Android attestation. Reports of parser crashes, unsafe file
operations, path traversal, or accidental network requests are in scope.
