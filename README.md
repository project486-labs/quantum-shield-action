# Quantum Shield Post-Quantum Scan

A GitHub Action that finds cryptography a future quantum computer can break (RSA, elliptic-curve keys and signatures, classical TLS key exchange) and cryptography that is already weak today (SHA-1, MD5, 3DES, TLS 1.0/1.1). It scans your code, server configs, dependency manifests and key files, and writes a CycloneDX 1.6 cryptographic bill of materials (CBOM).

By [PROJECT486](https://project486.org/shield). Technical note: [doi:10.5281/zenodo.24811691](https://doi.org/10.5281/zenodo.24811691).

## Usage

```yaml
name: Post-quantum scan
on: [push, pull_request]

jobs:
  quantum-shield:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: project486-labs/quantum-shield-action@v1.0.0
        with:
          fail-on: high          # critical | high | medium | low | info | none
      - uses: actions/upload-artifact@v4
        if: always()
        with:
          name: quantum-shield
          path: |
            quantum-shield-report.md
            quantum-shield-cbom.cdx.json
```

The job summary shows the grade and findings. Each finding is also added as an annotation on the affected line, and the job fails when a finding at or above `fail-on` exists.

## Inputs

| Input | Default | Description |
|---|---|---|
| `path` | `.` | Folder to scan, relative to the workspace |
| `fail-on` | `high` | Fail when a finding at or above this severity exists (`none` never fails) |
| `shelf-life` | `10` | Years your data must stay confidential; drives harvest-now-decrypt-later urgency |
| `policy` | `nist` | `nist` (FIPS 203/204/205, NIST IR 8547 timeline) or `cnsa2` (a reference check, not a certification) |
| `cbom` | `true` | Write `quantum-shield-cbom.cdx.json` |
| `website` | | Optional public website to check for post-quantum TLS (e.g. `example.com`) |

## Outputs

`grade`, `score`, `findings`, `report` (path) and `cbom` (path).

## What it detects

- **Source code in 11 languages:** JS/TS, Python, Go, Java/Kotlin, C#, Rust, C/C++, PHP, Ruby, Swift and Solidity.
- **Ethereum-specific usage:**
  - Solidity `ecrecover` and OpenZeppelin ECDSA
  - `eth_account`, ethers, viem, go-ethereum and alloy
  - BLS12-381 and KZG
- **Server configs:** nginx, Apache, HAProxy, sshd, OpenSSL and Caddy. This includes missing hybrid `X25519MLKEM768` / `mlkem768x25519-sha256` key exchange.
- **Dependency manifests and lockfiles.**
- **Certificates and keys.**

## Privacy

Your code is scanned on the GitHub runner and is never uploaded. The scanner itself makes no network calls, except standard TLS connections to the website you name in `website`, if you set it.

The scanner is bundled in `dist/quantum-shield.mjs`. It is a single readable (non-minified) file with no install step. It is the same CLI that is published at [project486.org/shield/developers](https://project486.org/shield/developers), where its SHA-256 is listed (v0.2.1: `0f9869020b3d971e44c789a54e8a1effe57d1bfcceeb6a1a3471ed71e9694ea7`).

## Limits

- Detection is pattern-based. A clean result means no known issue was found, not that a project is quantum-proof.
- The action does not change your code. For reviewable fixes with backup and rollback, use `quantum-shield fix` locally or the MCP server.

License: Apache-2.0
