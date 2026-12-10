# Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 0.1.x   | :white_check_mark: |

## Reporting a Vulnerability

If you discover a security vulnerability in Krynthis, please report it privately:

**Email:** security@krynthis.com *(placeholder — update before publishing)*

We will:
- Acknowledge your report within 48 hours
- Provide an initial assessment within 5 business days
- Credit you in the disclosure (if you wish)

Please **do not** open a public GitHub issue for security vulnerabilities.

## Security Design

Krynthis is a read-only static analysis tool. It:

- Never executes scanned code
- Never installs dependencies from scanned projects
- Never makes outbound network requests on behalf of scanned code
- Redacts secret-like values in all reports
- Enforces a 50 MB upload / 500 MB uncompressed limit
- Blocks Zip Slip and Zip Bomb attacks on uploaded archives
- Uses server-generated UUID filenames to prevent path traversal

## Scope

In scope:
- The scanner engine (`src/krynthis/`)
- The web API (`src/krynthis/api.py`)
- The upload endpoint (`/api/scan-upload`)

Out of scope:
- Third-party dependencies (report those upstream)
- Scanned codebases (we never execute or trust their contents)