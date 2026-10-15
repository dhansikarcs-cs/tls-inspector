# tls-inspector - inspect TLS handshakes and certificates

Connect to any HTTPS host and print what the TLS handshake actually produced:
the negotiated protocol version, the cipher suite, and the certificate's
subject, issuer, validity dates, and SAN list. Read-only and defensive — it
never attacks anything, it just looks at what the server already hands over.

## Why I Built It

The HTTP tool left the obvious question open: HTTPS is "HTTP over TLS", so
what *is* TLS doing? Rather than implement cryptography (a huge, separate
topic), this tool inspects the handshake Python's `ssl` module already
performs. It also bridges into security work — reading certs is the first step
of anything defensive.

## How It Works

1. Open a TCP socket to `host:443`.
2. Wrap it with `ssl.create_default_context()` and connect with SNI
   (`server_hostname=host`).
3. Read `version()` (TLS 1.2/1.3), `cipher()` (suite + bit length), and
   `getpeercert()`.
4. If verification *fails* (self-signed, expired, hostname mismatch), catch
   the error, re-fetch the raw DER cert, and decode it anyway — then flag it
   clearly as unverified.

## Features

- Negotiated TLS protocol version and cipher suite (with bit length)
- Subject Common Name, Issuer Common Name
- Validity window + "days left" (negative when expired)
- Subject Alternative Names (every hostname the cert covers)
- Serial number
- Detects and reports self-signed / expired / mismatched certs

## Tech Stack

- Python 3.11 stdlib only (`socket`, `ssl`, `datetime`)
- `unittest` for tests

## Installation

No packages needed. Python 3.8+.

## Usage

```powershell
python cli.py example.com
python cli.py expired.badssl.com
python cli.py self-signed.badssl.com
python cli.py github.com --timeout 10
```

## Example

```
TLS inspect: example.com:443
Protocol: TLSv1.3
Cipher:   TLS_AES_256_GCM_SHA384 (bits 256)
Subject: CN=example.com
Issuer:  CN=Cloudflare TLS Issuing ECC CA 3
Valid:   Sep 26 22:49:11 2026 GMT  ->  Dec 25 22:56:35 2026 GMT   (70 days left)
SAN:     DNS:example.com, DNS:*.example.com
Serial:  01EEE6AABB521D5E14FC315FD9985690
```

Expired cert:

```
Protocol: TLSv1.2
Cipher:   ECDHE-RSA-AES128-GCM-SHA256 (bits 128)
[!] certificate did NOT verify (self-signed/expired/mismatched)
Valid:   Apr  9 00:00:00 2015 GMT  ->  Apr 12 23:59:59 2015 GMT   (-4204 days left)
```

## Project Structure

```
tls-inspector/
├── tls_inspector.py       # handshake + certificate parsing
├── cli.py                 # command-line entry point
├── tests/
│   └── test_tls.py        # 6 tests (offline cert decode + formatting)
├── docs/
│   └── OBSERVATIONS.md    # what was observed running against live hosts
├── .gitignore
├── LICENSE
└── README.md
```

## Testing

```powershell
python -m unittest discover -s tests -v
```

Latest run: **6 tests, 6 passed.** The tests are fully offline: a real DER
certificate (captured from example.com) is embedded in the test file, so
decoding, SAN parsing, date math, and the verified/unverified formatting are
all checked deterministically without hitting the network.

## Results / Observations

| What was tried | What happened |
|---|---|
| example.com | TLS 1.3, AES-256-GCM, SAN `example.com` + `*.example.com`, 70 days left |
| self-signed.badssl.com | Verification failed; Subject == Issuer revealed self-signing |
| expired.badssl.com | Verification failed; cert expired in 2015 (-4204 days) |
| badssl.com hosts | Negotiated TLS 1.2, not 1.3 |
| `getpeercert()` with CERT_NONE | Returned `{}` — cert only parsed after verification |

Full detail: [docs/OBSERVATIONS.md](docs/OBSERVATIONS.md).

## Limitations

- **No chain construction** — prints the leaf cert; doesn't walk/validate the
  full intermediate chain in output.
- **No cipher enumeration** — shows the negotiated suite, not every suite the
  server supports.
- **Uses the system trust store** — "verified" is relative to whatever CAs are
  trusted on this machine.
- **No certificate pinning / revocation check (OCSP/CRL)**.
- **Detection via badssl.com relies on the network** being reachable.

## Future Work

- Walk and print the full certificate chain
- Check OCSP stapling / CRL revocation
- Enumerate supported protocols and ciphers (like `testssl.sh`, read-only)
- Export a cert to PEM for inspection
- Compare handshake across multiple hosts side by side

## License

MIT — see [LICENSE](LICENSE).