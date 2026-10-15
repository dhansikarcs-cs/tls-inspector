# Observations — tls-inspector

Every entry below is a real observation from running the tool against live hosts.

---

## 1. example.com negotiated TLS 1.3 with a 256-bit cipher

```
TLS inspect: example.com:443
Protocol: TLSv1.3
Cipher:   TLS_AES_256_GCM_SHA384 (bits 256)
Subject: CN=example.com
Issuer:  CN=Cloudflare TLS Issuing ECC CA 3
Valid:   Sep 26 22:49:11 2026 GMT -> Dec 25 22:56:35 2026 GMT (70 days left)
SAN:     DNS:example.com, DNS:*.example.com
```

TLS 1.3 (2018) is the current standard. The cipher suite names every choice in
one string: key exchange (ECDHE), bulk cipher (AES-256), mode (GCM), hash
(SHA384). The certificate's SAN (Subject Alternative Name) lists *which names
the cert is valid for* — `example.com` and `*.example.com`. Modern browsers
ignore the old Common Name field entirely and trust SAN only.

## 2. `getpeercert()` returns an EMPTY dict under CERT_NONE

This was the first bug. When you disable verification (`CERT_NONE`), Python's
`getpeercert()` gives you `{}` — no subject, no dates, nothing — because it
only parses the certificate after successful verification. To inspect a cert
that *fails* verification you must pull the raw DER bytes with
`getpeercert(binary_form=True)` and decode them yourself. That's why the tool
has a two-step path: verify first, and on failure re-fetch the DER.

## 3. Certificate verification does not require an internet "notary"

Python ships its own trust store (certifi/system CAs). "Verified" means: the
server presented a cert signed by a CA in that trust store, the signature
chain checks out, the hostname matches the SAN, and the dates are valid. No
round trip to a separate service — the check is local, using certs already on
disk.

## 4. Self-signed and expired certs are detectable

Against `self-signed.badssl.com`, the tool caught the `SSLCertVerificationError`
and fell back to reading the cert anyway — showing Subject == Issuer (the
tell-tale sign a cert signed itself). Against `expired.badssl.com` it printed:

```
[!] certificate did NOT verify (self-signed/expired/mismatched)
Valid: Apr  9 00:00:00 2015 GMT -> Apr 12 23:59:59 2015 GMT (-4204 days left)
```

The negative "days left" is the certificate that expired over 11 years ago,
still being served. This is exactly the kind of thing TLS inspection is for.

## 5. Not all sites use TLS 1.3

badssl.com served TLS 1.2 (`ECDHE-RSA-AES128-GCM-SHA256`, 128-bit). TLS 1.2
requires an explicit handshake cipher-negotiation step that TLS 1.3 simplified.
Older servers, or those configured conservatively, still speak 1.2. The tool
shows whichever version won the negotiation.

## 6. The `ssl` module does the crypto; we only wrap a socket

The interesting part: a TLS connection is *just a TCP socket wrapped in ssl*.
`socket.connect()` still happens underneath, then the TLS handshake replaces
the plain bytes with encrypted records. That's why the earlier HTTP tool and
this one share almost the same connection code — TLS is a layer, not a
different network.
