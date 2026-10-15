import os
import socket
import ssl
import tempfile
from datetime import datetime


def _decode_der(der_bytes):
    """Decode a DER cert into the dict format getpeercert() would return."""
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        os.write(fd, ssl.DER_cert_to_PEM_cert(der_bytes).encode())
        os.close(fd)
        return ssl._ssl._test_decode_cert(path)
    finally:
        try:
            os.unlink(path)
        except OSError:
            pass


def get_cert_info(host, port=443, timeout=5.0, verify=True):
    """
    Returns (cert_dict, verified_bool).
    verified=False happens when the chain fails validation (self-signed,
    wrong hostname, expired) — we still decode the cert for inspection.
    """
    context = ssl.create_default_context()
    if not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        wrapped = context.wrap_socket(sock, server_hostname=host)
        wrapped.connect((host, port))
        cert = wrapped.getpeercert()
        wrapped.close()
        if cert:
            return cert, True
        # CERT_NONE path: fall back to binary form
        return None, True
    except ssl.SSLCertVerificationError:
        sock.close()
        # retry without verification to still show the cert
        context2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context2.check_hostname = False
        context2.verify_mode = ssl.CERT_NONE
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.settimeout(timeout)
        try:
            wrapped = context2.wrap_socket(sock2, server_hostname=host)
            wrapped.connect((host, port))
            der = wrapped.getpeercert(binary_form=True)
            wrapped.close()
            return _decode_der(der), False
        except Exception:
            sock2.close()
            raise
    except Exception:
        sock.close()
        raise


def format_cert(cert, verified=True):
    if not cert:
        return "no cert returned"
    out = []
    if not verified:
        out.append("[!] certificate did NOT verify (self-signed/expired/mismatched)")
    subject = dict(x[0] for x in cert.get("subject", []))
    out.append(f"Subject: CN={subject.get('commonName','?')}")
    issuer = dict(x[0] for x in cert.get("issuer", []))
    out.append(f"Issuer:  CN={issuer.get('commonName','?')}")
    nb, na = cert.get("notBefore"), cert.get("notAfter")
    if nb and na:
        try:
            nb_dt = datetime.strptime(nb, "%b %d %H:%M:%S %Y %Z")
            na_dt = datetime.strptime(na, "%b %d %H:%M:%S %Y %Z")
            days = (na_dt - datetime.utcnow()).days
            out.append(f"Valid:   {nb}  ->  {na}   ({days} days left)")
        except Exception as ex:
            out.append(f"Validity parse issue: {ex}")
    san = cert.get("subjectAltName", [])
    if san:
        out.append("SAN:     " + ", ".join(f"{t}:{v}" for t, v in san))
    out.append(f"Serial:  {cert.get('serialNumber')}")
    return "\n".join(out)


def inspect_tls(host, port=443, timeout=5.0):
    """Full inspection: protocol, cipher, cert."""
    context = ssl.create_default_context()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    verified = True
    try:
        wrapped = context.wrap_socket(sock, server_hostname=host)
        wrapped.connect((host, port))
        cert = wrapped.getpeercert()
        proto = wrapped.version()
        cipher = wrapped.cipher()
        wrapped.close()
        return {"host": host, "port": port, "proto": proto,
                "cipher": cipher, "cert": cert, "verified": True}
    except ssl.SSLCertVerificationError:
        sock.close()
        # retry: get cipher/proto, and decode cert despite failing verification
        ctx2 = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx2.check_hostname = False
        ctx2.verify_mode = ssl.CERT_NONE
        sock2 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock2.settimeout(timeout)
        try:
            wrapped = ctx2.wrap_socket(sock2, server_hostname=host)
            wrapped.connect((host, port))
            der = wrapped.getpeercert(binary_form=True)
            proto = wrapped.version()
            cipher = wrapped.cipher()
            wrapped.close()
            return {"host": host, "port": port, "proto": proto,
                    "cipher": cipher, "cert": _decode_der(der), "verified": False}
        except Exception:
            sock2.close()
            raise
    except Exception:
        sock.close()
        raise