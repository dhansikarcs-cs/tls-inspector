import base64
import os
import sys
import unittest
from datetime import datetime, timedelta

sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from tls_inspector import _decode_der, format_cert

# A real DER certificate captured from example.com (Cloudflare), embedded so
# the decode/format tests run fully offline and deterministically.
REAL_DER_B64 = (
    "MIID5jCCA42gAwIBAgIQAe7mqrtSHV4U/DFf2ZhWkDAKBggqhkjOPQQDAjBRMQswCQYDVQQGEwJVUzEY"
    "MBYGA1UECgwPU1NMIENvcnBvcmF0aW9uMSgwJgYDVQQDDB9DbG91ZGZsYXJlIFRMUyBJc3N1aW5nIEVD"
    "QyBDQSAzMB4XDTI2MDkyNjIyNDkxMVoXDTI2MTIyNTIyNTYzNVowFjEUMBIGA1UEAwwLZXhhbXBsZS5j"
    "b20wWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAARqadExWzxTJ4S3LSzKIzAAeyF09q0Qt0F0XmLiZiaJ"
    "SD0SQPhVK36pUKlM55TUstJnrU7f+7elE0kZESKzzcbto4ICgDCCAnwwDAYDVR0TAQH/BAIwADAfBgNV"
    "HSMEGDAWgBSDA/3n9vVKTRVB9O0iFtMyCj7KZjBsBggrBgEFBQcBAQRgMF4wOQYIKwYBBQUHMAKGLWh0"
    "dHA6Ly9pLmNmLWkuc3NsLmNvbS9DbG91ZGZsYXJlLVRMUy1JLUUzLmNlcjAhBggrBgEFBQcwAYYVaHR0"
    "cDovL28uY2YtaS5zc2wuY29tMCUGA1UdEQQeMByCC2V4YW1wbGUuY29tgg0qLmV4YW1wbGUuY29tMCMG"
    "A1UdIAQcMBowCAYGZ4EMAQIBMA4GDCsGAQQBgqkwAQMBATATBgNVHSUEDDAKBggrBgEFBQcDATBTBgNV"
    "HR8ETDBKMEigRqBEhkJodHRwOi8vYy5jZi1pLnNzbC5jb20vYWU4MDFlZDFjNTViYjU3OWQ3OTIwOGIw"
    "ZDc3MmFjZmI4Y2MzYTIwOC5jcmwwDgYDVR0PAQH/BAQDAgeAMA8GCSsGAQQBgtpLLAQCBQAwggEEBgor"
    "BgEEAdZ5AgQCBIH1BIHyAPAAdgCUTkOH+uzB74HzGSQmqBhlAcfTXzgCAT9yZ31VNy4Z2AAAAaDf8a1i"
    "AAAEAwBHMEUCIQCuCUahRazwOcqj3A77y8eXdQBpLlGCjv9D/xvXd3X7hAIgbc0KMS+MsANY5WLGpHgT"
    "k3Uxk0g1VWTQB78vYRMga1EAdgDLOPcViXyEoURfW8Hd+8lu8ppZzUcKaQWFsMsUwxRY5wAAAaDf8a1+"
    "AAAEAwBHMEUCIB2YN/lZP6eSBMtV0BTrGD7KSyKVu/i68Zza97li96FcAiEA1mtvTnM8zbNKj6ArUpWm"
    "gTRURDDgOC4R1C2W5cSK6fIwCgYIKoZIzj0EAwIDRwAwRAIgNGlXxWLTTqn5+XQOkP06fTgaEbjDMAHU"
    "ILmIapx8i5sCIAeTI/xpafGZNB9HwNfEeU05yh+aSv95pD8SNtIAWNr0"
)


class TestDecode(unittest.TestCase):
    def test_decode_real_cert(self):
        der = base64.b64decode(REAL_DER_B64)
        cert = _decode_der(der)
        subject = dict(x[0] for x in cert["subject"])
        self.assertEqual(subject["commonName"], "example.com")
        self.assertIn("subjectAltName", cert)

    def test_format_contains_fields(self):
        der = base64.b64decode(REAL_DER_B64)
        text = format_cert(_decode_der(der))
        self.assertIn("example.com", text)
        self.assertIn("SAN:", text)
        self.assertIn("Issuer:", text)


class TestFormat(unittest.TestCase):
    def test_unverified_warning(self):
        cert = {"subject": ((("commonName", "x.test"),),),
                "issuer": ((("commonName", "x.test"),),)}
        text = format_cert(cert, verified=False)
        self.assertIn("did NOT verify", text)

    def test_verified_no_warning(self):
        cert = {"subject": ((("commonName", "x.test"),),),
                "issuer": ((("commonName", "CA"),),)}
        text = format_cert(cert, verified=True)
        self.assertNotIn("did NOT verify", text)

    def test_days_left_math(self):
        na = datetime.utcnow() + timedelta(days=30)
        cert = {
            "subject": ((("commonName", "x.test"),),),
            "issuer": ((("commonName", "CA"),),),
            "notBefore": datetime.utcnow().strftime("%b %d %H:%M:%S %Y GMT"),
            "notAfter": na.strftime("%b %d %H:%M:%S %Y GMT"),
        }
        text = format_cert(cert)
        self.assertIn("days left", text)

    def test_no_cert(self):
        self.assertEqual(format_cert(None), "no cert returned")


if __name__ == "__main__":
    unittest.main()