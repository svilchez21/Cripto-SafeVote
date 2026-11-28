import os
import shutil
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa
import ca_utils
from ca_utils import (
    get_or_create_root_ca,
    issue_user_certificate_pem,
    validate_voter_certificate,
    validate_admin_certificate,
)
from crypto_utils import generate_rsa_keypair, load_cert_from_pem


class TestCertificatesX509(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.tmp_pki_dir = tempfile.mkdtemp(prefix="safevote_pki_test_")
        cls.patch_dir = patch.object(ca_utils, "PKI_DIR", cls.tmp_pki_dir)
        cls.patch_key = patch.object(ca_utils, "CA_KEY_PATH", os.path.join(cls.tmp_pki_dir, "ca_private_key.pem"))
        cls.patch_cert = patch.object(ca_utils, "CA_CERT_PATH", os.path.join(cls.tmp_pki_dir, "ca_cert.pem"))

        cls.patch_dir.start()
        cls.patch_key.start()
        cls.patch_cert.start()

        cls.ca_priv_key, cls.ca_cert = get_or_create_root_ca(b"passphrase_ca_test")
        cls.voter_priv, _, _ = generate_rsa_keypair("VoterPass12345!")

    @classmethod
    def tearDownClass(cls):
        cls.patch_cert.stop()
        cls.patch_key.stop()
        cls.patch_dir.stop()
        shutil.rmtree(cls.tmp_pki_dir, ignore_errors=True)

    def test_negative_invalid_or_mismatched_certificate(self):
        """PRUEBA NEGATIVA: Un certificado cuyo CN no coincide con el usuario debe ser rechazado."""
        cert_pem, _ = issue_user_certificate_pem(
            username="100123456@alumnos.uc3m.es",
            user_public_key=self.voter_priv.public_key(),
            role="votante",
            ca_private_key=self.ca_priv_key,
            ca_cert=self.ca_cert,
        )
        cert_obj = load_cert_from_pem(cert_pem)

        is_valid, reason = validate_voter_certificate(
            cert=cert_obj,
            expected_username="100999999@alumnos.uc3m.es",
            ca_cert=self.ca_cert,
            revoked_serials=set(),
        )
        self.assertFalse(is_valid)
        self.assertIn("CN no coincide", reason)

    def test_certificate_revocation(self):
        """REVOCACIÓN X.509: Un certificado cuyo número de serie está revocado es rechazado."""
        cert_pem, serial_num = issue_user_certificate_pem(
            username="100123456@alumnos.uc3m.es",
            user_public_key=self.voter_priv.public_key(),
            role="votante",
            ca_private_key=self.ca_priv_key,
            ca_cert=self.ca_cert,
        )
        cert_obj = load_cert_from_pem(cert_pem)
        revoked_set = {str(serial_num)}

        is_valid, reason = validate_voter_certificate(
            cert=cert_obj,
            expected_username="100123456@alumnos.uc3m.es",
            ca_cert=self.ca_cert,
            revoked_serials=revoked_set,
        )
        self.assertFalse(is_valid)
        self.assertIn("revocado", reason.lower())

    def test_key_usage_mismatch_rejection(self):
        """USO DE CLAVE (KEY USAGE): Un certificado de votante (firma) se rechaza si se exige cifrado."""
        cert_pem, _ = issue_user_certificate_pem(
            username="100123456@alumnos.uc3m.es",
            user_public_key=self.voter_priv.public_key(),
            role="votante",
            ca_private_key=self.ca_priv_key,
            ca_cert=self.ca_cert,
        )
        cert_obj = load_cert_from_pem(cert_pem)

        is_valid, reason = validate_admin_certificate(
            cert=cert_obj,
            expected_username="100123456@alumnos.uc3m.es",
            ca_cert=self.ca_cert,
            revoked_serials=set(),
            expected_usage="encryption",
        )
        self.assertFalse(is_valid)
        self.assertIn("no incluye cifrado", reason)

    def test_pki_expired_certificate_rejection(self):
        """PKI CASO LÍMITE: Un certificado X.509 fuera del periodo de validez es rechazado."""
        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "100123456@alumnos.uc3m.es")])

        expired_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(self.voter_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=365))
            .not_valid_after(now - timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("100123456@alumnos.uc3m.es")]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.ca_priv_key, hashes.SHA256())
        )

        is_valid, reason = validate_voter_certificate(
            expired_cert, "100123456@alumnos.uc3m.es", self.ca_cert, set()
        )
        self.assertFalse(is_valid)
        self.assertIn("fuera de fecha de validez", reason)

    def test_pki_untrusted_ca_certificate_rejection(self):
        """PKI CASO LÍMITE: Un certificado firmado por una CA falsa o no confiable es rechazado."""
        fake_ca_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        fake_ca_cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake CA Root")]))
            .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Fake CA Root")]))
            .public_key(fake_ca_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(timezone.utc))
            .not_valid_after(datetime.now(timezone.utc) + timedelta(days=30))
            .sign(fake_ca_priv, hashes.SHA256())
        )

        cert_pem, _ = issue_user_certificate_pem(
            username="100123456@alumnos.uc3m.es",
            user_public_key=self.voter_priv.public_key(),
            role="votante",
            ca_private_key=fake_ca_priv,
            ca_cert=fake_ca_cert,
        )
        cert_obj = load_cert_from_pem(cert_pem)

        is_valid, reason = validate_voter_certificate(
            cert_obj, "100123456@alumnos.uc3m.es", self.ca_cert, set()
        )
        self.assertFalse(is_valid)
        self.assertIn("firma de la CA raíz no válida", reason)

    def test_pki_not_yet_valid_certificate_rejection(self):
        """PKI CASO LÍMITE: Un certificado cuya fecha de validez (not_valid_before) está en el futuro es rechazado."""
        now = datetime.now(timezone.utc)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,
                                                "100123456@alumnos.uc3m.es")])

        future_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(self.ca_cert.subject)
            .public_key(self.voter_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now + timedelta(days=5))
            .not_valid_after(now + timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None),
                           critical=True)
            .add_extension(x509.SubjectAlternativeName(
                [x509.DNSName("100123456@alumnos.uc3m.es")]), critical=False)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False,
                ),
                critical=True,
            )
            .sign(self.ca_priv_key, hashes.SHA256())
        )

        is_valid, reason = validate_voter_certificate(
            future_cert, "100123456@alumnos.uc3m.es", self.ca_cert, set()
        )
        self.assertFalse(is_valid)
        self.assertIn("fuera de fecha de validez", reason)

if __name__ == "__main__":
    unittest.main()