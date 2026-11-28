import unittest
import sqlite3
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from datetime import datetime, timedelta, timezone
from ca_utils import sign_admin_row, verify_admin_row


class TestDatabaseIntegrity(unittest.TestCase):

    def test_db_anti_double_vote_primary_key_constraint(self):
        """BD ANTI-DOBLE VOTO: La restricción PRIMARY KEY en votes.db impide insertar 2 votos para el mismo usuario."""
        conn = sqlite3.connect(":memory:")
        conn.execute("""
            CREATE TABLE user_encrypted_votes_signed_votes (
                username TEXT PRIMARY KEY,
                encrypted_vote TEXT NOT NULL,
                vote_signature TEXT NOT NULL,
                encrypted_session_key TEXT NOT NULL,
                session_key_signature TEXT NOT NULL,
                aad TEXT NOT NULL
            )
        """)

        conn.execute(
            "INSERT INTO user_encrypted_votes_signed_votes VALUES (?, ?, ?, ?, ?, ?)",
            ("100123456@alumnos.uc3m.es", "voto1", "sig1", "skey1", "ssig1", "aad1"),
        )
        conn.commit()

        with self.assertRaises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO user_encrypted_votes_signed_votes VALUES (?, ?, ?, ?, ?, ?)",
                ("100123456@alumnos.uc3m.es", "voto2", "sig2", "skey2", "ssig2", "aad2"),
            )
        conn.close()

    def test_db_admin_row_tamper_detection(self):
        """BD ANTI-TAMPERING: Si un atacante modifica el rol o hash del admin en auth.db, la firma de fila falla."""
        ca_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Root CA")])
        now = datetime.now(timezone.utc)
        ca_cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(ca_priv.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + timedelta(days=1))
            .sign(ca_priv, hashes.SHA256())
        )

        username = "admin"
        salt = "salt_b64"
        kdf_hash = "kdf_hash_b64"
        rol = "admin"

        valid_sig = sign_admin_row(username, salt, kdf_hash, rol, ca_priv)
        self.assertTrue(verify_admin_row(username, salt, kdf_hash, rol, valid_sig, ca_cert))

        tampered_rol = "votante"
        self.assertFalse(verify_admin_row(username, salt, kdf_hash, tampered_rol, valid_sig, ca_cert))


if __name__ == "__main__":
    unittest.main()