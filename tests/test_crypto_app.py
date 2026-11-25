import pytest
import unittest
import base64
import time
from ca_utils import (
    get_or_create_root_ca,
    issue_user_certificate_pem,
    validate_voter_certificate
)
from crypto_utils import (
    generate_salt,
    hash_password,
    verify_password,
    generate_rsa_keypair,
    encrypt_vote,
    decrypt_vote,
    verify_election_config,
    load_cert_from_pem,
    load_public_key_from_pem
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding


class TestCryptoApp(unittest.TestCase):

    def test_password_hashing_and_verification(self):
        """Valida el correcto funcionamiento de PBKDF2 con SHA-256 y 600k iteraciones."""
        password = "MiPasswordSegura123!"
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)

        # La contraseña correcta debe verificar correctamente
        self.assertTrue(verify_password(pwd_hash, password, salt))

    def test_safe_failure_on_incorrect_credentials(self):
        """Demuestra que la autenticación falla de forma segura con contraseñas incorrectas."""
        password = "MiPasswordSegura123!"
        wrong_password = "PasswordIncorr123!"
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)

        # Debe devolver False
        self.assertFalse(verify_password(pwd_hash, wrong_password, salt))

    def test_negative_aes_gcm_tamper_fails_safe(self):
        """PRUEBA NEGATIVA: Modificar el criptograma o Tag GCM debe lanzar ValueError en decrypt_vote."""
        admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        voter_priv, voter_pub_pem, _ = generate_rsa_keypair("VoterPass123!")

        # AHORA DESEMPAQUETAMOS LOS 5 VALORES (incluyendo aad)
        enc_vote, v_sig, enc_skey, sk_sig, aad = encrypt_vote(
            "candidato A", admin_pub_pem, voter_priv, election_round=1
        )

        # Alterar los últimos bytes del voto cifrado
        raw_payload = bytearray(base64.b64decode(enc_vote))
        raw_payload[-1] ^= 0xFF
        tampered_enc_vote = base64.b64encode(raw_payload).decode('utf-8')

        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(tampered_enc_vote, enc_skey, aad, admin_priv, current_round="1")
        self.assertIn("Firma inválida al verificar o datos AAD manipulados", str(ctx.exception))

    def test_negative_inter_round_replay_attack(self):
        """PRUEBA NEGATIVA: Un voto de la ronda 1 debe ser rechazado en la ronda 2."""
        admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        voter_priv, _, _ = generate_rsa_keypair("VoterPass123!")

        # DESEMPAQUETAMOS LOS 5 VALORES
        enc_vote, v_sig, enc_skey, sk_sig, aad_round1 = encrypt_vote(
            "candidato A", admin_pub_pem, voter_priv, election_round=1
        )

        # Intentar procesar en la ronda 2
        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(enc_vote, enc_skey, aad_round1, admin_priv, current_round="2")
        self.assertIn("Replay Attack: El voto pertenece a una ronda electoral pasada", str(ctx.exception))

    def test_negative_election_config_tampered(self):
        """PRUEBA NEGATIVA: Alterar los candidatos en config.db hace fallar la verificación de la ronda."""
        from crypto_utils import sign_election_config
        admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        admin_pub_key = load_public_key_from_pem(admin_pub_pem)

        original_candidates = '["Candidato A", "Candidato B"]'
        signature = sign_election_config("1", "Elecciones 2026", original_candidates, admin_priv)

        # Atacante altera la lista de candidatos
        tampered_candidates = '["Candidato A", "Candidato B", "Atacante Hacked"]'
        is_valid = verify_election_config("1", "Elecciones 2026", tampered_candidates, signature, admin_pub_key)
        self.assertFalse(is_valid)

    def test_negative_invalid_or_mismatched_certificate(self):
        """PRUEBA NEGATIVA: Un certificado cuyo CN no coincide con el usuario debe ser rechazado."""
        ca_priv_key, ca_cert = get_or_create_root_ca(b"passphrase_ca_test")
        voter_priv, _, _ = generate_rsa_keypair("VoterPass12345!")

        cert_pem, serial_num = issue_user_certificate_pem(
            username="100123456@alumnos.uc3m.es",
            user_public_key=voter_priv.public_key(),
            role="votante",
            ca_private_key=ca_priv_key,
            ca_cert=ca_cert
        )

        cert_obj = load_cert_from_pem(cert_pem)
        is_valid, reason = validate_voter_certificate(
            cert=cert_obj,
            expected_username="100999999@alumnos.uc3m.es",  # Usuario diferente
            ca_cert=ca_cert,
            revoked_serials=set()
        )
        self.assertFalse(is_valid)
        self.assertIn("CN no coincide", reason)

    def test_rsa_signature_and_tamper_detection(self):
        """Prueba la generación de firmas RSA-PSS y demuestra que la verificación falla ante manipulación de datos."""
        _, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        voter_priv, voter_pub_pem, _ = generate_rsa_keypair("VoterPass123!")
        voter_pub_key = load_public_key_from_pem(voter_pub_pem)

        # DESEMPAQUETAMOS LOS 5 VALORES
        enc_vote, v_sig, enc_skey, sk_sig, aad = encrypt_vote(
            "candidato A", admin_pub_pem, voter_priv, election_round=1
        )

        v_sig_bytes = base64.b64decode(v_sig)
        enc_vote_bytes = base64.b64decode(enc_vote)

        # 1. Verificación legítima exitosa
        try:
            voter_pub_key.verify(
                v_sig_bytes,
                enc_vote_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )
            signature_valid = True
        except Exception:
            signature_valid = False
        self.assertTrue(signature_valid)

        # 2. Alteración del voto cifrado para forzar el fallo seguro
        manipulated_vote_bytes = enc_vote_bytes[:-1] + b'\x00'
        with self.assertRaises(Exception):
            voter_pub_key.verify(
                v_sig_bytes,
                manipulated_vote_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256()
            )


if __name__ == '__main__':
    unittest.main()