import unittest
import base64
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from crypto_utils import (
    generate_rsa_keypair,
    encrypt_vote,
    decrypt_vote,
    sign_election_config,
    verify_election_config,
    load_public_key_from_pem,
    load_private_key_from_pem,
)


class TestAsymmetricPSSAndOAEP(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.admin_priv, cls.admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        cls.admin_pub_key = load_public_key_from_pem(cls.admin_pub_pem)
        cls.voter_priv, cls.voter_pub_pem, cls.voter_priv_pem = generate_rsa_keypair("VoterPass123!")
        cls.voter_pub_key = load_public_key_from_pem(cls.voter_pub_pem)

    def test_rsa_signature_and_tamper_detection(self):
        """Prueba la generación de firmas RSA-PSS y demuestra que la verificación falla ante manipulación de datos."""
        enc_vote, v_sig, _, _, _ = encrypt_vote(
            "candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        v_sig_bytes = base64.b64decode(v_sig)
        enc_vote_bytes = base64.b64decode(enc_vote)

        # 1. Verificación legítima exitosa (si falla lanza InvalidSignature)
        self.voter_pub_key.verify(
            v_sig_bytes,
            enc_vote_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256(),
        )

        # 2. Alteración del voto cifrado para forzar el fallo seguro
        manipulated_vote_bytes = enc_vote_bytes[:-1] + b"\x00"
        with self.assertRaises(InvalidSignature):
            self.voter_pub_key.verify(
                v_sig_bytes,
                manipulated_vote_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )

    def test_mutation_encrypted_session_key(self):
        """MUTACIÓN: Invertir 1 byte en la clave de sesión cifrada (RSA-OAEP) debe hacer fallar el descifrado."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_skey = bytearray(base64.b64decode(enc_skey))
        raw_skey[10] ^= 0xFF
        mutated_skey = base64.b64encode(raw_skey).decode("utf-8")

        with self.assertRaises(ValueError):
            decrypt_vote(enc_vote, mutated_skey, aad, self.admin_priv, current_round="1")

    def test_negative_election_config_tampered(self):
        """PRUEBA NEGATIVA: Alterar los candidatos en config.db hace fallar la verificación de la ronda."""
        original_candidates = '["Candidato A", "Candidato B"]'
        signature = sign_election_config("1", "Elecciones 2026", original_candidates, self.admin_priv)

        tampered_candidates = '["Candidato A", "Candidato B", "Atacante Hacked"]'
        is_valid = verify_election_config("1", "Elecciones 2026", tampered_candidates, signature, self.admin_pub_key)

        self.assertFalse(is_valid)

    def test_addition_candidate_injection_in_config(self):
        """ADICIÓN: Añadir candidatos no autorizados a la lista de la BD invalida la firma de la ronda."""
        original_candidates = '["Candidato A", "Candidato B"]'
        signature = sign_election_config("1", "Elecciones 2026", original_candidates, self.admin_priv)

        injected_candidates = '["Candidato A", "Candidato B", "Candidato Inyectado"]'
        is_valid = verify_election_config("1", "Elecciones 2026", injected_candidates, signature, self.admin_pub_key)

        self.assertFalse(is_valid, "La adición de candidatos no autorizados debió invalidar la firma.")

    def test_private_key_wrong_passphrase_fails(self):
        """PROTECCIÓN DE CLAVES: Intentar descifrar el PEM de la clave privada con una contraseña errónea falla."""
        with self.assertRaises((ValueError, TypeError)):
            load_private_key_from_pem(self.voter_priv_pem, "PasswordErronea123!")

    def test_signature_identity_spoofing_rejected(self):
        """SPOOFING DE IDENTIDAD: Una firma válida de Votante A debe ser rechazada con la clave pública de Votante B."""
        _, voter_b_pub_pem, _ = generate_rsa_keypair("VoterBPass123!")
        voter_b_pub_key = load_public_key_from_pem(voter_b_pub_pem)

        enc_vote, v_sig_a, _, _, _ = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        v_sig_bytes = base64.b64decode(v_sig_a)
        enc_vote_bytes = base64.b64decode(enc_vote)

        with self.assertRaises(InvalidSignature):
            voter_b_pub_key.verify(
                v_sig_bytes,
                enc_vote_bytes,
                padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
                hashes.SHA256(),
            )


if __name__ == "__main__":
    unittest.main()