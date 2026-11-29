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
    verify_voter_signature,
    verify_session_key_signature,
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
        enc_vote, v_sig, enc_skey, sk_sig, _ = encrypt_vote(
            "candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        # 1. Verificación legítima exitosa (si falla lanza InvalidSignature)
        self.assertTrue(
            verify_voter_signature(self.voter_pub_key, enc_vote, v_sig)
        )
        self.assertTrue(
            verify_session_key_signature(self.voter_pub_key, enc_skey, sk_sig)
        )

        # 2. Alteración de 1 byte en el voto cifrado para forzar el rechazo (False)
        raw_vote = bytearray(base64.b64decode(enc_vote))
        raw_vote[-1] ^= 0xFF
        manipulated_enc_vote = base64.b64encode(raw_vote).decode("utf-8")
        self.assertFalse(
            verify_voter_signature(self.voter_pub_key, manipulated_enc_vote, v_sig)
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
        """
        PRUEBA NEGATIVA: Alterar los candidatos en config.db hace fallar la verificación de la ronda.
        Firma una lista de candidatos válida con la clave privada del administrador y después verifica 
        qué ocurre si alguien modifica el nombre de un candidato en config.db ("Atacante Hacked"), 
        comprobando que verify_election_config() devuelve False.        
        """
        original_candidates = '["Candidato A", "Candidato B"]'
        signature = sign_election_config("1", "Elecciones 2026", original_candidates, self.admin_priv)

        tampered_candidates = '["Candidato A", "Candidato B", "Atacante Hacked"]'
        is_valid = verify_election_config("1", "Elecciones 2026", tampered_candidates, signature, self.admin_pub_key)

        self.assertFalse(is_valid)

    def test_addition_candidate_injection_in_config(self):
        """
        ADICIÓN: Añadir candidatos no autorizados a la lista de la BD invalida la firma de la ronda.
        test_addition_candidate_injection_in_config: Firma una configuración legítima y comprueba que
        añadir un candidato no autorizado a la lista invalida la firma (self.assertFalse(is_valid)
        """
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

        enc_vote, v_sig_a, enc_skey, sk_sig_a, _ = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        # Ambas firmas de Votante A deben ser rechazadas al verificarlas con la clave pública de Votante B
        self.assertFalse(
            verify_voter_signature(voter_b_pub_key, enc_vote, v_sig_a)
        )
        self.assertFalse(
            verify_session_key_signature(voter_b_pub_key, enc_skey, sk_sig_a)
        )


if __name__ == "__main__":
    unittest.main()