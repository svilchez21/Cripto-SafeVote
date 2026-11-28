import unittest
import base64
from crypto_utils import generate_rsa_keypair, encrypt_vote, decrypt_vote


class TestSymmetricGCM(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.admin_priv, cls.admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
        cls.voter_priv, _, _ = generate_rsa_keypair("VoterPass123!")

    def test_negative_aes_gcm_tamper_fails_safe(self):
        """PRUEBA NEGATIVA: Modificar el criptograma o Tag GCM debe lanzar ValueError en decrypt_vote."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_payload = bytearray(base64.b64decode(enc_vote))
        raw_payload[-1] ^= 0xFF
        tampered_enc_vote = base64.b64encode(raw_payload).decode("utf-8")

        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(tampered_enc_vote, enc_skey, aad, self.admin_priv, current_round="1")
        self.assertIn("Firma inválida al verificar o datos AAD manipulados", str(ctx.exception))

    def test_mutation_single_bit_flip_in_ciphertext(self):
        """MUTACIÓN: Invertir 1 solo bit en el voto cifrado AES-GCM debe invalidar el Tag GCM."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_bytes = bytearray(base64.b64decode(enc_vote))
        raw_bytes[0] ^= 0x01
        mutated_enc_vote = base64.b64encode(raw_bytes).decode("utf-8")

        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(mutated_enc_vote, enc_skey, aad, self.admin_priv, current_round="1")
        self.assertIn("Firma inválida al verificar o datos AAD manipulados", str(ctx.exception))

    def test_deletion_gcm_tag_removed(self):
        """SUPRESIÓN: Eliminar los 16 bytes del Tag GCM debe impedir el descifrado del voto."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_bytes = base64.b64decode(enc_vote)
        truncated_enc_vote = base64.b64encode(raw_bytes[:-16]).decode("utf-8")

        with self.assertRaises(ValueError):
            decrypt_vote(truncated_enc_vote, enc_skey, aad, self.admin_priv, current_round="1")

    def test_deletion_nonce_truncated(self):
        """SUPRESIÓN: Eliminar los 12 bytes del Nonce debe provocar un fallo seguro por payload corto."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_bytes = base64.b64decode(enc_vote)
        no_nonce_enc_vote = base64.b64encode(raw_bytes[12:]).decode("utf-8")

        with self.assertRaises(ValueError):
            decrypt_vote(no_nonce_enc_vote, enc_skey, aad, self.admin_priv, current_round="1")

    def test_addition_garbage_bytes_to_ciphertext(self):
        """ADICIÓN: Inyectar 32 bytes basura al final del criptograma debe invalidar la autenticidad."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        raw_bytes = base64.b64decode(enc_vote)
        extended_enc_vote = base64.b64encode(raw_bytes + b"\x00" * 32).decode("utf-8")

        with self.assertRaises(ValueError):
            decrypt_vote(extended_enc_vote, enc_skey, aad, self.admin_priv, current_round="1")

    def test_negative_inter_round_replay_attack(self):
        """PRUEBA NEGATIVA: Un voto de la ronda 1 debe ser rechazado en la ronda 2."""
        enc_vote, _, enc_skey, _, aad_round1 = encrypt_vote(
            "candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(enc_vote, enc_skey, aad_round1, self.admin_priv, current_round="2")
        self.assertIn("Replay Attack: El voto pertenece a una ronda electoral pasada", str(ctx.exception))

    def test_deletion_aad_round_prefix_removed(self):
        """SUPRESIÓN: Borrar el prefijo 'round_N' del AAD debe ser detectado como manipulado."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        parts = aad.split("|")
        truncated_aad = parts[1] if len(parts) > 1 else "invalid"

        with self.assertRaises(ValueError):
            decrypt_vote(enc_vote, enc_skey, truncated_aad, self.admin_priv, current_round="1")

    def test_addition_unauthorized_field_to_aad(self):
        """ADICIÓN: Inyectar parámetros extra al AAD ('round_1|timestamp|INJECTED') debe romper la verificación GCM."""
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )

        injected_aad = f"{aad}|HACKED_DATA_FIELD"

        with self.assertRaises(ValueError):
            decrypt_vote(enc_vote, enc_skey, injected_aad, self.admin_priv, current_round="1")

    def test_cross_voter_ciphertext_session_key_mismatch(self):
        """MEZCLA DE PAQUETES: Combinar el enc_vote de un votante con la enc_skey de otro debe fallar."""
        voter2_priv, _, _ = generate_rsa_keypair("Voter2Pass123!")

        enc_vote_1, _, _, _, aad_1 = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv, election_round=1
        )
        _, _, enc_skey_2, _, _ = encrypt_vote(
            "Candidato B", self.admin_pub_pem, voter2_priv, election_round=1
        )

        with self.assertRaises(ValueError) as ctx:
            decrypt_vote(enc_vote_1, enc_skey_2, aad_1, self.admin_priv, current_round="1")
        self.assertIn("Firma inválida al verificar o datos AAD manipulados", str(ctx.exception))

    def test_positive_encrypt_and_decrypt_vote_roundtrip(self):
        """FLUJO POSITIVO: Cifrar y descifrar un voto legítimo devuelve exactamente el candidato original."""
        original_vote = "Candidato A"
        enc_vote, _, enc_skey, _, aad = encrypt_vote(
            original_vote, self.admin_pub_pem, self.voter_priv,
            election_round=1
        )

        decrypted_vote = decrypt_vote(enc_vote, enc_skey, aad, self.admin_priv,
                                      current_round="1")
        self.assertEqual(decrypted_vote, original_vote)

    def test_semantic_security_non_deterministic_encryption(self):
        """SEGURIDAD SEMÁNTICA: Cifrar el mismo candidato dos veces produce criptogramas y claves de sesión distintas."""
        enc_vote_1, _, enc_skey_1, _, _ = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv,
            election_round=1
        )
        enc_vote_2, _, enc_skey_2, _, _ = encrypt_vote(
            "Candidato A", self.admin_pub_pem, self.voter_priv,
            election_round=1
        )

        self.assertNotEqual(enc_vote_1, enc_vote_2,
                            "El Nonce aleatorio de AES-GCM debe producir criptogramas distintos.")
        self.assertNotEqual(enc_skey_1, enc_skey_2,
                            "El padding RSA-OAEP y la clave efímera deben variar en cada voto.")

if __name__ == "__main__":
    unittest.main()