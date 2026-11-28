import unittest
from crypto_utils import generate_salt, hash_password, verify_password


class TestPasswordsPBKDF2(unittest.TestCase):

    def test_password_hashing_and_verification(self):
        """Valida el correcto funcionamiento de PBKDF2 con SHA-256 y 600k iteraciones."""
        password = "MiPasswordSegura123!"
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)

        self.assertTrue(verify_password(pwd_hash, password, salt))

    def test_safe_failure_on_incorrect_credentials(self):
        """Demuestra que la autenticación falla de forma segura con contraseñas incorrectas."""
        password = "MiPasswordSegura123!"
        wrong_password = "PasswordIncorr123!"
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)

        self.assertFalse(verify_password(pwd_hash, wrong_password, salt))

    def test_mutation_pbkdf2_stored_hash(self):
        """MUTACIÓN: Mutar 1 caracter del Hash Base64 de la contraseña debe hacer fallar la autenticación."""
        password = "PasswordSegura123!"
        salt = generate_salt()
        pwd_hash = hash_password(password, salt)

        mutated_hash = pwd_hash[:-1] + ("A" if pwd_hash[-1] != "A" else "B")

        self.assertFalse(verify_password(mutated_hash, password, salt))

    def test_salt_uniqueness_prevents_rainbow_tables(self):
        """UNICIDAD DE SALT: Dos contraseñas idénticas generan hashes distintos por la sal aleatoria."""
        same_password = "PasswordComun123!"
        salt1 = generate_salt()
        salt2 = generate_salt()

        self.assertEqual(len(salt1), 16)
        self.assertNotEqual(salt1, salt2)

        hash1 = hash_password(same_password, salt1)
        hash2 = hash_password(same_password, salt2)

        self.assertNotEqual(hash1, hash2, "Dos salts distintos no deben generar el mismo hash almacenado.")


if __name__ == "__main__":
    unittest.main()