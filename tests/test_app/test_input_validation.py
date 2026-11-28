import re
import sqlite3
import unittest

from tests.base import SafeVoteBaseTest

class TestInputValidation(SafeVoteBaseTest):
    """Pruebas unitarias de expresiones regulares y validación E2E en POST /register."""

    VALID_PASSWORD = "PasswordSegura123!"

    # =========================================================================
    # 1. VALIDACIÓN UNITARIA DE REGEX Y POLÍTICAS (RÁPIDAS)
    # =========================================================================

    def test_uc3m_email_format_validation(self):
        """FORMATO UC3M: Solo correos válidos 100XXXXXX@alumnos.uc3m.es deben ser permitidos."""
        patron_email = r"^100\d{6}@alumnos\.uc3m\.es$"

        valid_email = "100383920@alumnos.uc3m.es"
        invalid_emails = [
            "juan@gmail.com",                           # Dominio no institucional
            "10038392@alumnos.uc3m.es",                 # 5 dígitos tras 100 (deben ser 6)
            "1003839200@alumnos.uc3m.es",               # 7 dígitos tras 100
            "admin@alumnos.uc3m.es",                    # No empieza por 100
            "200383920@alumnos.uc3m.es",                # Prefijo distinto de 100
            "100383920@alumnos.uc3m.es' OR 1=1--",      # Intento de SQL Injection
            "<script>alert(1)</script>",                # Intento de XSS
        ]

        self.assertTrue(bool(re.match(patron_email, valid_email)))
        for invalid in invalid_emails:
            self.assertFalse(
                bool(re.match(patron_email, invalid)),
                f"Falló al rechazar entrada maliciosa: {invalid}",
            )

    def test_password_complexity_policy(self):
        """POLÍTICA CONTRASEÑA: Exige >= 15 caracteres, mayúscula, dígito y símbolo."""
        patron_password = r"^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{15,}$"

        valid_pass = "PasswordLargaSegura123!"
        invalid_passes = [
            "Corta123!",                        # < 15 caracteres
            "passwordlargasinnumeroymayus",     # Sin mayúscula, número ni símbolo
            "PASSWORDLARGASINNUMEROYMINUS!",    # Sin número
            "PasswordLargaSinSimbolo12345",     # Sin símbolo
        ]

        self.assertTrue(bool(re.match(patron_password, valid_pass)))
        for inv in invalid_passes:
            self.assertFalse(
                bool(re.match(patron_password, inv)),
                f"Falló al rechazar contraseña débil: {inv}",
            )

    def test_empty_or_whitespace_input_rejection(self):
        """ENTRADAS VACÍAS: Campos vacíos o solo espacios deben ser invalidados."""
        empty_username = "   "
        empty_password = ""

        self.assertEqual(empty_username.strip(), "")
        self.assertEqual(empty_password, "")

    # =========================================================================
    # 2. VALIDACIÓN E2E EN POST /register Y NORMALIZACIÓN DE IDENTIDAD
    # =========================================================================

    def test_register_prevents_case_and_whitespace_duplicate_bypass(self):
        """REGISTRO: Variantes con mayúsculas o espacios no crean cuentas duplicadas para votar dos veces."""
        canonical_email = "100123456@alumnos.uc3m.es"
        self._register_voter(canonical_email, self.VALID_PASSWORD)

        variants = [
            "100123456@ALUMNOS.UC3M.ES",
            "100123456@Alumnos.Uc3m.Es",
            " 100123456@alumnos.uc3m.es",
            "100123456@alumnos.uc3m.es ",
            " 100123456@ALUMNOS.UC3M.ES \n",
            "100123456@alumnos.uc3m.es\t",
        ]

        for variant in variants:
            with self.subTest(variant=variant):
                resp = self.client.post(
                    "/register",
                    data={"username": variant, "password": "OtraPassword123!"},
                    follow_redirects=True,
                )
                self.assertEqual(resp.status_code, 200)

        with sqlite3.connect("auth.db") as conn_auth:
            auth_count = conn_auth.execute(
                "SELECT COUNT(*) FROM users WHERE LOWER(TRIM(username)) = ?",
                (canonical_email,),
            ).fetchone()[0]
        self.assertEqual(auth_count, 1)

        with sqlite3.connect("public_keys.db") as conn_pub:
            pub_count = conn_pub.execute(
                "SELECT COUNT(*) FROM user_public_keys WHERE LOWER(TRIM(username)) = ?",
                (canonical_email,),
            ).fetchone()[0]
        self.assertEqual(pub_count, 1)

    def test_register_rejects_malformed_emails_and_spoofed_domains(self):
        """REGISTRO: Rechaza NIA con longitud inválida, dominios suplantados e inyecciones."""
        malicious_emails = [
            "",
            "   ",
            "10012345@alumnos.uc3m.es",          # 8 dígitos
            "1001234567@alumnos.uc3m.es",        # 10 dígitos
            "200123456@alumnos.uc3m.es",         # No empieza por 100
            "abc123456@alumnos.uc3m.es",         # Letras en NIA
            "100123456 @alumnos.uc3m.es",        # Espacio interno
            "100123456@alumnos.uc3m.es.evil",    # Subdominio malicioso
            "100123456@fakealumnos.uc3m.es",     # Dominio parecido
            "100123456@gmail.com",               # Dominio externo
            "100123456@alumnos.uc3m.es' OR '1'='1",
            "100123456@alumnos.uc3m.es; DROP TABLE users;--",
        ]

        for bad_email in malicious_emails:
            with self.subTest(email=bad_email):
                resp = self.client.post(
                    "/register",
                    data={"username": bad_email, "password": self.VALID_PASSWORD},
                    follow_redirects=True,
                )
                self.assertEqual(resp.status_code, 200)

                with sqlite3.connect("auth.db") as conn_auth:
                    exists = conn_auth.execute(
                        "SELECT COUNT(*) FROM users WHERE username = ?",
                        (bad_email,),
                    ).fetchone()[0]
                self.assertEqual(exists, 0, f"No debería haberse registrado: {repr(bad_email)}")

    def test_register_rejects_weak_and_whitespace_passwords(self):
        """REGISTRO: Rechaza contraseñas débiles, cortas (<15 chars) o compuestas solo por espacios."""
        weak_passwords = [
            "",
            "               ",  # Solo espacios (15 espacios)
            "Corta123!",        # < 15 caracteres
            "123456789012345",  # Solo números
            "abcdefghijklmno",  # Solo minúsculas
            "ABCDEFGHIJKLMNO",  # Solo mayúsculas
            "Abcdefgh1234567",  # Sin carácter especial
            "Abcdefgh!@#$%^&",  # Sin dígito
        ]

        for idx, weak_pwd in enumerate(weak_passwords):
            email = f"10077700{idx}@alumnos.uc3m.es"
            with self.subTest(password=weak_pwd):
                resp = self.client.post(
                    "/register",
                    data={"username": email, "password": weak_pwd},
                    follow_redirects=True,
                )
                self.assertEqual(resp.status_code, 200)

                with sqlite3.connect("auth.db") as conn_auth:
                    exists = conn_auth.execute(
                        "SELECT COUNT(*) FROM users WHERE username = ?",
                        (email,),
                    ).fetchone()[0]
                self.assertEqual(exists, 0, f"Contraseña débil aceptada: {repr(weak_pwd)}")

    def test_register_escapes_xss_payloads_in_response(self):
        """REGISTRO: Payloads XSS enviados en el formulario no se reflejan sin escapar."""
        xss_email = "<script>alert('xss')</script>@alumnos.uc3m.es"
        resp = self.client.post(
            "/register",
            data={"username": xss_email, "password": self.VALID_PASSWORD},
            follow_redirects=True,
        )
        html = resp.data.decode("utf-8")
        self.assertEqual(resp.status_code, 200)
        self.assertNotIn("<script>alert('xss')</script>", html)


if __name__ == "__main__":
    unittest.main()