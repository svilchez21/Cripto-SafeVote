import sqlite3
import unittest

from crypto_utils import (
    encrypt_vote,
    extract_public_key_from_cert,
    generate_rsa_keypair,
    load_cert_from_pem,
)
from tests.base import SafeVoteBaseTest


class TestFlaskRoutesRBAC(SafeVoteBaseTest):

    # =========================================================================
    # 1. CONTROL DE ACCESO Y RBAC
    # =========================================================================

    def test_unauthenticated_access_redirection(self):
        """FLASK: Un usuario no autenticado al intentar entrar en /voter o /admin debe ser redirigido."""
        response_voter = self.client.get("/voter", follow_redirects=False)
        self.assertEqual(response_voter.status_code, 302)
        self.assertIn("/login", response_voter.headers["Location"])

        response_admin = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(response_admin.status_code, 302)
        self.assertIn("/login", response_admin.headers["Location"])

    def test_rbac_voter_redirected_from_admin_endpoint(self):
        """RBAC: Un usuario con rol 'votante' no debe poder acceder al panel de administración."""
        with self.client.session_transaction() as sess:
            sess["username"] = "100123456@alumnos.uc3m.es"
            sess["rol"] = "votante"

        response = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(response.status_code, 302)
        self.assertIn("/login", response.headers["Location"])

    # =========================================================================
    # 2. FLUJOS END-TO-END (E2E) CONTRA APP.PY Y SQLITE AISLADO
    # =========================================================================

    def test_e2e_login_rejects_sql_injection_payload(self):
        """E2E FLASK: POST /login rechaza payloads de SQL Injection sin iniciar sesión."""
        response = self.client.post(
            "/login",
            data={
                "username": "100123456@alumnos.uc3m.es' OR '1'='1",
                "password": "CualquierPassword123!",
            },
            follow_redirects=True,
        )
        self.assertEqual(response.status_code, 200)
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)

    def test_e2e_register_login_vote_and_prevent_double_voting(self):
        """E2E COMPLETO: Registro -> Activación ronda por admin -> Voto en /voter -> Bloqueo 2º voto."""
        voter_user = "100456789@alumnos.uc3m.es"
        voter_pass = "PasswordSeguraUC3M123!"

        # 1. Registrar votante vía POST /register
        resp_reg = self.client.post(
            "/register",
            data={"username": voter_user, "password": voter_pass},
            follow_redirects=True,
        )
        self.assertEqual(resp_reg.status_code, 200)

        # 2. Iniciar sesión como admin y activar ronda electoral vía POST /admin
        self._login("admin", self.admin_pass)
        resp_cfg = self.client.post(
            "/admin",
            data={
                "election_title": "Delegado de Curso 2026",
                "candidates[]": ["Candidato A", "Candidato B"],
            },
            follow_redirects=True,
        )
        self.assertEqual(resp_cfg.status_code, 200)
        self._logout()

        # 3. Iniciar sesión como votante y emitir voto legítimo en POST /voter
        self._login(voter_user, voter_pass)
        resp_vote_1 = self.client.post(
            "/voter",
            data={"candidate": "Candidato A"},
            follow_redirects=True,
        )
        self.assertEqual(resp_vote_1.status_code, 200)

        with sqlite3.connect("votes.db") as conn_v:
            count = conn_v.execute(
                "SELECT COUNT(*) FROM user_encrypted_votes_signed_votes WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]
        self.assertEqual(count, 1)

        # 4. Intentar votar una segunda vez (Anti-doble voto en capa aplicación)
        resp_vote_2 = self.client.post(
            "/voter",
            data={"candidate": "Candidato B"},
            follow_redirects=True,
        )
        self.assertEqual(resp_vote_2.status_code, 200)

        with sqlite3.connect("votes.db") as conn_v:
            count_after = conn_v.execute(
                "SELECT COUNT(*) FROM user_encrypted_votes_signed_votes WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]
        self.assertEqual(count_after, 1)

    def test_e2e_admin_tally_rejects_spoofed_voter_signature(self):
        """E2E RECUENTO: Si en votes.db hay un voto firmado por otro usuario (spoofing), GET /admin lo rechaza."""
        victim_user = "100111222@alumnos.uc3m.es"
        victim_pass = "VictimPassword123!"

        # 1. Registrar víctima legítima y activar ronda electoral
        self._register_voter(victim_user, victim_pass)
        self._start_round(title="Elecciones Rectorado")

        # 2. Extraer clave pública del admin y generar un atacante externo con otra clave privada
        with sqlite3.connect("public_keys.db") as conn_pub:
            admin_cert_pem = conn_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = 'admin'"
            ).fetchone()[0]
        admin_pub_key = extract_public_key_from_cert(load_cert_from_pem(admin_cert_pem))

        attacker_priv, _, _ = generate_rsa_keypair("AttackerPass123!")

        # El atacante cifra un voto pero lo firma con SU clave privada haciéndose pasar por victim_user
        enc_vote, fake_v_sig, enc_skey, fake_sk_sig, aad = encrypt_vote(
            "Candidato B", admin_pub_key, attacker_priv, election_round=1
        )
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                """
                INSERT INTO user_encrypted_votes_signed_votes
                (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (victim_user, enc_vote, fake_v_sig, enc_skey, fake_sk_sig, aad),
            )
            conn_v.commit()

        # 3. El admin accede a /admin para realizar el recuento y auditoría
        self._login("admin", self.admin_pass)
        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")
        self.assertEqual(resp_admin.status_code, 200)
        self.assertIn("Firma de clave de sesión inválida", html)

    def test_e2e_admin_tally_valid_votes_counted_accurately(self):
        """E2E RECUENTO POSITIVO: 2 votantes legítimos votan y GET /admin descifra y suma correctamente."""
        voter1, pass1 = "100200301@alumnos.uc3m.es", "PasswordVotante1!"
        voter2, pass2 = "100200302@alumnos.uc3m.es", "PasswordVotante2!"

        # 1. Registrar ambos votantes y activar la ronda electoral
        self._register_voter(voter1, pass1)
        self._register_voter(voter2, pass2)
        self._start_round(
            title="Elecciones Claustro 2026",
            candidates=["Candidato Alpha", "Candidato Beta"],
        )

        # 2. Votan los dos usuarios por candidatos distintos
        self._login(voter1, pass1)
        self.client.post("/voter", data={"candidate": "Candidato Alpha"})
        self._logout()

        self._login(voter2, pass2)
        self.client.post("/voter", data={"candidate": "Candidato Beta"})
        self._logout()

        # 3. Admin consulta el recuento en /admin
        self._login("admin", self.admin_pass)
        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")

        self.assertEqual(resp_admin.status_code, 200)
        self.assertIn("Candidato Alpha", html)
        self.assertIn("Candidato Beta", html)
        self.assertNotIn("Firma de clave de sesión inválida", html)
        self.assertNotIn("Firma del voto inválida", html)

    def test_e2e_voter_rejects_manipulated_candidate(self):
        """E2E INTEGRIDAD: Enviar por POST un candidato que no existe en la ronda activa no se guarda en votes.db."""
        voter_user, voter_pass = "100300400@alumnos.uc3m.es", "PasswordSegura123!"

        self._register_voter(voter_user, voter_pass)
        self._start_round(title="Ronda Oficial")

        self._login(voter_user, voter_pass)
        resp = self.client.post(
            "/voter",
            data={"candidate": "Candidato Inventado Malicioso"},
            follow_redirects=True,
        )
        self.assertEqual(resp.status_code, 200)

        with sqlite3.connect("votes.db") as conn_v:
            count = conn_v.execute(
                "SELECT COUNT(*) FROM user_encrypted_votes_signed_votes WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_e2e_voter_blocked_when_no_active_round_or_tampered_config(self):
        """E2E INTEGRIDAD CONFIG: No se puede votar sin ronda activa ni si config.db fue manipulada."""
        voter_user, voter_pass = "100500600@alumnos.uc3m.es", "PasswordSegura123!"

        self._register_voter(voter_user, voter_pass)

        # Caso A: Intento de voto antes de que el admin configure ninguna ronda
        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"}, follow_redirects=True)
        with sqlite3.connect("votes.db") as conn_v:
            self.assertEqual(
                conn_v.execute("SELECT COUNT(*) FROM user_encrypted_votes_signed_votes").fetchone()[0],
                0,
            )
        self._logout()

        # Caso B: Admin crea ronda, pero un atacante manipula config.db rompiendo la firma
        self._start_round(title="Ronda Legitima")

        with sqlite3.connect("config.db") as conn_c:
            conn_c.execute(
                "UPDATE election_config SET value = ? WHERE key = 'candidates'",
                ('["Candidato A", "Atacante Inyectado"]',),
            )
            conn_c.commit()

        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"}, follow_redirects=True)
        with sqlite3.connect("votes.db") as conn_v:
            self.assertEqual(
                conn_v.execute("SELECT COUNT(*) FROM user_encrypted_votes_signed_votes").fetchone()[0],
                0,
            )

    def test_e2e_register_rejects_duplicate_user_without_overwriting(self):
        """E2E REGISTRO: Intentar registrar un correo ya existente no sobrescribe su hash ni su certificado."""
        voter_user = "100700800@alumnos.uc3m.es"
        original_pass = "PasswordOriginal123!"
        hijack_pass = "PasswordAtacante999!"

        self._register_voter(voter_user, original_pass)

        with sqlite3.connect("public_keys.db") as conn_pub:
            original_cert = conn_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]

        # Intento de re-registro con otra contraseña
        self._register_voter(voter_user, hijack_pass)

        with sqlite3.connect("public_keys.db") as conn_pub:
            current_cert = conn_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]
        self.assertEqual(
            original_cert,
            current_cert,
            "El certificado original no debe sobrescribirse.",
        )

        # La contraseña del atacante no debe permitir iniciar sesión
        self._login(voter_user, hijack_pass)
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)

    def test_e2e_logout_clears_session_and_blocks_protected_routes(self):
        """E2E SESIÓN: Tras /logout la sesión queda vacía y /voter vuelve a redirigir a /login."""
        voter_user, voter_pass = "100800900@alumnos.uc3m.es", "PasswordSegura123!"

        self._register_voter(voter_user, voter_pass)
        self._login(voter_user, voter_pass)

        with self.client.session_transaction() as sess:
            self.assertEqual(sess.get("username"), voter_user)

        self._logout()

        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)
            self.assertNotIn("rol", sess)

        resp = self.client.get("/voter", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

    # =========================================================================
    # 3. CASOS LÍMITE DE RUTAS, CICLO DE VIDA Y ENTRADAS EN FLASK
    # =========================================================================

    def test_e2e_admin_cannot_cast_vote_on_voter_endpoint(self):
        """E2E RBAC: Un usuario 'admin' autenticado no debe poder emitir votos en /voter."""
        self._start_round(title="Elección Restringida")
        self._login("admin", self.admin_pass)

        resp_get = self.client.get("/voter", follow_redirects=False)
        self.assertIn(resp_get.status_code, (302, 403))

        self.client.post("/voter", data={"candidate": "Candidato A"},
                         follow_redirects=True)
        with sqlite3.connect("votes.db") as conn_v:
            count = conn_v.execute(
                "SELECT COUNT(*) FROM user_encrypted_votes_signed_votes WHERE username = 'admin'"
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_e2e_multi_round_lifecycle_allows_new_vote_and_rejects_round1_replay(
            self):
        """E2E CICLO DE VIDA: Votar en Ronda 1 -> Nueva ronda (Ronda 2) -> Votar en Ronda 2 y rechazar replay."""
        voter_user, voter_pass = "100900101@alumnos.uc3m.es", "PasswordRondas123!"
        self._register_voter(voter_user, voter_pass)

        # Ronda 1: activar, votar y cerrar sesión
        self._start_round(title="Ronda 1",
                          candidates=["Candidato A", "Candidato B"])
        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"},
                         follow_redirects=True)
        self._logout()

        # Capturar fila cifrada de Ronda 1 antes de iniciar Ronda 2
        with sqlite3.connect("votes.db") as conn_v:
            round1_row = conn_v.execute(
                """
                SELECT username, encrypted_vote, vote_signature,
                       encrypted_session_key, session_key_signature, aad
                FROM user_encrypted_votes_signed_votes
                WHERE username = ?
                """,
                (voter_user,),
            ).fetchone()
        self.assertIsNotNone(round1_row)

        # Iniciar Ronda 2 (reemplaza el voto previo del usuario en la nueva ronda o abre nuevo proceso)
        self._start_round(title="Ronda 2",
                          candidates=["Candidato A", "Candidato B"])
        self._login(voter_user, voter_pass)
        resp_r2 = self.client.post("/voter",
                                   data={"candidate": "Candidato B"},
                                   follow_redirects=True)
        self.assertEqual(resp_r2.status_code, 200)
        self._logout()

        # Reinyectar el voto antiguo de Ronda 1 y comprobar que /admin no lo acepta como válido
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                """
                INSERT OR REPLACE INTO user_encrypted_votes_signed_votes
                (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                round1_row,
            )
            conn_v.commit()

        self._login("admin", self.admin_pass)
        html = self.client.get("/admin").data.decode("utf-8")
        self.assertEqual(200, self.client.get("/admin").status_code)
        self.assertNotIn("Candidato A: 1", html)

    def test_e2e_admin_rejects_invalid_round_configurations(self):
        """E2E VALIDACIÓN CONFIG: Títulos vacíos, menos de 2 candidatos o duplicados no activan ronda válida."""
        valid_title = "Ronda Válida Inicial"
        valid_candidates = ["Candidato A", "Candidato B"]
        self._start_round(title=valid_title, candidates=valid_candidates)

        self._login("admin", self.admin_pass)

        invalid_payloads = [
            {"election_title": "",
             "candidates[]": ["Candidato A", "Candidato B"]},
            {"election_title": "   ",
             "candidates[]": ["Candidato A", "Candidato B"]},
            {"election_title": "Ronda Un Candidato",
             "candidates[]": ["Candidato Único"]},
            {"election_title": "Ronda Duplicados",
             "candidates[]": ["Candidato A", "Candidato A"]},
        ]

        for payload in invalid_payloads:
            resp = self.client.post("/admin", data=payload,
                                    follow_redirects=True)
            self.assertEqual(resp.status_code, 200)

        with sqlite3.connect("config.db") as conn_c:
            rows = conn_c.execute(
                "SELECT key, value FROM election_config").fetchall()
        config_map = dict(rows)
        self.assertNotIn(config_map.get("election_title"),
                         ("   ", "Ronda Un Candidato", "Ronda Duplicados"))
        self.assertNotIn('["Candidato Único"]',
                         config_map.get("candidates", ""))

    def test_e2e_xss_payload_in_election_config_is_escaped(self):
        """E2E SEGURIDAD WEB: Payloads XSS en título o candidatos se escapan en /voter y /admin."""
        xss_payload = "<script>alert('xss')</script>"
        voter_user, voter_pass = "100900102@alumnos.uc3m.es", "PasswordXSS123!"
        self._register_voter(voter_user, voter_pass)

        self._start_round(title=f"Elección {xss_payload}",
                          candidates=[xss_payload, "Candidato B"])

        self._login(voter_user, voter_pass)
        voter_html = self.client.get("/voter").data.decode("utf-8")
        self.assertNotIn(xss_payload, voter_html)
        self.assertIn("&lt;script&gt;", voter_html)
        self._logout()

        self._login("admin", self.admin_pass)
        admin_html = self.client.get("/admin").data.decode("utf-8")
        self.assertNotIn(xss_payload, admin_html)
        self.assertIn("&lt;script&gt;", admin_html)

    def test_e2e_login_rejects_wrong_password_and_unknown_user(self):
        """E2E AUTH: Contraseña incorrecta o usuario inexistente no inician sesión."""
        voter_user, voter_pass = "100900103@alumnos.uc3m.es", "PasswordValida123!"
        self._register_voter(voter_user, voter_pass)

        # Contraseña incorrecta
        self._login(voter_user, "PasswordIncorrecta123!")
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)

        # Usuario inexistente
        self._login("100999888@alumnos.uc3m.es", "CualquierClave123!")
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)


if __name__ == "__main__":
    unittest.main()