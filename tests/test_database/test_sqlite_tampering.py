import base64
import sqlite3

from flask import url_for

from app import app
from tests.base import SafeVoteBaseTest


class TestSQLiteTampering(SafeVoteBaseTest):
    """Pruebas de integridad frente a manipulación directa (manual) de las bases de datos SQLite."""

    # ------------------------------------------------------------------
    # 1. Ataques sobre auth.db
    # ------------------------------------------------------------------
    def test_sqlite_privilege_escalation_voter_to_admin_blocked(self):
        """AUTH.DB: Escalar manualmente el rol de un votante a 'admin' es bloqueado por firma CA inválida."""
        attacker_user, attacker_pass = "100100101@alumnos.uc3m.es", "PasswordAtacante1!"
        self._register_voter(attacker_user, attacker_pass)

        # Ataque manual en SQLite: cambiar rol a 'admin' sin firma válida de la CA
        with sqlite3.connect("auth.db") as conn:
            conn.execute("UPDATE users SET rol = 'admin' WHERE username = ?",
                         (attacker_user,))
            conn.commit()

        self._login(attacker_user, attacker_pass)
        resp = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])

        # Siguiendo las redirecciones, no debe mostrarse el panel de administración
        resp_follow = self.client.get("/admin", follow_redirects=True)
        html = resp_follow.data.decode("utf-8")
        self.assertNotIn("Panel del Administrador", html)
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)

    def test_sqlite_rogue_admin_injection_with_forged_signature_blocked(self):
        """AUTH.DB: Inyectar una fila nueva de admin con row_signature falsificada es rechazado en /admin."""
        seed_user, seed_pass = "100100102@alumnos.uc3m.es", "PasswordSeed123!"
        self._register_voter(seed_user, seed_pass)

        with sqlite3.connect("auth.db") as conn:
            salt_login, kdf_hash = conn.execute(
                "SELECT salt_login, kdf_hash FROM users WHERE username = ?",
                (seed_user,)
            ).fetchone()
            forged_sig = base64.b64encode(b"firma_falsa_de_ca_" * 16).decode(
                "utf-8")
            conn.execute(
                """
                INSERT INTO users (username, salt_login, kdf_hash, rol, row_signature)
                VALUES (?, ?, ?, 'admin', ?)
                """,
                ("rogue_admin", salt_login, kdf_hash, forged_sig),
            )
            conn.commit()

        self._login("rogue_admin", seed_pass)
        resp = self.client.get("/admin", follow_redirects=False)
        self.assertEqual(resp.status_code, 302)
        self.assertIn("/login", resp.headers["Location"])
        with self.client.session_transaction() as sess:
            self.assertNotIn("username", sess)

    # ------------------------------------------------------------------
    # 2. Ataques sobre config.db
    # ------------------------------------------------------------------
    def test_sqlite_config_round_rollback_blocks_voting(self):
        """CONFIG.DB: Alterar manualmente election_round rompe la firma de configuración y bloquea el voto."""
        voter_user, voter_pass = "100200201@alumnos.uc3m.es", "PasswordVotante1!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        # Ataque manual en SQLite: manipular el número de ronda sin poder refirmar
        with sqlite3.connect("config.db") as conn:
            conn.execute("UPDATE election_config SET value = '2' WHERE key = 'election_round'")
            conn.commit()

        self._login(voter_user, voter_pass)
        resp_get = self.client.get("/voter")
        html = resp_get.data.decode("utf-8")
        self.assertIn("Fallo de integridad en la ronda activa", html)

        # Incluso enviando un POST directo, el voto no se registra
        self.client.post("/voter", data={"candidate": "Candidato A"}, follow_redirects=True)
        with sqlite3.connect("votes.db") as conn_v:
            count = conn_v.execute(
                "SELECT COUNT(*) FROM user_encrypted_votes_signed_votes WHERE username = ?",
                (voter_user,),
            ).fetchone()[0]
        self.assertEqual(count, 0)

    def test_sqlite_config_title_tampering_blocks_voting(self):
        """CONFIG.DB: Modificar manualmente election_title tras iniciar la ronda invalida la firma."""
        voter_user, voter_pass = "100200202@alumnos.uc3m.es", "PasswordVotante2!"
        self._register_voter(voter_user, voter_pass)
        self._start_round(title="Ronda Legítima")

        with sqlite3.connect("config.db") as conn:
            conn.execute(
                "UPDATE election_config SET value = 'Ronda Manipulada' WHERE key = 'election_title'"
            )
            conn.commit()

        self._login(voter_user, voter_pass)
        resp = self.client.get("/voter")
        self.assertIn("Fallo de integridad en la ronda activa", resp.data.decode("utf-8"))

    # ------------------------------------------------------------------
    # 3. Ataques sobre votes.db
    # ------------------------------------------------------------------
    def test_sqlite_cross_round_vote_replay_rejected(self):
        """VOTES.DB: Reinyectar un voto legítimo de la Ronda 1 en la Ronda 2 falla al validar el AAD."""
        voter_user, voter_pass = "100300301@alumnos.uc3m.es", "PasswordVotante1!"
        self._register_voter(voter_user, voter_pass)
        self._start_round(title="Ronda 1")

        # Voto legítimo en Ronda 1
        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"})
        self._logout()

        # El atacante copia la fila real completa de votes.db
        with sqlite3.connect("votes.db") as conn_v:
            copied_row = conn_v.execute(
                """
                SELECT username, encrypted_vote, vote_signature,
                       encrypted_session_key, session_key_signature, aad
                FROM user_encrypted_votes_signed_votes
                WHERE username = ?
                """,
                (voter_user,),
            ).fetchone()
        self.assertIsNotNone(copied_row)

        # El admin inicia un nuevo proceso electoral (Ronda 2)
        self._login("admin", self.admin_pass)
        with app.test_request_context():
            new_process_url = url_for("new_election_process")
        self.client.post(new_process_url)
        self.client.post(
            "/admin",
            data={"election_title": "Ronda 2", "candidates[]": ["Candidato A", "Candidato B"]},
        )

        # Ataque manual en SQLite: reinyectar el voto de la Ronda 1 en la Ronda 2
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                """
                INSERT INTO user_encrypted_votes_signed_votes
                (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                copied_row,
            )
            conn_v.commit()

        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")
        self.assertEqual(resp_admin.status_code, 200)
        self.assertNotIn("Certificado y firmas verificados", html)
        self.assertNotIn("1 votos", html)

    def test_sqlite_vote_identity_swap_rejected(self):
        """VOTES.DB: Reasignar manualmente el voto válido de Alice a Bob falla en la verificación de firma."""
        alice, alice_pass = "100300302@alumnos.uc3m.es", "PasswordAlice123!"
        bob, bob_pass = "100300303@alumnos.uc3m.es", "PasswordBob123!"
        self._register_voter(alice, alice_pass)
        self._register_voter(bob, bob_pass)
        self._start_round()

        # Alice vota legítimamente
        self._login(alice, alice_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"})
        self._logout()

        # Ataque manual en SQLite: cambiar el propietario del voto de Alice a Bob
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                "UPDATE user_encrypted_votes_signed_votes SET username = ? WHERE username = ?",
                (bob, alice),
            )
            conn_v.commit()

        self._login("admin", self.admin_pass)
        html = self.client.get("/admin").data.decode("utf-8")
        self.assertIn("Firma de clave de sesión inválida", html)
        self.assertNotIn("1 votos", html)

    def test_sqlite_aad_timestamp_tampering_rejected(self):
        """VOTES.DB: Alterar el timestamp dentro del AAD rompe el tag de autenticación AES-GCM."""
        voter_user, voter_pass = "100300304@alumnos.uc3m.es", "PasswordVotante4!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato B"})
        self._logout()

        # Ataque manual en SQLite: alterar solo la fecha del AAD
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                "UPDATE user_encrypted_votes_signed_votes SET aad = ? WHERE username = ?",
                ("round_1|2099-12-31 23:59:59", voter_user),
            )
            conn_v.commit()

        self._login("admin", self.admin_pass)
        html = self.client.get("/admin").data.decode("utf-8")
        self.assertNotIn("Certificado y firmas verificados", html)
        self.assertNotIn("1 votos", html)

    def test_sqlite_ballot_stuffing_blocked_by_primary_key(self):
        """VOTES.DB: Insertar un segundo voto manual para el mismo usuario lanza sqlite3.IntegrityError."""
        voter_user, voter_pass = "100300305@alumnos.uc3m.es", "PasswordVotante5!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"})
        self._logout()

        with sqlite3.connect("votes.db") as conn_v:
            existing = conn_v.execute(
                """
                SELECT username, encrypted_vote, vote_signature,
                       encrypted_session_key, session_key_signature, aad
                FROM user_encrypted_votes_signed_votes
                WHERE username = ?
                """,
                (voter_user,),
            ).fetchone()

            with self.assertRaises(sqlite3.IntegrityError):
                conn_v.execute(
                    """
                    INSERT INTO user_encrypted_votes_signed_votes
                    (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    existing,
                )

    # ------------------------------------------------------------------
    # 4. Ataques sobre public_keys.db
    # ------------------------------------------------------------------
    def test_sqlite_public_key_certificate_swap_rejected(self):
        """PUBLIC_KEYS.DB: Sustituir el certificado de Alice por el de Bob es rechazado por el CN del X.509."""
        alice, alice_pass = "100400401@alumnos.uc3m.es", "PasswordAlice123!"
        bob, bob_pass = "100400402@alumnos.uc3m.es", "PasswordBob123!"
        self._register_voter(alice, alice_pass)
        self._register_voter(bob, bob_pass)
        self._start_round()

        # Alice vota legítimamente
        self._login(alice, alice_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"})
        self._logout()

        # Ataque manual en SQLite: sobrescribir el certificado de Alice con el certificado válido de Bob
        with sqlite3.connect("public_keys.db") as conn_pub:
            bob_cert = conn_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = ?", (bob,)
            ).fetchone()[0]
            conn_pub.execute(
                "UPDATE user_public_keys SET cert_pem = ? WHERE username = ?",
                (bob_cert, alice),
            )
            conn_pub.commit()

        self._login("admin", self.admin_pass)
        html = self.client.get("/admin").data.decode("utf-8")
        self.assertNotIn("Certificado y firmas verificados", html)
        self.assertNotIn("1 votos", html)

    # ------------------------------------------------------------------
    # 5. Casos límite adicionales de recuento, PKI y blobs en SQLite
    # ------------------------------------------------------------------
    def test_sqlite_orphaned_vote_missing_public_key_rejected_gracefully(
            self):
        """PUBLIC_KEYS.DB: Un voto huérfano sin certificado en public_keys.db es rechazado sin error 500."""
        voter_user, voter_pass = "100500501@alumnos.uc3m.es", "PasswordHuerfano1!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"})
        self._logout()

        # Simular borrado directo del certificado del votante en public_keys.db
        with sqlite3.connect("public_keys.db") as conn_pub:
            conn_pub.execute(
                "DELETE FROM user_public_keys WHERE username = ?",
                (voter_user,))
            conn_pub.commit()

        self._login("admin", self.admin_pass)
        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")
        self.assertEqual(resp_admin.status_code, 200)
        self.assertNotIn("Certificado y firmas verificados", html)
        self.assertNotIn("1 votos", html)

    def test_sqlite_corrupted_vote_and_signature_blobs_handled_gracefully(
            self):
        """VOTES.DB: Blobs corruptos o base64 inválido en votes.db no provocan error 500 en /admin."""
        voter_user, voter_pass = "100500502@alumnos.uc3m.es", "PasswordCorrupto2!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato B"})
        self._logout()

        # Corromper directamente encrypted_vote y vote_signature en votes.db
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute(
                """
                UPDATE user_encrypted_votes_signed_votes
                SET encrypted_vote = ?, vote_signature = ?
                WHERE username = ?
                """,
                ("%%%not_valid_base64%%%", "dHJ1bmNhdGVk", voter_user),
            )
            conn_v.commit()

        self._login("admin", self.admin_pass)
        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")
        self.assertEqual(resp_admin.status_code, 200)
        self.assertNotIn("Certificado y firmas verificados", html)
        self.assertNotIn("1 votos", html)

    def test_sqlite_revoked_voter_certificate_vote_rejected(self):
        """PKI / SQLITE: Si el certificado del votante está revocado, su voto es bloqueado o rechazado."""
        from datetime import datetime, timezone
        from crypto_utils import load_cert_from_pem

        voter_user, voter_pass = "100500503@alumnos.uc3m.es", "PasswordRevocado3!"
        self._register_voter(voter_user, voter_pass)
        self._start_round()

        # 1. Obtener el certificado y número de serie real desde public_keys.db
        with sqlite3.connect("public_keys.db") as conn_pub:
            row = conn_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = ?",
                (voter_user,),
            ).fetchone()
        self.assertIsNotNone(row)

        cert = load_cert_from_pem(row[0])  # <-- row[0], no row
        serial_str = str(cert.serial_number)

        # 2. Insertar directamente el serial_number en la tabla revoked_certificates de public_keys.db
        with sqlite3.connect("public_keys.db") as conn_pub:
            conn_pub.execute(
                "INSERT INTO revoked_certificates (serial_number, revoked_at) VALUES (?, ?)",
                (serial_str, datetime.now(timezone.utc).isoformat()),
            )
            conn_pub.commit()

        # 3. Intentar emitir el voto con el usuario revocado
        self._login(voter_user, voter_pass)
        self.client.post("/voter", data={"candidate": "Candidato A"},
                         follow_redirects=True)
        self._logout()

        # 4. El admin consulta el panel /admin y verifica que el voto revocado no se suma al recuento
        self._login("admin", self.admin_pass)
        resp_admin = self.client.get("/admin")
        html = resp_admin.data.decode("utf-8")
        self.assertEqual(resp_admin.status_code, 200)
        self.assertNotIn("1 votos", html)