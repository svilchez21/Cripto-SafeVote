import os
import shutil
import tempfile
import unittest

from app import app, init_databases, seed_default_users

class SafeVoteBaseTest(unittest.TestCase):
    """Clase base con entorno aislado y helpers comunes para tests E2E y de BD."""

    def setUp(self):
        self.orig_cwd = os.getcwd()
        self.test_dir = tempfile.mkdtemp(prefix="safevote_test_")
        os.chdir(self.test_dir)

        real_pki = os.path.join(self.orig_cwd, "pki")
        if os.path.exists(real_pki):
            shutil.copytree(real_pki, os.path.join(self.test_dir, "pki"))

        init_databases()
        seed_default_users()

        app.config["TESTING"] = True
        self.client = app.test_client()
        self.admin_pass = os.environ.get("ADMIN_PASSWORD", "Ad67c. 2-vF4 lkDt7 w#FbD")

    def tearDown(self):
        os.chdir(self.orig_cwd)
        shutil.rmtree(self.test_dir, ignore_errors=True)

    # --- Helpers compartidos ---
    def _register_voter(self, username, password):
        return self.client.post("/register", data={"username": username, "password": password})

    def _login(self, username, password):
        return self.client.post("/login", data={"username": username, "password": password})

    def _logout(self):
        return self.client.get("/logout")

    def _start_round(self, title="Elecciones Claustro 2026", candidates=None):
        if candidates is None:
            candidates = ["Candidato A", "Candidato B"]
        self._login("admin", self.admin_pass)
        self.client.post("/admin", data={"election_title": title, "candidates[]": candidates})
        self._logout()