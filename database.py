# database.py - En este archivo se definen las tablas que se usarán como base de datos en SQLLite
import sqlite3
import os

def init_databases():
    """Inicializa las 4 bases de datos SQLite requeridas con sus índices y tablas."""

    # 1. Base de datos de Autenticación (incluye firma de la CA sobre la fila del admin)
    with sqlite3.connect("auth.db") as conn_auth:
        conn_auth.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY, 
            salt_login TEXT NOT NULL,   -- Sal aleatoria de 16 bytes codificada en hexadecimal (única por usuario)
            kdf_hash TEXT NOT NULL,     -- KDF(salt_login||password)
            rol TEXT NOT NULL ,         -- "votante" o "admin"      Nota: Para que nadie con acceso a la bd se pueda hacer pasar por admin incluimos la firma
            row_signature TEXT
        );
        """)
        conn_auth.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(username);")
    # TODO en algun lugar de la app debe haber una manera de poder registrarse como usuario al principio
    #^^^implementado mediante la ruta @app.route('/register') en app.py y su
    # vista register.html
    # TODO en algun lugar de la app debe añadirse el admin ya que solo puede estar ese admin.
    # ^^^automatizado en app.py dentro de la función seed_default_users()
    
    # 2. Base de datos de Configuración Electoral (Ronda Activa)
    with sqlite3.connect("config.db") as conn_cfg:
        conn_cfg.execute("""
            CREATE TABLE IF NOT EXISTS election_config (
                key TEXT PRIMARY KEY, -- es una tabla que solo tiene un registro y es el numero de la convocatoria de votación global.
                value TEXT
            )
        """)
        # Insertar valor por defecto solo si no existe ya el registro
        conn_cfg.execute("""
            INSERT OR IGNORE INTO election_config (key, value) 
            VALUES ('election_round', '1')
        """)
        conn_cfg.execute("""
            INSERT OR IGNORE INTO election_config (key, value)
            VALUES ('election_active', '0')
        """)
        conn_cfg.execute("""
            INSERT OR IGNORE INTO election_config (key, value)
            VALUES ('election_title', '')
        """)
        conn_cfg.execute("""
            INSERT OR IGNORE INTO election_config (key, value)
            VALUES ('candidates', '[]')
        """)
        # INTEGRIDAD RONDA Y CANDIDATOS: Registro donde se almacena la firma del admin sobre election_round + election_title + candidates
        conn_cfg.execute("""
            INSERT OR IGNORE INTO election_config (key, value)
            VALUES ('election_signature', '')
        """)

    # 3. Base de datos de de Certificados X.509 (ie certs con Claves Públicas) y revocaciones 
    with sqlite3.connect("public_keys.db") as conn_pub:
        conn_pub.execute("""
        CREATE TABLE IF NOT EXISTS user_public_keys (
            username TEXT PRIMARY KEY, 
            cert_pem TEXT NOT NULL,         -- Clave pública serializada en texto plano ("-----BEGIN PUBLIC KEY-----")
            serial_number TEXT NOT NULL,    -- numero serial del certificado
            algorithm TEXT NOT NULL,        -- Algoritmo asimétrico utilizado (Ej: "RSA-2048")
            FOREIGN KEY (username) REFERENCES users(username)
        );
        """)
        conn_pub.execute("CREATE INDEX IF NOT EXISTS idx_pubkeys_user ON user_public_keys(username);")
       
        # Simulamos una CRL simplificada
        conn_pub.execute("""
        CREATE TABLE IF NOT EXISTS revoked_certificates (
            serial_number TEXT PRIMARY KEY,
            revoked_at TEXT NOT NULL
        );
        """)

    # 4. Base de datos de Claves Privadas
    with sqlite3.connect("private_keys.db") as conn_priv:
        conn_priv.execute("""
        CREATE TABLE IF NOT EXISTS user_private_keys (
            username TEXT PRIMARY KEY,
            encrypted_private_key_pem TEXT NOT NULL,    -- Clave privada cifrada serializada ("-----BEGIN ENCRYPTED PRIVATE KEY-----")
            algorithm TEXT NOT NULL,                    -- Algoritmo asimétrico utilizado (Ej: "RSA-2048")
            FOREIGN KEY (username) REFERENCES users(username)
        );
        """)
        conn_priv.execute("CREATE INDEX IF NOT EXISTS idx_privkeys_user ON user_private_keys(username);")

    # 5. Base de datos de Votos
    with sqlite3.connect("votes.db") as conn_votes:
        conn_votes.execute("""
        CREATE TABLE IF NOT EXISTS user_encrypted_votes_signed_votes (
            username TEXT PRIMARY KEY,             -- Votante (garantiza un único voto por usuario). 
            encrypted_vote TEXT NOT NULL,          -- E_k(voto)
            vote_signature TEXT NOT NULL,          -- Firma_votante(E_k(voto))
            encrypted_session_key TEXT NOT NULL,   -- E_kpubadmin(k)
            session_key_signature TEXT NOT NULL,   -- Firma_votante(E_kpubadmin(k))
            aad TEXT NOT NULL,                     -- Guardamos el AAD en texto plano aquí. De formato: round_<election_round><current_time_str>
            FOREIGN KEY (username) REFERENCES users(username)
        );
        """)

    print("Las bases de datos fueron creadas correctamente.")

if __name__ == "__main__":
    init_databases()