# app.py - Es el puente entre la interfaz visual (las plantillas HTML), 
# la lógica de negocio, las bases de datos SQLite, PKI y criptografía.
import os
import re
import sqlite3  # conecta con los archivos de base de datos SQLite
import base64  # codificar datos binarios en texto legibe + viceversa
import json
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash)  # Para instanciar la aplicación web,
# + renderizar HTML de la carpeta templates/, redirigir al usuario a otras
# páginas/rutas...
from database import init_databases
from ca_utils import (
    get_or_create_root_ca,
    issue_user_certificate_pem,
    sign_admin_row,
    verify_admin_row,
    validate_voter_certificate,
    validate_admin_certificate,
)
from crypto_utils import (  # Importa las funciones criptográficas de apoyo (
    # KDF, generación RSA, cifrado/descifrado AES-GCM, verificación de firmas, etc.).
    generate_salt,
    hash_password,
    verify_password,
    generate_rsa_keypair,
    load_private_key_from_pem,
    # load_public_key_from_pem,
    load_cert_from_pem,
    extract_public_key_from_cert,
    encrypt_vote,
    decrypt_vote,
    verify_voter_signature,
    verify_session_key_signature,
    sign_election_config,
    verify_election_config
)

app = Flask(__name__)  # Crea la instancia principal del servidor web Flask.


# secret_key se usa para tomar el HMAC de la cookie de un usuario. garantiza que el usuario
# no pueda manipular el contenido de la sesión (por ejemplo, cambiar su rol de "votante" a
# "admin" en el navegador) porque, si lo hace, la firma matemática dejará de ser válida y
# Flask invalidará la sesión automáticamente.
# Genera una clave aleatoria de 24 bytes (192 bits) criptográficamente segura
# cada vez que se arranca el servidor Flask.
app.secret_key = os.urandom(24)

# Inicializar bases de datos al arrancar la app
init_databases()  # garantiza que bases de datos SQLite y sus tablas estén creadas
CA_PASSPHRASE = os.environ.get("CA_PASSPHRASE",
                               "cjn2. DejHdf23 !v#klk 54Rh!").encode("utf-8")
CA_PRIVATE_KEY, CA_CERT = get_or_create_root_ca(CA_PASSPHRASE)


def get_revoked_serials() -> set[str]:
    """ Se conecta a public_keys.db para consultar los certificados revocados"""
    with sqlite3.connect("public_keys.db") as conn_pub:
        cur = conn_pub.cursor()
        cur.execute("SELECT serial_number FROM revoked_certificates")
        return {row[0] for row in cur.fetchall()}


def get_election_state() -> dict:
    """
    Lee toda la configuración de config.db y, si la ronda está activa, 
    1. comprueba el certificado de firma del admin y 
    2. Posteriormente con esa clave pública, comprueba la firma RSA sobre 
    (election_round, election_title, candidates) para garantizar su integridad.
    """
    with sqlite3.connect("config.db") as conn:
        cur = conn.cursor()
        cur.execute("SELECT key, value FROM election_config")
        cfg = dict(cur.fetchall())

    round_val = cfg.get("election_round", "1")
    active_flag = cfg.get("election_active", "0") == "1"
    title = cfg.get("election_title", "")
    candidates_json = cfg.get("candidates", "[]")
    signature_hex = cfg.get("election_signature", "")

    # Convertimos la lista JSON de candidatos a lista de Python de forma segura
    candidates_list = []
    if candidates_json:
        try:
            candidates_list = json.loads(candidates_json)
        except Exception:
            candidates_list = []

    # Caso 1: el administrador no ha iniciado ninguna ronda (election_active != '1')
    if not active_flag:
        return {
            "round": round_val,
            "active": False,
            "integrity_failed": False,
            "title": "",
            "candidates": [],
            "sig_valid": False,
            "sig_status": "Sin ronda activa",
        }

    # Caso 2: Hay una ronda marcada como activa -> 
    # Primero, Validamos certificado del admin (y extraemos su clave pub) 
    # Después, Verificamos la firma sobre (election_round, election_title, candidates)
    try:
        revoked_serials = get_revoked_serials()
        with sqlite3.connect("public_keys.db") as conn_pub:
            cur_pub = conn_pub.cursor()
            cur_pub.execute(
                "SELECT cert_pem FROM user_public_keys WHERE username = 'admin'"
            )
            admin_cert_row = cur_pub.fetchone()

        if not admin_cert_row:
            raise ValueError("Certificado X.509 del admin no encontrado")

        admin_cert = load_cert_from_pem(admin_cert_row[0])
        cert_ok, cert_msg = validate_admin_certificate(
            cert=admin_cert,
            expected_username="admin",
            ca_cert=CA_CERT,
            revoked_serials=revoked_serials,
            expected_usage="signature",
        )
        if not cert_ok:
            raise ValueError(cert_msg)

        # Extraemos la clave pública del certificado del admin para verificar la firma de config.db
        admin_pub_key = extract_public_key_from_cert(admin_cert)
        sig_ok = verify_election_config(
            election_round=round_val,
            election_title=title,
            candidates_json=candidates_json,
            signature_hex=signature_hex,
            admin_public_key=admin_pub_key,
        )
        if not sig_ok:
            raise ValueError("Firma inválida en ronda, título o candidatos")

        return {
            "round": round_val,
            "active": True,
            "integrity_failed": False,
            "title": title,
            "candidates": candidates_list,
            "sig_valid": True,
            "sig_status": "Certificado y firma verificados",
        }

    except Exception as e:
        # La ronda figuraba como activa en config.db pero NO pasó la verificación de integridad
        return {
            "round": round_val,
            "active": False,
            "integrity_failed": True,
            "title": title,
            "candidates": candidates_list,
            "sig_valid": False,
            "sig_status": f"Integridad comprometida: {str(e)}",
        }


def get_current_election_round() -> str:
    """Devuelve la ronda electoral actual (ej. '1', '2') desde config.db."""
    return get_election_state()["round"]


def seed_default_users():
    """
    Al arrancar el servidor web, se comprueba si las bases de datos están vacías. Si es así, ejecuta una función de inicialización para crear automáticamente:
    - Un único Administrador (admin), generando su par de claves RSA y registrando su hash de contraseña con PBKDF2 (600,000 iteraciones).
    - Cinco usuarios votantes de prueba (votante1 al votante5), cada uno con su respectivo par de claves RSA.
    """
    with sqlite3.connect("auth.db") as conn_auth, \
            sqlite3.connect("public_keys.db") as conn_pub, \
            sqlite3.connect("private_keys.db") as conn_priv:
        cursor = conn_auth.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            # 1. Crear Administrador único (Contraseña desde variable de entorno para evitar hardcodeo)
            admin_pwd = os.environ.get("ADMIN_PASSWORD",
                                       "Ad67c. 2-vF4 lkDt7 w#FbD")
            salt_admin = generate_salt()
            salt_admin_b64 = base64.b64encode(salt_admin).decode("utf-8")
            hash_adm = hash_password(admin_pwd, salt_admin)
            admin_row_sig = sign_admin_row("admin", salt_admin_b64, hash_adm,
                                           "admin", CA_PRIVATE_KEY)

            cursor.execute(
                "INSERT INTO users (username, salt_login, kdf_hash, rol, row_signature) VALUES (?, ?, ?, ?, ?)",
                ("admin", salt_admin_b64, hash_adm, "admin", admin_row_sig),
                )

            admin_private_key, _, admin_priv_pem = generate_rsa_keypair(
                admin_pwd)
            # Emitimos el certificado del administrador - Asumimos
            admin_cert_pem, admin_serial = issue_user_certificate_pem(
                username="admin",
                user_public_key=admin_private_key.public_key(),
                role="admin",
                ca_private_key=CA_PRIVATE_KEY,
                ca_cert=CA_CERT,
            )

            conn_pub.execute(
                "INSERT INTO user_public_keys (username, cert_pem, serial_number, algorithm) VALUES (?, ?, ?, ?)",
                ("admin", admin_cert_pem, admin_serial, "RSA-2048"),
            )
            conn_priv.execute(
                "INSERT INTO user_private_keys (username, encrypted_private_key_pem, algorithm) VALUES (?, ?, ?)",
                ("admin", admin_priv_pem, "RSA-2048"))

            conn_auth.commit()
            conn_pub.commit()
            conn_priv.commit()
            print(
                "[LOG] Usuario administrador y su certificado X.509 creados con éxito.")

# Si auth.db está vacía, seed_default_users() crea automáticamente el usuario admin con la 
# contraseña definida en  ADMIN_PASSWORD (en nuestro caso "Ad67c. 2-vF4 lkDt7 w#FbD").
# genera su par RSA-2048, emite su certificado X.509 (habilitado tanto para firma y cifrado de claves)
# y la CA raiz firma la fila del admin en auth.db para que ningun atacante se pueda hacer pasar por admin.
seed_default_users()  


def is_verified_admin_user(username: str) -> bool:
    """Comprueba que el usuario tiene rol 'admin' y que la firma de la CA sobre su fila es válida."""
    with sqlite3.connect("auth.db") as conn_auth:
        cur = conn_auth.cursor()
        cur.execute(
            "SELECT username, salt_login, kdf_hash, rol, row_signature FROM users WHERE username = ?",
            (username,),
        )
        row = cur.fetchone()
    if not row:
        return False
    uname, salt_b64, kdf_h, rol, row_sig = row
    if rol != "admin":
        return False
    return verify_admin_row(uname, salt_b64, kdf_h, rol, row_sig, CA_CERT)


# Enrutamiento básico (Raíz /)
@app.route('/')  # Captura llegada a la raíz de la web
def index():
    if 'username' in session:
        return redirect(url_for('admin_dashboard' if session[
                                                         'rol'] == 'admin' else 'voter_dashboard'))
    return redirect(url_for('login'))


# Inicio de Sesión (/login)
@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Verifica las credenciales introducidas contrastándolas con el KDF guardado en auth.db.
    Si son correctas, abre una sesión segura en Flask y redirige al usuario a su panel correspondiente 
    (/voter o /admin).
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        with sqlite3.connect("auth.db") as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT salt_login, kdf_hash, rol, row_signature FROM users WHERE username = ?",
                (username,))
            row = cursor.fetchone()

        if row and verify_password(row[1], password, base64.b64decode(row[0])):
            # 1. Si está haciendo login un admin, comprobamos que no haya sido comprometida la
            #  base de datos y sea el admin legítimo
            rol_real = row[2]
            if rol_real == "admin" and not verify_admin_row(
                    username, row[0], row[1], rol_real, row[3], CA_CERT
            ):
                flash("Integridad del registro de administrador comprometida.",
                      "danger")
                return render_template("login.html")

            session['username'] = username
            session['rol'] = row[2]
            session[
                'password'] = password  # Almacenado en sesión para descifrar la clave privada en memoria
            print(
                f"[LOG] Autenticación exitosa para el usuario: {username} (Rol: {row[2]})")
            flash("Inicio de sesión exitoso.", "success")
            return redirect(url_for(
                'admin_dashboard' if row[2] == 'admin' else 'voter_dashboard'))
        else:
            print(f"[LOG] Falla de autenticación para el usuario: {username}")
            flash("Credenciales incorrectas. Autenticación fallida.", "danger")

    return render_template('login.html')


# Registro de Nuevos Votantes (/register)
@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    Permite dar de alta nuevos votantes.
    Al registrarse, el sistema (1) genera automáticamente un par de claves RSA personales,
    (2) cifra la clave privada utilizando la contraseña del usuario mediante BestAvailableEncryption y
    (3) almacena las credenciales de forma aislada en las bases de datos correspondientes.
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip().lower()
        password = request.form.get('password', '')

        if not username or not password:
            flash("Todos los campos son obligatorios.", "warning")
            return redirect(url_for('register'))

        # Solo se admite que el nombre de usuario sea un correo en formato UC3M (En teoría se debería externalizar esta comprobación de credenciales)
        patron_email_uc3m = r"^100\d{6}@alumnos\.uc3m\.es$"
        if not re.match(patron_email_uc3m, username):
            flash(
                "El nombre de usuario debe ser un correo de alumnos UC3M válido (formato 100XXXXXX@alumnos.uc3m.es).",
                "danger",
            )
            return redirect(url_for('register'))

        # Validación de contraseña robusta (Mínimo 15 caracteres segun recomienda NIST para una contraseña segura, 1 mayúscula, 1 número, 1 símbolo)
        patron_password = r"^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{15,}$"
        if not re.match(patron_password, password):
            flash(
                "La contraseña debe tener al menos 15 caracteres, una mayúscula, un número y un símbolo especial (como @$!%*?&).",
                "danger")
            return redirect(url_for('register'))

        # Log: marca el inicio del alta criptográfica de un nuevo votante (KDF, par RSA-2048 y emisión de certificado X.509)
        print(
            f"\n\033[94m========== [REGISTRO DE VOTANTE INICIADO: {username}] ==========\033[0m")

        with sqlite3.connect("auth.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT username FROM users WHERE username = ?",
                           (username,))
            if cursor.fetchone():
                # Log: indica que el registro se detuvo porque el correo ya existía en auth.db
                print(
                    f"\033[91m========== [REGISTRO CANCELADO: {username} YA EXISTE] ==========\033[0m\n")
                flash("El nombre de usuario ya existe.", "danger")
                return redirect(url_for('register'))

            salt = generate_salt()
            kdf_h = hash_password(password, salt)
            cursor.execute(
                "INSERT INTO users (username, salt_login, kdf_hash, rol, row_signature) VALUES (?, ?, ?, ?, ?)",
                (username, base64.b64encode(salt).decode("utf-8"), kdf_h,
                 "votante", None),
            )
            conn.commit()

        # Generar claves RSA y guardar en sus respectivas bases de datos
        priv_key, pub_pem, priv_pem = generate_rsa_keypair(password)
        # Emitimos su certificado (los logs intermedios de ca_utils se imprimirán aquí)
        cert_pem, serial_num = issue_user_certificate_pem(
            username=username,
            user_public_key=priv_key.public_key(),
            role="votante",
            ca_private_key=CA_PRIVATE_KEY,
            ca_cert=CA_CERT,
        )
        with sqlite3.connect("public_keys.db") as conn_pub:
            conn_pub.execute(
                "INSERT INTO user_public_keys (username, cert_pem, serial_number, algorithm) VALUES (?, ?, ?, ?)",
                (username, cert_pem, serial_num, "RSA-2048"),
            )
            conn_pub.commit()

        with sqlite3.connect("private_keys.db") as conn_priv:
            conn_priv.execute(
                "INSERT INTO user_private_keys (username, encrypted_private_key_pem, algorithm) VALUES (?, ?, ?)",
                (username, priv_pem, "RSA-2048"),
            )
            conn_priv.commit()

        # Log: confirma que el usuario, sus claves RSA y su certificado X.509 se guardaron en las bases de datos
        print(
            f"\033[94m========== [VOTANTE REGISTRADO Y CERTIFICADO GUARDADO: {username}] ==========\033[0m\n")

        flash(
            "Registro exitoso y certificado X.509 emitido. Ahora puede iniciar sesión.",
            "success")
        return redirect(url_for('login'))

    return render_template('register.html')


# Panel del Votante y Emisión del Voto (/voter)
@app.route('/voter', methods=['GET', 'POST'])
def voter_dashboard():
    """
    Si el usuario autenticado tiene el rol de votante, visualiza el formulario de votación
    para elegir a su candidato.
    """

    # El proceso de emisión del voto (al pulsar el botón):
    if 'username' in session and session.get('rol') == 'votante':
        username = session['username']

        # 0. Primero el votante debe tener la garantía de que la ronda está activa y la firma por 
        # parte del admin a (numero de ronda || titlo de votacion || candidatos) ha sido verificada.
        # Solo así tiene la certeza de que ningun mitm ha cambiado el nombre de la votación o los 
        # candidatos o su orden.
        election = get_election_state()

        # Verificar si el usuario ya ha emitido su voto (garantiza un único voto)
        with sqlite3.connect("votes.db") as conn:
            cursor = conn.cursor()
            cursor.execute(
                "SELECT 1 FROM user_encrypted_votes_signed_votes WHERE username = ?",
                (username,))
            already_voted = cursor.fetchone() is not None

        if request.method == 'POST' and election["active"] and not already_voted:
            candidate = request.form.get('candidate', '').strip()
            if candidate not in election["candidates"]:
                flash("Candidato no válido para la ronda actual.", "danger")
                return redirect(url_for('voter_dashboard'))

            # Log: marca el inicio de la transacción de emisión de voto para delimitar los logs criptográficos intermedios
            print(
                f"\n\033[94m========== [EMISIÓN DE VOTO INICIADA: {username}] ==========\033[0m")

            try:
                revoked_serials = get_revoked_serials()

                # 1. Obtener la clave pública del administrador. Para ello,
                # Obtener certificado X.509 del admin y comprobar su validez/uso de cifrado
                with sqlite3.connect("public_keys.db") as conn_pub:
                    cur_pub = conn_pub.cursor()
                    cur_pub.execute(
                        "SELECT cert_pem FROM user_public_keys WHERE username = 'admin'"
                    )
                    admin_cert_row = cur_pub.fetchone()
                    if not admin_cert_row:
                        raise Exception(
                            "No se encontró el certificado X.509 del administrador")
                admin_cert = load_cert_from_pem(admin_cert_row[0])
                # Usamos validate_admin_certificate con expected_usage="encryption" para cifrar la clave de sesión
                admin_cert_ok, admin_cert_msg = validate_admin_certificate(
                    cert=admin_cert,
                    expected_username="admin",
                    ca_cert=CA_CERT,
                    revoked_serials=revoked_serials,
                    expected_usage="encryption"
                )
                if not admin_cert_ok:
                    raise Exception(admin_cert_msg)

                admin_pub_key = extract_public_key_from_cert(admin_cert)

                # 2. Obtener y descifrar la clave privada del votante en memoria usando la contraseña de sesión.
                with sqlite3.connect("private_keys.db") as conn_priv:
                    cur_priv = conn_priv.cursor()
                    cur_priv.execute(
                        "SELECT encrypted_private_key_pem FROM user_private_keys WHERE username = ?",
                        (username,))
                    priv_row = cur_priv.fetchone()
                    voter_private_key = load_private_key_from_pem(
                        priv_row[0], session['password']
                    )

                # Obtener la election_round actual
                current_election_round = election["round"]

                # 3. Cifrar y firmar digitalmente el voto y la clave de sesión # TODO revisar comentarios
                #   3.1 Se cifran:
                #       - La clave de de sesión de forma asimétrica con la clave pública del admin (RSA-OAEP)
                #       - El voto con clave de sesión simétrica.
                #   3.2 Firma digitalmente tanto el voto cifrado como la clave de sesión cifrada utilizando
                # (las funciones de crypto_utils imprimirán los logs intermedios aquí)
                enc_vote, v_sig, enc_skey, sk_sig, aad = encrypt_vote(
                    candidate, admin_pub_key, voter_private_key,
                    current_election_round
                )

                # 4. Almacenar en la base de datos de votos (votes.db) el paquete completo
                with sqlite3.connect("votes.db") as conn_v:
                    conn_v.execute("""
                        INSERT INTO user_encrypted_votes_signed_votes 
                        (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (username, enc_vote, v_sig, enc_skey, sk_sig, aad))
                    conn_v.commit()

                # Log: marca el cierre exitoso de la transacción tras almacenar el voto cifrado y firmado en votes.db
                print(
                    f"\033[94m========== [VOTO GUARDADO EN VOTES.DB EXITOSAMENTE] ==========\033[0m\n")

                flash("¡Voto encriptado, firmado y emitido correctamente!",
                      "success")
                return redirect(url_for('voter_dashboard'))
            except Exception as e:
                # Log: indica en rojo que la emisión del voto falló por un error criptográfico o de validación PKI
                print(
                    f"\033[91m========== [ERROR AL EMITIR VOTO ({username}): {str(e)}] ==========\033[0m\n")
                flash(f"Error criptográfico al emitir el voto: {str(e)}",
                      "danger")

        return render_template(
            'voter_dashboard.html',
            election_active=election["active"],
            integrity_failed=election["integrity_failed"],
            election_round=election["round"],
            election_title=election["title"],
            candidates=election["candidates"],
            sig_valid=election["sig_valid"],
            sig_status=election["sig_status"],
            already_voted=already_voted if election["active"] else False,
        )

    return redirect(url_for('login'))


# Panel del Administrador y Recuento (/admin)
@app.route('/admin', methods=['GET', 'POST'])
def admin_dashboard():
    """
    Si el usuario autenticado tiene el rol de admin, accede al panel de control donde el sistema
    procesa de forma segura todos los votos emitidos.
    """
    if 'username' in session and session.get('rol') == 'admin':
        if not is_verified_admin_user(session["username"]):
            flash(
                "Acceso denegado: la firma de la CA sobre la fila del admin no es válida.",
                "danger")
            return redirect(url_for("logout"))

        election = get_election_state()
        # A. Si no hay ronda activa, el admin debe configurarla
        if not election["active"]:
            if request.method == 'POST':
                title = request.form.get('election_title', '').strip()
                raw_candidates = request.form.getlist('candidates[]')
                # Filtramos vacíos y duplicados conservando el orden
                candidates = list(dict.fromkeys(
                    c.strip() for c in raw_candidates if c.strip()))

                if not title:
                    flash("Debe introducir el nombre de la ronda de votación.",
                          "danger")
                    return render_template('admin_dashboard.html',
                                           election_active=False)

                if len(candidates) < 2:
                    flash("Debe introducir al menos 2 candidatos distintos.",
                          "danger")
                    return render_template('admin_dashboard.html',
                                           election_active=False)

                # Log: marca el inicio de la configuración y firma digital de una nueva ronda electoral por el admin
                print(
                    f"\n\033[94m========== [ACTIVACIÓN DE RONDA #{election['round']} INICIADA: «{title}»] ==========\033[0m")

                candidates_json = json.dumps(candidates, ensure_ascii=False)

                # Desciframos clave privada del admin y firmamos la convocatoria
                with sqlite3.connect("private_keys.db") as conn_priv:
                    cur_priv = conn_priv.cursor()
                    cur_priv.execute(
                        "SELECT encrypted_private_key_pem FROM user_private_keys WHERE username = 'admin'"
                    )
                    admin_priv_pem = cur_priv.fetchone()[0]
                admin_private_key = load_private_key_from_pem(admin_priv_pem,
                                                              session[
                                                                  'password'])

                election_sig = sign_election_config(
                    election["round"], title, candidates_json,
                    admin_private_key
                )

                # Guardamos título, candidatos, firma y activamos la ronda
                with sqlite3.connect("config.db") as conn_cfg:
                    conn_cfg.execute(
                        "UPDATE election_config SET value = ? WHERE key = 'election_title'",
                        (title,),
                    )
                    conn_cfg.execute(
                        "UPDATE election_config SET value = ? WHERE key = 'candidates'",
                        (candidates_json,),
                    )
                    conn_cfg.execute(
                        "UPDATE election_config SET value = ? WHERE key = 'election_signature'",
                        (election_sig,),
                    )
                    conn_cfg.execute(
                        "UPDATE election_config SET value = '1' WHERE key = 'election_active'"
                    )
                    conn_cfg.commit()

                # Log: confirma que la nueva ronda ha sido firmada por el admin y guardada en config.db
                print(
                    f"\033[94m========== [RONDA #{election['round']} FIRMADA Y ACTIVADA EN CONFIG.DB] ==========\033[0m\n")

                flash(f"Ronda «{title}» iniciada y firmada correctamente.",
                      "success")
                return redirect(url_for('admin_dashboard'))

            return render_template('admin_dashboard.html',
                                   election_active=False)

        # B. Si ya hay ronda activa...
        votes_processed = []
        tally = {cand: 0 for cand in election["candidates"]}
        revoked_serials = get_revoked_serials()

        try:
            # 1. Cargar y descifrar la clave privada del admin para descifrar las claves de sesión
            with sqlite3.connect("private_keys.db") as conn_priv:
                cur = conn_priv.cursor()
                cur.execute(
                    "SELECT encrypted_private_key_pem FROM user_private_keys WHERE username = 'admin'")
                admin_priv_pem = cur.fetchone()[0]
                admin_private_key = load_private_key_from_pem(admin_priv_pem,
                                                              session[
                                                                  'password'])

            # Obtener la ronda actual antes de procesar los votos
            current_round = get_current_election_round()

            # 2. Obtener todos los votos registrados
            with sqlite3.connect("votes.db") as conn_v:
                cur_v = conn_v.cursor()
                cur_v.execute("""
                    SELECT username, encrypted_vote, vote_signature, 
                           encrypted_session_key, session_key_signature, aad 
                    FROM user_encrypted_votes_signed_votes
                """)
                rows = cur_v.fetchall()

            # Log: marca el inicio del escrutinio (validación X.509, verificación de firmas RSA-PSS y descifrado AES-GCM)
            print(
                f"\n\033[94m========== [RECUENTO DE VOTOS INICIADO | RONDA #{current_round} ({len(rows)} votos)] ==========\033[0m")

            for row in rows:
                voter_name, encrypted_vote_b64, vote_signature_b64, encrypted_session_key_b64, session_key_signature_b64, aad_str = row

                # Log: separa visualmente en consola las validaciones PKI y el descifrado de cada votante
                print(
                    f"\033[96m--- Procesando voto de: {voter_name} ---\033[0m")

                # Extraer el timestamp del AAD para que admin lo pueda revisar
                try:
                    _, vote_timestamp = aad_str.split("|")
                except ValueError:
                    vote_timestamp = "Desconocido"

                status_message = "Desconocido"
                decrypted_vote = "No disponible"
                algorithm = "RSA-2048"
                key_length = "2048 bits"

                try:
                    # 3. Para cada voto registrado..  # TODO ACTUALIZAR ESTE COMENTARIO!
                    #   3.1 Recupera la clave pública del votante correspondiente.
                    #   3.2 y verifica las firmas digitales de la clave de sesión cifrada y del voto cifrado.
                    #       - Si la firma es falsa o ha sido alterada, la verificación lanza una excepción (Firma inválida al verificar).

                    with sqlite3.connect("public_keys.db") as conn_pub:
                        cur_pub = conn_pub.cursor()
                        cur_pub.execute(
                            "SELECT cert_pem, algorithm FROM user_public_keys WHERE username = ?",
                            (voter_name,),
                        )
                        pub_row = cur_pub.fetchone()
                    if not pub_row:
                        raise ValueError(
                            "Certificado X.509 no encontrado para el votante")

                    # Validamos el certificado del votante (los logs PKI de ca_utils se imprimirán aquí)
                    voter_cert = load_cert_from_pem(pub_row[0])
                    algorithm = pub_row[1]
                    cert_valid, cert_reason = validate_voter_certificate(
                        cert=voter_cert,
                        expected_username=voter_name,
                        ca_cert=CA_CERT,
                        revoked_serials=revoked_serials,
                    )
                    if not cert_valid:
                        raise ValueError(cert_reason)
                    voter_pub_key = extract_public_key_from_cert(voter_cert)

                    # 4. Con la clave pública del votante ya conocida
                    # .. 4.1 Verificar firma del votante sobre la clave de sesión cifrada
                    if not verify_session_key_signature(
                            voter_pub_key,
                            encrypted_session_key_b64,
                            session_key_signature_b64
                    ):
                        raise ValueError("Firma de clave de sesión inválida")

                    # .. 4.2 Verificar firma del votante sobre el voto cifrado
                    if not verify_voter_signature(
                            voter_pub_key,
                            encrypted_vote_b64,
                            vote_signature_b64
                    ):
                        raise ValueError("Firma de voto inválida")

                    # 6. Descifrar voto (validando la ronda mediante el AAD)
                    decrypted_vote = decrypt_vote(
                        encrypted_vote_b64,
                        encrypted_session_key_b64,
                        aad_str,
                        admin_private_key,
                        current_round
                    )
                    status_message = "Certificado y firmas verificados"

                    # Sumar al recuento si es válido
                    if decrypted_vote in tally:
                        tally[decrypted_vote] += 1

                except ValueError as ve:
                    status_message = str(ve)
                except Exception:
                    status_message = "Firma inválida al verificar"

                # LOG DE AUDITORÍA EN CONSOLA
                print(
                    f"[AUDIT] Voto de {voter_name} verificado | Algoritmo: AES-256-GCM + {algorithm} | Estado: {status_message}")

                votes_processed.append({
                    "username": voter_name,
                    "vote": decrypted_vote,
                    "status": status_message,
                    "algorithm": algorithm,
                    "key_length": key_length,
                    "timestamp": vote_timestamp,
                })

            # Log: marca el final del recuento de votos para la ronda actual
            print(
                f"\033[94m========== [RECUENTO DE VOTOS FINALIZADO | RONDA #{current_round}] ==========\033[0m\n")

        except Exception as e:
            # Log: muestra en rojo un error global durante el procesamiento del recuento en el panel de administración
            print(
                f"\033[91m========== [ERROR EN RECUENTO DE VOTOS: {str(e)}] ==========\033[0m\n")
            flash(
                f"Error procesando los votos en el panel de administración: {str(e)}",
                "danger")

        # Enviamos la lista de votos y el diccionario del recuento a la plantilla
        return render_template(
            'admin_dashboard.html',
            election_active=True,
            election_title=election["title"],
            votes=votes_processed,
            tally=tally,
        )

    return redirect(url_for('login'))


# Reinicio de Proceso Electoral (/admin/new_election) y Cierre de Sesión (
# /logout)
@app.route('/admin/new_election', methods=['POST'])
def new_election_process():
    """
    Ruta exclusiva del administrador para inicair una nueva ronda de votación:
    Cierra la ronda activa,
    1. incrementa election_round para evitar replay attacks,
    2. limpia los datos y la firma de la ronda anterior en config.db, vacía votes.db
    3. y redirige a /admin para que vuelva a aparecer el formulario de configuración.
    """
    if 'username' in session and session.get('rol') == 'admin':
        if not is_verified_admin_user(session["username"]):
            flash("Acceso no autorizado: firma de fila de admin inválida.",
                  "danger")
            return redirect(url_for("logout"))

        # Log: marca el inicio del cierre de ronda, incremento de election_round y limpieza de urnas
        print(
            f"\n\033[94m========== [CIERRE DE RONDA Y REINICIO ELECTORAL INICIADO] ==========\033[0m")

        # 1. Actualizar config.db: incrementar ronda, desactivar votación y limpiar título, candidatos y firma
        with sqlite3.connect("config.db") as conn_cfg:
            conn_cfg.execute("""
                UPDATE election_config
                SET value = CAST(value AS INTEGER) + 1
                WHERE key = 'election_round'
            """)
            conn_cfg.execute("""
                UPDATE election_config
                SET value = '0'
                WHERE key = 'election_active'
            """)
            conn_cfg.execute("""
                UPDATE election_config
                SET value = ''
                WHERE key = 'election_title'
            """)
            conn_cfg.execute("""
                UPDATE election_config
                SET value = '[]'
                WHERE key = 'candidates'
            """)
            conn_cfg.execute("""
                UPDATE election_config
                SET value = ''
                WHERE key = 'election_signature'
            """)
            conn_cfg.commit()

        # 2. Vaciar la tabla de votos en votes.db
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute("DELETE FROM user_encrypted_votes_signed_votes")
            conn_v.commit()

        # Log: confirma que election_round se ha incrementado en config.db y que votes.db ha sido vaciada
        print(
            f"\033[94m========== [RONDA CERRADA Y VOTES.DB VACIADA EXITOSAMENTE] ==========\033[0m\n")

        flash(
            "Se ha cerrado la ronda anterior y vaciado las urnas. Configure la nueva votación.",
            "success",
        )
    else:
        flash("Acceso no autorizado.", "danger")

    return redirect(url_for('admin_dashboard'))


@app.route('/logout')
def logout():
    """
    Limpia la sesión del navegador (session.clear()) por motivos de seguridad.
    """
    session.clear()
    flash("Sesión cerrada correctamente.", "info")
    return redirect(url_for('login'))


if __name__ == '__main__':
    app.run(debug=True, port=5000)