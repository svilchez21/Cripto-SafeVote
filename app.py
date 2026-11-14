# app.py - Es el puente entre la interfaz visual (las plantillas HTML), 
# la lógica de negocio, las bases de datos SQLite y las operaciones 
# criptográficas avanzadas.
import os
import re
import json
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
import sqlite3 #conecta con los archivos de base de datos SQLite
import base64 #codificar datos binarios en texto legibe + viceversa
from flask import (Flask, render_template, request, redirect, url_for,
                   session, flash) #Para instanciar la aplicación web,
# + renderizar HTML de la carpeta templates/, redirigir al usuario a otras
# páginas/rutas...
from database import init_databases #
from crypto_utils import ( #Importa las funciones criptográficas de apoyo (
    # KDF, generación RSA, cifrado/descifrado AES-GCM, verificación de firmas, etc.).
    generate_salt,
    hash_password,
    verify_password,
    generate_rsa_keypair,
    load_private_key_from_pem,
    load_public_key_from_pem, 
    encrypt_vote,
    decrypt_vote,
    verify_voter_signature,        
    verify_session_key_signature    
)

app = Flask(__name__) #Crea la instancia principal del servidor web Flask.

# TODO verificar esto (esta explicación me la ha dado Gemini pero no me termino de fiar de que esto esté haciendo algo) 
# secret_key se usa para tomar el HMAC de la cookie de un usuario. garantiza que el usuario 
# no pueda manipular el contenido de la sesión (por ejemplo, cambiar su rol de "votante" a 
# "admin" en el navegador) porque, si lo hace, la firma matemática dejará de ser válida y 
# Flask invalidará la sesión automáticamente.

#Una clave segura no puede ser una/s palabras predecibles:
# Genera una clave aleatoria de 24 bytes (192 bits) criptográficamente segura
# cada vez que se arranca el servidor Flask.
app.secret_key = os.urandom(24)
#app.secret_key = "clave_secreta_super_segura_para_flask" <<-- anterior

# Inicializar bases de datos al arrancar la app
init_databases() #garantiza que bases de datos SQLite y sus tablas estén creadas

def get_current_election_round() -> str:
    """ Se conecta a config.db, consulta cuál es la ronda electoral activa (
    ej. "1", "2") y la devuelve. Si no existe registro, devuelve "1" """
    with sqlite3.connect("config.db") as conn:
        cur = conn.cursor()
        cur.execute("SELECT value FROM election_config WHERE key = 'election_round'")
        row = cur.fetchone()
        return row[0] if row else "1"

def seed_default_users():
    """
    Al arrancar el servidor web, se comprueba si las bases de datos están vacías. Si es así, ejecuta una función de inicialización para crear automáticamente:
        - Un único Administrador (admin), generando su par de claves RSA y registrando su hash de contraseña con PBKDF2 (600,000 iteraciones).
        - Cinco usuarios votantes de prueba (votante1 al votante5), cada uno con su respectivo par de claves RSA y credenciales seguras.
    """
    with sqlite3.connect("auth.db") as conn_auth, \
         sqlite3.connect("public_keys.db") as conn_pub, \
         sqlite3.connect("private_keys.db") as conn_priv:
        
        cursor = conn_auth.cursor()
        cursor.execute("SELECT COUNT(*) FROM users")
        if cursor.fetchone()[0] == 0:
            # 1. Crear Administrador único
            salt_admin = generate_salt()
            hash_adm = hash_password("AdminPassword123!", salt_admin) # TODO cambiar a una contra actually segura
            cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?)", 
                           ("admin", base64.b64encode(salt_admin).decode('utf-8'), hash_adm, "admin"))
            
            _, pub_pem, priv_pem = generate_rsa_keypair("AdminPassword123!")
            conn_pub.execute("INSERT INTO user_public_keys VALUES (?, ?, ?)", ("admin", pub_pem, "RSA-2048"))
            conn_priv.execute("INSERT INTO user_private_keys VALUES (?, ?, ?)", ("admin", priv_pem, "RSA-2048"))
            
            # 2. Crear 5 votantes iniciales
            for i in range(1, 6):
                uname = f"votante{i}"
                pwd = f"VotantePass{i}!"
                salt_vot = generate_salt()
                hash_v = hash_password(pwd, salt_vot)
                cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?)", 
                               (uname, base64.b64encode(salt_vot).decode('utf-8'), hash_v, "votante"))
                
                _, pub_v_pem, priv_v_pem = generate_rsa_keypair(pwd)
                conn_pub.execute("INSERT INTO user_public_keys VALUES (?, ?, ?)", (uname, pub_v_pem, "RSA-2048"))
                conn_priv.execute("INSERT INTO user_private_keys VALUES (?, ?, ?)", (uname, priv_v_pem, "RSA-2048"))
            
            conn_auth.commit()
            conn_pub.commit()
            conn_priv.commit()
            print("[LOG] Usuarios por defecto (Admin y 5 votantes) creados con éxito.")

seed_default_users() #(llamada al final): Se ejecuta al arrancar para
# rellenar la base de datos si está vacía.

#Enrutamiento básico (Raíz /)
@app.route('/') #Captura llegada a la raíz de la web
def index():
    if 'username' in session:
        return redirect(url_for('admin_dashboard' if session['rol'] == 'admin' else 'voter_dashboard'))
    return redirect(url_for('login'))

#Inicio de Sesión (/login)
@app.route('/login', methods=['GET', 'POST'])
def login():
    """
    Verifica las credenciales introducidas contrastándolas con el KDF guardado en auth.db. 
    Si son correctas, abre una sesión segura en Flask y redirige al usuario a su panel correspondiente (/voter o /admin).
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        with sqlite3.connect("auth.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT salt_login, kdf_hash, rol FROM users WHERE username = ?", (username,))
            row = cursor.fetchone()
            
        if row and verify_password(row[1], password, base64.b64decode(row[0])):
            session['username'] = username
            session['rol'] = row[2]
            session['password'] = password  # Almacenado en sesión para descifrar la clave privada en memoria
            print(f"[LOG] Autenticación exitosa para el usuario: {username} (Rol: {row[2]})")
            flash("Inicio de sesión exitoso.", "success")
            return redirect(url_for('admin_dashboard' if row[2] == 'admin' else 'voter_dashboard'))
        else:
            print(f"[LOG] Falla de autenticación para el usuario: {username}")
            flash("Credenciales incorrectas. Autenticación fallida.", "danger")
            
    return render_template('login.html')

#Registro de Nuevos Votantes (/register)
@app.route('/register', methods=['GET', 'POST'])
def register():
    """
    Permite dar de alta nuevos votantes. 
    Al registrarse, el sistema (1) genera automáticamente un par de claves RSA personales, 
    (2) cifra la clave privada utilizando la contraseña del usuario mediante BestAvailableEncryption y 
    (3) almacena las credenciales de forma aislada en las bases de datos correspondientes.
    """
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        
        if not username or not password:
            flash("Todos los campos son obligatorios.", "warning")
            return redirect(url_for('register'))

        # Validación de contraseña robusta (Mínimo 8 caracteres, 1 mayúscula, 1 número, 1 símbolo)
        #Aseguramos que los usuarios hacen contraseñas minimamente seguras
        #--> la contraseña en este sistema también cifra la clave privada
        # RSA del usuario; se intenta que romper el cifrado sea
        # matematicamente imposible
        patron_password = r"^(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z0-9]).{8,}$"
        if not re.match(patron_password, password):
            #El Regex garantiza que la contraseña tenga suficiente entropía
            # (caos) para resistir estos ataques.
            flash(
                "La contraseña debe tener al menos 8 caracteres, una mayúscula, un número y un símbolo especial (@$!%*?&).",
                "danger")
            return redirect(url_for('register'))

        #COMO FUNCIONA EL REGEX PARA AYUDAR CONTRA FUERZA BRUTA??
        #Si el atacante tiene que probar todas las combinaciones posibles de
        # una contraseña robusta de 8 o más caracteres (hablamos de billones
        # de combinaciones) y, además, su ordenador tiene que detenerse a
        # ejecutar las 600.000 iteraciones matemáticas de PBKDF2 para cada
        # intento individual, el tiempo estimado para encontrar la correcta
        # pasa de unas horas a miles o millones de años. El coste de
        # electricidad y hardware supera cualquier beneficio, haciendo que
        # romper el cifrado sea inviable en el mundo real.
            
        with sqlite3.connect("auth.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT username FROM users WHERE username = ?", (username,))
            if cursor.fetchone():
                flash("El nombre de usuario ya existe.", "danger")
                return redirect(url_for('register'))
                
            salt = generate_salt()
            kdf_h = hash_password(password, salt)
            cursor.execute("INSERT INTO users VALUES (?, ?, ?, ?)", (username, base64.b64encode(salt).decode('utf-8'), kdf_h, "votante"))
            conn.commit()
            
        # Generar claves RSA y guardar en sus respectivas bases de datos
        _, pub_pem, priv_pem = generate_rsa_keypair(password)
        with sqlite3.connect("public_keys.db") as conn_pub:
            conn_pub.execute("INSERT INTO user_public_keys VALUES (?, ?, ?)", (username, pub_pem, "RSA-2048"))
            conn_pub.commit()
            
        with sqlite3.connect("private_keys.db") as conn_priv:
            conn_priv.execute("INSERT INTO user_private_keys VALUES (?, ?, ?)", (username, priv_pem, "RSA-2048"))
            conn_priv.commit()
            
        flash("Registro exitoso. Ahora puede iniciar sesión.", "success")
        return redirect(url_for('login'))
        
    return render_template('register.html')

#Panel del Votante y Emisión del Voto (/voter)
@app.route('/voter', methods=['GET', 'POST'])
def voter_dashboard():
    """
    Si el usuario autenticado tiene el rol de votante, visualiza el formulario de votación 
    (las tres secciones indicadas en la práctica). TODO actualizar este comentario para que sea explicativo a lo que se ve de verdad
    """
    # El proceso de emisión del voto (al pulsar el botón):
    if 'username' in session and session.get('rol') == 'votante':
        username = session['username']
        
        # Verificar si el usuario ya ha emitido su voto (garantiza un único voto)
        with sqlite3.connect("votes.db") as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT 1 FROM user_encrypted_votes_signed_votes WHERE username = ?", (username,))
            already_voted = cursor.fetchone() is not None

        if request.method == 'POST' and not already_voted:
            candidate = request.form.get('candidate')
            if candidate not in ['candidato A', 'candidato B', 'candidato C']:
                flash("Candidato no válido.", "danger")
                return redirect(url_for('voter_dashboard'))
                
            try:
                # 1. Obtener la clave pública del administrador
                with sqlite3.connect("public_keys.db") as conn_pub:
                    cur_pub = conn_pub.cursor()
                    cur_pub.execute("SELECT public_key_pem FROM user_public_keys WHERE username = 'admin'")
                    admin_pub_row = cur_pub.fetchone()
                    admin_pub_pem = admin_pub_row[0]
                
                # 2. Obtener y descifrar la clave privada del votante en memoria usando la contraseña de sesión.
                with sqlite3.connect("private_keys.db") as conn_priv:
                    cur_priv = conn_priv.cursor()
                    cur_priv.execute("SELECT encrypted_private_key_pem FROM user_private_keys WHERE username = ?", (username,))
                    priv_row = cur_priv.fetchone()
                    voter_private_key = load_private_key_from_pem(priv_row[0], session['password'])

                # Obtener la election_round actual
                current_election_round = get_current_election_round()

                # 3.1 Se cifra:
                #   - El voto con clave de sesión simétrica.
                #   - La clave de de sesión de forma asimétrica con la clave pública del admin (RSA-OAEP).
                # 3.2 Firma digitalmente tanto el voto cifrado como la clave de sesión cifrada utilizando 
                # la clave privada del votante y esquemas de firma RSA-PSS.
                enc_vote, v_sig, enc_skey, sk_sig, aad = encrypt_vote(
                    candidate, admin_pub_pem, voter_private_key, current_election_round
                )
                
                # 4. Almacenar en la base de datos de votos (votes.db) el paquete completo: 
                #   - El voto cifrado, 
                #   - La clave de sesión cifrada 
                #   - Las dos firmas, 
                #   - y el timestamp (AAD) en texto plano.
                with sqlite3.connect("votes.db") as conn_v:
                    conn_v.execute("""
                        INSERT INTO user_encrypted_votes_signed_votes 
                        (username, encrypted_vote, vote_signature, encrypted_session_key, session_key_signature, aad)
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (username, enc_vote, v_sig, enc_skey, sk_sig, aad))
                    conn_v.commit()
                    
                flash("¡Voto encriptado, firmado y emitido correctamente!", "success")
                return redirect(url_for('voter_dashboard'))
            except Exception as e:
                flash(f"Error criptográfico al emitir el voto: {str(e)}", "danger")
                
        return render_template('voter_dashboard.html', already_voted=already_voted)
    
    return redirect(url_for('login'))

#Panel del Administrador y Recuento (/admin)
@app.route('/admin')
def admin_dashboard():
    """
    Si el usuario autenticado tiene el rol de admin, accede al panel de control donde el sistema 
    procesa de forma segura todos los votos emitidos:
    """
    if 'username' in session and session.get('rol') == 'admin':
        votes_processed = []

        # --- NUEVO: Diccionario para el recuento oficial y variables del acta ---
        tally_results = {"Candidato A": 0, "Candidato B": 0, "Candidato C": 0}
        acta_firmada_b64 = None
        tally_str = "{}"

        try:
            # 1. Cargar y descifrar la clave privada del admin para descifrar las claves de sesión
            with sqlite3.connect("private_keys.db") as conn_priv:
                cur = conn_priv.cursor()
                cur.execute("SELECT encrypted_private_key_pem FROM user_private_keys WHERE username = 'admin'")
                admin_priv_pem = cur.fetchone()[0]
                admin_private_key = load_private_key_from_pem(admin_priv_pem, session['password'])

            # --- NUEVO: Obtener la ronda actual antes de procesar los votos ---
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
                
            for row in rows:
                voter_name, encrypted_vote_b64, vote_signature_b64, encrypted_session_key_b64, session_key_signature_b64, aad_str = row
                
                # 3. Para cada voto registrado.. Obtener la clave pública y el algoritmo del votante 
                # 3.1 Recupera la clave pública del votante correspondiente 
                # 3.2 y verifica las firmas digitales de la clave de sesión y del voto cifrado. 
                #   - Si la firma es falsa o ha sido alterada, la verificación lanza una excepción (Firma inválida al verificar).
                with sqlite3.connect("public_keys.db") as conn_pub:
                    cur_pub = conn_pub.cursor()
                    cur_pub.execute("SELECT public_key_pem, algorithm FROM user_public_keys WHERE username = ?", (voter_name,))
                    pub_row = cur_pub.fetchone()
                    voter_pub_key = load_public_key_from_pem(pub_row[0])
                    algorithm = pub_row[1]
                    key_length = "2048 bits"
                
                status_message = "Desconocido"
                decrypted_vote = "No disponible"
                
                try:
                    # 4. Verificar firma del votante sobre la clave de sesión cifrada
                    if not verify_session_key_signature(voter_pub_key, encrypted_session_key_b64, session_key_signature_b64):
                        raise Exception("Firma de clave de sesión inválida")
                    
                    # 5. Verificar firma del votante sobre el voto cifrado
                    if not verify_voter_signature(voter_pub_key, encrypted_vote_b64, vote_signature_b64):
                        raise Exception("Firma de voto inválida")

                    # 6. Descifrar voto y validar ventana de tiempo
                    # --- MODIFICADO: Inyectamos current_round ---
                    decrypted_vote = decrypt_vote(
                        encrypted_vote_b64,
                        encrypted_session_key_b64,
                        aad_str,
                        admin_private_key,
                        current_round
                    )
                    status_message = "Firma verificada"

                    # --- NUEVO: Sumar al recuento si el voto es válido y no fue alterado ---
                    for candidato in tally_results.keys():
                        if candidato.lower() in decrypted_vote.lower():
                            tally_results[candidato] += 1
                    
                except ValueError as ve:
                    # Captura explícita de errores de expiración (> 5 min) o manipulación de AAD
                    status_message = str(ve)
                except Exception:
                    status_message = "Firma inválida al verificar"
                    
                votes_processed.append({
                    'username': voter_name,
                    'vote': decrypted_vote,
                    'status': status_message,
                    'algorithm': algorithm,
                    'key_length': key_length
                })
            # --- NUEVO: Firmar digitalmente el acta de recuento oficial (Solo si hay votos) ---
            tally_str = json.dumps(tally_results, sort_keys=True)
            if rows:
                tally_signature = admin_private_key.sign(
                    tally_str.encode('utf-8'),
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                salt_length=padding.PSS.MAX_LENGTH),
                    hashes.SHA256()
                )
                acta_firmada_b64 = base64.b64encode(
                    tally_signature).decode('utf-8')

        except Exception as e:
        flash(
            f"Error procesando los votos en el panel de administración: {str(e)}",
            "danger")

        # --- MODIFICADO: Enviar el recuento y la firma a la plantilla HTML ---
        return render_template('admin_dashboard.html',
                               votes=votes_processed,
                               tally=tally_results,
                               acta_firmada=acta_firmada_b64,
                               tally_str=tally_str)

    return redirect(url_for('login'))

#Reinicio de Proceso Electoral (/admin/new_election) y Cierre de Sesión (
# /logout)
@app.route('/admin/new_election', methods=['POST'])
def new_election_process():
    """
    Ruta exclusiva del administrador para reiniciar las urnas:
    1. Incrementa el contador de la ronda electoral en config.db
    2. Borra todos los registros de la tabla de votos en votes.db
    """
    if 'username' in session and session.get('rol') == 'admin':
        # 1. Incrementar el contador en config.db
        with sqlite3.connect("config.db") as conn_cfg:
            cur = conn_cfg.cursor()
            cur.execute("""
                UPDATE election_config 
                SET value = CAST(value AS INTEGER) + 1 
                WHERE key = 'election_round'
            """)
            conn_cfg.commit()
            
        # 2. Vaciar la tabla de votos en votes.db
        with sqlite3.connect("votes.db") as conn_v:
            conn_v.execute("DELETE FROM user_encrypted_votes_signed_votes")
            conn_v.commit()
            
        flash("Se ha iniciado un nuevo proceso electoral con éxito. Urnas vaciadas.", "success")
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