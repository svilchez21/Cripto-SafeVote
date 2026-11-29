import os
import base64
from datetime import datetime
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography import x509

# Códigos de color ANSI para la terminal
COLOR_BLUE = "\033[94m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_RESET = "\033[0m"


def log_crypto_event(categoria: str, etiqueta: str, valor: bytes | str):
    """Muestra un log criptográfico formateado con color en la terminal."""
    if isinstance(valor, bytes):
        val_str = base64.b64encode(valor).decode("utf-8")
    else:
        val_str = str(valor)
    # Truncar valores muy largos para legibilidad en pantalla (ej. certificados o firmas)
    print(
        f"{COLOR_CYAN}[CRYPTO-LOG]{COLOR_RESET} "
        f"{COLOR_YELLOW}[{categoria}]{COLOR_RESET} "
        f"{etiqueta}: {COLOR_GREEN}{val_str}{COLOR_RESET}"
    )

ITERATIONS = 600_000  # Estándar OWASP para PBKDF2-HMAC-SHA256 (evitar ataques fuerza bruta)
DATE_TIME_FORMAT = "%Y-%m-%d %H:%M:%S"  # Formato estándar para fecha, horas, minutos y segundos


def generate_salt():
    """Genera un salt aleatorio de 16 bytes."""
    return os.urandom(16)


def hash_password(password: str, salt: bytes) -> str:
    """
    Implementa una KDF, ie la usamos como sustituto a un hash usando PBKDF2-HMAC-SHA256 con 600,000 iteraciones.

    Garantiza que, incluso si alguien accede a la base de datos, no pueda
    conocer las claves de los votantes ni suplantar su identidad.

    Valores numéricos:
    - length=32 (256 bits): Misma longitud que la salida de SHA256.
    - iterations=ITERATIONS (600.000): Introduce un retardo intencional. Coste imperceptible para un inicio de sesión legítimo, 
    pero frena ataques de fuerza bruta.

    Args:
        password: Contraseña en texto plano elegida por el votante.
        salt: Bytes aleatorios únicos generados para este usuario (evita tablas arcoíris y
                asegura que dos contraseñas iguales produzcan hashes distintos).
    Returns:
        str: Hash derivado de 32 bytes codificado en Base64, listo para guardarse en la BD.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key_bytes = kdf.derive(password.encode('utf-8'))
    return base64.b64encode(key_bytes).decode('utf-8')


def verify_password(stored_hash: str, password: str, salt: bytes) -> bool:
    """
    Verifica si la contraseña introducida coincide con el 'hash' almacenado.
    
    Recalcula la derivación usando exactamente los mismos parámetros con los que se registró
    el usuario y compara el resultado.

    Valores numéricos:
    - length=32 (256 bits): Misma longitud que la salida de SHA256.
    - iterations=ITERATIONS (600.000): Introduce un retardo intencional. Coste imperceptible para un inicio de sesión legítimo, 
    pero frena ataques de fuerza bruta.

    Args:
        stored_hash: Hash en Base64 recuperado de la BD (generado originalmente por hash_password).
        password: Contraseña en texto plano introducida por el votante al iniciar sesión.
        salt: Mismos bytes aleatorios únicos asociados al usuario durante su registro.
    Returns:
        bool: True si la contraseña es válida; False si no coincide o si ocurre un error de formato.
    """
    try:
        kdf_verifier = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS, 
        )
        kdf_verifier.verify(password.encode('utf-8'),
                            base64.b64decode(stored_hash))
        return True
    except Exception:
        return False


def generate_rsa_keypair(user_password: str):
    """
    Genera un par de claves RSA (2048 bits) y exporta la privada cifrada con la contraseña.
    Usamos los valores de public_exponent y key_size recomendados por la librería cryptography
    """
    
    private_key = rsa.generate_private_key(
        # Parámtros recomendados por cryptography
        public_exponent=65537, 
        key_size=2048 
    )
    public_key = private_key.public_key() # Derivar la clave pública asociada

    # Serializar clave pública PEM 
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')

    # Serializar clave privada cifrada PEM
    # Nota importante: La seguridad de este cifrado depende de la robustez de la contraseña del usuario, por ello le exijimos que sea de al menos al menos 8 caracteres, mayúscula, número y símbolo
    pem_private_encrypted = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            user_password.encode('utf-8')) # cifra usando la contraseña del usuario mediante el algoritmo cifrado recomendado por defecto en la librería (Actualmente es AES con derivación de clave segura como PBKDF2)
            # Deriva una clave para el cifrado para el modo de op aes-256-cbc a partir de user_password con PBKDF2
            # cifra y serializa en formato PEM (que conserva el valor del IV a usar)
    ).decode('utf-8')

    return private_key, pem_public, pem_private_encrypted


def load_private_key_from_pem(pem_data: str, user_password: str):
    """Carga y descifra la clave privada desde PEM."""
    return serialization.load_pem_private_key(
        pem_data.encode("utf-8"),
        password=user_password.encode("utf-8"),
    )

def load_public_key_from_pem(pem_data: str):
    """Carga la clave pública desde PEM."""
    return serialization.load_pem_public_key(pem_data.encode("utf-8"))


def load_cert_from_pem(cert_pem: str) -> x509.Certificate:
    """Carga un certificado X.509 desde formato PEM."""
    return x509.load_pem_x509_certificate(cert_pem.encode("utf-8"))


def extract_public_key_from_cert(cert: x509.Certificate):
    """Extrae la clave pública contenida en un certificado X.509."""
    return cert.public_key()


def encrypt_vote(vote_text: str, admin_public_key_pem: str, voter_private_key,
                 election_round: int):
    """
    El intercambio de votos desde el votante hacia el administrador emplea un esquema de cifrado híbrido.
    Es decir, 
    (1) El votante cifra una clave de sesión (k) con la clave pública del admin (kpubadmin). Para que el admin 
    esté seguro de la integridad y autenticación el votante firma con su clave privada. -> E_kpubadmin(k), Firma_votante(E_kpubadmin(k))
    (2) El votante cifra su voto con cifrado simétrico (AES-GCM) usando k -> E_k(voto), Firma_votante(E_k(voto))

    En otras palabras,
    1. Cifra el voto con AES-GCM (256 bits) utilizando el AAD compuesto por la ronda electoral y un timestamp.
    2. Cifra la clave de sesión con la clave pública del admin (RSA-OAEP)
    3. Por último firma digitalmente ambos cifrados.

    Esta función devuelve ...
    """
    # 1. Preparar datos y AAD (ronda + timestamp)
    current_time_str = datetime.now().strftime(DATE_TIME_FORMAT)
    aad_string = f"round_{election_round}|{current_time_str}" # Este aad permite vincular el voto a una ronda e intante. Si se modifica decrypt() no funcionará
    aad = aad_string.encode('utf-8')
    data = vote_text.encode('utf-8')

    # 2. Generar clave de sesión AES-256 (Máxima robustez simétrica)
    session_key = AESGCM.generate_key(bit_length=256) 
    aesgcm = AESGCM(session_key)
    nonce = os.urandom(12) # NIST recomienda un IV de 96bits, ie 12 bytes diferente para cada voto

    # Cifrar voto (ciphertext_vote incluye el Tag de autenticación de 16 bytes al final)
    ciphertext_vote = aesgcm.encrypt(nonce, data, aad)
    # Concatenamos nonce (12 bytes) + ciphertext_vote. i.e. Concatenamos los bytes
    encrypted_vote_payload = nonce + ciphertext_vote

    # 3. Cifrar clave de sesión con clave pública del admin (RSA-OAEP)
    if isinstance(admin_public_key_pem, str):
        admin_pub_key = load_public_key_from_pem(admin_public_key_pem)
    else:
        admin_pub_key = admin_public_key_pem
    encrypted_session_key = admin_pub_key.encrypt(
        session_key,
        padding.OAEP(
            # Parámetros recomendados por Cryptogrpahy
            mgf=padding.MGF1(algorithm=hashes.SHA256()), # MGF función de generación de máscara
            algorithm=hashes.SHA256(), # Hash que utilizará OAEP
            label=None # etiqueta opcional
        )
    )

    # 4. Firmar el voto cifrado y la clave de sesión cifrada (RSA-PSS)
    # Usamos PSS como padding ya que es el recomendado para nuevas aplicaciones por cryptography
    # Se está firmando el hash de los bytes que se le pasan
    vote_signature = voter_private_key.sign(
        encrypted_vote_payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    session_key_signature = voter_private_key.sign(
        encrypted_session_key,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH
        ),
        hashes.SHA256()
    )

    # 5. Codificar los paquetes binarios en Base64 para almacenamiento en SQLite
    encrypted_vote_b64 = base64.b64encode(encrypted_vote_payload).decode('utf-8')
    vote_signature_b64 = base64.b64encode(vote_signature).decode('utf-8')
    encrypted_session_key_b64 = base64.b64encode(encrypted_session_key).decode('utf-8')
    session_key_signature_b64 = base64.b64encode(session_key_signature).decode('utf-8')

    # --- LOGS EN TERMINAL ---
    log_crypto_event("AES-256-GCM", "Clave de sesión efímera (256b)", session_key)
    log_crypto_event("AES-256-GCM", "Nonce / IV (96b)", nonce)
    log_crypto_event("AES-256-GCM", "AAD (Ronda|Timestamp)", aad_string)
    log_crypto_event("AES-256-GCM", "Voto cifrado + Tag (Base64)", encrypted_vote_b64)
    log_crypto_event("RSA-OAEP", "Clave de sesión cifrada (Base64)", encrypted_session_key_b64)
    log_crypto_event("RSA-PSS", "Firma voto cifrado (Base64)", vote_signature_b64)
    log_crypto_event("RSA-PSS", "Firma clave de sesión (Base64)", session_key_signature_b64)
    print(f"{COLOR_GREEN}[✓] Voto cifrado (AES-256-GCM + RSA-OAEP) y firmado (RSA-PSS){COLOR_RESET}")

    return (
        encrypted_vote_b64,
        vote_signature_b64,
        encrypted_session_key_b64,
        session_key_signature_b64,
        aad_string
    )


def decrypt_vote(encrypted_vote_b64: str, encrypted_session_key_b64: str,
                 aad_read: str, admin_private_key, current_round: str) -> str:
    """
    1. Descifra la clave de sesión usando la clave privada del admin, extrae el nonce y el ciphertext del voto.
    2. Descifra el voto validando el AAD (ronda electoral) para evitar ataques de repetición de elecciones pasadas.
    """
    # 1. Protección contra Replay Attacks entre distintas elecciones (validación de ronda).
    # Nota: Un replay attack en una mismas ronda no es técnicamente posible puesto que la base de datos emplea el username como Primary Key
    # Por tanto, si un atacante tratara de "reutilizar" un voto ya emitido simplemente sobreescribiría el registro por un registro idéntico.
    try:
        round_part, _ = aad_read.split("|")

        if round_part != f"round_{current_round}":
            raise ValueError(
                "Replay Attack: El voto pertenece a una ronda electoral pasada.")

    except ValueError as ve:
        raise ve
    except Exception:
        raise ValueError("Formato de AAD inválido o corrupto.")

    enc_vote_bytes = base64.b64decode(encrypted_vote_b64)
    enc_sessionkey_bytes = base64.b64decode(encrypted_session_key_b64)

    # 2. Descifrar la clave de sesión simétrica con RSA-OAEP
    session_key = admin_private_key.decrypt(
        enc_sessionkey_bytes,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                     algorithm=hashes.SHA256(), label=None)
    )

    nonce = enc_vote_bytes[:12]
    ciphertext = enc_vote_bytes[12:]
    aad = aad_read.encode('utf-8')

    # 3. Validar integridad y autenticidad del criptograma AES-GCM usando el AAD
    aesgcm = AESGCM(session_key)
    try:
        decrypted_data = aesgcm.decrypt(nonce, ciphertext, aad)
    except Exception:
        raise ValueError("Firma inválida al verificar o datos AAD manipulados")

    # --- LOGS EN TERMINAL ---
    log_crypto_event("RSA-OAEP", "Clave de sesión recuperada (256b)", session_key)
    log_crypto_event("AES-256-GCM", "Nonce verificado (96b)", nonce)
    log_crypto_event("AES-256-GCM", "AAD autenticado", aad_read)
    print(f"{COLOR_GREEN}[✓] Integridad AEAD (AES-256-GCM) y ronda verificadas{COLOR_RESET}")
    
    return decrypted_data.decode('utf-8')


def verify_voter_signature(
    voter_pub_key,
    encrypted_vote_b64: str,
    vote_signature_b64: str,
) -> bool:
    """Verifica la firma digital RSA-PSS del voto cifrado."""
    try:
        enc_vote_bytes = base64.b64decode(encrypted_vote_b64)
        v_sig_bytes = base64.b64decode(vote_signature_b64)

        voter_pub_key.verify(
            v_sig_bytes,
            enc_vote_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        log_crypto_event("RSA-PSS", "Firma del voto verificada", v_sig_bytes)
        return True
    except Exception:
        return False


def verify_session_key_signature(
    voter_pub_key,
    encrypted_session_key_b64: str,
    session_key_signature_b64: str,
) -> bool:
    """Verifica la firma digital RSA-PSS de la clave de sesión cifrada."""
    try:
        enc_skey_bytes = base64.b64decode(encrypted_session_key_b64)
        sk_sig_bytes = base64.b64decode(session_key_signature_b64)

        voter_pub_key.verify(
            sk_sig_bytes,
            enc_skey_bytes,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        log_crypto_event("RSA-PSS", "Firma clave de sesión verificada", sk_sig_bytes)
        return True
    except Exception:
        return False


# INTEGRIDAD RONDA Y CANDIDATOS: Firma ronda, título y candidatos con la clave privada del admin
def sign_election_config(
    election_round: str,
    election_title: str,
    candidates_json: str,
    admin_private_key,
) -> str:
    """
    Firma con RSA-PSS (SHA-256) y la clave privada del admin los datos públicos de la ronda
    (ronda, título y lista JSON de candidatos) para garantizar su integridad.
    """
    payload = f"{election_round}|{election_title}|{candidates_json}".encode("utf-8")
    signature = admin_private_key.sign(
        payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    sig_hex = signature.hex()
    log_crypto_event("RSA-PSS", "Firma convocatoria electoral", sig_hex)
    return sig_hex


# INTEGRIDAD RONDA Y CANDIDATOS: Verifica la firma con la clave pública extraída del certificado del admin
def verify_election_config(
    election_round: str,
    election_title: str,
    candidates_json: str,
    signature_hex: str | None,
    admin_public_key,
) -> bool:
    """
    Verifica con la clave pública del admin (extraída de su certificado X.509) que el nombre de
    la ronda y los candidatos no fueron alterados en config.db.
    """
    if not signature_hex:
        return False
    try:
        payload = f"{election_round}|{election_title}|{candidates_json}".encode("utf-8")
        admin_public_key.verify(
            bytes.fromhex(signature_hex),
            payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False