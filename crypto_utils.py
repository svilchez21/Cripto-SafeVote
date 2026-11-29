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
    Implementa una KDF (PBKDF2-HMAC-SHA256 con 600,000 iteraciones) para derivar
    el hash seguro de la contraseña del usuario.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key_bytes = kdf.derive(password.encode("utf-8"))
    hash_b64 = base64.b64encode(key_bytes).decode("utf-8")
    # --- LOG EN TERMINAL ---
    log_crypto_event("PBKDF2", "Sal (16B)", salt)
    log_crypto_event("PBKDF2", "Hash derivado (Base64)", hash_b64)

    return hash_b64


def verify_password(stored_hash: str, password: str, salt: bytes) -> bool:
    """
    Verifica si la contraseña introducida coincide con el hash almacenado.
    """
    try:
        kdf_verifier = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS,
        )
        kdf_verifier.verify(
            password.encode("utf-8"),
            base64.b64decode(stored_hash),
        )
        return True
    except Exception:
        return False


def generate_rsa_keypair(user_password: str):
    """
    Genera un par de claves RSA (2048 bits) y exporta la privada cifrada con la contraseña.
    """
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    public_key = private_key.public_key()

    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("utf-8")

    pem_private_encrypted = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(
            user_password.encode("utf-8")
        ),
    ).decode("utf-8")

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


def encrypt_vote(
    vote_plaintext: str,
    admin_public_key,
    voter_private_key,
    election_round: str,
) -> tuple[str, str, str, str, str]:
    """
    Cifra un voto mediante cifrado híbrido (AES-256-GCM + RSA-OAEP) y firma
    digitalmente tanto el voto cifrado como la clave de sesión cifrada (RSA-PSS).

    Returns:
        tuple: (encrypted_vote_b64, vote_signature_b64, encrypted_session_key_b64,
                session_key_signature_b64, aad_str)
    """
    # 1. Construir AAD (ronda|timestamp) para evitar replay attacks y vincular contexto
    timestamp = datetime.now().strftime(DATE_TIME_FORMAT)
    aad_str = f"{election_round}|{timestamp}"
    aad_bytes = aad_str.encode("utf-8")

    # 2. Generar clave de sesión efímera AES-256 (32B) y nonce GCM (12B)
    session_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)

    # 3. Cifrar el voto con AES-256-GCM autenticando el AAD (nonce || ciphertext || tag)
    aesgcm = AESGCM(session_key)
    ciphertext_with_tag = aesgcm.encrypt(
        nonce, vote_plaintext.encode("utf-8"), aad_bytes
    )
    enc_vote_bytes = nonce + ciphertext_with_tag

    # 4. Cifrar la clave de sesión con la clave pública del administrador (RSA-OAEP)
    enc_skey_bytes = admin_public_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )

    # 5. Firmar con RSA-PSS (SHA-256) tanto el voto cifrado como la clave de sesión cifrada
    pss_padding = padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )
    vote_sig_bytes = voter_private_key.sign(
        enc_vote_bytes, pss_padding, hashes.SHA256()
    )
    skey_sig_bytes = voter_private_key.sign(
        enc_skey_bytes, pss_padding, hashes.SHA256()
    )

    # 6. Codificar los paquetes binarios en Base64 para almacenamiento en SQLite
    enc_vote_b64 = base64.b64encode(enc_vote_bytes).decode("utf-8")
    vote_sig_b64 = base64.b64encode(vote_sig_bytes).decode("utf-8")
    enc_skey_b64 = base64.b64encode(enc_skey_bytes).decode("utf-8")
    skey_sig_b64 = base64.b64encode(skey_sig_bytes).decode("utf-8")

    # --- LOGS EN TERMINAL ---
    log_crypto_event("AES-256-GCM", "Clave de sesión efímera (256b)", session_key)
    log_crypto_event("AES-256-GCM", "Nonce / IV (96b)", nonce)
    log_crypto_event("AES-256-GCM", "AAD (Ronda|Timestamp)", aad_str)
    log_crypto_event("AES-256-GCM", "Voto cifrado + Tag (Base64)", enc_vote_b64)
    log_crypto_event("RSA-OAEP", "Clave de sesión cifrada (Base64)", enc_skey_b64)
    log_crypto_event("RSA-PSS", "Firma voto cifrado (Base64)", vote_sig_b64)
    log_crypto_event("RSA-PSS", "Firma clave de sesión (Base64)", skey_sig_b64)
    print(f"{COLOR_GREEN}[✓] Voto cifrado (AES-256-GCM + RSA-OAEP) y firmado (RSA-PSS){COLOR_RESET}")

    return enc_vote_b64, vote_sig_b64, enc_skey_b64, skey_sig_b64, aad_str


def decrypt_vote(
    encrypted_vote_b64: str,
    encrypted_session_key_b64: str,
    aad_str: str,
    admin_private_key,
    expected_election_round: str,
) -> str:
    """
    Valida la ronda electoral en el AAD, descifra la clave de sesión con la clave
    privada del administrador (RSA-OAEP) y descifra el voto verificando su integridad
    y la del AAD con AES-256-GCM.
    """
    # 1. Validar que el AAD pertenece a la ronda electoral activa (protección anti-replay)
    try:
        vote_round, _ = aad_str.split("|", 1)
    except ValueError:
        raise ValueError("Formato de AAD inválido")

    if str(vote_round) != str(expected_election_round):
        raise ValueError(
            f"Ronda electoral inválida en AAD (esperada #{expected_election_round}, "
            f"recibida #{vote_round}: posible replay attack)"
        )

    # 2. Descifrar la clave de sesión con la clave privada RSA del administrador
    try:
        enc_skey_bytes = base64.b64decode(encrypted_session_key_b64)
        session_key = admin_private_key.decrypt(
            enc_skey_bytes,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except Exception:
        raise ValueError("Error al descifrar la clave de sesión con RSA-OAEP")

    # 3. Separar nonce (12B) y texto cifrado + tag GCM (mínimo 16B)
    try:
        enc_vote_bytes = base64.b64decode(encrypted_vote_b64)
    except Exception:
        raise ValueError("Voto cifrado con codificación Base64 inválida")

    if len(enc_vote_bytes) < 28:
        raise ValueError("Paquete de voto cifrado corrupto o incompleto")

    nonce = enc_vote_bytes[:12]
    ciphertext_with_tag = enc_vote_bytes[12:]

    # 4. Descifrar el voto y comprobar autenticidad del ciphertext y del AAD
    try:
        aesgcm = AESGCM(session_key)
        plaintext_bytes = aesgcm.decrypt(
            nonce, ciphertext_with_tag, aad_str.encode("utf-8")
        )
    except Exception:
        raise ValueError("Fallo de integridad AES-256-GCM (voto o AAD alterado)")

    # --- LOGS EN TERMINAL ---
    log_crypto_event("RSA-OAEP", "Clave de sesión recuperada (256b)", session_key)
    log_crypto_event("AES-256-GCM", "Nonce verificado (96b)", nonce)
    log_crypto_event("AES-256-GCM", "AAD autenticado", aad_str)
    print(f"{COLOR_GREEN}[✓] Integridad AEAD (AES-256-GCM) y ronda verificadas{COLOR_RESET}")

    return plaintext_bytes.decode("utf-8")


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