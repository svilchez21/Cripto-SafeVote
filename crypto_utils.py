import os
import base64
import time
from datetime import datetime, timedelta
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

ITERATIONS = 600_000  # Estándar OWASP para PBKDF2-HMAC-SHA256 (evitar
# ataques fuerza bruta)
DATE_TIME_FORMAT = "%Y-%m-%d %H:%M:%S" # Formato estándar para fecha, horas, minutos y segundos
MAX_VOTE_AGE= 5 # Ventana máxima de validez para evitar Replay Attacks

def generate_salt():
    """Genera un salt aleatorio de 16 bytes."""
    return os.urandom(16)

def hash_password(password: str, salt: bytes) -> str:
    """Deriva clave usando PBKDF2-HMAC-SHA256 con 600,000 iteraciones."""
    kdf = PBKDF2HMAC( # TODO explicar por que usamos estos numeros y no otros
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    key_bytes = kdf.derive(password.encode('utf-8')) # Convierte la
    # contraseña a bytes y ejecuta las 600.000 iteraciones para obtener los
    # bytes derivados.
    return base64.b64encode(key_bytes).decode('utf-8') #Codifica los bytes
    # en Base64 para guardarlo como texto plano en auth.db.

def verify_password(stored_hash: str, password: str, salt: bytes) -> bool:
    """Verifica una contraseña de forma segura."""
    # Reconstruye la instancia de PBKDF2HMAC con la misma sal e iteraciones
    try:
        kdf_verifier = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=ITERATIONS,
        )
        kdf_verifier.verify(password.encode('utf-8'), base64.b64decode(stored_hash))
        return True
    except Exception:
        return False

def generate_rsa_keypair(user_password: str):
    """Genera un par de claves RSA (2048 bits) y exporta la privada cifrada con la contraseña."""
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048
    )
    public_key = private_key.public_key() #Obtiene la clave pública
    # matemáticamente vinculada a esa clave privada
    
    # Serializar clave pública PEM
    pem_public = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode('utf-8')
    
    # Serializar clave privada cifrada PEM
    pem_private_encrypted = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.BestAvailableEncryption(user_password.encode('utf-8'))
    ).decode('utf-8')
    
    return private_key, pem_public, pem_private_encrypted

def load_private_key_from_pem(pem_data: str, user_password: str):
    """Carga y descifra la clave privada desde PEM."""
    return serialization.load_pem_private_key(
        pem_data.encode('utf-8'),
        password=user_password.encode('utf-8')
    )

def load_public_key_from_pem(pem_data: str):
    """Carga la clave pública desde PEM."""
    return serialization.load_pem_public_key(pem_data.encode('utf-8'))

def encrypt_vote(vote_text: str, admin_public_key_pem: str, voter_private_key, election_round: int):
    """
    Cifra el voto con AES-GCM utilizando el AAD compuesto por la ronda electoral y un timestamp (YYYY-MM-DD HH:MM:SS), devuelve el AAD para ser almacenado como texto plano. # TODO!! double check, pero estoy bastante segura de que aad se concibe para ser publico en AES-GCM.
    Cifra la clave de sesión con la clave pública del admin (RSA-OAEP) y 
    Firma digitalmente ambos cifrados.
    """
    # 1. Preparar datos y AAD (timestamp)
    current_time_str = datetime.now().strftime(DATE_TIME_FORMAT)
    aad_string = f"round_{election_round}|{current_time_str}"
    aad = aad_string.encode('utf-8') # TODO check si necesito el timestamp o basta con la ronda o que. esto se esta comprobando al desencriptar para descartar las antiguas?
    data = vote_text.encode('utf-8')

    
    # 2. Generar clave de sesión AES-256
    #AES-256 es el estándar exigido por agencias como la NSA (algoritmos
    # CNSA) para proteger información gubernamental clasificada como "TopSecret".
    #--> maximizar el margen de seguridad de los votos frente a ataques de fuerza bruta futuros
    session_key = AESGCM.generate_key(bit_length=256)
    aesgcm = AESGCM(session_key)
    nonce = os.urandom(12)
    
    # Cifrar voto (the ciphertext bytes with the 16 byte tag appended)
    ciphertext_vote = aesgcm.encrypt(nonce, data, aad) 
    # Concatenamos nonce (12 bytes) + ciphertext_vote. i.e. Concatenamos los bytes
    encrypted_vote_payload = nonce + ciphertext_vote 
    
    # 3. Cifrar clave de sesión con clave pública del admin (RSA-OAEP)
    admin_pub_key = load_public_key_from_pem(admin_public_key_pem)
    encrypted_session_key = admin_pub_key.encrypt(
        session_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    
    # 4. Firmar el voto cifrado y la clave de sesión cifrada usando la clave privada del votante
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
    
    return (
        base64.b64encode(encrypted_vote_payload).decode('utf-8'),
        base64.b64encode(vote_signature).decode('utf-8'),
        base64.b64encode(encrypted_session_key).decode('utf-8'),
        base64.b64encode(session_key_signature).decode('utf-8'),
        aad_string # el timestamp ya que es el AAD y debe ser guardado en la bd
    )

def decrypt_vote(encrypted_vote_b64: str, encrypted_session_key_b64: str,
                 aad_read: str, admin_private_key, current_round: str) -> str:
    """
    - Descifra la clave de sesión usando la clave privada del admin, extrae el nonce y el ciphertext del voto.
    - Descifra el voto de forma directa usando el timestamp almacenado en texto plano (AAD)
    valida que el voto se haya emitido en los últimos 5 minutos por segundos. Esto es una decisión que hemos tomado como protección frente a Replay Attacks.
    """
    #1. Protección contra Replay attacks --> validación timestamp
    try:
        round_part, timestamp_str = aad_read.split("|")

        # Evita que inyecten un voto de una votación pasada
        if round_part != f"round_{current_round}":
            raise ValueError("Replay Attack: El voto pertenece a una ronda electoral pasada.")

        # Evita que reenvíen un voto capturado si han pasado más de 5 minutos
        vote_time = datetime.strptime(timestamp_str, DATE_TIME_FORMAT)
        if datetime.now() - vote_time > timedelta(minutes=MAX_VOTE_AGE):
            raise ValueError("Replay Attack: El voto supera los 5 minutos de validez.")

    except ValueError as ve:
        raise ve
    except Exception:
        raise ValueError("Formato de AAD inválido o corrupto.")

    enc_vote_bytes = base64.b64decode(encrypted_vote_b64)
    enc_sessionkey_bytes = base64.b64decode(encrypted_session_key_b64)
    
    # 2. Descifrar la clave de sesión simétrica con RSA-OAEP
    session_key = admin_private_key.decrypt(
        enc_sessionkey_bytes,
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)
    )
    
    nonce = enc_vote_bytes[:12]
    ciphertext = enc_vote_bytes[12:]
    aad = aad_read.encode('utf-8')
    
    # 3. Validar el timestamp (AAD) buscando una coincidencia en los últimos 5 minutos (300 segundos)
    aesgcm = AESGCM(session_key)
    try:
        decrypted_data = aesgcm.decrypt(nonce, ciphertext, aad)
        return decrypted_data.decode('utf-8')
    except Exception:
        raise ValueError("Firma inválida al verificar o datos AAD manipulados")
            
def verify_voter_signature(voter_pub_key, encrypted_vote_b64: str, vote_signature_b64: str) -> bool:
    """Verifica la firma digital RSA-PSS del voto cifrado."""
    try:
        enc_vote_bytes = base64.b64decode(encrypted_vote_b64)
        v_sig_bytes = base64.b64decode(vote_signature_b64)
        
        voter_pub_key.verify(
            v_sig_bytes,
            enc_vote_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False

def verify_session_key_signature(voter_pub_key, encrypted_session_key_b64: str, session_key_signature_b64: str) -> bool:
    """Verifica la firma digital RSA-PSS de la clave de sesión cifrada."""
    try:
        enc_skey_bytes = base64.b64decode(encrypted_session_key_b64)
        sk_sig_bytes = base64.b64decode(session_key_signature_b64)
        
        voter_pub_key.verify(
            sk_sig_bytes,
            enc_skey_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        return True
    except Exception:
        return False