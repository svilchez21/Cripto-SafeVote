import pytest
import sqlite3
import base64
import time
from database import init_databases
from crypto_utils import (
    generate_salt, hash_password, verify_password,
    generate_rsa_keypair, encrypt_vote, load_public_key_from_pem
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

@pytest.fixture(autouse=True)
def setup_test_db():
    """Inicializa bases de datos limpias para cada test."""
    init_databases()
    yield

def test_password_hashing_and_verification():
    """Valida el correcto funcionamiento de PBKDF2 con SHA-256 y 600k iteraciones."""
    salt = generate_salt()
    pwd = "SecurePassword123!"
    hsh = hash_password(pwd, salt)
    
    assert verify_password(hsh, pwd, salt) is True
    assert verify_password(hsh, "WrongPassword", salt) is False

def test_safe_failure_on_incorrect_credentials():
    """Demuestra que la autenticación falla de forma segura con contraseñas incorrectas."""
    salt = generate_salt()
    pwd = "CorrectPassword!"
    hsh = hash_password(pwd, salt)
    
    # Credencial errónea
    assert verify_password(hsh, "HackerPassword!", salt) is False

def test_rsa_signature_and_tamper_detection():
    """Prueba la generación de firmas RSA-PSS y demuestra que la verificación falla ante manipulación de datos (Fallo Seguro)."""
    # Generar par de claves de admin y votante
    _, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
    voter_priv, voter_pub_pem, _ = generate_rsa_keypair("VoterPass123!")
    voter_pub_key = load_public_key_from_pem(voter_pub_pem)
    
    timestamp = int(time.time())
    enc_vote, v_sig, enc_skey, sk_sig = encrypt_vote("candidato A", admin_pub_pem, voter_priv, timestamp)
    
    # Decodificar firma y voto cifrado
    v_sig_bytes = base64.b64decode(v_sig)
    enc_vote_bytes = base64.b64decode(enc_vote)
    
    # 1. Verificación legítima exitosa
    try:
        voter_pub_key.verify(
            v_sig_bytes,
            enc_vote_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        signature_valid = True
    except Exception:
        signature_valid = False
        
    assert signature_valid is True
    
    # 2. Prueba de Fallo Seguro ante manipulaciones (Ataque de alteración de voto cifrado)
    manipulated_vote_bytes = enc_vote_bytes[:-1] + b'\x00' # Modificar último byte
    
    with pytest.raises(Exception):
        voter_pub_key.verify(
            v_sig_bytes,
            manipulated_vote_bytes,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )