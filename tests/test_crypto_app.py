import pytest
import sqlite3
import base64
import time
from database import init_databases
from crypto_utils import (
    generate_salt, hash_password, verify_password,
    generate_rsa_keypair, encrypt_vote, load_public_key_from_pem,
    decrypt_vote, verify_election_config, load_cert_from_pem
)
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding

from ca_utils import (
    validate_voter_certificate, issue_user_certificate_pem, 
    get_or_create_root_ca,
)

def test_negative_invalid_or_mismatched_certificate():
    """PRUEBA NEGATIVA: Un certificado cuyo CN no coincide con el usuario debe ser rechazado."""
    # 1. Obtener la CA raíz pasando la contraseña en bytes
    ca_priv_key, ca_cert = get_or_create_root_ca(b"passphrase_ca_test")

    # 2. Generar par de claves RSA para un usuario legítimo
    voter_priv, _, _ = generate_rsa_keypair("VoterPass12345!")

    # 3. Emitir certificado para '100123456@alumnos.uc3m.es'
    cert_pem, serial_num = issue_user_certificate_pem(
        username="100123456@alumnos.uc3m.es",
        user_public_key=voter_priv.public_key(),
        role="votante",
        ca_private_key=ca_priv_key,
        ca_cert=ca_cert
    )

    # 4. Cargar el objeto X.509
    cert_obj = load_cert_from_pem(cert_pem)

    # 5. Intentar validar el certificado pretendiendo ser OTRO usuario ('100999999@alumnos.uc3m.es')
    is_valid, reason = validate_voter_certificate(
        cert=cert_obj,
        expected_username="100999999@alumnos.uc3m.es",
        ca_cert=ca_cert,
        revoked_serials=set()
    )

    # Debe fallar de forma segura
    assert is_valid is False
    assert "CN no coincide" in reason

def test_negative_aes_gcm_tamper_fails_safe():
    """PRUEBA NEGATIVA: Modificar el criptograma o Tag GCM debe lanzar
    ValueError en decrypt_vote."""
    from crypto_utils import generate_rsa_keypair, load_public_key_from_pem

    admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
    voter_priv, voter_pub_pem, _ = generate_rsa_keypair("VoterPass123!")

    enc_vote, v_sig, enc_skey, sk_sig = encrypt_vote(
        "candidato A", admin_pub_pem, voter_priv, election_round=1
    )

    # Simular AAD válido y manipular la clave de sesión cifrada/voto
    aad_val = "round_1|2026-11-24 10:00:00"
    tampered_enc_vote = enc_vote[:-4] + "AAAA"  # Alterar Base64 al final

    with pytest.raises(
        ValueError, match="Firma inválida al verificar o datos AAD manipulados"
    ):
        decrypt_vote(
            tampered_enc_vote, enc_skey, aad_val, admin_priv, current_round="1"
        )

def test_negative_inter_round_replay_attack():
    """PRUEBA NEGATIVA: Un voto de la ronda 1 debe ser rechazado en la ronda 2."""
    from crypto_utils import generate_rsa_keypair

    admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
    voter_priv, _, _ = generate_rsa_keypair("VoterPass123!")

    enc_vote, v_sig, enc_skey, sk_sig = encrypt_vote(
        "candidato A", admin_pub_pem, voter_priv, election_round=1
    )

    aad_ronda_1 = "round_1|2026-11-24 10:00:00"

    # Intentar procesar en la ronda 2
    with pytest.raises(ValueError, match="Replay Attack"):
        decrypt_vote(enc_vote, enc_skey, aad_ronda_1, admin_priv, current_round="2")


def test_negative_election_config_tampered():
    """PRUEBA NEGATIVA: Alterar los candidatos en config.db hace fallar la verificación de la ronda."""
    from crypto_utils import generate_rsa_keypair, sign_election_config

    admin_priv, admin_pub_pem, _ = generate_rsa_keypair("AdminPass123!")
    admin_pub_key = load_public_key_from_pem(admin_pub_pem)

    original_candidates = '["Candidato A", "Candidato B"]'
    signature = sign_election_config(
        "1", "Elecciones 2026", original_candidates, admin_priv
    )

    # Un atacante añade un candidato malicioso en la BD
    tampered_candidates = '["Candidato A", "Candidato B", "Atacante Hacked"]'

    is_valid = verify_election_config(
        "1", "Elecciones 2026", tampered_candidates, signature, admin_pub_key
    )
    assert is_valid is False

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