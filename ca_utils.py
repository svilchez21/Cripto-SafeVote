# ca_utils.py - Autoridad Certificadora (CA) raíz y validación X.509
import os
import json
import hashlib
from datetime import datetime, timedelta, timezone
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtensionOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding

from crypto_utils import log_crypto_event

PKI_DIR = "pki"
CA_KEY_PATH = os.path.join(PKI_DIR, "ca_private_key.pem")
CA_CERT_PATH = os.path.join(PKI_DIR, "ca_cert.pem")


def get_or_create_root_ca(ca_passphrase: bytes):
    """
    Carga la CA raíz si ya existe en disco, o genera una nueva autofirmada si es el primer arranque.
    Args:
        ca_passphrase: Contraseña en bytes para cifrar la clave privada de la CA en disco.
    Returns:
        tuple: (ca_private_key, ca_cert)
    """
    os.makedirs(PKI_DIR, exist_ok=True)

    if os.path.exists(CA_KEY_PATH) and os.path.exists(CA_CERT_PATH):
        with open(CA_KEY_PATH, "rb") as f:
            # Si el CA de la raiz ya existe, lo cargamos y desciframos con ca_passphrase 
            ca_private_key = serialization.load_pem_private_key(
                f.read(),
                password=ca_passphrase,
            )
        with open(CA_CERT_PATH, "rb") as f:
            ca_cert = x509.load_pem_x509_certificate(f.read())
        return ca_private_key, ca_cert

    # Si el CA de la raiz no existe, lo creamos 
    # 1. Generar par de claves RSA-2048 para la CA raíz
    ca_private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
    )
    ca_public_key = ca_private_key.public_key()

    # 2. En una CA raíz autofirmada, el titular (subject) y el emisor (issuer) son idénticos
    subject = issuer = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, "SafeVote Root CA"),
    ])

    now = datetime.now(timezone.utc)

    # 3. Construir y autofirmar el certificado X.509 de la CA raíz
    ca_cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        issuer
    ).public_key(
        ca_public_key
    ).serial_number(
        x509.random_serial_number()
    ).not_valid_before(
        now
    ).not_valid_after(
        # Nuestro certificado será válid durante un año, pues consideramos que un año académico es apropiado
        now + timedelta(days=365)
    ).add_extension(
        # BasicConstraints con ca=True identifica este certificado como Autoridad Certificadora
        x509.BasicConstraints(ca=True, path_length=None), critical=True 
    ).add_extension(
        # SAN coherente con el Common Name de la CA
        x509.SubjectAlternativeName([x509.DNSName("SafeVote Root CA")]),
        critical=False,
    ).add_extension(
        # Restringimos el uso de la CA exclusivamente a firmar certificados y listas CRL
        x509.KeyUsage(      
            digital_signature=False,
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=True, # la raiz firmará certificados de votantes, admin y el suyo propio
            crl_sign=True,      # y puede firmar una Certificate Revocation List
            encipher_only=False,
            decipher_only=False,
        ),
        critical=True,
    ).sign(ca_private_key, hashes.SHA256()) # se está firmando con su propia clave.
    
    # 4. Serializar y guardar clave privada (cifrada si se aporta passphrase) y certificado PEM
    enc_alg = (
        serialization.BestAvailableEncryption(ca_passphrase) # Cifra usando BestAvailableEncryption usando como clave ca_passphrase
        if ca_passphrase
        else serialization.NoEncryption()
    )

    with open(CA_KEY_PATH, "wb") as f:
        f.write(
            ca_private_key.private_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PrivateFormat.PKCS8,
                encryption_algorithm=enc_alg,
            )
        )

    with open(CA_CERT_PATH, "wb") as f:
        f.write(ca_cert.public_bytes(serialization.Encoding.PEM))

    return ca_private_key, ca_cert


def issue_user_certificate_pem(
    username: str,
    user_public_key,
    role: str,
    ca_private_key,
    ca_cert: x509.Certificate,
    days_valid: int = 365,
) -> tuple[str, str]:
    """
    Emite un certificado X.509 firmado por la CA raíz para un usuario.
    Devuelve (cert_pem_str, serial_number_str).
    """
    # Identidad del titular del certificado (Common Name = username)
    subject = x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, username),
    ])

    now = datetime.now(timezone.utc)
    serial_num = x509.random_serial_number()

    # Separación criptográfica de usos según el rol del usuario:
    if role == "admin":
        # El certificado del admin permite cifrar claves de sesión (E_kpubAdmin(k))
        key_usage = x509.KeyUsage(
            digital_signature=True,     # firma
            content_commitment=False,
            key_encipherment=True,      # cifrado de clave
            data_encipherment=True,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        key_usage_desc = "Firma Digital + Cifrado de Clave/Datos (Admin)"
    else:
        # El certificado de cada votante solo permite verificar firmas digitales (Firma_votante(...))
        key_usage = x509.KeyUsage(
            digital_signature=True,     # Solo firma digital
            content_commitment=False,
            key_encipherment=False,
            data_encipherment=False,
            key_agreement=False,
            key_cert_sign=False,
            crl_sign=False,
            encipher_only=False,
            decipher_only=False,
        )
        key_usage_desc = "Solo Firma Digital (Votante)"

    # Construir certificado de entidad final (ca=False) firmado por la CA raíz
    cert = x509.CertificateBuilder().subject_name(
        subject
    ).issuer_name(
        ca_cert.subject
    ).public_key(
        user_public_key
    ).serial_number(
        serial_num
    ).not_valid_before(
        now
    ).not_valid_after(
        now + timedelta(days=days_valid)
    ).add_extension(
        # ca=False impide que este usuario actúe como CA y firme certificados a terceros
        x509.BasicConstraints(ca=False, path_length=None), critical=True
    ).add_extension(
        # Incluimos el username en SubjectAlternativeName (SAN) para cumplir el requisito de validación
        x509.SubjectAlternativeName([x509.DNSName(username)]), critical=False
    ).add_extension(
        key_usage, critical=True
    ).sign(ca_private_key, hashes.SHA256())

    # Log: muestra el número de serie aleatorio único asignado al nuevo certificado en formato hexadecimal
    log_crypto_event("X.509 PKI", "Número de Serie", hex(serial_num))
    # Log: muestra el titular del certificado (Common Name) junto con el rol asignado en la aplicación
    log_crypto_event("X.509 PKI", "Titular (CN) y Rol", f"{cert.subject.rfc4514_string()} | Rol: {role}")
    # Log: muestra la identidad de la Root CA local que emite y avala este certificado
    log_crypto_event("X.509 PKI", "Emisor (Root CA)", cert.issuer.rfc4514_string())
    # Log: muestra el periodo de validez (inicio y caducidad en UTC) durante el cual el certificado será aceptado
    log_crypto_event(
        "X.509 PKI",
        "Periodo de Validez (UTC)",
        f"{cert.not_valid_before_utc.isoformat()} -> {cert.not_valid_after_utc.isoformat()}",
    )
    # Log: muestra las operaciones criptográficas autorizadas en la extensión KeyUsage según el rol
    log_crypto_event("X.509 PKI", "Usos de Clave (KeyUsage)", key_usage_desc)
    # Log: muestra la firma digital que acaba de generar la clave privada de la Root CA sobre este certificado
    log_crypto_event("X.509 PKI", "Firma de la Root CA", cert.signature)

    # Log: imprime en consola (en verde) la confirmación de que el certificado X.509 se ha emitido y firmado correctamente
    print(f"\033[92m[✓] Certificado X.509 v3 emitido y firmado por la Root CA para '{username}' (rol: {role})\033[0m")

    cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("utf-8")
    return cert_pem, str(serial_num)


def sign_admin_row(
    username: str,
    salt_login: str,
    kdf_hash: str,
    rol: str,
    ca_private_key,
) -> str:
    """
    Firma con la clave privada de la CA raíz la concatenación directa de los campos
    críticos de la fila del admin en auth.db: username, salt_login, kdf_hash y rol.
    Es decir, firma el hash(username || salt_login || kdf_hash || rol) 
    """
    row_payload = f"{username}{salt_login}{kdf_hash}{rol}".encode("utf-8")
    sig = ca_private_key.sign(
        row_payload,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )
    return sig.hex()


def verify_admin_row(
    username: str,
    salt_login: str,
    kdf_hash: str,
    rol: str,
    row_signature_hex: str | None,
    ca_cert: x509.Certificate,
) -> bool:
    """
    Verificar la firma de la CA raíz sobre la fila del admin en auth.db
    Asumimos que no se requieren comprobaciones adicionales al certificado de la raiz, ya que somos la raiz. # TODO chequear qsto
    """
    if not row_signature_hex:
        return False
    try:
        row_payload = f"{username}{salt_login}{kdf_hash}{rol}".encode("utf-8")
        sig_bytes = bytes.fromhex(row_signature_hex)
        ca_cert.public_key().verify( # Verificamos la firma RSA del CA, 
            sig_bytes,
            row_payload,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except Exception:
        return False


def validate_voter_certificate(
    cert: x509.Certificate,
    expected_username: str,
    ca_cert: x509.Certificate,
    revoked_serials: set[str],
) -> tuple[bool, str]:
    """
    Valida un certificado X.509 de votante en el orden exacto:
    1) Firma usando la clave pública de la raíz (en quien confía)
    2) Comprobar que la identidad del certificado es de la persona que queremos
    3) Comprobar que el certificado tiene validez actualmente
    4) Comprobar que el certificado no está revocado
    5) Comprobar que en el certificado el Common Name está contenido en el SAN
    6) Comprobar la certificate chain (la raíz)
    7) Comprobar que los usos en el certificado incluyen firma 
    """
    # Log: muestra el número de serie único del certificado X.509 en hexadecimal (usado para identificarlo y verificar revocaciones)
    log_crypto_event("X.509 PKI", "Validando Numero de Serie del certificado",
                     hex(cert.serial_number))
    # Log: muestra los datos del titular del certificado (incluyendo su Common Name / usuario) en formato estándar RFC 4514
    log_crypto_event("X.509 PKI", "Sujeto (CN)", cert.subject.rfc4514_string())
    # Log: muestra la firma digital que la Root CA estampó sobre el certificado para demostrar su autenticidad
    log_crypto_event("X.509 PKI", "Firma Digital Certificado", cert.signature)

    # 1) Verificar firma usando la clave pública de la raíz
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:
        return False, "Certificado inválido: firma de la CA raíz no válida"

    # 2) Comprobar que la identidad del certificado es de la persona que queremos (CN)
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs:
        return False, "Certificado inválido: falta Common Name (CN)"
    common_name = cn_attrs[0].value
    if common_name != expected_username:
        return False, "Certificado inválido: el CN no coincide con el usuario"

    # 3) Comprobar que el certificado tiene validez actualmente
    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        return False, "Certificado inválido: fuera de fecha de validez"

    # 4) Comprobar que el certificado no está revocado
    if str(cert.serial_number) in revoked_serials:
        return False, "Certificado inválido: revocado"

    # 5) Comprobar que en el certificado el common name está contenido en el SAN
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        san_values = san_ext.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return False, "Certificado inválido: falta extensión SAN"

    if common_name not in san_values:
        return False, "Certificado inválido: el CN no está contenido en el SAN"

    # 6) Comprobar la certificate chain (la raíz)
    # Asumimos que la raíz es un certificado de confianza tanto del votante como del admin,
    # es decir, viene preinstalado en el navegador, por ello es suficiente comprobar la firma
    if cert.issuer != ca_cert.subject:
        return False, "Certificado inválido: el emisor no coincide con la CA raíz"
    try:
        # Comprobamos que la raíz es autofirmada, la firma es válida y esta efectivamente autorizadas como CA
        if ca_cert.issuer != ca_cert.subject:
            return False, "Certificado inválido: la CA raíz no es autofirmada"
        ca_cert.public_key().verify(
            ca_cert.signature,
            ca_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            ca_cert.signature_hash_algorithm,
        )
        ca_bc = ca_cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        if not ca_bc.ca:
            return False, "Certificado inválido: el emisor no tiene permisos de CA"
    except Exception:
        return False, "Certificado inválido: cadena de certificación rota frente a la raíz"

    # 7) Comprobar que los usos en el certificado incluyen firma
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound:
        return False, "Certificado inválido: falta extensión KeyUsage"

    if not ku.digital_signature:
        return False, "Certificado inválido: el uso de clave no incluye firma digital"

    # Log: imprime en consola (en verde) la confirmación de que el certificado superó las 7 validaciones PKI contra la Root CA
    print("\033[92m[✓] Certificado X.509 verificado con éxito contra la Root CA\033[0m")

    return True, "Certificado válido"


def validate_admin_certificate(
    cert: x509.Certificate,
    expected_username: str,
    ca_cert: x509.Certificate,
    revoked_serials: set[str],
    expected_usage: str = "encryption",
) -> tuple[bool, str]:
    """
    Verifica el certificado X.509 del admin para cifrado de clave de sesión 
    y comprueba en el punto 7 si incluye cifrado ('encryption') o firma 
    digital ('signature').
    """
    if expected_usage not in ("encryption", "signature"):
        return False, "Uso de certificado de administrador no soportado"
    
    # 1) Verificar firma usando la clave pública de la raíz
    try:
        ca_cert.public_key().verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )
    except Exception:
        return False, "Certificado inválido: firma de la CA raíz no válida"

    # 2) Comprobar que la identidad del certificado es de la persona que queremos (CN)
    cn_attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not cn_attrs:
        return False, "Certificado inválido: falta Common Name (CN)"
    common_name = cn_attrs[0].value
    if common_name != expected_username:
        return False, "Certificado inválido: el CN no coincide con el usuario"

    # 3) Comprobar que el certificado tiene validez actualmente
    now = datetime.now(timezone.utc)
    if now < cert.not_valid_before_utc or now > cert.not_valid_after_utc:
        return False, "Certificado inválido: fuera de fecha de validez"

    # 4) Comprobar que el certificado no está revocado
    if str(cert.serial_number) in revoked_serials:
        return False, "Certificado inválido: revocado"

    # 5) Comprobar que en el certificado el common name está contenido en el SAN
    try:
        san_ext = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME
        ).value
        san_values = san_ext.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        return False, "Certificado inválido: falta extensión SAN"

    if common_name not in san_values:
        return False, "Certificado inválido: el CN no está contenido en el SAN"

    # 6) Comprobar la certificate chain (la raíz)
    if cert.issuer != ca_cert.subject:
        return False, "Certificado inválido: el emisor no coincide con la CA raíz"
    try:
        # Comprobamos que la raíz es autofirmada, la firma es válida y esta efectivamente autorizadas como CA
        if ca_cert.issuer != ca_cert.subject:
            return False, "Certificado inválido: la CA raíz no es autofirmada"
        ca_cert.public_key().verify(
            ca_cert.signature,
            ca_cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            ca_cert.signature_hash_algorithm,
        )
        ca_bc = ca_cert.extensions.get_extension_for_oid(
            ExtensionOID.BASIC_CONSTRAINTS
        ).value
        if not ca_bc.ca:
            return False, "Certificado inválido: el emisor no tiene permisos de CA"
    except Exception:
        return False, "Certificado inválido: cadena de certificación rota frente a la raíz"

    # 7) Comprobar que los usos en el certificado incluyen cifrado
    try:
        ku = cert.extensions.get_extension_for_oid(ExtensionOID.KEY_USAGE).value
    except x509.ExtensionNotFound:
        return False, "Certificado inválido: falta extensión KeyUsage"

    if expected_usage == "encryption":
        if not (ku.key_encipherment or ku.data_encipherment):
            return False, "Certificado inválido: el uso de clave no incluye cifrado"
    elif expected_usage == "signature":
        if not ku.digital_signature:
            return False, "Certificado inválido: el uso de clave no incluye firma digital"

    return True, "Certificado válido"

