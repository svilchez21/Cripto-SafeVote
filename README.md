# 🗳️ SafeVote — Sistema de Votación 

Aplicación web desarrollada en **Flask** y **SQLite** que implementa un sistema de votación electrónica seguro, auditable y con control dinámico de rondas electorales mediante criptografía híbrida (**AES-GCM + RSA-OAEP**), firmas digitales (**RSA-PSS**), infraestructura de clave pública (**PKI con Root CA y certificados X.509**) y verificación de integridad de la configuración electoral.

---

## Estructura del Proyecto y Archivos

El proyecto está organizado de manera modular para separar la lógica de rutas web, la PKI, las operaciones criptográficas, la persistencia de datos y las interfaces visuales:

* **`app.py`**
  * Archivo central de la aplicación Flask (`SafeVote`). Gestiona el enrutamiento web (`/`, `/login`, `/register`, `/voter`, `/admin`, `/admin/new_election`, `/logout`), el control de sesiones, la inicialización del administrador por defecto, la firma y verificación de cada ronda electoral y el procesamiento/recuento de votos.
* **`database.py`**
  * Script que define e inicializa las bases de datos SQLite (`auth.db`, `config.db`, `public_keys.db`, `private_keys.db` y `votes.db`), creando sus tablas, índices y los valores iniciales de `election_config` (`election_round = 1`, `election_active = 0`, `election_title`, `candidates` y `election_signature`).
- **`ca_utils.py`**
  * Gestiona la **Root CA** local, la emisión de certificados X.509 para usuarios (`admin` y votantes), la firma y verificación de la fila del administrador en `auth.db` y la validación de certificados (cadena, revocación y uso esperado: `signature` o `encryption`).
* **`crypto_utils.py`**
  *  Módulo criptográfico. Incluye derivación de claves (**PBKDF2-HMAC-SHA256**), generación y carga de pares de claves RSA, cifrado/descifrado híbrido con **AES-GCM** y **AAD** (vinculado a la ronda y al *timestamp*), cifrado de claves de sesión con **RSA-OAEP**, firmas digitales **RSA-PSS** sobre votos/claves de sesión y firma/verificación de la configuración de la ronda (`election_round`, `election_title` y `candidates`).
* **`reset_db.py`**
  * Script de utilidad para administradores y desarrolladores. Permite purgar y eliminar todas las bases de datos SQLite locales y reinicializarlas por completo desde cero para restablecer el entorno de pruebas.
* **`requirements.txt`**
  * Archivo de configuración que especifica las dependencias de Python necesarias para ejecutar la aplicación (`Flask` y `cryptography`).
* **`templates/`**
  * Plantillas HTML:
    - `base.html`: Plantilla base con la cabecera **SafeVote**, barra de estado de sesión y mensajes flash.
    - `login.html`: Pantalla de inicio de sesión.
    - `register.html`: Formulario de registro manual de nuevos votantes con validación de correo UC3M y contraseña robusta.
    - `voter_dashboard.html`: Panel del votante con tabla superior de verificación de firma sobre ronda, título y candidatos, mensajes diferenciados ante ronda inactiva o fallo de integridad, y papeleta dinámica cuando la ronda está activa y verificada.
    - `admin_dashboard.html`: Panel del administrador para configurar e iniciar rondas (título y al menos 2 candidatos firmados), visualizar el acta de recuento, auditar votos y lanzar un nuevo proceso electoral (**🔄 Nuevo Proceso Electoral**).

---

## Características de Seguridad y Arquitectura

1. **PKI, Certificados X.509 e Integridad de Configuración de Ronda:**
   - Una **Root CA** emite certificados X.509 para el administrador y los votantes y firma la fila del administrador en `auth.db` para detectar manipulaciones.
   - Al iniciar una ronda en `/admin`, el administrador introduce el título y al menos dos candidatos, que se firman digitalmente (**RSA-PSS**) junto con `election_round` y se guardan en `config.db`.
   - Al consultar el estado de la ronda, se valida el certificado de firma del administrador y se verifica la firma sobre `(election_round, election_title, candidates)` para garantizar que los votantes tienen el acta correcta y ninguna atacante ha modificado los nombres o el orden de candidatos.
   - El sistema distingue explícitamente entre **no haber ninguna ronda activa** (`election_active = 0`) y **tener una ronda marcada como activa cuya integridad ha fallado** (bloqueando la votación e informando del error).

2. **Cifrado Híbrido (AES-GCM + RSA-OAEP):**
   - Cada voto se cifra de forma simétrica con **AES-GCM** mediante una clave de sesión aleatoria.
   - La clave de sesión se cifra de forma asimétrica con la clave pública del certificado de cifrado del administrador (**RSA-OAEP**).

3. **Firmas Digitales (RSA-PSS):**
   - El votante firma digitalmente con su clave privada (**RSA-PSS**) tanto el voto cifrado como la clave de sesión cifrada, permitiendo al administrador verificar autenticidad, integridad y no repudio antes de descifrar y contabilizar.

4. **Control Anti-Replay y Rondas Electorales (`election_round`):**
   - Cada voto vincula criptográficamente `election_round` y el *timestamp* de emisión mediante **AAD** en AES-GCM, evitando reutilizar votos de rondas anteriores.
   - Al pulsar **Nuevo Proceso Electoral**, se incrementa `election_round`, se desactiva la ronda (`election_active = 0`), se limpian `election_title`, `candidates` y `election_signature` en `config.db` y se vacían los votos en `votes.db`.

5. **Registro Manual y Validación de Identidad UC3M:**
   - No se crean cuentas de votantes de prueba por defecto; los votantes deben registrarse manualmente con un correo institucional válido (`^100\d{6}@alumnos\.uc3m\.es$`) y una contraseña robusta (mínimo 15 caracteres, mayúscula, dígito y símbolo) ya que esta contraseña se emplea como material de entrada en la derivación de clave (PBKDF2-HMAC-SHA256) para cifrar y proteger la clave privada RSA del usuario en private_keys.db (mediante BestAvailableEncryption) y, durante la sesión, permite descifrar en memoria dicha clave privada para firmar digitalmente el voto y la clave de sesión.

6. **Bases de Datos Aisladas (SQLite):**
   - `auth.db`: Credenciales, *salt*, hashes PBKDF2 y firma de fila del administrador.
   - `config.db`: Estado de la ronda (`election_round`, `election_active`, `election_title`, `candidates` y `election_signature`).
   - `public_keys.db`: Certificados X.509 emitidos y registro de certificados revocados.
   - `private_keys.db`: Claves privadas cifradas de los usuarios.
   - `votes.db`: Votos cifrados y firmados junto con su *AAD*.


---

## 🚀 Guía de Despliegue (How to Set Up)

### 1. Requisitos Previos
* Tener instalado **Python 3.8** o superior.
* Tener gestor de paquetes **pip**.

### 2. Crear y activar el entorno virtual

Crear el entorno virtual:
```bash
python -m venv venv
```

Activar el entorno virtual:
- Windows (PowerShell / Command Prompt):
```bash
venv\Scripts\activate
```
- macOS / Linux:
```bash
source venv/bin/activate
```

### 3. Instalar dependencias

```bash
pip install -r requirements.txt
```

### 4. Inicializa las Bases de Datos

Inicializamos las tablas de la base de datos. Se recomienda ejecutar este archivo aunque no sea la primera vez que despliegas la app (Si las tablas ya existían no serán sobreescritas).
```bash
python database.py
```

Si deseas borrar todos los votos, restablecer las rondas electorales a la ronda 1 y eliminar los datos de prueba anteriores para reiniciar el entorno, ejecuta el script de limpieza:
```bash
python reset_db.py
```

### 5. Ejecución de la App Web
Inicia el servidor local de desarrollo de Flask:
```bash
python app.py
```
Abre tu navegador e ingresa a la siguiente URL:
👉 http://127.0.0.1:5000
---

## Notas

Al iniciar la aplicación con un entorno limpio, el sistema genera automáticamente la cuenta del admin por defecto:

### Administrador
- **Usuario:** `admin`
- **Contraseña:** `Ad67c. 2-vF4 lkDt7 w#FbD`

*(Debes registrar un nuevo votante directamente desde la pantalla de login utilizando la opción de registro).*