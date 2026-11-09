# 🗳️ Sistema de Votación Criptográfica Segura con Persistencia de Rondas

Aplicación web desarrollada en **Flask** y **SQLite** que implementa un sistema de votación electrónica seguro, transparente y auditable mediante criptografía híbrida (asimétrica y simétrica), firmas digitales y un modelo de seguridad basado en rondas electorales.

---

## Estructura del Proyecto y Archivos

El proyecto está organizado de manera modular para separar la lógica de rutas web, las operaciones criptográficas, la persistencia de datos y las interfaces visuales:

* **`app.py`**
  * Archivo central de la aplicación Flask. Gestiona el enrutamiento web (`/`, `/login`, `/register`, `/voter`, `/admin`, `/admin/new_election`, `/logout`), el control de sesiones de usuario y la lógica que une las interfaces con las operaciones de cifrado y bases de datos.
* **`database.py`**
  * Script encargado de definir e inicializar las bases de datos SQLite (`auth.db`, `config.db`, `public_keys.db`, `private_keys.db` y `votes.db`), creando sus tablas, índices y el valor inicial de la ronda electoral (`election_round = 1`).
* **`crypto_utils.py`**
  * Módulo criptográfico avanzado. Contiene la lógica de derivación de claves (PBKDF2-HMAC-SHA256), generación y gestión de pares de claves RSA, cifrado/descifrado simétrico con **AES-GCM** y **AAD** (vinculado a la ronda y al timestamp), cifrado de claves de sesión con **RSA-OAEP** y validación de firmas digitales **RSA-PSS**.
* **`reset_db.py`**
  * Script de utilidad para administradores y desarrolladores. Permite purgar y eliminar todas las bases de datos SQLite locales y reinicializarlas por completo desde cero para restablecer el entorno de pruebas.
* **`requirements.txt`**
  * Archivo de configuración que especifica las dependencias de Python necesarias para ejecutar la aplicación (`Flask` y `cryptography`).
* **`templates/`**
  * Carpeta que almacena las plantillas HTML de la interfaz gráfica basadas en Bootstrap:
    * `base.html`: Plantilla base con la estructura global y barras de navegación.
    * `login.html`: Pantalla de inicio de sesión de usuarios.
    * `register.html`: Formulario de alta para nuevos votantes.
    * `voter_dashboard.html`: Panel del votante para emitir su voto cifrado y firmado.
    * `admin_dashboard.html`: Panel de recuento, auditoría, verificación de firmas y gestión del botón **"🔄 Nuevo Proceso Electoral"**.

---

## Características de Seguridad y Arquitectura

1. **Cifrado Híbrido (AES-GCM + RSA-OAEP):**
   * El voto del ciudadano se cifra de forma simétrica utilizando **AES-GCM** (con una clave de sesión aleatoria de 128 bits).
   * La clave de sesión simétrica se cifra de forma asimétrica con la clave pública del administrador mediante **RSA-OAEP (SHA-256)**.
2. **Firmas Digitales (RSA-PSS):**
   * El votante firma digitalmente tanto el voto cifrado como la clave de sesión cifrada utilizando su clave privada personal y el esquema de firma **RSA-PSS**, garantizando no repudio, autenticidad e integridad.
3. **Control Anti-Replay y Rondas Electorales (`election_round`):**
   * Los votos están criptográficamente ligados a la ronda electoral activa y a un timestamp mediante **AAD (Authenticated Associated Data)** en AES-GCM (`round_{n}|{timestamp}`). 
   * Esto previene ataques de reenvío diferido (replay attacks inter-elecciones) y permite almacenar los votos de forma permanente sin que caduquen por tiempo.
4. **Bases de Datos Aisladas (SQLite):**
   * El sistema separa sus responsabilidades en múltiples bases de datos locales:
     * `auth.db`: Control de usuarios y contraseñas protegidas con PBKDF2-HMAC-SHA256 (600,000 iteraciones).
     * `config.db`: Almacena la configuración global, específicamente el contador activo de la ronda electoral (`election_round`).
     * `public_keys.db`: Repositorio de claves públicas de los votantes y administrador.
     * `private_keys.db`: Almacenamiento seguro de claves privadas cifradas de los usuarios.
     * `votes.db`: Urna digital donde se almacenan los paquetes de votos cifrados y firmados.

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

Al iniciar la aplicación con un entorno limpio, el sistema genera automáticamente las siguientes cuentas por defecto:

### Administrador
- **Usuario:** `admin`
- **Contraseña:** `AdminPassword123!`

### Votantes de prueba
- **Usuarios:** `votante1`, `votante2`, `votante3`, `votante4`, `votante5`
- **Contraseñas:** `VotantePass1!`, `VotantePass2!`, `VotantePass3!`, `VotantePass4!`, `VotantePass5!`

*(También puedes registrar un nuevo votante directamente desde la pantalla de login utilizando la opción de registro).*