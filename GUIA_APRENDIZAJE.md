# Guía de Aprendizaje AppSec — Auditor de Seguridad OWASP Top 10

Esta guía está diseñada para que puedas estudiar, dominar y explicar con claridad cada concepto de seguridad implementado en **`auditor-seguridad-owasp`** durante entrevistas técnicas de **Ciberseguridad, AppSec o Desarrollo Backend**.

---

## 1. OWASP Top 10 (2021) y Mapeo CWE

**OWASP** (*Open Worldwide Application Security Project*) publica el estándar de referencia mundial sobre los riesgos más críticos en aplicaciones web y APIs. Cada hallazgo del auditor se mapea tanto a su categoría **OWASP Top 10 (2021)** como a su identificador **CWE** (*Common Weakness Enumeration*, que describe la debilidad técnica específica):

### A02:2021 — Cryptographic Failures (Fallas Criptográficas)
Antes llamada *Sensitive Data Exposure*. Ocurre cuando los datos sensibles no se protegen adecuadamente en tránsito o en reposo, o cuando se usan algoritmos/claves débiles.
- **Cómo aparece en el proyecto:**
  - Falta de `Strict-Transport-Security` (HSTS) o `max-age` corto (`CWE-319`: transmisión en texto claro).
  - Secretos HMAC débiles o por defecto al firmar JWT (`CWE-798`: credenciales hardcodeadas).
  - PII/contraseñas en el payload JWT en texto claro codificado en Base64URL (`CWE-312`).
  - Claves AWS, contraseñas de BD y llaves privadas PEM hardcodeadas en el código fuente (`CWE-798`).

### A05:2021 — Security Misconfiguration (Configuración de Seguridad Incorrecta)
Sucede cuando servidores, frameworks o APIs se despliegan con configuraciones inseguras, permisos abiertos o cabeceras defensivas faltantes.
- **Cómo aparece en el proyecto:**
  - Falta de `Content-Security-Policy` (CSP) o uso de `'unsafe-inline'`/`'unsafe-eval'` (`CWE-693`).
  - Ausencia de `X-Content-Type-Options: nosniff` (`CWE-16`) y `X-Frame-Options` (`CWE-1021`).
  - Exposición innecesaria de versiones en `Server` y `X-Powered-By` (`CWE-200`).
  - **CORS crítico**: `Access-Control-Allow-Origin: *` junto a `Access-Control-Allow-Credentials: true` (`CWE-942`).

### A07:2021 — Identification and Authentication Failures (Fallas de Identificación y Autenticación)
Engloba fallos al verificar la identidad de un usuario o gestionar el ciclo de vida de sus sesiones y tokens.
- **Cómo aparece en el proyecto:**
  - Bypass de firma `alg: none` en JWT (`CWE-347`: verificación incorrecta de firma criptográfica).
  - Tokens sin expiración (`exp`), ya expirados o con TTL excesivo mayor a 24h (`CWE-613`).
  - Falta de claims de trazabilidad e identidad (`iss`, `sub`, `iat`) (`CWE-287`).

---

## 2. Cabeceras de Seguridad HTTP (`src/headers_auditor.py`)

Las cabeceras HTTP indican al navegador cómo proteger al usuario frente a ataques del lado cliente:

- **`Strict-Transport-Security` (HSTS):** obliga al navegador a conectarse siempre por HTTPS durante `max-age` segundos (mínimo recomendado: `31536000`, es decir, 1 año), bloqueando ataques *SSL Stripping / MITM downgrade*.
- **`Content-Security-Policy` (CSP):** define desde qué orígenes se pueden cargar scripts, estilos e imágenes. Mitiga **XSS** (*Cross-Site Scripting*). Incluir `'unsafe-inline'` o `'unsafe-eval'` debilita gravemente esta defensa porque permite ejecutar scripts embebidos.
- **`X-Content-Type-Options: nosniff`:** impide que el navegador "adivine" (*MIME sniffing*) el tipo de archivo (por ejemplo, interpretar un `.txt` subido por un usuario como JavaScript ejecutable).
- **`X-Frame-Options` (`DENY` / `SAMEORIGIN`):** impide que tu sitio sea incrustado dentro de un `<iframe>` malicioso, previniendo **Clickjacking**. Su sucesor moderno es la directiva `frame-ancestors` dentro de CSP.
- **`Referrer-Policy`:** controla cuánta información de la URL actual se envía en la cabecera `Referer` al navegar hacia otro dominio (evita filtrar tokens o IDs de URL).
- **`Permissions-Policy`:** restringe el acceso a APIs sensibles del navegador como cámara, micrófono o geolocalización.
- **Information Disclosure (`Server`, `X-Powered-By`):** anunciar `Apache/2.4.49` o `Express 4.17.1` facilita el reconocimiento (*fingerprinting*) de vulnerabilidades conocidas (CVEs).
- **CORS (`Access-Control-Allow-Origin: *` + `Access-Control-Allow-Credentials: true`):** permite que cualquier sitio malicioso haga peticiones autenticadas con las cookies del usuario. Los navegadores modernos bloquean la combinación literal, pero suele revelar una lógica defectuosa donde el backend refleja dinámicamente el header `Origin`.

---

## 3. Cómo Funcionan los JWT, su Firma y el Ataque `alg: none` (`src/jwt_auditor.py`)

Un **JSON Web Token (JWS)** tiene exactamente tres partes separadas por puntos:

```text
<header_base64url>.<payload_base64url>.<signature_base64url>
```

1. **Header:** indica el tipo (`"typ": "JWT"`) y el algoritmo de firma (`"alg": "HS256"`, `"RS256"`, etc.).
2. **Payload:** contiene los *claims* (afirmaciones), como `iss` (emisor), `sub` (usuario), `iat` (emitido en), `exp` (expira en) y roles.
   > **Regla de oro:** Base64URL es **codificación**, NO cifrado. Cualquiera que intercepte el token puede decodificar el payload en 1 segundo. Por eso **nunca** se guardan contraseñas, tarjetas ni PII sensible en un JWT estándar (para cifrar el contenido se requiere **JWE**).
3. **Firma (HMAC-SHA256 en `HS256`):**
   $$\text{signature} = \text{Base64URL}\bigl(\text{HMAC-SHA256}(\text{secret},\ \text{header\_b64} + \text{"."} + \text{payload\_b64})\bigr)$$
   Si un atacante altera un solo carácter del payload (por ejemplo, cambia `"role": "user"` a `"role": "admin"`), la firma deja de coincidir, a menos que conozca el secreto o logre desactivar la verificación.

### ¿Qué es el bypass `alg: none`?
El estándar RFC 7519 define el algoritmo `"none"` para tokens sin firma. Si una librería backend confía ciegamente en el campo `alg` enviado por el cliente en el header del JWT, un atacante puede:
1. Modificar el header a `{"alg": "none", "typ": "JWT"}`.
2. Cambiar el payload a `{"sub": "admin", "role": "superadmin"}`.
3. Dejar vacía la tercera parte (la firma) terminando en un punto (`.`).
4. **Defensa:** en el backend, **nunca** confiar en el algoritmo del header; fijar siempre una lista blanca explícita de algoritmos permitidos (`algorithms=["RS256"]`).

### ¿Por qué auditar secretos HMAC débiles?
Con `HS256` (firma simétrica), la misma clave firma y verifica. Si en desarrollo se dejó un secreto trivial como `"secret"` o `"ES_UN_SECRETO"`, cualquiera puede validar la firma offline mediante fuerza bruta de diccionario y luego **forjar tokens de administrador válidos**. En el auditor usamos `hmac.compare_digest` (comparación en tiempo constante) para demostrar este riesgo exclusivamente sobre tokens sintéticos o propios.

---

## 4. Escaneo Estático de Secretos y Entropía de Shannon (`src/secret_scanner.py`)

El módulo combina dos técnicas complementarias usadas en herramientas profesionales como *Gitleaks* y *TruffleHog*:

### 1. Expresiones regulares compiladas (alta precisión)
Detectan formatos estructurados conocidos:
- Claves AWS (`AKIA[0-9A-Z]{16}`).
- Cabeceras de llaves privadas (`-----BEGIN RSA PRIVATE KEY-----`).
- Cadenas de conexión a BD (`postgresql://usuario:clave@host:5432/db`).
- Asignaciones explícitas (`SECRET_KEY = "..."`, `API_KEY = "..."`).

### 2. Entropía de Shannon (detección de secretos desconocidos)
¿Qué pasa si una clave interna no sigue el formato `AKIA...` ni `sk_live_...`? Aquí entra la **Entropía de Shannon**, que mide la aleatoriedad o "cantidad de información" promedio por carácter en bits:

$$H(X) = -\sum_{i=1}^{n} p_i \log_2(p_i)$$

Donde $p_i$ es la frecuencia relativa del carácter $i$ dentro de la cadena.

- **Cadena repetitiva (`"aaaaaaaaaaaaaaaaaaaa"`):** solo hay 1 símbolo ($p = 1.0$) $\rightarrow H = -1 \cdot \log_2(1) = \mathbf{0.00}$ **bits/carácter**.
- **Palabra común (`"clave_de_prueba_local"`):** caracteres repetidos, alfabeto reducido $\rightarrow H \approx \mathbf{3.5}$ **bits/carácter**.
- **Token aleatorio (`"xK9#mP2$vL8@nQ4!rT7&wZ3*bC6^fH1%jM5"`):** mezcla de mayúsculas, minúsculas, dígitos y símbolos casi sin repetir $\rightarrow H = \mathbf{5.13}$ **bits/carácter**.

En `secret_scanner.py`, aplicamos la verificación de entropía ($\ge 3.8$ bits/carácter en cadenas de $\ge 20$ caracteres) **solo** en asignaciones con nombres sospechosos (`TOKEN`, `SECRET`, `KEY`, `AUTH`, `PASS`), logrando detectar secretos personalizados con muy pocos falsos positivos.

### ¿Por qué SIEMPRE enmascarar los hallazgos?
Si un escáner imprime el secreto real en la consola de CI/CD, en un JSON o en un reporte HTML, **los propios logs del pipeline se convierten en una nueva fuga de credenciales**. Por eso `mask_secret()` reemplaza el centro del secreto con `*` (ej. `AKIA**************LE`) antes de construir cualquier evidencia.

---

## 5. DevSecOps, CI Gates y Reportes Seguros (Anti-XSS)

- **CI Gate (`--fail-on-critical`):** en GitHub Actions, GitLab CI o Jenkins, los códigos de salida controlan el flujo: `0` indica éxito y cualquier valor distinto de `0` (aquí `1`) detiene el pipeline e impide el merge a `main` si hay vulnerabilidades críticas abiertas.
- **Protección XSS en `src/html_report.py`:** un detalle clásico que los entrevistadores de AppSec aman revisar es si **la propia herramienta de seguridad es vulnerable**. Si un archivo escaneado o una cabecera HTTP contiene `<script>alert(1)</script>` y el generador HTML lo interpola directamente, abrir el reporte en el navegador ejecutaría JavaScript arbitrario (*Stored/Reflected XSS*). Escapar toda salida dinámica con `html.escape(str(val), quote=True)` neutraliza el ataque convirtiendo `<` en `&lt;` y `"` en `&quot;`.

---

## 6. Nueve Preguntas y Respuestas de Entrevista Técnica

### 1. ¿Cuál es la diferencia entre codificación, hashing y cifrado en el contexto de un JWT?
> **Respuesta:** La **codificación** (Base64URL en header y payload) es reversible sin clave y solo sirve para transportar texto de forma segura en HTTP. El **hashing/MAC** (HMAC-SHA256 en la firma) garantiza integridad y autenticidad usando una clave secreta, pero no oculta el payload. El **cifrado** (como en JWE) garantiza confidencialidad ocultando el contenido para que solo quien tenga la clave de descifrado pueda leerlo.

### 2. ¿Cómo mitigas el ataque `alg: none` y la confusión de algoritmos (`RS256` vs `HS256`) en JWT?
> **Respuesta:** Nunca se debe aceptar el valor `alg` del header del token para decidir cómo verificar la firma. En el backend siempre se fija una lista blanca estricta del algoritmo esperado (por ejemplo, solo `RS256`), se rechaza explícitamente `none` y se separa el uso de claves públicas y secretos simétricos.

### 3. ¿Por qué `Access-Control-Allow-Origin: *` con `Access-Control-Allow-Credentials: true` es un hallazgo crítico?
> **Respuesta:** Porque rompe la *Same-Origin Policy* del navegador. Si una API permite cualquier origen junto con cookies o cabeceras de autorización, una página externa maliciosa podría hacer solicitudes autenticadas en nombre de la víctima y leer la respuesta (robo de datos o acciones no autorizadas). La solución es validar el header `Origin` contra una lista blanca exacta de dominios confiables.

### 4. ¿Cuál es la diferencia entre `X-Frame-Options` y la directiva `frame-ancestors` de CSP?
> **Respuesta:** Ambos protegen contra **Clickjacking** impidiendo que el sitio sea embebido en iframes externos. `X-Frame-Options` (`DENY` o `SAMEORIGIN`) es más antiguo y menos flexible, mientras que `frame-ancestors` en CSP es el estándar moderno que permite especificar múltiples dominios autorizados y reemplaza a `X-Frame-Options` en navegadores actuales (mantener ambos ofrece compatibilidad hacia atrás).

### 5. ¿Por qué usaste tanto regex como entropía de Shannon en tu escáner de secretos?
> **Respuesta:** Las regex tienen alta precisión y pocos falsos positivos para formatos conocidos (AWS `AKIA`, llaves PEM, URIs de BD), pero no detectan tokens propietarios con formatos arbitrarios. La entropía de Shannon captura esas cadenas altamente aleatorias; combinarla con contexto del nombre de variable (`TOKEN`, `SECRET`, `AUTH`) y filtros de placeholders mantiene el ruido bajo.

### 6. Si un desarrollador sube accidentalmente una clave AWS a Git y hace un segundo commit borrándola, ¿ya está resuelto el incidente?
> **Respuesta:** No. La clave sigue viva en el historial de Git (y posiblemente en clones, forks o cachés). El orden correcto de respuesta a incidentes es: **1) Revocar y rotar inmediatamente la credencial comprometida**, 2) revisar logs de auditoría (ej. CloudTrail) para detectar uso no autorizado, 3) reescribir el historial (`git filter-repo`) si aplica, y 4) activar escaneo pre-commit y CI Gates para evitar que vuelva a ocurrir.

### 7. ¿Por qué es peligroso un JWT sin `exp` o con un TTL de 30 días?
> **Respuesta:** Los JWT son *stateless* (sin estado en servidor): si son robados vía XSS o fuga de logs, el atacante puede usarlos hasta que expiren. Sin `exp` el acceso es permanente; con un TTL de 30 días la ventana de compromiso es enorme. La buena práctica es usar *access tokens* cortos (15–60 min) combinados con *refresh tokens* rotativos y revocables.

### 8. ¿Qué riesgo tiene generar reportes HTML a partir de datos no confiables (como cabeceras HTTP o código fuente escaneado)?
> **Respuesta:** Un ataque de **XSS** contra el propio analista de seguridad que abre el reporte. Si el generador inserta directamente el texto del archivo o cabecera dentro del DOM HTML, un atacante podría incluir `<script>...</script>` en un comentario o header. En `src/html_report.py` mitigamos esto escapando cada campo dinámico con `html.escape(..., quote=True)` y validándolo con una prueba unitaria dedicada.

### 9. ¿Cómo integrarías este auditor en un flujo DevSecOps real?
> **Respuesta:** En tres capas: primero como **pre-commit hook** local para frenar secretos antes de que salgan de la máquina del desarrollador; segundo como **CI Gate** en GitHub Actions ejecutando `python main.py --scan-dir . --fail-on-critical` en cada Pull Request; y tercero publicando el reporte HTML/JSON como artefacto de la ejecución para trazabilidad y seguimiento de remediación.
