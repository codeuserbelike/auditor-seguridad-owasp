# Auditor de Seguridad Web/API — OWASP Top 10

[![CI](https://github.com/codeuserbelike/auditor-seguridad-owasp/actions/workflows/ci.yml/badge.svg)](https://github.com/codeuserbelike/auditor-seguridad-owasp/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.14-3776AB?logo=python&logoColor=white)
![OWASP Top 10](https://img.shields.io/badge/OWASP-Top%2010%20(2021)-ef4444)
![License: MIT](https://img.shields.io/badge/License-MIT-22c55e)

Herramienta **100% defensiva y offline** de **Application Security (AppSec)** en Python para auditar configuraciones de APIs, tokens JWT y código fuente contra controles críticos del **OWASP Top 10 (2021)**, con generación de gráficos ejecutivos, reporte HTML en modo oscuro protegido contra XSS y compuerta **DevSecOps CI Gate** (`--fail-on-critical`).

---

## El Problema AppSec

En equipos de desarrollo modernos, una gran parte de los incidentes de seguridad no proviene de exploits avanzados, sino de errores repetitivos antes de llegar a producción:

1. **Cabeceras HTTP mal configuradas (`A05:2021`)**: ausencia de HSTS o CSP, fuga de versiones (`Server`, `X-Powered-By`) y CORS abierto (`*`) combinado con credenciales.
2. **Fallos de autenticación en JWT (`A07:2021` / `A02:2021`)**: aceptación de `alg: none`, secretos HMAC débiles de desarrollo, tokens sin expiración (`exp`) o con vigencia excesiva, y exposición de datos sensibles (PII) en payloads Base64URL sin cifrar.
3. **Secretos hardcodeados en repositorios (`A02:2021` / `CWE-798`)**: claves AWS (`AKIA...`), cadenas de conexión a bases de datos con contraseña embebida, llaves privadas PEM y tokens de alta entropía versionados por accidente.

Este auditor aplica el principio **Shift-Left Security**: detectar y corregir estas fallas en local y en CI/CD antes del despliegue, sin realizar jamás escaneos contra hosts externos.

---

## Arquitectura del Pipeline Defensivo

```mermaid
flowchart LR
    A["Muestras Offline / Código Propio"] --> B["Módulo 1: HTTP Headers Auditor"]
    A --> C["Módulo 2: JWT Security Auditor"]
    A --> D["Módulo 3: Static Secret Scanner"]

    B --> E["Motor de Puntuación OWASP (0-100 / A-F)"]
    C --> E
    D --> E

    E --> F["Gráficos PNG (docs/img/)"]
    E --> G["Reporte HTML Modo Oscuro (XSS-Escaped)"]
    E --> H["Resumen JSON (reports/)"]
    E --> I{"CI Gate (--fail-on-critical)"}
    I -- "CRITICAL > 0" --> J["Exit Code 1 (Bloquea Pipeline)"]
    I -- "CRITICAL = 0" --> K["Exit Code 0 (Aprobado)"]
```

---

## Módulos Implementados

| Módulo | Archivo | Controles Principales | Estándar OWASP / CWE |
| :--- | :--- | :--- | :--- |
| **1. HTTP Security Headers** | `src/headers_auditor.py` | Evalúa `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, fuga en `Server`/`X-Powered-By` y CORS `*` + credenciales. Califica de 0 a 100 (`A`–`F`). | `A05:2021`, `A02:2021` (`CWE-319`, `CWE-693`, `CWE-942`, `CWE-1021`) |
| **2. JWT Security Auditor** | `src/jwt_auditor.py` | Decodificador Base64URL puro en Python: detecta `alg: none`, ausencia de `exp`, expiración, TTL > 24h, falta de `iss`/`sub`/`iat`, secretos HMAC débiles (diccionario educativo con `hmac` + `hashlib`) y PII en payload (`password`, `credit_card`, `ssn`). | `A07:2021`, `A02:2021` (`CWE-347`, `CWE-613`, `CWE-312`, `CWE-798`) |
| **3. Static Secret Scanner** | `src/secret_scanner.py` | Escáner recursivo (ignora `.git` y binarios) con regex compiladas + **entropía de Shannon** para detectar llaves AWS `AKIA...`, headers PEM, URIs de BD con contraseña, `SECRET_KEY` y API keys. Enmascara siempre el secreto en la salida. | `A02:2021` (`CWE-798`) |
| **4. Reportes y Visualización** | `src/charts.py`, `src/html_report.py` | Genera 3 gráficos PNG, resumen JSON y reporte HTML modo oscuro escapando toda salida dinámica con `html.escape`. | Reporting AppSec seguro (anti-XSS) |

---

## Resultados Reales de la Auditoría (`samples/`)

Al ejecutar `python main.py` sobre el conjunto sintético incluido en `samples/` (`headers_sample.json`, `tokens_sample.json`, `api_config_vulnerable.py`), el auditor obtuvo:

- **Puntaje Global:** `47 / 100` (**Nota F**)
- **Total de Hallazgos:** `25` (**6 CRITICAL**, **6 HIGH**, **7 MEDIUM**, **6 LOW**)
- **Estado CI Gate (`--fail-on-critical`):** `BLOQUEADO` (código de salida `1` por presencia de 6 hallazgos críticos)

### Resumen por Módulo

| Módulo | Objetivos Auditados | Hallazgos | Puntaje (0–100) | Nota |
| :--- | :--- | :---: | :---: | :---: |
| **HTTP Headers** | `api-pagos-legacy` (`32/100`, F), `api-clientes-v2` (`85/100`, B) | 12 | **58** | **F** |
| **JWT Security** | `token_admin_alg_none` (`65/100`, D), `token_dev_weak_secret_pii` (`56/100`, F), `token_servicio_saludable` (`100/100`, A) | 7 | **74** | **C** |
| **Secret Scanner** | 3 archivos escaneados (`api_config_vulnerable.py`: AWS, DB URI, PEM, `SECRET_KEY`, API key, entropía `5.13 bits/car`) | 6 | **10** | **F** |
| **Global** | Todos los módulos | **25** | **47** | **F** |

### Mapeo OWASP Top 10 (2021)

| Categoría OWASP Top 10 (2021) | Hallazgos | CWEs Asociados | Ejemplos Detectados (Sintéticos) |
| :--- | :---: | :--- | :--- |
| **A02:2021 Cryptographic Failures** | **10** | `CWE-798`, `CWE-319`, `CWE-312` | Clave AWS `AKIA****`, URI PostgreSQL con contraseña, header PEM, secreto HMAC débil, PII en JWT, HSTS ausente/corto |
| **A05:2021 Security Misconfiguration** | **10** | `CWE-942`, `CWE-693`, `CWE-200`, `CWE-1021`, `CWE-16` | CORS `*` con credenciales, CSP ausente o con `'unsafe-inline'`, falta de `X-Content-Type-Options`/`X-Frame-Options`, fuga en `Server` y `X-Powered-By` |
| **A07:2021 Identification and Authentication Failures** | **5** | `CWE-347`, `CWE-613`, `CWE-287` | Bypass `alg: none`, JWT sin `exp`, token expirado, TTL de 720h (> 24h), falta de `iss`/`iat` |

---

## Visualizaciones Generadas

### 1. Distribución de Hallazgos por Severidad
![Distribución de hallazgos por severidad](docs/img/01_hallazgos_por_severidad.png)

### 2. Mapeo hacia OWASP Top 10 (2021)
![Mapeo de hallazgos OWASP Top 10](docs/img/02_mapeo_owasp_top10.png)

### 3. Calificación de Seguridad por Módulo
![Puntaje de seguridad por módulo](docs/img/03_score_seguridad_modulos.png)

---

## Cómo Ejecutar

### 1. Instalar dependencias

El proyecto usa casi en su totalidad la biblioteca estándar de Python (`hmac`, `hashlib`, `base64`, `re`, `json`, `math`, `html`) y solo requiere `matplotlib` y `pytest`:

```bash
pip install -r requirements.txt
```

### 2. Ejecutar auditoría completa sobre muestras sintéticas

```bash
python main.py
```

Artefactos generados:
- Reporte HTML en modo oscuro (anti-XSS): `output/reporte_auditoria_owasp.html`
- Resumen estructurado JSON: `reports/resumen_auditoria.json`
- Gráficos PNG: `docs/img/01_hallazgos_por_severidad.png`, `02_mapeo_owasp_top10.png`, `03_score_seguridad_modulos.png`

### 3. Escanear un directorio propio con CI Gate (DevSecOps)

```bash
# Retorna exit code 1 si encuentra al menos un hallazgo CRITICAL
python main.py --scan-dir ./mi_proyecto --fail-on-critical
```

### 4. Ejecutar pruebas unitarias

```bash
python -m pytest -v
```

---

## Estructura del Proyecto

```text
auditor-seguridad-owasp/
├── .github/workflows/ci.yml        # Pipeline CI con Python 3.14 y pytest
├── docs/img/                       # 3 gráficos PNG embebidos en este README
├── output/                         # Reporte HTML dark-mode (ignorado en git)
├── reports/
│   └── resumen_auditoria.json      # Resumen JSON de hallazgos y puntajes
├── samples/                        # Muestras 100% sintéticas y falsas
│   ├── api_config_vulnerable.py
│   ├── headers_sample.json
│   └── tokens_sample.json
├── src/
│   ├── models.py                   # Modelo Finding y fórmula de puntaje 0-100
│   ├── headers_auditor.py          # Módulo 1: OWASP Secure Headers
│   ├── jwt_auditor.py              # Módulo 2: Auditor JWT en Python puro
│   ├── secret_scanner.py           # Módulo 3: Escáner estático + Entropía Shannon
│   ├── charts.py                   # Generación de 3 gráficos Matplotlib
│   └── html_report.py              # Reporte HTML dark-mode con html.escape
├── tests/
│   └── test_auditor.py             # 6 pruebas unitarias con pytest
├── main.py                         # CLI con --scan-dir y --fail-on-critical
├── GUIA_APRENDIZAJE.md             # Guía conceptual AppSec + 9 preguntas de entrevista
├── requirements.txt                # matplotlib==3.11.2, pytest==9.2.0
└── LICENSE                         # MIT (2026 Orlando Mo Chen)
```

---

## Aviso Ético y Uso Defensivo

Este proyecto ha sido diseñado con fines **estrictamente educativos y defensivos** (AppSec / DevSecOps):

- **Nunca realiza peticiones de red ni escanea servidores o APIs externas.**
- Todos los archivos en `samples/` contienen claves, contraseñas, cabeceras y JWT **100% sintéticos e inventados**.
- La comprobación de secretos débiles en JWT utiliza un diccionario educativo pequeño pensado exclusivamente para auditar tokens propios en entornos de desarrollo o QA.
- Ningún hallazgo imprime secretos en texto plano: todos los valores sensibles son enmascarados automáticamente antes de mostrarse o exportarse.

---

**Autor:** Orlando Mo Chen — Estudiante de Ingeniería de Sistemas (Universidad de Cartagena, Colombia) · Track de Ciberseguridad / AppSec.
Ver también [GUIA_APRENDIZAJE.md](GUIA_APRENDIZAJE.md) para la explicación detallada de cada control y preparación de entrevistas técnicas.
