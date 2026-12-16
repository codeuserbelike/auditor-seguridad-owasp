"""ARCHIVO DE CONFIGURACIÓN 100% SINTÉTICO Y FALSO PARA PRUEBAS DE SEGURIDAD.

ADVERTENCIA: Todas las claves, contraseñas y tokens en este archivo son
completamente ficticios y existen únicamente para demostrar el escáner estático
de secretos (OWASP A02:2021 / CWE-798) en modo offline.
"""

import os

# --- Ejemplos SEGUROS (no deben disparar hallazgos) ---
APP_ENV = "development"
DEBUG = False
SAFE_API_KEY = os.getenv("SAFE_API_KEY", "")
PUBLIC_DOCS_URL = "https://docs.ejemplo-sintetico.local/v1/referencia"

# --- Ejemplos VULNERABLES SINTÉTICOS (deben ser detectados y enmascarados) ---

# 1. Clave oficial de ejemplo de documentación AWS (100% falsa)
AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

# 2. Cadena de conexión PostgreSQL con contraseña embebida (100% falsa)
DATABASE_URL = "postgresql://demo_admin:ClaveSintetica2026!@localhost:5432/tienda_demo"

# 3. Secreto de aplicación hardcodeado (100% falso)
SECRET_KEY = "clave_insegura_demo_desarrollo_9911"

# 4. API key de pasarela de pagos hardcodeada (100% falsa)
PAYMENT_API_KEY = "sk_test_fake_9f8e7d6c5b4a3210fedcba987654"

# 5. Cabecera de llave privada PEM embebida (100% falsa, sin material real)
SSH_DEMO_KEY = """
-----BEGIN RSA PRIVATE KEY-----
MIIEFAKEKEYCONTENTFOREDUCATIONALDEMONSTRATIONONLYNOTAREALKEY==
-----END RSA PRIVATE KEY-----
"""

# 6. Token interno aleatorio de alta entropía detectado por entropía de Shannon
INTERNAL_SERVICE_AUTH = "xK9#mP2$vL8@nQ4!rT7&wZ3*bC6^fH1%jM5"
