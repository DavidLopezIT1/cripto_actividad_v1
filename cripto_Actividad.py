"""
Actividad: Implementación criptográfica para la Clínica "Salud y Vida"
Algoritmos: AES (clave simétrica) y RSA (clave asimétrica)
Librería: cryptography
"""

import os
import json
import base64
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, padding as asym_padding
from cryptography.hazmat.backends import default_backend


# ==========================================================
# Datos de ejemplo: registro médico de paciente
# ==========================================================

registro_paciente = {
    "nombre": "María López",
    "fecha_nacimiento": "1985-03-22",
    "numero_contacto": "+57 310 123 4567",
    "seguro_medico": "EPS-Sura",
    "diagnostico": "Hipertensión arterial grado 1",
    "medicacion": "Losartán 50mg — una vez al día",
    "resultado_laboratorio": "Glucosa: 95 mg/dL | Colesterol total: 190 mg/dL",
    "notas_medico": "Paciente refiere cefalea ocasional. Se recomienda dieta baja en sodio y control en 3 meses.",
}


# ==========================================================
# PARTE 1 — AES (Cifrado simétrico, modo CBC)
# ==========================================================

def aes_cifrar(texto_plano: str, clave: bytes) -> dict:
    """
    Cifra un texto usando AES-256 en modo CBC.
    Devuelve IV y texto cifrado codificados en base64.
    """
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    datos = padder.update(texto_plano.encode()) + padder.finalize()

    cifrador = Cipher(algorithms.AES(clave), modes.CBC(iv), backend=default_backend())
    encryptor = cifrador.encryptor()
    texto_cifrado = encryptor.update(datos) + encryptor.finalize()

    return {
        "iv": base64.b64encode(iv).decode(),
        "texto_cifrado": base64.b64encode(texto_cifrado).decode(),
    }


def aes_descifrar(datos_cifrados: dict, clave: bytes) -> str:
    """
    Descifra un texto cifrado con AES-256 en modo CBC.
    """
    iv = base64.b64decode(datos_cifrados["iv"])
    texto_cifrado = base64.b64decode(datos_cifrados["texto_cifrado"])

    cifrador = Cipher(algorithms.AES(clave), modes.CBC(iv), backend=default_backend())
    decryptor = cifrador.decryptor()
    datos_con_padding = decryptor.update(texto_cifrado) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    datos = unpadder.update(datos_con_padding) + unpadder.finalize()
    return datos.decode()


def demo_aes():
    print("=" * 60)
    print("  AES-256 CBC — Cifrado simétrico")
    print("=" * 60)

    # Clave de 32 bytes (256 bits)
    clave_aes = os.urandom(32)
    print(f"\n[Clave AES generada]: {base64.b64encode(clave_aes).decode()}")

    texto_original = json.dumps(registro_paciente, ensure_ascii=False, indent=2)
    print("\n[Registro original]:")
    print(texto_original)

    cifrado = aes_cifrar(texto_original, clave_aes)
    print("\n[Registro cifrado]:")
    print(f"  IV             : {cifrado['iv']}")
    print(f"  Texto cifrado  : {cifrado['texto_cifrado'][:80]}...")

    recuperado = aes_descifrar(cifrado, clave_aes)
    print("\n[Registro descifrado]:")
    print(recuperado)

    assert recuperado == texto_original, "ERROR: el descifrado no coincide con el original."
    print("\n[OK] Verificación exitosa: el texto descifrado coincide con el original.\n")


# ==========================================================
# PARTE 2 — RSA-2048 (Cifrado asimétrico)
# ==========================================================

def rsa_generar_claves() -> tuple:
    """Genera un par de claves RSA-2048."""
    clave_privada = rsa.generate_private_key(
        public_exponent=65537,
        key_size=2048,
        backend=default_backend(),
    )
    clave_publica = clave_privada.public_key()
    return clave_privada, clave_publica


def rsa_cifrar(texto_plano: str, clave_publica) -> str:
    """
    Cifra un texto corto con la clave pública RSA usando OAEP.
    RSA solo cifra datos pequeños; para registros grandes se usa
    cifrado híbrido (RSA cifra la clave AES, AES cifra los datos).
    """
    texto_cifrado = clave_publica.encrypt(
        texto_plano.encode(),
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return base64.b64encode(texto_cifrado).decode()


def rsa_descifrar(texto_cifrado_b64: str, clave_privada) -> str:
    """Descifra un texto cifrado con RSA usando la clave privada."""
    texto_cifrado = base64.b64decode(texto_cifrado_b64)
    texto_plano = clave_privada.decrypt(
        texto_cifrado,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return texto_plano.decode()


def demo_rsa():
    print("=" * 60)
    print("  RSA-2048 OAEP — Cifrado asimétrico")
    print("=" * 60)

    clave_privada, clave_publica = rsa_generar_claves()

    pub_pem = clave_publica.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode()
    priv_pem = clave_privada.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode()

    print("\n[Clave pública]:")
    print(pub_pem)
    print("[Clave privada]:")
    print(priv_pem[:200] + "...\n")

    # RSA cifra datos pequeños: aquí uso solo los datos personales del paciente
    datos_personales = json.dumps({
        "nombre": registro_paciente["nombre"],
        "fecha_nacimiento": registro_paciente["fecha_nacimiento"],
        "seguro_medico": registro_paciente["seguro_medico"],
    }, ensure_ascii=False)

    print("[Datos personales originales]:")
    print(datos_personales)

    cifrado = rsa_cifrar(datos_personales, clave_publica)
    print(f"\n[Datos cifrados con clave pública]:\n{cifrado[:80]}...")

    recuperado = rsa_descifrar(cifrado, clave_privada)
    print(f"\n[Datos descifrados con clave privada]:\n{recuperado}")

    assert recuperado == datos_personales, "ERROR: el descifrado no coincide con el original."
    print("\n[OK] Verificación exitosa: el texto descifrado coincide con el original.\n")


# ==========================================================
# PARTE 3 — Cifrado híbrido (RSA y AES) para registros completos
# ==========================================================

def cifrado_hibrido_cifrar(texto_plano: str, clave_publica) -> dict:
    """
    Cifrado híbrido:
      1. Se genera una clave AES aleatoria de sesión.
      2. AES cifra el registro completo.
      3. RSA cifra la clave AES con la clave pública del destinatario.
    """
    clave_aes = os.urandom(32)
    datos_aes = aes_cifrar(texto_plano, clave_aes)
    clave_aes_cifrada = rsa_cifrar(base64.b64encode(clave_aes).decode(), clave_publica)

    return {
        "clave_aes_cifrada": clave_aes_cifrada,
        "datos": datos_aes,
    }


def cifrado_hibrido_descifrar(paquete: dict, clave_privada) -> str:
    """Descifra un paquete híbrido RSA+AES."""
    clave_aes_b64 = rsa_descifrar(paquete["clave_aes_cifrada"], clave_privada)
    clave_aes = base64.b64decode(clave_aes_b64)
    return aes_descifrar(paquete["datos"], clave_aes)


def demo_hibrido():
    print("=" * 60)
    print("  Cifrado híbrido RSA+AES — Registro médico completo")
    print("=" * 60)

    clave_privada, clave_publica = rsa_generar_claves()
    texto_original = json.dumps(registro_paciente, ensure_ascii=False, indent=2)

    print("\n[Registro original]:")
    print(texto_original)

    paquete = cifrado_hibrido_cifrar(texto_original, clave_publica)
    print(f"\n[Clave AES cifrada con RSA]:\n{paquete['clave_aes_cifrada'][:80]}...")
    print(f"\n[Registro cifrado con AES]:\n{paquete['datos']['texto_cifrado'][:80]}...")

    recuperado = cifrado_hibrido_descifrar(paquete, clave_privada)
    print("\n[Registro descifrado]:")
    print(recuperado)

    assert recuperado == texto_original, "ERROR: el descifrado no coincide con el original."
    print("\n[OK] Verificación exitosa: el registro completo fue protegido y recuperado correctamente.\n")


# ==========================================================
# PARTE 4 — Benchmark de rendimiento (AES vs RSA)
# ==========================================================

def benchmark(iteraciones: int = 200):
    import time

    print("=" * 60)
    print("  Benchmark de rendimiento: AES-256 vs RSA-2048")
    print("=" * 60)

    texto_grande = json.dumps(registro_paciente, ensure_ascii=False) * 20
    clave_aes = os.urandom(32)

    # --- Cifrado AES ---
    t0 = time.perf_counter()
    for _ in range(iteraciones):
        cifrado_aes = aes_cifrar(texto_grande, clave_aes)
    t_aes_enc = (time.perf_counter() - t0) / iteraciones * 1000

    t0 = time.perf_counter()
    for _ in range(iteraciones):
        aes_descifrar(cifrado_aes, clave_aes)
    t_aes_dec = (time.perf_counter() - t0) / iteraciones * 1000

    # --- Cifrado RSA (sobre datos pequeños: una clave de sesión de 44 bytes) ---
    clave_privada, clave_publica = rsa_generar_claves()
    clave_sesion = base64.b64encode(os.urandom(32)).decode()  # 44 chars

    t0 = time.perf_counter()
    for _ in range(iteraciones):
        cifrado_rsa = rsa_cifrar(clave_sesion, clave_publica)
    t_rsa_enc = (time.perf_counter() - t0) / iteraciones * 1000

    t0 = time.perf_counter()
    for _ in range(iteraciones):
        rsa_descifrar(cifrado_rsa, clave_privada)
    t_rsa_dec = (time.perf_counter() - t0) / iteraciones * 1000

    datos_bytes = len(texto_grande.encode())
    print(f"\n  Tamaño de datos cifrados con AES : {datos_bytes:,} bytes")
    print(f"  Tamaño de datos cifrados con RSA : {len(clave_sesion)} bytes (solo la clave de sesión)")
    print(f"\n  {'Operación':<30} {'AES-256':>12} {'RSA-2048':>12}")
    print(f"  {'-'*54}")
    print(f"  {'Cifrado (ms/op)':<30} {t_aes_enc:>11.4f}  {t_rsa_enc:>11.4f}")
    print(f"  {'Descifrado (ms/op)':<30} {t_aes_dec:>11.4f}  {t_rsa_dec:>11.4f}")
    print(f"\n  RSA es ~{t_rsa_enc/t_aes_enc:.0f}x más lento que AES para cifrar")
    print(f"  RSA es ~{t_rsa_dec/t_aes_dec:.0f}x más lento que AES para descifrar\n")

    return {
        "aes_enc_ms": round(t_aes_enc, 4),
        "aes_dec_ms": round(t_aes_dec, 4),
        "rsa_enc_ms": round(t_rsa_enc, 4),
        "rsa_dec_ms": round(t_rsa_dec, 4),
        "datos_bytes": datos_bytes,
        "factor_enc": round(t_rsa_enc / t_aes_enc),
        "factor_dec": round(t_rsa_dec / t_aes_dec),
    }


# ==========================================================
# Punto de entrada
# ==========================================================

if __name__ == "__main__":
    demo_aes()
    demo_rsa()
    demo_hibrido()
    benchmark()
