import base64
import hashlib
import json
import logging
import os
import shutil
import smtplib
import time
from email.message import EmailMessage
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from google import genai
from psycopg.rows import dict_row

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

DATABASE_URL = os.environ.get("DATABASE_URL", "")
CLAVE_CIFRADO_SISTEMA = os.environ.get("CLAVE_CIFRADO_SISTEMA", "")
GEMINI_API_KEY = os.environ.get("GEMINI_API_KEY", "")
SMTP_HOST = os.environ.get("SMTP_HOST", "smtp.gmail.com")
SMTP_PORT = int(os.environ.get("SMTP_PORT", "465"))
SMTP_USER = os.environ.get("SMTP_USER", "")
SMTP_PASS = os.environ.get("SMTP_PASS", "")
TARGET_EMAIL = os.environ.get("TARGET_EMAIL", "").strip().lower()

EXTENSIONES_TEMPORALES = {".crdownload", ".part", ".tmp", ".ini", ".ds_store"}
CARPETA_CUARENTENA = "Cuarentena_Duplicados"


# --- Descifrado AES-256-CBC solo en memoria ---
def descifrar_en_memoria(payload_b64: str) -> str:
    if not payload_b64 or not CLAVE_CIFRADO_SISTEMA:
        return ""
    llave = hashlib.sha256(CLAVE_CIFRADO_SISTEMA.encode("utf-8")).digest()
    raw = base64.b64decode(payload_b64.encode("utf-8"))
    if len(raw) < 32:
        return ""
    iv, ciphertext = raw[:16], raw[16:]
    decryptor = Cipher(algorithms.AES(llave), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")


def calcular_sha256(ruta: Path) -> str:
    h = hashlib.sha256()
    with ruta.open("rb") as f:
        while bloque := f.read(65536):
            h.update(bloque)
    return h.hexdigest()


def destino_sin_colision(carpeta: Path, nombre: str) -> Path:
    carpeta.mkdir(parents=True, exist_ok=True)
    candidato = carpeta / nombre
    if not candidato.exists():
        return candidato
    tallo = Path(nombre).stem
    ext = Path(nombre).suffix
    idx = 1
    while (carpeta / f"{tallo}_{idx}{ext}").exists():
        idx += 1
    return carpeta / f"{tallo}_{idx}{ext}"


def parsear_categorias(texto_cats: str) -> list[str]:
    cats = [c.strip() for c in (texto_cats or "").split(",") if c.strip()]
    if "Varios" not in cats:
        cats.append("Varios")
    return cats


# --- Hormigas Exploradoras: inspeccionan archivos y detectan duplicados ---
def hormigas_explorar(ruta_str: str, categorias: list[str], hashes_conocidos: set[str]):
    carpeta = Path(ruta_str).expanduser()
    if not carpeta.exists() or not carpeta.is_dir():
        return carpeta, [], []

    reservadas = set(categorias) | {CARPETA_CUARENTENA}
    nuevos = []
    duplicados = []

    for item in carpeta.iterdir():
        if not item.is_file():
            continue
        if item.name in reservadas or item.suffix.lower() in EXTENSIONES_TEMPORALES:
            continue
        try:
            huella = calcular_sha256(item)
            tam_mb = round(item.stat().st_size / (1024 * 1024), 2)
        except OSError:
            continue

        if huella in hashes_conocidos:
            duplicados.append((item, huella, tam_mb))
        else:
            hashes_conocidos.add(huella)
            nuevos.append((item, huella, tam_mb))

    return carpeta, nuevos, duplicados


# --- Hormigas Obreras: clasifican en categorías y aíslan duplicados ---
def clasificar_con_gemini(archivos: list[dict], categorias: list[str], modelo: str) -> dict[str, str]:
    if not archivos or not GEMINI_API_KEY:
        return {}
    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = f"""
Eres un sistema de organización de archivos basado en obreras especializadas.
Clasifica cada archivo en exactamente UNA categoría de esta lista:
{json.dumps(categorias, ensure_ascii=False)}

Responde ÚNICAMENTE con un objeto JSON válido donde la clave sea el nombre exacto del archivo
y el valor sea exactamente una categoría de la lista.

Archivos:
{json.dumps(archivos, ensure_ascii=False)}
"""
    resp = client.models.generate_content(model=modelo or "gemini-3.5-flash-lite", contents=prompt)
    texto = (resp.text or "").strip()
    if texto.startswith("```"):
        texto = "\n".join(l for l in texto.splitlines() if not l.strip().startswith("```")).strip()
    return json.loads(texto)


def clasificar_por_extension(ruta: Path, categorias: list[str]) -> str:
    ext = ruta.suffix.lower()
    mapa_candidatos = [
        ({"Documentos", "Documentos_y_Reportes"}, {".pdf", ".doc", ".docx", ".txt", ".md", ".tex", ".bib", ".pptx", ".odt"}),
        ({"Imagenes", "Imagenes_y_Diseno"}, {".png", ".jpg", ".jpeg", ".webp", ".gif", ".svg", ".3mf"}),
        ({"Scripts_Codigo", "Codigo_y_Scripts"}, {".py", ".js", ".ts", ".html", ".css", ".php", ".java", ".c", ".cpp", ".sql", ".ps1", ".sh"}),
        ({"Datos_Respaldos", "Comprimidos_Datos"}, {".csv", ".xlsx", ".json", ".xml", ".zip", ".rar", ".7z", ".tar", ".gz"}),
        ({"Instaladores", "Instaladores_Scripts"}, {".exe", ".msi", ".deb", ".appimage"}),
    ]
    for posibles_cats, exts in mapa_candidatos:
        if ext in exts:
            for c in categorias:
                if c in posibles_cats:
                    return c
    return "Varios" if "Varios" in categorias else categorias[-1]


def hormigas_obreras_ejecutar(carpeta_base: Path, nuevos, duplicados, categorias: list[str], modelo_ia: str):
    if not carpeta_base.exists():
        return 0, 0, 0.0, []

    movimientos = []
    cuar_count = 0
    mb_cuarentena = 0.0
    cuar_dir = carpeta_base / CARPETA_CUARENTENA

    for ruta, huella, tam_mb in duplicados:
        destino = destino_sin_colision(cuar_dir, ruta.name)
        shutil.move(str(ruta), str(destino))
        cuar_count += 1
        mb_cuarentena = round(mb_cuarentena + tam_mb, 2)
        movimientos.append({
            "archivo": ruta.name,
            "sha256": huella,
            "destino": CARPETA_CUARENTENA,
            "accion": "CUARENTENA",
            "tamano_mb": tam_mb,
        })

    if not nuevos:
        return 0, cuar_count, mb_cuarentena, movimientos

    entrada_ia = [
        {"nombre": r.name, "extension": r.suffix.lower(), "tamano_mb": mb}
        for r, _, mb in nuevos
    ]
    try:
        asignacion_ia = clasificar_con_gemini(entrada_ia, categorias, modelo_ia)
    except Exception as exc:
        logging.warning(f"Respaldo determinista activado por fallo de IA: {exc}")
        asignacion_ia = {}

    org_count = 0
    for ruta, huella, tam_mb in nuevos:
        cat = asignacion_ia.get(ruta.name) or clasificar_por_extension(ruta, categorias)
        if cat not in categorias:
            cat = clasificar_por_extension(ruta, categorias)
        destino = destino_sin_colision(carpeta_base / cat, ruta.name)
        shutil.move(str(ruta), str(destino))
        org_count += 1
        movimientos.append({
            "archivo": ruta.name,
            "sha256": huella,
            "destino": cat,
            "accion": "ORGANIZADO",
            "tamano_mb": tam_mb,
        })

    return org_count, cuar_count, mb_cuarentena, movimientos


# --- Resumen y alertas de limpieza con Google Gemini ---
def generar_resumen_limpieza(usuario: dict, org_count: int, cuar_count: int, mb_cuar: float, movimientos: list[dict]) -> str:
    if not GEMINI_API_KEY:
        return (
            f"Organizados: {org_count} | Duplicados en cuarentena: {cuar_count} "
            f"({mb_cuar} MB aislados) en {usuario['ruta_carpeta']}."
        )
    client = genai.Client(api_key=GEMINI_API_KEY)
    prompt = f"""
Reglas de resumen y alerta del usuario:
{usuario['reglas_limpieza']}

Métricas de limpieza y organización:
- Carpeta objetivo: {usuario['ruta_carpeta']}
- Archivos organizados: {org_count}
- Duplicados movidos a {CARPETA_CUARENTENA}: {cuar_count}
- Espacio aislado en cuarentena (MB): {mb_cuar}
- Movimientos realizados (máximo 30): {json.dumps(movimientos[:30], ensure_ascii=False)}

Redacta un resumen claro, ordenado y conciso en español enfocado exclusivamente en limpieza y organización de archivos.
"""
    resp = client.models.generate_content(
        model=usuario.get("modelo_ia") or "gemini-3.5-flash-lite",
        contents=prompt,
    )
    return (resp.text or "").strip()


# --- Envío SMTP (Gmail) con reintentos ---
def enviar_correo(destinatario: str, asunto: str, cuerpo: str, reintentos: int = 3) -> bool:
    if not (SMTP_USER and SMTP_PASS and destinatario):
        return False

    for intento in range(1, reintentos + 1):
        try:
            msg = EmailMessage()
            msg["From"] = SMTP_USER
            msg["To"] = destinatario
            msg["Subject"] = asunto
            msg.set_content(cuerpo)

            with smtplib.SMTP_SSL(SMTP_HOST, SMTP_PORT, timeout=20) as smtp:
                smtp.login(SMTP_USER, SMTP_PASS)
                smtp.send_message(msg)
            return True
        except Exception as exc:
            logging.warning(f"Intento SMTP {intento}/{reintentos} fallido ({destinatario}): {exc}")
            if intento < reintentos:
                time.sleep(2 * intento)
    return False


# --- Ejecución aislada por usuario ---
def procesar_usuario(conn, usuario: dict) -> None:
    uid = usuario["id"]
    email = usuario["email"]
    credencial_memoria = ""

    try:
        credencial_memoria = descifrar_en_memoria(usuario.get("credencial_cifrada") or "")
        categorias = parsear_categorias(usuario.get("categorias_objetivo") or "")

        with conn.cursor() as cur:
            cur.execute("SELECT sha256_archivo FROM rastro_limpieza WHERE usuario_id = %s", (uid,))
            hashes_vistos = {r["sha256_archivo"] for r in cur.fetchall()}

        carpeta_base, nuevos, duplicados = hormigas_explorar(
            usuario["ruta_carpeta"], categorias, hashes_vistos
        )
        org_count, cuar_count, mb_cuar, movimientos = hormigas_obreras_ejecutar(
            carpeta_base, nuevos, duplicados, categorias, usuario.get("modelo_ia") or "gemini-3.5-flash-lite"
        )
        resumen = generar_resumen_limpieza(usuario, org_count, cuar_count, mb_cuar, movimientos)
        estado = "EXITO" if (org_count + cuar_count) > 0 else "SIN_CAMBIOS"

        cuerpo_correo = (
            f"Hola {usuario['nombre']},\n\n"
            f"Reporte de limpieza y organización ({usuario['ruta_carpeta']}):\n"
            f"- Archivos organizados: {org_count}\n"
            f"- Duplicados enviados a {CARPETA_CUARENTENA}: {cuar_count}\n"
            f"- Espacio en cuarentena: {mb_cuar} MB\n\n"
            f"{resumen}\n"
        )
        enviado = enviar_correo(
            email,
            f"[Limpieza y Organización] {estado} ({org_count} org / {cuar_count} cuar)",
            cuerpo_correo,
        )

        with conn.cursor() as cur:
            for m in movimientos:
                cur.execute(
                    """
                    INSERT INTO rastro_limpieza (
                        usuario_id, sha256_archivo, nombre_archivo,
                        carpeta_destino, accion, tamano_mb
                    )
                    VALUES (%s, %s, %s, %s, %s, %s)
                    ON CONFLICT (usuario_id, sha256_archivo, carpeta_destino) DO NOTHING
                    """,
                    (uid, m["sha256"], m["archivo"], m["destino"], m["accion"], m["tamano_mb"]),
                )

            cur.execute(
                """
                INSERT INTO historial_limpieza (
                    usuario_id, estado, archivos_organizados, duplicados_cuarentena,
                    mb_en_cuarentena, resumen_ia, correo_enviado
                )
                VALUES (%s, %s, %s, %s, %s, %s, %s)
                """,
                (uid, estado, org_count, cuar_count, mb_cuar, resumen, enviado),
            )

            cur.execute(
                """
                UPDATE usuarios_limpieza
                SET ultima_revision = NOW(),
                    ultimo_estado = %s,
                    ultimo_resumen = %s
                WHERE id = %s
                """,
                (estado, resumen, uid),
            )
        conn.commit()
        logging.info(f"Usuario {email} finalizado: estado={estado}, org={org_count}, cuar={cuar_count}.")

    except Exception as exc:
        conn.rollback()
        err_txt = str(exc)
        logging.error(f"Fallo aislado en usuario {email}: {err_txt}")
        try:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO historial_limpieza (
                        usuario_id, estado, detalle_error, correo_enviado
                    )
                    VALUES (%s, 'ERROR', %s, FALSE)
                    """,
                    (uid, err_txt),
                )
                cur.execute(
                    """
                    UPDATE usuarios_limpieza
                    SET ultima_revision = NOW(),
                        ultimo_estado = 'ERROR',
                        ultimo_resumen = %s
                    WHERE id = %s
                    """,
                    (f"Error: {err_txt}", uid),
                )
            conn.commit()
        except Exception as db_exc:
            logging.error(f"Error registrando fallo en BD para {email}: {db_exc}")
    finally:
        credencial_memoria = ""


def main():
    if not DATABASE_URL:
        raise RuntimeError("Falta DATABASE_URL.")

    with psycopg.connect(DATABASE_URL, row_factory=dict_row) as conn:
        with conn.cursor() as cur:
            if TARGET_EMAIL:
                cur.execute(
                    "SELECT * FROM usuarios_limpieza WHERE activo = TRUE AND email = %s",
                    (TARGET_EMAIL,),
                )
            else:
                cur.execute("SELECT * FROM usuarios_limpieza WHERE activo = TRUE")
            usuarios = cur.fetchall()

        logging.info(f"Usuarios activos a procesar: {len(usuarios)}")
        for usuario in usuarios:
            procesar_usuario(conn, usuario)


if __name__ == "__main__":
    main()
    