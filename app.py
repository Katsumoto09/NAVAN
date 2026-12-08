import base64
import hashlib
import os
import smtplib
from datetime import datetime, timezone
from email.message import EmailMessage

import psycopg
import requests
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from flask import Flask, jsonify, render_template, request
from psycopg.rows import dict_row

app = Flask(__name__)

DATABASE_URL = os.environ.get("DATABASE_URL", "")
CLAVE_CIFRADO_SISTEMA = os.environ.get("CLAVE_CIFRADO_SISTEMA", "")
GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GITHUB_REPO = os.environ.get("GITHUB_REPO", "")
GITHUB_WORKFLOW = os.environ.get("GITHUB_WORKFLOW", "worker_limpieza.yml")


def get_conn():
    if not DATABASE_URL:
        raise RuntimeError("Falta DATABASE_URL en las variables de entorno.")
    return psycopg.connect(DATABASE_URL, row_factory=dict_row)


# --- Cifrado simétrico AES-256-CBC derivando llave con SHA-256 ---
def _derivar_llave_aes256() -> bytes:
    if not CLAVE_CIFRADO_SISTEMA:
        raise RuntimeError("Falta CLAVE_CIFRADO_SISTEMA en las variables de entorno.")
    return hashlib.sha256(CLAVE_CIFRADO_SISTEMA.encode("utf-8")).digest()


def cifrar_aes_256_cbc(texto_plano: str) -> str:
    if not texto_plano:
        return ""
    llave = _derivar_llave_aes256()
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(texto_plano.encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(llave), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    return base64.b64encode(iv + ciphertext).decode("utf-8")


def descifrar_aes_256_cbc(payload_b64: str) -> str:
    if not payload_b64:
        return ""
    raw = base64.b64decode(payload_b64.encode("utf-8"))
    if len(raw) < 32:
        raise ValueError("Payload cifrado inválido.")
    iv, ciphertext = raw[:16], raw[16:]
    llave = _derivar_llave_aes256()
    decryptor = Cipher(algorithms.AES(llave), modes.CBC(iv)).decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    return (unpadder.update(padded) + unpadder.finalize()).decode("utf-8")


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/usuarios", methods=["POST"])
def guardar_usuario():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    nombre = (data.get("nombre") or "").strip()
    ruta_carpeta = (data.get("ruta_carpeta") or "~/Downloads").strip()
    categorias = (
        data.get("categorias_objetivo")
        or "Documentos,Imagenes,Scripts_Codigo,Datos_Respaldos,Instaladores,Varios"
    ).strip()
    reglas = (data.get("reglas_limpieza") or "").strip()
    modelo_ia = (data.get("modelo_ia") or "gemini-3.5-flash-lite").strip()
    credencial = (data.get("credencial") or "").strip()

    if not email or "@" not in email:
        return jsonify({"error": "Proporciona un correo electrónico válido."}), 400
    if not nombre:
        nombre = email.split("@")[0]
    if not ruta_carpeta:
        ruta_carpeta = "~/Downloads"
    if not reglas:
        reglas = (
            "Organiza por categoría, mueve duplicados exactos a Cuarentena_Duplicados, "
            "alerta archivos pesados y ordena el resumen por impacto."
        )

    credencial_cifrada = cifrar_aes_256_cbc(credencial) if credencial else None

    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                "SELECT id, credencial_cifrada FROM usuarios_limpieza WHERE email = %s",
                (email,),
            )
            existente = cur.fetchone()

            if existente:
                final_cred = (
                    credencial_cifrada
                    if credencial_cifrada is not None
                    else existente["credencial_cifrada"]
                )
                cur.execute(
                    """
                    UPDATE usuarios_limpieza
                    SET nombre = %s,
                        ruta_carpeta = %s,
                        categorias_objetivo = %s,
                        reglas_limpieza = %s,
                        modelo_ia = %s,
                        credencial_cifrada = %s,
                        activo = TRUE
                    WHERE email = %s
                    RETURNING id, email, nombre, activo, ultimo_estado
                    """,
                    (nombre, ruta_carpeta, categorias, reglas, modelo_ia, final_cred, email),
                )
            else:
                cur.execute(
                    """
                    INSERT INTO usuarios_limpieza (
                        email, nombre, ruta_carpeta, categorias_objetivo,
                        reglas_limpieza, modelo_ia, credencial_cifrada, activo
                    )
                    VALUES (%s, %s, %s, %s, %s, %s, %s, TRUE)
                    RETURNING id, email, nombre, activo, ultimo_estado
                    """,
                    (
                        email,
                        nombre,
                        ruta_carpeta,
                        categorias,
                        reglas,
                        modelo_ia,
                        credencial_cifrada or "",
                    ),
                )
            usuario = cur.fetchone()
            conn.commit()
        return jsonify({"mensaje": "Preferencias guardadas con cifrado AES-256-CBC.", "usuario": usuario})
    except Exception as exc:
        return jsonify({"error": f"Error al guardar configuración: {exc}"}), 500


@app.route("/api/estado", methods=["GET"])
def consultar_estado():
    email = (request.args.get("email") or "").strip().lower()
    if not email:
        return jsonify({"error": "Ingresa un correo electrónico."}), 400

    try:
        with get_conn() as conn, conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, email, nombre, ruta_carpeta, categorias_objetivo,
                       reglas_limpieza, modelo_ia, activo, ultima_revision,
                       ultimo_estado, ultimo_resumen
                FROM usuarios_limpieza
                WHERE email = %s
                """,
                (email,),
            )
            usuario = cur.fetchone()
            if not usuario:
                return jsonify({"error": "Usuario no encontrado."}), 404

            cur.execute(
                """
                SELECT id, fecha_ejecucion, estado, archivos_organizados,
                       duplicados_cuarentena, mb_en_cuarentena, resumen_ia,
                       detalle_error, correo_enviado
                FROM historial_limpieza
                WHERE usuario_id = %s
                ORDER BY fecha_ejecucion DESC
                LIMIT 15
                """,
                (usuario["id"],),
            )
            historial = cur.fetchall()

            for item in historial:
                if isinstance(item["fecha_ejecucion"], datetime):
                    item["fecha_ejecucion"] = item["fecha_ejecucion"].isoformat()
            if isinstance(usuario["ultima_revision"], datetime):
                usuario["ultima_revision"] = usuario["ultima_revision"].isoformat()

        return jsonify({"usuario": usuario, "historial": historial})
    except Exception as exc:
        return jsonify({"error": f"Error al consultar estado: {exc}"}), 500


@app.route("/api/cuenta", methods=["POST"])
def gestionar_cuenta():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()
    accion = (data.get("accion") or "").strip().lower()

    if not email or accion not in {"pausar", "reanudar", "eliminar"}:
        return jsonify({"error": "Parámetros inválidos."}), 400

    try:
        with get_conn() as conn, conn.cursor() as cur:
            if accion == "eliminar":
                cur.execute("DELETE FROM usuarios_limpieza WHERE email = %s RETURNING email", (email,))
                eliminado = cur.fetchone()
                conn.commit()
                if not eliminado:
                    return jsonify({"error": "Usuario no encontrado."}), 404
                return jsonify({"mensaje": f"Cuenta {email} eliminada permanentemente."})

            activo = accion == "reanudar"
            cur.execute(
                "UPDATE usuarios_limpieza SET activo = %s WHERE email = %s RETURNING email, activo",
                (activo, email),
            )
            actualizado = cur.fetchone()
            conn.commit()
            if not actualizado:
                return jsonify({"error": "Usuario no encontrado."}), 404
            return jsonify({
                "mensaje": f"Cuenta {email} {'reactivada' if activo else 'pausada'}."
            })
    except Exception as exc:
        return jsonify({"error": f"Error al actualizar cuenta: {exc}"}), 500


@app.route("/api/verificar-ya", methods=["POST"])
def verificar_ya():
    data = request.get_json(silent=True) or {}
    email = (data.get("email") or "").strip().lower()

    if not GITHUB_TOKEN or not GITHUB_REPO:
        return jsonify({
            "error": "Configura GITHUB_TOKEN y GITHUB_REPO en el servidor para disparar workflow_dispatch."
        }), 400

    url = f"https://api.github.com/repos/{GITHUB_REPO}/actions/workflows/{GITHUB_WORKFLOW}/dispatches"
    headers = {
        "Authorization": f"Bearer {GITHUB_TOKEN}",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    payload = {
        "ref": "main",
        "inputs": {"target_email": email},
    }

    try:
        resp = requests.post(url, headers=headers, json=payload, timeout=20)
        if resp.status_code in (200, 201, 204):
            objetivo = email if email else "suscriptores activos"
            return jsonify({
                "mensaje": f"Ejecución manual disparada en GitHub Actions ({objetivo})."
            })
        return jsonify({
            "error": f"GitHub Actions respondió {resp.status_code}: {resp.text}"
        }), 502
    except Exception as exc:
        return jsonify({"error": f"Error al invocar GitHub Actions: {exc}"}), 502


@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "timestamp": datetime.now(timezone.utc).isoformat()})