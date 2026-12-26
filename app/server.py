#!/usr/bin/env python3
"""Câmeras do Diego — app completo para o Umbrel (v1.5.5).

Recebe as 5 câmeras Yoosee via RTSP (Conexão NVR), detecta pessoa, carro e
animal de forma leve (movimento acorda a análise; SSD MobileNet v1 COCO no
OpenCV DNN confirma, com HOG de reserva só para pessoa), grava eventos e/ou
24 horas com ffmpeg sem recodificar, controla cota de espaço e envia clipes
ao Google Drive via rclone quando configurado pelo próprio Diego.

v1.5.5: campainha Kement visível no app mas 0 aparelhos no painel:
texto de recusa do servidor (err_txt saneado) no diagnóstico,
variações de grupo do app (app_group/pacote Kement) no REST e no
canal, outras candidatas de login quando a lista vem vazia, aceite
do QR já salvo com re-consulta, opção de conta proprietária para
diagnóstico (sem apagar a secundária) e diagnóstico resumido com
detalhes expansíveis. Tentativas limitadas, sem segredos no log/UI.

v1.5.4: login do canal da campainha Kement quando a nuvem aceita mas
devolve 0 aparelhos mesmo com o aparelho visível no app da conta
secundária: variações limitadas de payload do socket (sessão/uid,
pushToken, token k), porta comum x ssl_port/TLS com verificação,
somente servidores de comando, bandeiras não sensíveis da sessão no
diagnóstico, consulta REST de aparelhos e novo identificador do app.

v1.5.3: leitura da lista de aparelhos da campainha Kement: parse profundo
da resposta da nuvem (formatos aninhados/alternativos), login aceito com
0 aparelhos tenta outras identidades (variante primeiro), servidores e
consulta devices-state, segunda rodada REST na outra identidade da
variante e estrutura da resposta (sem valores) no diagnóstico.

v1.5.2: conexão da campainha Kement com diagnóstico por etapa (login REST
separado do canal de avisos/socket), combinações limitadas de identidade
(Kement/LiveHome/Aiwit) x candidatas das duas chaves x servidores da
resposta, parse tolerante da resposta da nuvem, extração também de
bibliotecas nativas/assets do pacote e botão Testar conexão no passo 5.
Nenhum segredo aparece no diagnóstico, na interface ou no log.

v1.5.1: extração de chaves da campainha robusta para a variante Kement
(com.eken.kement, a do Diego) e para pacotes divididos: XAPK/APKS/APKM/ZIP
com APKs aninhados em qualquer pasta, splits, vários arquivos de uma vez,
candidatas de login e de socket pontuadas e tentadas em ordem, diagnóstico
em português do que foi achado no pacote e headers conforme a variante.

v1.5.0: campainha LiveHome/EKEN integrada pela nuvem com conta secundária
(compartilhada da conta proprietária por QR ou e-mail): toque e movimento
viram eventos com foto quando a nuvem devolve, bateria/wifi/firmware no
painel, horário de silêncio, aviso de bateria baixa, foto opcional no Drive
e long-poll rápido para o APK tocar o celular. Chaves do cliente extraídas
localmente do pacote oficial enviado por Diego; segredos cifrados e nunca
exibidos. Câmeras, gravações e Drive seguem como antes.

v1.4.3: manifesto da loja ganha o campo icon: com a URL do ícone novo
(câmera com scanner), para o Umbrel exibir o ícone em vez do placeholder.
Sem mudança de comportamento.

v1.4.2: ícone do app no Umbrel trocado pelo mesmo do APK (câmera com
scanner). Sem mudança de comportamento.

v1.4.1: painel instalável como app no Brave/Chrome (PWA: manifest, ícones,
service worker só do esqueleto da página — nunca vídeo nem API autenticada),
botão Instalar quando o navegador oferece, instruções honestas para rede
local em http:// (que não é contexto seguro: sem instalação/notificação até
liberar a origem na flag do Brave ou usar HTTPS do Tailscale), notificações
do navegador com liga/desliga, tela larga aproveitada, ao vivo em tela cheia
e botão Sair. Sessão continua de 30 dias.

v1.4.0: detecção pessoa/carro/animal com liga/desliga e confiança mínima por
câmera, tipo/rótulo/confiança/caixa em cada evento, foto do alerta com o
quadradinho desenhado, filtro de alertas por tipo no painel e escolha de
quais tipos de alerta vão para o Google Drive. Migração de banco só aditiva:
câmeras, configurações, gravações e eventos antigos são preservados
(evento antigo = pessoa).

v1.1: se o IP de uma câmera mudar (sem reserva no roteador), o app procura
a câmera de novo na sub-rede local e confirma a identidade pelas
credenciais/caminho cadastrados (snapshot leve) e, quando acessível, pelo
número de série ONVIF. Em caso de ambiguidade, não troca o IP às cegas.

Sem dependências web: só biblioteca padrão + OpenCV/numpy + ffmpeg/rclone.
Senhas das câmeras ficam só no volume de dados, cifradas com chave local,
e nunca aparecem na interface nem nos logs.
"""
import base64
import concurrent.futures
import hashlib
import hmac
import io
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import ssl
import sqlite3
import struct
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_VERSION = "1.5.5"
DATA_DIR = os.environ.get("DATA_DIR", "/data")
PORT = int(os.environ.get("PORT", "8765"))
FFMPEG = shutil.which("ffmpeg") or "ffmpeg"
RCLONE = shutil.which("rclone") or "rclone"

os.makedirs(DATA_DIR, exist_ok=True)
for sub in ("recordings", "events", "snapshots", "buffer"):
    os.makedirs(os.path.join(DATA_DIR, sub), exist_ok=True)

DB_PATH = os.path.join(DATA_DIR, "cameras.db")
KEY_PATH = os.path.join(DATA_DIR, ".key")
RCLONE_CONF = os.path.join(DATA_DIR, "rclone.conf")

# --------------------------------------------------------------------------
# Chave local (cifra das senhas das câmeras e assinatura de sessão)
# --------------------------------------------------------------------------
def _load_key():
    if os.path.exists(KEY_PATH):
        with open(KEY_PATH, "rb") as f:
            return f.read()
    key = secrets.token_bytes(32)
    with open(KEY_PATH, "wb") as f:
        f.write(key)
    os.chmod(KEY_PATH, 0o600)
    return key

KEY = _load_key()

def _keystream(nonce, length):
    out = b""
    counter = 0
    while len(out) < length:
        out += hmac.new(KEY, nonce + counter.to_bytes(4, "big"), hashlib.sha256).digest()
        counter += 1
    return out[:length]

def encrypt_text(plain):
    if not plain:
        return ""
    nonce = secrets.token_bytes(16)
    data = plain.encode("utf-8")
    cipher = bytes(a ^ b for a, b in zip(data, _keystream(nonce, len(data))))
    tag = hmac.new(KEY, nonce + cipher, hashlib.sha256).digest()[:16]
    return "enc:" + base64.b64encode(nonce + tag + cipher).decode()

def decrypt_text(stored):
    if not stored or not stored.startswith("enc:"):
        return ""
    try:
        raw = base64.b64decode(stored[4:])
        nonce, tag, cipher = raw[:16], raw[16:32], raw[32:]
        if not hmac.compare_digest(tag, hmac.new(KEY, nonce + cipher, hashlib.sha256).digest()[:16]):
            return ""
        return bytes(a ^ b for a, b in zip(cipher, _keystream(nonce, len(cipher)))).decode("utf-8")
    except Exception:
        return ""

# --------------------------------------------------------------------------
# Banco de dados
# --------------------------------------------------------------------------
_db_lock = threading.Lock()

def db():
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with _db_lock, db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS cameras(
            id INTEGER PRIMARY KEY,
            name TEXT NOT NULL,
            host TEXT NOT NULL DEFAULT '',
            port INTEGER NOT NULL DEFAULT 554,
            username TEXT NOT NULL DEFAULT 'admin',
            password_enc TEXT NOT NULL DEFAULT '',
            path_mode TEXT NOT NULL DEFAULT 'auto',
            custom_path TEXT NOT NULL DEFAULT '/onvif2',
            transport TEXT NOT NULL DEFAULT 'udp',
            alert INTEGER NOT NULL DEFAULT 0,
            rec_event INTEGER NOT NULL DEFAULT 0,
            rec24 INTEGER NOT NULL DEFAULT 0,
            quality TEXT NOT NULL DEFAULT 'leve',
            schedule TEXT NOT NULL DEFAULT '00:00-23:59',
            area TEXT NOT NULL DEFAULT 'tela',
            sensitivity TEXT NOT NULL DEFAULT 'media',
            retention_days INTEGER NOT NULL DEFAULT 15,
            detect_person INTEGER NOT NULL DEFAULT 1,
            detect_vehicle INTEGER NOT NULL DEFAULT 0,
            detect_animal INTEGER NOT NULL DEFAULT 0,
            detect_confidence REAL NOT NULL DEFAULT 0.5,
            device_id TEXT NOT NULL DEFAULT '',
            ip_updated_at TEXT NOT NULL DEFAULT '',
            ip_notice TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            camera_id INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            snapshot TEXT NOT NULL DEFAULT '',
            clip TEXT NOT NULL DEFAULT '',
            protected INTEGER NOT NULL DEFAULT 0,
            drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',
            drive_error TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL DEFAULT 'pessoa',
            label TEXT NOT NULL DEFAULT 'Pessoa',
            confidence REAL NOT NULL DEFAULT 0,
            box TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS recordings_meta(
            path TEXT PRIMARY KEY,
            protected INTEGER NOT NULL DEFAULT 0,
            drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',
            drive_error TEXT NOT NULL DEFAULT ''
        );
        """)
        # Migração v1 -> v1.1 (banco já existente no volume do Umbrel):
        # identidade ONVIF e aviso de IP atualizado automaticamente.
        existing = {r[1] for r in c.execute("PRAGMA table_info(cameras)")}
        for column in ("device_id", "ip_updated_at", "ip_notice"):
            if column not in existing:
                c.execute("ALTER TABLE cameras ADD COLUMN %s TEXT NOT NULL DEFAULT ''" % column)
        # Migração v1.4.0 (aditiva): tipos de detecção por câmera e
        # tipo/rótulo/confiança/caixa do evento. Padrões preservam o
        # comportamento antigo: só pessoa ligada, evento antigo = pessoa.
        for column, ddl in (
                ("detect_person", "INTEGER NOT NULL DEFAULT 1"),
                ("detect_vehicle", "INTEGER NOT NULL DEFAULT 0"),
                ("detect_animal", "INTEGER NOT NULL DEFAULT 0"),
                ("detect_confidence", "REAL NOT NULL DEFAULT 0.5")):
            if column not in existing:
                c.execute("ALTER TABLE cameras ADD COLUMN %s %s" % (column, ddl))
        existing_events = {r[1] for r in c.execute("PRAGMA table_info(events)")}
        for column, ddl in (
                ("kind", "TEXT NOT NULL DEFAULT 'pessoa'"),
                ("label", "TEXT NOT NULL DEFAULT 'Pessoa'"),
                ("confidence", "REAL NOT NULL DEFAULT 0"),
                ("box", "TEXT NOT NULL DEFAULT ''"),
                # v1.5.0 campainha: estado da foto e bateria no evento.
                ("photo_status", "TEXT NOT NULL DEFAULT ''"),
                ("photo_note", "TEXT NOT NULL DEFAULT ''"),
                ("battery", "INTEGER")):
            if column not in existing_events:
                c.execute("ALTER TABLE events ADD COLUMN %s %s" % (column, ddl))
        # Padrão seguro: testar 1 câmera antes de expandir para as 5.
        for i in range(1, 6):
            first = 1 if i == 1 else 0
            c.execute(
                "INSERT OR IGNORE INTO cameras(id,name,alert,rec_event) VALUES(?,?,?,?)",
                (i, "Câmera %d" % i, first, first))
    try:
        os.chmod(DB_PATH, 0o600)
    except OSError:
        pass

DEFAULT_SETTINGS = {
    "storage_limit_gb": 20,
    "auto_delete_old": True,
    "space_warning": True,
    "seconds_before": 10,
    "seconds_after": 30,
    "detection_fps": 2,
    "max_detection_cameras": 1,
    "event_cooldown_seconds": 60,
    "drive_enabled": False,
    "drive_mode": "alertas",          # alertas | protegidos | tudo
    "drive_remote": "gdrive",
    "drive_folder": "Cameras do Diego",
    "drive_delete_local_after": False,
    "drive_retention_days": 0,        # 0 = não apagar do Drive
    "drive_browse_enabled": True,     # ver vídeos do Drive no app/painel
    "drive_browse_limit": 200,        # máx. de vídeos listados do Drive
    "drive_send_kinds": "pessoa",     # pessoa | todos | nenhum (tipos de alerta)
    "events_per_day_estimate": 100,
    "auto_rediscover": True,          # achar a câmera sozinho se o IP mudar
    "rediscover_interval_minutes": 10,
    # Campainha LiveHome (v1.5.0): tudo editável, desligar não apaga nada.
    "doorbell_enabled": False,
    "doorbell_name": "Campainha",
    "doorbell_call_enabled": True,     # celular toca quando apertam
    "doorbell_motion_alert": True,     # alerta de movimento (PIR)
    "doorbell_save_photos": True,      # guardar foto do aviso
    "doorbell_drive_enabled": False,   # enviar foto da campainha ao Drive
    "doorbell_battery_alert": True,
    "doorbell_battery_limit": 20,      # % para avisar bateria baixa
    "doorbell_quiet_enabled": False,   # horário de silêncio
    "doorbell_quiet_start": "22:00",
    "doorbell_quiet_end": "07:00",
}

def get_settings():
    out = dict(DEFAULT_SETTINGS)
    with db() as c:
        for row in c.execute("SELECT key,value FROM settings"):
            if row["key"] in out:
                try:
                    out[row["key"]] = json.loads(row["value"])
                except Exception:
                    pass
    if out.get("drive_send_kinds") not in ("pessoa", "todos", "nenhum"):
        out["drive_send_kinds"] = "pessoa"
    for key in ("doorbell_enabled", "doorbell_call_enabled",
                "doorbell_motion_alert", "doorbell_save_photos",
                "doorbell_drive_enabled", "doorbell_battery_alert",
                "doorbell_quiet_enabled"):
        out[key] = bool(out.get(key))
    out["doorbell_name"] = str(out.get("doorbell_name") or "Campainha")[:60] \
        or "Campainha"
    try:
        out["doorbell_battery_limit"] = max(
            1, min(100, int(out.get("doorbell_battery_limit") or 20)))
    except (TypeError, ValueError):
        out["doorbell_battery_limit"] = 20
    for key, fallback in (("doorbell_quiet_start", "22:00"),
                          ("doorbell_quiet_end", "07:00")):
        if not re.match(r"^([01]\d|2[0-3]):[0-5]\d$",
                        str(out.get(key) or "")):
            out[key] = fallback
    return out

def save_settings(data):
    with _db_lock, db() as c:
        for k, v in data.items():
            if k not in DEFAULT_SETTINGS:
                continue
            if k == "drive_send_kinds" and v not in ("pessoa", "todos", "nenhum"):
                continue
            if k in ("doorbell_quiet_start", "doorbell_quiet_end") and not \
                    re.match(r"^([01]\d|2[0-3]):[0-5]\d$", str(v or "")):
                continue
            if k == "doorbell_battery_limit":
                try:
                    v = max(1, min(100, int(v)))
                except (TypeError, ValueError):
                    continue
            if k == "doorbell_name":
                v = str(v or "Campainha").strip()[:60] or "Campainha"
            c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                      (k, json.dumps(v)))

def get_cameras():
    with db() as c:
        return [dict(r) for r in c.execute("SELECT * FROM cameras ORDER BY id")]

def get_camera(cam_id):
    with db() as c:
        row = c.execute("SELECT * FROM cameras WHERE id=?", (cam_id,)).fetchone()
        return dict(row) if row else None

def public_camera(cam):
    out = {k: v for k, v in cam.items() if k != "password_enc"}
    out["has_password"] = bool(cam.get("password_enc"))
    out["configured"] = bool((cam.get("host") or "").strip())
    for k in ("alert", "rec_event", "rec24"):
        out[k] = bool(out[k])
    out["detect_person"] = bool(out.get("detect_person", 1))
    out["detect_vehicle"] = bool(out.get("detect_vehicle", 0))
    out["detect_animal"] = bool(out.get("detect_animal", 0))
    try:
        out["detect_confidence"] = min(0.95, max(0.1,
                                       float(out.get("detect_confidence", 0.5))))
    except (TypeError, ValueError):
        out["detect_confidence"] = 0.5
    return out

# --------------------------------------------------------------------------
# Senha do painel (definida por Diego; sem senha padrão conhecida)
# --------------------------------------------------------------------------
def panel_password_hash():
    env = os.environ.get("PANEL_PASSWORD", "")
    if env:
        return "env"
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='panel_password_hash'").fetchone()
        return row["value"] if row else None

def set_panel_password(password):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 200_000)
    stored = base64.b64encode(salt).decode() + "$" + base64.b64encode(digest).decode()
    with _db_lock, db() as c:
        c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES('panel_password_hash',?)",
                  (json.dumps(stored),))

def check_panel_password(password):
    env = os.environ.get("PANEL_PASSWORD", "")
    if env:
        return hmac.compare_digest(password, env)
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key='panel_password_hash'").fetchone()
    if not row:
        return False
    try:
        salt_b64, digest_b64 = json.loads(row["value"]).split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                      base64.b64decode(salt_b64), 200_000)
        return hmac.compare_digest(digest, base64.b64decode(digest_b64))
    except Exception:
        return False

def make_session():
    expiry = str(int(time.time()) + 30 * 24 * 3600)
    sig = hmac.new(KEY, ("session:" + expiry).encode(), hashlib.sha256).hexdigest()
    return expiry + "." + sig

def valid_session(value):
    try:
        expiry, sig = value.split(".", 1)
        if int(expiry) < time.time():
            return False
        expected = hmac.new(KEY, ("session:" + expiry).encode(), hashlib.sha256).hexdigest()
        return hmac.compare_digest(sig, expected)
    except Exception:
        return False

# --------------------------------------------------------------------------
# Endereço do vídeo da câmera
# --------------------------------------------------------------------------
def stream_path(cam, purpose="record"):
    mode = cam.get("path_mode") or "auto"
    if mode == "custom":
        p = (cam.get("custom_path") or "/onvif2").strip()
        return p if p.startswith("/") else "/" + p
    if mode in ("/onvif1", "/onvif2"):
        return mode
    # auto: qualidade leve usa o vídeo secundário; principal usa o principal.
    # Detecção sempre prefere o vídeo leve.
    if purpose == "detect":
        return "/onvif2"
    return "/onvif1" if cam.get("quality") == "principal" else "/onvif2"

def rtsp_url(cam, purpose="record"):
    host = (cam.get("host") or "").strip()
    if not host:
        return ""
    if host.startswith("rtsp://") or host.startswith("rtsps://"):
        return host  # endereço completo informado por Diego (uso avançado/teste)
    if host.startswith("/"):
        return host  # arquivo local (somente para testes)
    user = urllib.parse.quote(cam.get("username") or "admin", safe="")
    password = decrypt_text(cam.get("password_enc") or "")
    auth = user + (":" + urllib.parse.quote(password, safe="") if password else "") + "@"
    return "rtsp://%s%s:%d%s" % (auth, host, int(cam.get("port") or 554),
                                 stream_path(cam, purpose))

def ffmpeg_input_args(cam, purpose="record"):
    url = rtsp_url(cam, purpose)
    args = []
    if url.startswith("rtsp"):
        args += ["-rtsp_transport", cam.get("transport") or "udp",
                 "-timeout", "10000000"]
    elif url.startswith("/"):
        args += ["-stream_loop", "-1", "-re"]
    args += ["-i", url]
    return args

def redact(text):
    return re.sub(r"rtsp://[^@\s]+@", "rtsp://***@", str(text))

def log(msg):
    print("[%s] %s" % (datetime.now().strftime("%H:%M:%S"), redact(msg)), flush=True)

def schedule_active(schedule, now=None):
    now = now or datetime.now()
    m = re.match(r"^\s*(\d{1,2}):(\d{2})\s*-\s*(\d{1,2}):(\d{2})\s*$", schedule or "")
    if not m:
        return True
    start = int(m.group(1)) * 60 + int(m.group(2))
    end = int(m.group(3)) * 60 + int(m.group(4))
    cur = now.hour * 60 + now.minute
    if start <= end:
        return start <= cur <= end
    return cur >= start or cur <= end  # atravessa a meia-noite

def estimate(cameras, settings):
    continuous = 0.0
    event_bitrates = []
    for cam in cameras:
        mbps = 2.0 if cam.get("quality") == "principal" else 0.5
        if cam.get("rec24"):
            continuous += mbps * 86400 / 8 / 1000
        if cam.get("rec_event"):
            event_bitrates.append(mbps)
    clip_seconds = max(15, int(settings["seconds_before"]) + int(settings["seconds_after"]))
    avg = sum(event_bitrates) / len(event_bitrates) if event_bitrates else 0
    events = avg * clip_seconds * int(settings["events_per_day_estimate"]) / 8 / 1000
    total = continuous + events
    limit = float(settings["storage_limit_gb"])
    return {
        "continuous_gb_day": round(continuous, 2),
        "events_gb_day": round(events, 2),
        "total_gb_day": round(total, 2),
        "limit_gb": limit,
        "days_fit": round(limit / total, 1) if total > 0 else None,
        "warning": bool(total > 0 and limit / total < 1),
    }

# --------------------------------------------------------------------------
# Processos ffmpeg por câmera (gravação 24h e buffer de eventos)
# --------------------------------------------------------------------------
class CameraWorkers:
    """Mantém, por câmera, os ffmpeg de gravação contínua e de buffer.

    O buffer grava segmentos curtos (sem recodificar) para o clipe de evento
    incluir os segundos antes da detecção. Só roda quando gravar evento
    está ligado.
    """
    def __init__(self):
        self.procs = {}          # (cam_id, kind) -> Popen
        self.signatures = {}     # (cam_id, kind) -> assinatura da config
        self.lock = threading.Lock()
        self.status = {}         # cam_id -> texto de estado

    def _signature(self, cam, kind):
        return json.dumps([cam.get("host"), cam.get("port"), cam.get("username"),
                           bool(cam.get("password_enc")), cam.get("path_mode"),
                           cam.get("custom_path"), cam.get("transport"),
                           cam.get("quality"), kind], sort_keys=True)

    def _start(self, cam, kind):
        cam_id = cam["id"]
        if kind == "rec24":
            out_dir = os.path.join(DATA_DIR, "recordings", "cam%d" % cam_id)
            os.makedirs(out_dir, exist_ok=True)
            pattern = os.path.join(out_dir, "%Y-%m-%d_%H-%M-%S.mp4")
            segment = "300"
        else:  # buffer
            out_dir = os.path.join(DATA_DIR, "buffer", "cam%d" % cam_id)
            os.makedirs(out_dir, exist_ok=True)
            pattern = os.path.join(out_dir, "%Y-%m-%d_%H-%M-%S.mp4")
            segment = "10"
        cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin"]
        cmd += ffmpeg_input_args(cam, "record")
        cmd += ["-an", "-c:v", "copy", "-f", "segment", "-segment_time", segment,
                "-segment_format", "mp4", "-reset_timestamps", "1",
                "-strftime", "1", pattern]
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        self.procs[(cam_id, kind)] = proc
        self.signatures[(cam_id, kind)] = self._signature(cam, kind)
        log("Câmera %d: %s iniciado" % (cam_id, "gravação 24h" if kind == "rec24" else "buffer de eventos"))

    def _stop(self, key):
        proc = self.procs.pop(key, None)
        self.signatures.pop(key, None)
        if proc and proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()

    def reconcile(self):
        cameras = get_cameras()
        with self.lock:
            wanted = {}
            for cam in cameras:
                if not (cam.get("host") or "").strip():
                    continue
                if cam.get("rec24") and schedule_active(cam.get("schedule")):
                    wanted[(cam["id"], "rec24")] = cam
                if cam.get("rec_event") and schedule_active(cam.get("schedule")):
                    wanted[(cam["id"], "buffer")] = cam
            for key in list(self.procs):
                cam = wanted.get(key)
                if cam is None or self.signatures.get(key) != self._signature(cam, key[1]):
                    self._stop(key)
                elif self.procs[key].poll() is not None:
                    # ffmpeg caiu (câmera fora do ar etc.): reinicia na próxima volta
                    self._stop(key)
                    maybe_schedule_rediscovery(key[0], "gravacao")
            for key, cam in wanted.items():
                if key not in self.procs:
                    try:
                        self._start(cam, key[1])
                    except Exception as exc:
                        log("Câmera %d: falha ao iniciar %s (%s)" % (key[0], key[1], exc))
            # Limpa segmentos antigos do buffer (mantém ~3 minutos)
            for cam in cameras:
                buf = os.path.join(DATA_DIR, "buffer", "cam%d" % cam["id"])
                if os.path.isdir(buf):
                    cutoff = time.time() - 180
                    for name in os.listdir(buf):
                        path = os.path.join(buf, name)
                        try:
                            if os.path.getmtime(path) < cutoff:
                                os.remove(path)
                        except OSError:
                            pass

    def running(self, cam_id, kind):
        proc = self.procs.get((cam_id, kind))
        return bool(proc and proc.poll() is None)

workers = CameraWorkers()

def supervisor_loop():
    while True:
        try:
            workers.reconcile()
        except Exception as exc:
            log("Supervisor: %s" % exc)
        time.sleep(10)

# --------------------------------------------------------------------------
# Detecção pessoa/carro/animal: movimento acorda, modelo confirma (v1.4.0)
#
# Modelo leve real: SSD MobileNet v1 COCO (300x300) no OpenCV DNN, pesos em
# app/models/ (fonte e licença em app/models/README-MODELO.md). O OpenCV DNN
# não é thread-safe: uma rede só, protegida por lock (o semáforo de câmeras
# detectando ao mesmo tempo continua valendo por cima disso). Se o modelo
# faltar ou falhar, cai para o HOG antigo (só pessoa) e o painel avisa —
# nunca quebra o app.
# --------------------------------------------------------------------------
try:
    import cv2
    import numpy as np
    HAS_CV2 = True
except Exception:
    HAS_CV2 = False

_hog = None
_hog_lock = threading.Lock()

def get_hog():
    global _hog
    with _hog_lock:
        if _hog is None and HAS_CV2:
            _hog = cv2.HOGDescriptor()
            _hog.setSVMDetector(cv2.HOGDescriptor_getDefaultPeopleDetector())
        return _hog

SENSITIVITY = {
    # limiar de movimento (fração da área), hitThreshold do HOG, escala
    "baixa": (0.02, 0.6, 1.08),
    "media": (0.008, 0.3, 1.05),
    "alta": (0.003, 0.0, 1.03),
}

# IDs de classe do COCO (modelo SSD MobileNet v1 COCO) -> (tipo, rótulo pt)
COCO_KINDS = {
    1: ("pessoa", "Pessoa"),
    3: ("carro", "Carro"),
    4: ("carro", "Moto"),
    6: ("carro", "Ônibus"),
    8: ("carro", "Caminhão"),
    16: ("animal", "Pássaro"),
    17: ("animal", "Gato"),
    18: ("animal", "Cachorro"),
    19: ("animal", "Cavalo"),
    20: ("animal", "Ovelha"),
    21: ("animal", "Vaca"),
    22: ("animal", "Elefante"),
    23: ("animal", "Urso"),
    24: ("animal", "Zebra"),
    25: ("animal", "Girafa"),
}
KIND_CAMERA_FIELD = {"pessoa": "detect_person", "carro": "detect_vehicle",
                     "animal": "detect_animal"}
KIND_DEFAULT_ON = {"pessoa": True, "carro": False, "animal": False}
DETECTION_KINDS = ("pessoa", "carro", "animal")

def kind_enabled(cam, kind):
    field = KIND_CAMERA_FIELD[kind]
    value = cam.get(field)
    if value is None:
        return KIND_DEFAULT_ON[kind]
    return bool(value)

def camera_confidence(cam):
    try:
        return min(0.95, max(0.1, float(cam.get("detect_confidence", 0.5))))
    except (TypeError, ValueError):
        return 0.5

def crop_bounds(area):
    """Faixa vertical da área de detecção, em fração da altura (y0, y1)."""
    if area == "centro":
        return 0.25, 0.75
    if area == "baixo":
        return 0.5, 1.0
    if area == "cima":
        return 0.0, 0.5
    return 0.0, 1.0

def crop_area(frame, area):
    h = frame.shape[0]
    y0, y1 = crop_bounds(area)
    return frame[int(h * y0):int(h * y1) or h, :]

def filter_detections(raw, cam):
    """Filtra detecções cruas do modelo pelas opções da câmera.

    raw: iterável de dicts {class_id, confidence, box:[x,y,w,h] normalizado
    na imagem inteira}. Devolve só os tipos ligados na câmera e acima da
    confiança mínima dela, maior confiança primeiro, no formato do evento:
    {kind, label, confidence, box}."""
    minimum = camera_confidence(cam)
    out = []
    for det in raw:
        mapped = COCO_KINDS.get(int(det.get("class_id", 0)))
        if not mapped:
            continue
        kind, label = mapped
        confidence = float(det.get("confidence") or 0)
        if confidence < minimum or not kind_enabled(cam, kind):
            continue
        box = det.get("box")
        if box:
            x, y, w, h = [float(v) for v in box]
            x = min(max(x, 0.0), 1.0)
            y = min(max(y, 0.0), 1.0)
            w = min(max(w, 0.0), 1.0 - x)
            h = min(max(h, 0.0), 1.0 - y)
            box = [round(x, 4), round(y, 4), round(w, 4), round(h, 4)]
        out.append({"kind": kind, "label": label,
                    "confidence": round(min(max(confidence, 0.0), 1.0), 4),
                    "box": box})
    out.sort(key=lambda d: d["confidence"], reverse=True)
    return out

# --- Modelo DNN (SSD MobileNet v1 COCO) -----------------------------------
MODEL_DIR = os.environ.get(
    "DETECTION_MODEL_DIR",
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "models"))
MODEL_PB = "ssd_mobilenet_v1_coco_frozen_inference_graph.pb"
MODEL_PBTXT = "ssd_mobilenet_v1_coco.pbtxt"
MODEL_INPUT = 300

_dnn = None
_dnn_lock = threading.Lock()
_dnn_state = {"tried": False, "ok": False, "error": ""}

def _load_dnn():
    """Carrega a rede uma vez. Devolve a rede ou None (reserva HOG)."""
    global _dnn
    with _dnn_lock:
        if _dnn_state["tried"]:
            return _dnn
        _dnn_state["tried"] = True
        if not HAS_CV2:
            _dnn_state["error"] = "OpenCV não disponível"
            return None
        pb = os.path.join(MODEL_DIR, MODEL_PB)
        pbtxt = os.path.join(MODEL_DIR, MODEL_PBTXT)
        if not (os.path.isfile(pb) and os.path.isfile(pbtxt)):
            _dnn_state["error"] = "arquivos do modelo não encontrados"
            log("Detecção: modelo não encontrado em %s; usando reserva "
                "HOG (só pessoa)" % MODEL_DIR)
            return None
        try:
            # Container tem 2 CPUs: não deixar o OpenCV abrir threads demais.
            cv2.setNumThreads(2)
            net = cv2.dnn.readNetFromTensorflow(pb, pbtxt)
            net.setPreferableBackend(cv2.dnn.DNN_BACKEND_OPENCV)
            net.setPreferableTarget(cv2.dnn.DNN_TARGET_CPU)
            _dnn = net
            _dnn_state["ok"] = True
            log("Detecção: modelo SSD MobileNet COCO carregado "
                "(pessoa/carro/animal)")
        except Exception as exc:
            _dnn = None
            _dnn_state["error"] = str(exc)[:200]
            log("Detecção: modelo falhou ao carregar (%s); usando reserva "
                "HOG (só pessoa)" % exc)
        return _dnn

def detection_model_status():
    """Estado do modelo para o painel/API (sem carregar à toa no import:
    a primeira chamada carrega, o que leva menos de 1 s)."""
    _load_dnn()
    return {
        "available": bool(_dnn_state["ok"]),
        "name": "SSD MobileNet v1 COCO (300x300)",
        "fallback": None if _dnn_state["ok"] else "hog-pessoa",
        "error": _dnn_state["error"],
        "message": ("Modelo de pessoa/carro/animal ativo."
                    if _dnn_state["ok"] else
                    "Modelo de pessoa/carro/animal indisponível (%s). "
                    "Detectando só pessoa, do jeito antigo (HOG)."
                    % (_dnn_state["error"] or "erro desconhecido")),
    }

def _dnn_raw_detections(frame_bgr, cam):
    """Roda o modelo no recorte da área; caixas já na imagem inteira."""
    net = _load_dnn()
    if net is None:
        return None
    region = crop_area(frame_bgr, cam.get("area") or "tela")
    y0, y1 = crop_bounds(cam.get("area") or "tela")
    blob = cv2.dnn.blobFromImage(region, size=(MODEL_INPUT, MODEL_INPUT),
                                 swapRB=True, crop=False)
    with _dnn_lock:  # DNN não é thread-safe
        net.setInput(blob)
        out = net.forward()
    raw = []
    for det in out[0, 0]:
        confidence = float(det[2])
        if confidence <= 0:
            continue
        x_min, y_min, x_max, y_max = [float(v) for v in det[3:7]]
        raw.append({
            "class_id": int(det[1]),
            "confidence": confidence,
            "box": [x_min, y0 + y_min * (y1 - y0),
                    x_max - x_min, (y_max - y_min) * (y1 - y0)],
        })
    return raw

def _hog_person_detection(frame_gray, cam):
    """Reserva antiga: HOG só enxerga pessoa. Devolve detecção ou None."""
    hog = get_hog()
    if hog is None:
        return None
    _, hit, scale = SENSITIVITY.get(cam.get("sensitivity") or "media",
                                    SENSITIVITY["media"])
    region = crop_area(frame_gray, cam.get("area") or "tela")
    y0, y1 = crop_bounds(cam.get("area") or "tela")
    rects, weights = hog.detectMultiScale(
        region, winStride=(8, 8), padding=(8, 8), scale=scale,
        hitThreshold=hit, groupThreshold=2)
    if len(rects) == 0:
        return None
    best = int(np.argmax(weights)) if len(weights) else 0
    x, y, w, h = [float(v) for v in rects[best]]
    rh, rw = region.shape[:2]
    weight = float(weights[best]) if len(weights) else 0.5
    # Peso do HOG não é probabilidade; converte de forma suave só para
    # exibição/ordenação (o painel mostra como confiança aproximada).
    confidence = 1.0 / (1.0 + float(np.exp(-weight)))
    return {"kind": "pessoa", "label": "Pessoa",
            "confidence": round(confidence, 4),
            "box": [round(x / rw, 4), round(y0 + (y / rh) * (y1 - y0), 4),
                    round(w / rw, 4), round((h / rh) * (y1 - y0), 4)]}

def detect_objects(frame_bgr, cam):
    """Detecções dos tipos ligados na câmera, maior confiança primeiro.

    frame_bgr: quadro colorido (numpy HxWx3). Sem modelo: reserva HOG,
    só pessoa (e só se pessoa estiver ligada na câmera)."""
    if not HAS_CV2 or frame_bgr is None:
        return []
    if not any(kind_enabled(cam, k) for k in DETECTION_KINDS):
        return []
    try:
        raw = _dnn_raw_detections(frame_bgr, cam)
    except Exception as exc:
        log("Detecção: modelo falhou na análise (%s); reserva HOG" % exc)
        raw = None
        with _dnn_lock:
            _dnn_state["ok"] = False
            _dnn_state["error"] = str(exc)[:200]
    if raw is not None:
        return filter_detections(raw, cam)
    if not kind_enabled(cam, "pessoa"):
        return []
    gray = frame_bgr if len(frame_bgr.shape) == 2 else cv2.cvtColor(
        frame_bgr, cv2.COLOR_BGR2GRAY)
    det = _hog_person_detection(gray, cam)
    return [det] if det else []

def detect_person(frame_gray, cam):
    """Compatibilidade: True se o HOG encontrar uma pessoa."""
    if not HAS_CV2:
        return False
    return _hog_person_detection(frame_gray, cam) is not None

def motion_fraction(prev, cur, cam):
    a = crop_area(prev, cam.get("area") or "tela")
    b = crop_area(cur, cam.get("area") or "tela")
    diff = cv2.absdiff(a, b)
    _, mask = cv2.threshold(diff, 25, 255, cv2.THRESH_BINARY)
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((3, 3), np.uint8))
    return float(np.count_nonzero(mask)) / float(mask.size)

_KIND_COLORS = {"pessoa": (0, 180, 0), "carro": (255, 140, 0),
                "animal": (200, 0, 200)}  # BGR
_DRAW_LABEL = {"Ônibus": "Onibus", "Caminhão": "Caminhao",
               "Pássaro": "Passaro"}

def annotate_snapshot(path, detection):
    """Desenha quadradinho + rótulo na foto do alerta (se houver caixa)."""
    if not HAS_CV2 or not detection or not detection.get("box"):
        return False
    try:
        img = cv2.imread(path)
        if img is None:
            return False
        h, w = img.shape[:2]
        x, y, bw, bh = detection["box"]
        x1, y1 = int(x * w), int(y * h)
        x2, y2 = int((x + bw) * w), int((y + bh) * h)
        color = _KIND_COLORS.get(detection.get("kind"), (0, 180, 0))
        thickness = max(2, w // 320)
        cv2.rectangle(img, (x1, y1), (x2, y2), color, thickness)
        label = _DRAW_LABEL.get(detection.get("label") or "",
                                detection.get("label") or "")
        confidence = detection.get("confidence") or 0
        text = "%s %d%%" % (label, round(confidence * 100)) if confidence else label
        font = cv2.FONT_HERSHEY_SIMPLEX
        scale = max(0.6, w / 900.0)
        (tw, th), _base = cv2.getTextSize(text, font, scale, thickness)
        ty = max(th + 6, y1)
        cv2.rectangle(img, (x1, ty - th - 6), (x1 + tw + 8, ty + 2),
                      color, -1)
        cv2.putText(img, text, (x1 + 4, ty - 3), font, scale,
                    (255, 255, 255), thickness, cv2.LINE_AA)
        return bool(cv2.imwrite(path, img,
                                [cv2.IMWRITE_JPEG_QUALITY, 88]))
    except Exception:
        return False

def take_snapshot(cam, out_path, timeout=20):
    cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin", "-y"]
    cmd += ffmpeg_input_args(cam, "record")
    cmd += ["-frames:v", "1", "-q:v", "3", out_path]
    try:
        result = subprocess.run(cmd, timeout=timeout,
                                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        return result.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 0
    except Exception:
        return False

# --------------------------------------------------------------------------
# Redescoberta automática: achar a câmera sozinho se o IP mudar (v1.1)
#
# O container roda em rede bridge, então não enxerga os MACs da LAN.
# A identidade é confirmada pelas credenciais/caminho cadastrados
# (snapshot leve) e, quando acessível, pelo número de série ONVIF
# (GetDeviceInformation). IPs de outras câmeras cadastradas nunca são
# roubados; se mais de um candidato aceitar as credenciais e não houver
# série ONVIF para desambiguar (ex.: mesma senha em várias câmeras),
# o IP NÃO é trocado e o painel avisa para o Diego confirmar.
# --------------------------------------------------------------------------
_rediscovery_lock = threading.Lock()
_rediscovery_last_attempt = {}   # cam_id -> epoch da última tentativa
_rediscovery_in_progress = set()
_device_id_last_try = {}         # cam_id -> epoch da última consulta ONVIF

def _ipv4(host):
    try:
        addr = ipaddress.ip_address((host or "").strip())
    except ValueError:
        return None
    if addr.version != 4 or not (addr.is_private or addr.is_loopback):
        return None
    return addr

def _port_open(ip, port, timeout=0.35):
    sock = socket.socket()
    sock.settimeout(timeout)
    try:
        return sock.connect_ex((str(ip), int(port))) == 0
    except OSError:
        return False
    finally:
        sock.close()

def scan_rtsp_candidates(cam, claimed_hosts):
    """Varre a sub-rede /24 do IP cadastrado procurando a porta de vídeo.

    Concorrência baixa e timeout curto para não pesar no Umbrel nem
    inundar a rede. Exclui o IP atual e os IPs das outras câmeras.
    """
    addr = _ipv4(cam.get("host"))
    if addr is None:
        return []
    network = ipaddress.ip_network("%s/24" % addr, strict=False)
    excluded = {str(addr)} | {(h or "").strip() for h in claimed_hosts}
    targets = [str(ip) for ip in network.hosts() if str(ip) not in excluded]
    port = int(cam.get("port") or 554)
    found = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=16) as pool:
        for ip, is_open in zip(targets, pool.map(
                lambda ip: _port_open(ip, port), targets)):
            if is_open:
                found.append(ip)
    return sorted(found, key=lambda ip: int(ipaddress.ip_address(ip)))

def verify_candidate(cam, ip):
    """Confirma a identidade tirando uma foto leve com as credenciais
    e o caminho cadastrados para esta câmera. Nunca registra a senha."""
    trial = dict(cam, host=ip)
    tmp = os.path.join(DATA_DIR, "snapshots",
                       "redescoberta-cam%d.jpg" % cam["id"])
    try:
        return take_snapshot(trial, tmp, timeout=8)
    finally:
        try:
            os.remove(tmp)
        except OSError:
            pass

def _onvif_parse_device_id(xml_bytes):
    """Extrai fabricante|modelo|série da resposta GetDeviceInformation.
    Só devolve identificador se houver série/hardware id (único)."""
    try:
        root = ET.fromstring(xml_bytes)
    except ET.ParseError:
        return ""
    fields = {}
    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag in ("Manufacturer", "Model", "SerialNumber", "HardwareId") and elem.text:
            fields.setdefault(tag, elem.text.strip())
    serial = fields.get("SerialNumber") or fields.get("HardwareId") or ""
    if not serial:
        return ""
    return "|".join((fields.get("Manufacturer", ""), fields.get("Model", ""),
                     serial)).strip("|").lower()

def _onvif_request(url, username, password, use_auth, body_xml=None,
                   timeout=2):
    """POST SOAP ONVIF com WS-Security (digest; a senha nunca vai em
    texto puro no envelope, no log nem em resposta da API).
    body_xml=None mantém o comportamento original (GetDeviceInformation)."""
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    header = ""
    if use_auth and username:
        nonce = secrets.token_bytes(16)
        digest = base64.b64encode(hashlib.sha1(
            nonce + created.encode() + (password or "").encode()).digest()).decode()
        header = (
            "<s:Header><Security xmlns=\"http://docs.oasis-open.org/wss/2004/01/"
            "oasis-200401-wss-wssecurity-secext-1.0.xsd\" s:mustUnderstand=\"1\">"
            "<UsernameToken><Username>%s</Username>"
            "<Password Type=\"http://docs.oasis-open.org/wss/2004/01/"
            "oasis-200401-wss-username-token-profile-1.0#PasswordDigest\">%s</Password>"
            "<Nonce EncodingType=\"http://docs.oasis-open.org/wss/2004/01/"
            "oasis-200401-wss-soap-message-security-1.0#Base64Binary\">%s</Nonce>"
            "<Created xmlns=\"http://docs.oasis-open.org/wss/2004/01/"
            "oasis-200401-wss-wssecurity-utility-1.0.xsd\">%s</Created>"
            "</UsernameToken></Security></s:Header>"
            % (_xml_escape(username), digest,
               base64.b64encode(nonce).decode(), created))
    if body_xml is None:
        body_xml = ("<GetDeviceInformation "
                    "xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/>")
    envelope = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
        + header + "<s:Body>" + body_xml + "</s:Body></s:Envelope>"
    ).encode("utf-8")
    request = urllib.request.Request(
        url, data=envelope, method="POST",
        headers={"Content-Type": "application/soap+xml; charset=utf-8"})
    # Direto na rede local, nunca por proxy do ambiente.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as response:
        return response.read(262144)

def onvif_device_id(cam, ip):
    """Tenta ler a série ONVIF da câmera; devolve '' se não acessível.
    Sem dependência nova: SOAP montado à mão, timeouts curtos."""
    if _ipv4(ip) is None:
        return ""
    password = decrypt_text(cam.get("password_enc") or "")
    for port in (80, 8080, 8899, 5000):
        if not _port_open(ip, port, timeout=0.3):
            continue
        url = "http://%s:%d/onvif/device_service" % (ip, port)
        for use_auth in (True, False):
            try:
                device_id = _onvif_parse_device_id(_onvif_request(
                    url, cam.get("username") or "admin", password, use_auth))
            except Exception:
                continue
            if device_id:
                return device_id
    return ""

# --------------------------------------------------------------------------
# ONVIF PTZ e áudio de saída (v1.3.1, para o APK)
#
# Nem toda Yoosee aceita PTZ/áudio pelo ONVIF com as credenciais da
# Conexão NVR. Por isso a resposta é sempre honesta: supported só vira
# True quando a câmera respondeu de verdade (perfil + comando aceito,
# ou saída de áudio anunciada). Senha nunca vai para log nem resposta.
# --------------------------------------------------------------------------
ONVIF_PORTS = (80, 8080, 8899, 5000)
PTZ_DIRECTIONS = {           # (x, y) do PanTilt, velocidade moderada
    "left": (-0.5, 0.0),
    "right": (0.5, 0.0),
    "up": (0.0, 0.5),
    "down": (0.0, -0.5),
}
_PTZ_NS = "http://www.onvif.org/ver20/ptz/wsdl"
_MEDIA_NS = "http://www.onvif.org/ver10/media/wsdl"
_SCHEMA_NS = "http://www.onvif.org/ver10/schema"

def _onvif_text(xml_bytes):
    if isinstance(xml_bytes, bytes):
        return xml_bytes.decode("utf-8", "replace")
    return str(xml_bytes or "")

def _onvif_is_fault(xml_bytes):
    text = _onvif_text(xml_bytes)
    return bool(re.search(r"<(?:\w+:)?Fault[\s>]", text))

def _onvif_profile_token(xml_bytes):
    """Token do primeiro perfil ONVIF, ou '' (fault/sem perfil)."""
    text = _onvif_text(xml_bytes)
    if _onvif_is_fault(text):
        return ""
    m = re.search(r"<(?:\w+:)?Profiles?\b[^>]*\btoken\s*=\s*\"([^\"]+)\"",
                  text)
    return m.group(1) if m else ""

def _onvif_call(requester, url, username, password, use_auth, body_xml):
    """Chama o transporte ONVIF; devolve bytes ou None em qualquer falha
    (sem logar exceção, que poderia trazer detalhes da conexão)."""
    try:
        return requester(url, username, password, use_auth, body_xml)
    except Exception:
        return None

def _onvif_endpoint(cam, requester=None, port_checker=None):
    """Acha (porta, use_auth, token) de um perfil ONVIF da câmera.

    Tenta as portas candidatas (só as abertas) e os caminhos
    /onvif/device_service e /onvif/ptz_service para o GetProfiles,
    com e sem WS-Security, como já fazia a leitura da série.
    Devolve None se nada responder com um perfil."""
    host = (cam.get("host") or "").strip()
    if _ipv4(host) is None:
        return None
    requester = requester or _onvif_request
    port_checker = port_checker or _port_open
    username = cam.get("username") or "admin"
    password = decrypt_text(cam.get("password_enc") or "")
    body = '<GetProfiles xmlns="%s"/>' % _MEDIA_NS
    for port in ONVIF_PORTS:
        try:
            if not port_checker(host, port, timeout=0.3):
                continue
        except Exception:
            continue
        for path in ("/onvif/device_service", "/onvif/ptz_service"):
            url = "http://%s:%d%s" % (host, port, path)
            for use_auth in (True, False):
                token = _onvif_profile_token(_onvif_call(
                    requester, url, username, password, use_auth, body))
                if token:
                    return port, use_auth, token
    return None

def _ptz_command(cam, port, use_auth, body_xml, requester):
    """Envia um comando PTZ (ptz_service, com device_service de reserva).
    True só se a câmera responder sem Fault SOAP."""
    host = (cam.get("host") or "").strip()
    username = cam.get("username") or "admin"
    password = decrypt_text(cam.get("password_enc") or "")
    for path in ("/onvif/ptz_service", "/onvif/device_service"):
        url = "http://%s:%d%s" % (host, port, path)
        resp = _onvif_call(requester, url, username, password,
                           use_auth, body_xml)
        if resp is not None and not _onvif_is_fault(resp):
            return True
    return False

def ptz_camera(cam, direction, requester=None, port_checker=None,
               sleeper=None):
    """Gira a câmera via ONVIF PTZ: ContinuousMove curto (~0,6 s) + Stop.
    direction='stop' manda só o Stop. Nunca finge suporte."""
    direction = str(direction or "").strip().lower()
    if direction not in PTZ_DIRECTIONS and direction != "stop":
        return {"ok": False, "supported": False,
                "message": "Direção inválida: use left, right, up, down "
                           "ou stop."}
    if not cam or not (cam.get("host") or "").strip():
        return {"ok": False, "supported": False,
                "message": "Esta câmera ainda não foi cadastrada, então "
                           "não dá para girar."}
    requester = requester or _onvif_request
    sleeper = sleeper or time.sleep
    found = _onvif_endpoint(cam, requester, port_checker)
    if not found:
        return {"ok": False, "supported": False,
                "message": "Esta câmera não aceitou girar pelo ONVIF "
                           "(não respondeu ao controle de giro). Se ela "
                           "gira no app Yoosee, continue girando por lá."}
    port, use_auth, token = found
    token_xml = _xml_escape(token, {'"': "&quot;"})
    stop_body = ('<Stop xmlns="%s"><ProfileToken>%s</ProfileToken>'
                 "<PanTilt>true</PanTilt><Zoom>true</Zoom></Stop>"
                 % (_PTZ_NS, token_xml))
    if direction == "stop":
        if _ptz_command(cam, port, use_auth, stop_body, requester):
            return {"ok": True, "supported": True,
                    "message": "Comando de parar enviado para a câmera."}
        return {"ok": False, "supported": False,
                "message": "Esta câmera não aceitou girar pelo ONVIF "
                           "(recusou o comando de parar)."}
    x, y = PTZ_DIRECTIONS[direction]
    move_body = ('<ContinuousMove xmlns="%s"><ProfileToken>%s</ProfileToken>'
                 '<Velocity><PanTilt xmlns="%s" x="%.2f" y="%.2f"/>'
                 "</Velocity></ContinuousMove>"
                 % (_PTZ_NS, token_xml, _SCHEMA_NS, x, y))
    if not _ptz_command(cam, port, use_auth, move_body, requester):
        return {"ok": False, "supported": False,
                "message": "Esta câmera não aceitou girar pelo ONVIF "
                           "(recusou o comando de giro). Se ela gira no "
                           "app Yoosee, continue girando por lá."}
    sleeper(0.6)
    # Stop é a rede de segurança para a câmera não girar sem parar;
    # se ele falhar, avisamos em vez de esconder.
    stopped = _ptz_command(cam, port, use_auth, stop_body, requester)
    log("Câmera %d: giro ONVIF (%s) aceito" % (cam.get("id") or 0, direction))
    if not stopped:
        return {"ok": True, "supported": True,
                "message": "A câmera aceitou girar, mas não confirmou o "
                           "comando de parar. Se ela continuar girando, "
                           "toque em parar ou confira no app Yoosee."}
    return {"ok": True, "supported": True,
            "message": "A câmera aceitou o comando de girar."}

def talk_test_camera(cam, requester=None, port_checker=None):
    """Verifica se a câmera anuncia saída de áudio (falar de volta) via
    ONVIF. Não envia áudio nenhum e não finge sucesso: sem confirmação,
    supported=False."""
    if not cam or not (cam.get("host") or "").strip():
        return {"ok": False, "supported": False,
                "message": "Esta câmera ainda não foi cadastrada, então "
                           "falar por ela não está disponível."}
    host = (cam.get("host") or "").strip()
    if _ipv4(host) is None:
        return {"ok": False, "supported": False,
                "message": "Não deu para confirmar áudio de saída nesta "
                           "câmera, então falar por ela não está "
                           "disponível/testado."}
    requester = requester or _onvif_request
    port_checker = port_checker or _port_open
    username = cam.get("username") or "admin"
    password = decrypt_text(cam.get("password_enc") or "")
    queries = (
        '<GetAudioOutputs xmlns="%s"/>' % _MEDIA_NS,
        '<GetProfiles xmlns="%s"/>' % _MEDIA_NS,
    )
    for port in ONVIF_PORTS:
        try:
            if not port_checker(host, port, timeout=0.3):
                continue
        except Exception:
            continue
        for path in ("/onvif/device_service", "/onvif/ptz_service"):
            url = "http://%s:%d%s" % (host, port, path)
            for use_auth in (True, False):
                saw_valid = False
                for body in queries:
                    resp = _onvif_call(requester, url, username, password,
                                       use_auth, body)
                    if resp is None or _onvif_is_fault(resp):
                        continue
                    text = _onvif_text(resp)
                    if ("GetAudioOutputsResponse" in text
                            or "GetProfilesResponse" in text):
                        saw_valid = True
                    # Saída de áudio anunciada de verdade: elemento
                    # AudioOutputs com token, ou perfil com
                    # AudioOutputConfiguration. Só microfone
                    # (AudioEncoder/AudioSource) não conta como falar.
                    if (re.search(r"<(?:\w+:)?AudioOutputs\b[^>]*\btoken\s*=",
                                  text)
                            or re.search(r"<(?:\w+:)?AudioOutputConfiguration\b",
                                         text)):
                        return {"ok": True, "supported": True,
                                "message": "A câmera anuncia saída de "
                                           "áudio pelo ONVIF, mas falar "
                                           "por ela ainda não foi testado "
                                           "nesta câmera."}
                if saw_valid:
                    # A câmera respondeu ONVIF neste endereço, mas não
                    # anunciou saída de áudio: resposta conclusiva o
                    # bastante, sem varrer o resto à toa.
                    return {"ok": False, "supported": False,
                            "message": "Não deu para confirmar áudio de "
                                       "saída nesta câmera, então falar "
                                       "por ela não está "
                                       "disponível/testado."}
    return {"ok": False, "supported": False,
            "message": "Não deu para confirmar áudio de saída nesta "
                       "câmera, então falar por ela não está "
                       "disponível/testado."}

def _set_ip_notice(cam_id, notice, updated_at=None):
    with _db_lock, db() as c:
        if updated_at is None:
            c.execute("UPDATE cameras SET ip_notice=? WHERE id=?", (notice, cam_id))
        else:
            c.execute("UPDATE cameras SET ip_notice=?, ip_updated_at=? WHERE id=?",
                      (notice, updated_at, cam_id))

def learn_device_id(cam, getter=None):
    """Guarda a série ONVIF da câmera enquanto ela está no IP certo,
    para desambiguar uma futura troca de IP. Não sobrescreve série
    já conhecida."""
    if cam.get("device_id") or _ipv4(cam.get("host")) is None:
        return cam.get("device_id") or ""
    getter = getter or onvif_device_id
    try:
        device_id = getter(cam, (cam.get("host") or "").strip())
    except Exception:
        device_id = ""
    if device_id:
        with _db_lock, db() as c:
            c.execute("UPDATE cameras SET device_id=? WHERE id=? AND device_id=''",
                      (device_id, cam["id"]))
        log("Câmera %d: identidade ONVIF guardada para redescoberta" % cam["id"])
    return device_id

def rediscover_camera(cam_id, now=None, force=False, scanner=None,
                      verifier=None, device_id_getter=None):
    """Procura a câmera na sub-rede se o IP cadastrado parou de responder.

    Devolve um dict com status: disabled, invalid_host, in_progress,
    skipped_interval, current_ok, updated, ambiguous ou not_found.
    """
    settings = get_settings()
    if not settings.get("auto_rediscover", True):
        return {"status": "disabled"}
    cam = get_camera(cam_id)
    if not cam or _ipv4(cam.get("host")) is None:
        return {"status": "invalid_host"}
    now = time.time() if now is None else now
    interval = max(1, int(settings.get("rediscover_interval_minutes") or 10)) * 60
    if not force and now - _rediscovery_last_attempt.get(cam_id, 0) < interval:
        return {"status": "skipped_interval"}
    if not _rediscovery_lock.acquire(blocking=False):
        return {"status": "in_progress"}
    _rediscovery_in_progress.add(cam_id)
    _rediscovery_last_attempt[cam_id] = now
    scanner = scanner or scan_rtsp_candidates
    verifier = verifier or verify_candidate
    getter = device_id_getter or onvif_device_id
    old_host = (cam.get("host") or "").strip()
    try:
        # Confirma que o IP atual realmente falhou antes de varrer:
        # evita trocar por engano numa falha passageira.
        try:
            current_ok = bool(verifier(cam, old_host))
        except Exception:
            current_ok = False
        if current_ok:
            learn_device_id(cam, getter)
            if (cam.get("ip_notice") or "").startswith(("Não encontrei", "Encontrei mais")):
                _set_ip_notice(cam_id, "")
            return {"status": "current_ok", "host": old_host}
        claimed = {(c.get("host") or "").strip()
                   for c in get_cameras() if c["id"] != cam_id}
        claimed.discard("")
        log("Câmera %d: IP %s não respondeu; procurando a câmera na rede local"
            % (cam_id, old_host))
        candidates = [ip for ip in scanner(cam, claimed)
                      if ip != old_host and ip not in claimed and _ipv4(ip)]
        candidates = sorted(set(candidates),
                            key=lambda ip: int(ipaddress.ip_address(ip)))[:12]
        passed = []
        for ip in candidates:
            try:
                ok = bool(verifier(cam, ip))
            except Exception:
                ok = False
            if ok:
                try:
                    device_id = getter(cam, ip) or ""
                except Exception:
                    device_id = ""
                passed.append((ip, device_id))
        stored_id = cam.get("device_id") or ""
        chosen = None
        if stored_id:
            matches = [(ip, did) for ip, did in passed if did == stored_id]
            if len(matches) == 1:
                chosen = matches[0]
            elif len(passed) == 1 and not passed[0][1]:
                chosen = passed[0]  # único candidato; série não acessível
        elif len(passed) == 1:
            chosen = passed[0]
        when = datetime.now().strftime("%d/%m/%Y às %H:%M")
        if chosen:
            new_host, device_id = chosen
            notice = ("IP atualizado automaticamente de %s para %s em %s."
                      % (old_host, new_host, when))
            with _db_lock, db() as c:
                c.execute(
                    "UPDATE cameras SET host=?, device_id=?, ip_notice=?, "
                    "ip_updated_at=? WHERE id=?",
                    (new_host, device_id or stored_id, notice,
                     datetime.now().isoformat(timespec="seconds"), cam_id))
            log("Câmera %d: %s" % (cam_id, notice))
            return {"status": "updated", "old_host": old_host, "host": new_host}
        if len(passed) > 1:
            ips = ", ".join(ip for ip, _did in passed)
            notice = ("Encontrei mais de uma câmera que aceita a senha desta "
                      "(%s) em %s, então não troquei o IP sozinho para não "
                      "confundir as câmeras. Confira qual é o IP certo e "
                      "ajuste em Editar câmera. Dica: senhas diferentes em "
                      "cada câmera evitam essa dúvida." % (ips, when))
            _set_ip_notice(cam_id, notice)
            log("Câmera %d: redescoberta ambígua (%s); IP mantido em %s"
                % (cam_id, ips, old_host))
            return {"status": "ambiguous", "candidates": [ip for ip, _ in passed]}
        notice = ("Não encontrei esta câmera na rede em %s. Vou tentar de "
                  "novo mais tarde; se ela estiver desligada ou fora do "
                  "Wi-Fi, religue e aguarde." % when)
        _set_ip_notice(cam_id, notice)
        log("Câmera %d: câmera não encontrada na rede; IP mantido em %s"
            % (cam_id, old_host))
        return {"status": "not_found"}
    finally:
        _rediscovery_in_progress.discard(cam_id)
        _rediscovery_lock.release()

def maybe_schedule_rediscovery(cam_id, reason="", force=False):
    """Agenda a redescoberta em segundo plano, respeitando o liga/desliga,
    o intervalo mínimo e uma varredura por vez."""
    settings = get_settings()
    if not settings.get("auto_rediscover", True):
        return False
    cam = get_camera(cam_id)
    if not cam or _ipv4(cam.get("host")) is None:
        return False
    interval = max(1, int(settings.get("rediscover_interval_minutes") or 10)) * 60
    if cam_id in _rediscovery_in_progress:
        return False
    if not force and time.time() - _rediscovery_last_attempt.get(cam_id, 0) < interval:
        return False
    def run():
        try:
            rediscover_camera(cam_id, force=force)
        except Exception as exc:
            log("Câmera %d: redescoberta falhou (%s)" % (cam_id, exc))
    threading.Thread(target=run, daemon=True).start()
    return True

def rediscovery_monitor_loop():
    """Vigia leve: se a porta da câmera parar de responder, agenda a
    redescoberta (no máximo a cada intervalo configurado). Enquanto a
    câmera está no IP certo, tenta guardar a série ONVIF uma vez por hora.
    Nunca varre a rede continuamente."""
    while True:
        try:
            if get_settings().get("auto_rediscover", True):
                for cam in get_cameras():
                    host = (cam.get("host") or "").strip()
                    if _ipv4(host) is None:
                        continue
                    if _port_open(host, int(cam.get("port") or 554), timeout=0.5):
                        if (not cam.get("device_id")
                                and time.time() - _device_id_last_try.get(cam["id"], 0) > 3600):
                            _device_id_last_try[cam["id"]] = time.time()
                            learn_device_id(cam)
                    elif cam.get("alert") or cam.get("rec_event") or cam.get("rec24"):
                        maybe_schedule_rediscovery(cam["id"], "monitor")
        except Exception as exc:
            log("Monitor de IP: %s" % exc)
        time.sleep(60)

def build_event_clip(cam, event_time, settings, kind="pessoa"):
    """Monta o clipe do evento a partir do buffer (antes + depois)."""
    cam_id = cam["id"]
    before = int(settings["seconds_before"])
    after = int(settings["seconds_after"])
    buf_dir = os.path.join(DATA_DIR, "buffer", "cam%d" % cam_id)
    start = event_time - timedelta(seconds=before)
    end = event_time + timedelta(seconds=after)
    # Espera os segundos depois E o segmento do buffer fechar (um segmento
    # ainda aberto não tem o índice do MP4 e quebraria a junção).
    deadline = time.time() + after + 30
    while time.time() < deadline:
        starts = []
        if os.path.isdir(buf_dir):
            for name in os.listdir(buf_dir):
                try:
                    starts.append(datetime.strptime(name, "%Y-%m-%d_%H-%M-%S.mp4"))
                except ValueError:
                    pass
        if starts and max(starts) > end:
            break
        time.sleep(2)
    segments = []
    if os.path.isdir(buf_dir):
        names = sorted(os.listdir(buf_dir))
        for name in names[:-1]:  # o último pode ainda estar aberto
            try:
                seg_start = datetime.strptime(name, "%Y-%m-%d_%H-%M-%S.mp4")
            except ValueError:
                continue
            seg_end = seg_start + timedelta(seconds=10)
            if seg_end >= start and seg_start <= end:
                segments.append(os.path.join(buf_dir, name))
    if not segments:
        return ""
    out_dir = os.path.join(DATA_DIR, "events", "cam%d" % cam_id)
    os.makedirs(out_dir, exist_ok=True)
    # Tipo no nome do arquivo: o alerta pelo Drive já diz o que foi
    # (ex.: 2026-12-25_10-00-00-pessoa.mp4, -carro, -animal).
    suffix = kind if kind in DETECTION_KINDS else "pessoa"
    out_path = os.path.join(
        out_dir, event_time.strftime("%Y-%m-%d_%H-%M-%S") + "-" + suffix + ".mp4")
    list_path = out_path + ".txt"
    with open(list_path, "w") as f:
        for seg in segments:
            f.write("file '%s'\n" % seg.replace("'", "'\\''"))
    cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin", "-y",
           "-f", "concat", "-safe", "0", "-i", list_path,
           "-c", "copy", "-movflags", "+faststart", out_path]
    try:
        result = subprocess.run(cmd, timeout=120, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        ok = result.returncode == 0 and os.path.exists(out_path) and os.path.getsize(out_path) > 0
    except Exception:
        ok = False
    try:
        os.remove(list_path)
    except OSError:
        pass
    return os.path.relpath(out_path, DATA_DIR) if ok else ""

def register_event(cam, settings, detection=None):
    cam_id = cam["id"]
    now = datetime.now()
    detection = detection or {"kind": "pessoa", "label": "Pessoa",
                              "confidence": 0, "box": None}
    kind = detection.get("kind") if detection.get("kind") in DETECTION_KINDS else "pessoa"
    label = str(detection.get("label") or "Pessoa")
    try:
        confidence = min(1.0, max(0.0, float(detection.get("confidence") or 0)))
    except (TypeError, ValueError):
        confidence = 0.0
    box = detection.get("box")
    snap_rel = ""
    snap_dir = os.path.join(DATA_DIR, "snapshots", "cam%d" % cam_id)
    os.makedirs(snap_dir, exist_ok=True)
    snap_path = os.path.join(
        snap_dir, now.strftime("%Y-%m-%d_%H-%M-%S") + "-" + kind + ".jpg")
    if take_snapshot(cam, snap_path):
        annotate_snapshot(snap_path, detection)
        snap_rel = os.path.relpath(snap_path, DATA_DIR)
    with _db_lock, db() as c:
        cur = c.execute(
            "INSERT INTO events(camera_id,created_at,snapshot,kind,label,"
            "confidence,box) VALUES(?,?,?,?,?,?,?)",
            (cam_id, now.isoformat(timespec="seconds"), snap_rel, kind,
             label, confidence,
             json.dumps(box) if box else ""))
        event_id = cur.lastrowid
    log("Câmera %d: %s detectado(a) (evento %d, confiança %.0f%%)"
        % (cam_id, label.lower(), event_id, confidence * 100))
    if cam.get("rec_event"):
        def finish():
            clip_rel = build_event_clip(cam, now, settings, kind)
            with _db_lock, db() as c:
                c.execute("UPDATE events SET clip=? WHERE id=?", (clip_rel, event_id))
            maybe_enqueue_drive_event(event_id)
        threading.Thread(target=finish, daemon=True).start()
    else:
        maybe_enqueue_drive_event(event_id)
    return event_id

_detection_semaphore = threading.Semaphore(1)
_detection_slots = {"n": 1}

def detection_loop(cam_id):
    """Um laço por câmera; o semáforo limita quantas analisam ao mesmo tempo."""
    width, height = 320, 180
    frame_size = width * height * 3  # colorido (BGR): o modelo precisa de cor
    while True:
        cam = get_camera(cam_id)
        settings = get_settings()
        if (not cam or not (cam.get("host") or "").strip() or not cam.get("alert")
                or not any(kind_enabled(cam, k) for k in DETECTION_KINDS)
                or not schedule_active(cam.get("schedule")) or not HAS_CV2):
            time.sleep(10)
            continue
        # Ajusta o número de câmeras analisando simultaneamente
        wanted = max(1, int(settings["max_detection_cameras"]))
        if wanted != _detection_slots["n"]:
            _detection_slots["n"] = wanted
            globals()["_detection_semaphore"] = threading.Semaphore(wanted)
        fps = max(1, min(5, int(settings["detection_fps"])))
        cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin"]
        cmd += ffmpeg_input_args(cam, "detect")
        cmd += ["-an", "-vf", "fps=%d,scale=%d:%d" % (fps, width, height),
                "-pix_fmt", "bgr24", "-f", "rawvideo", "-"]
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            prev = None
            frames = 0
            last_event = {}  # espera entre alertas por tipo (anti-spam)
            cooldown = int(settings["event_cooldown_seconds"])
            motion_limit = SENSITIVITY.get(cam.get("sensitivity") or "media",
                                           SENSITIVITY["media"])[0]
            while True:
                raw = proc.stdout.read(frame_size)
                if len(raw) < frame_size:
                    break
                frames += 1
                frame = np.frombuffer(raw, dtype=np.uint8).reshape(
                    (height, width, 3))
                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                if prev is not None:
                    frac = motion_fraction(prev, gray, cam)
                    now_ts = time.time()
                    ready = [k for k in DETECTION_KINDS
                             if kind_enabled(cam, k)
                             and now_ts - last_event.get(k, 0.0) >= cooldown]
                    if frac >= motion_limit and ready:
                        with _detection_semaphore:
                            fresh_cam = get_camera(cam_id)
                            for det in detect_objects(frame, fresh_cam):
                                if det["kind"] in ready:
                                    last_event[det["kind"]] = time.time()
                                    register_event(fresh_cam, get_settings(),
                                                   det)
                                    break
                prev = gray
                # Reavalia a configuração a cada ~30 s sem derrubar o fluxo
                if int(time.time()) % 30 == 0:
                    fresh = get_camera(cam_id)
                    if (not fresh.get("alert")
                            or fresh.get("host") != cam.get("host")
                            or not schedule_active(fresh.get("schedule"))):
                        break
        except Exception as exc:
            log("Câmera %d: detecção interrompida (%s)" % (cam_id, exc))
        finally:
            if proc is not None and frames == 0:
                maybe_schedule_rediscovery(cam_id, "deteccao")
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
        time.sleep(5)  # espera antes de reconectar (câmera fora do ar etc.)

# --------------------------------------------------------------------------
# Espaço em disco, retenção e limpeza
# --------------------------------------------------------------------------
def recordings_usage():
    total = 0
    files = []
    for base in ("recordings", "events"):
        root = os.path.join(DATA_DIR, base)
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                # Fotos da campainha (events/doorbell/...) contam no limite.
                if name.endswith(".mp4") or (
                        name.endswith(".jpg") and os.sep + "doorbell" + os.sep
                        in dirpath + os.sep):
                    path = os.path.join(dirpath, name)
                    try:
                        size = os.path.getsize(path)
                        mtime = os.path.getmtime(path)
                    except OSError:
                        continue
                    total += size
                    files.append((mtime, path, size))
    files.sort()
    return total, files

def is_protected(path):
    rel = os.path.relpath(path, DATA_DIR)
    with db() as c:
        row = c.execute("SELECT protected FROM recordings_meta WHERE path=?",
                        (rel,)).fetchone()
        if row and row["protected"]:
            return True
        row = c.execute("SELECT protected FROM events WHERE clip=? OR snapshot=?",
                        (rel, rel)).fetchone()
        return bool(row and row["protected"])

def cleanup_once():
    settings = get_settings()
    cameras = {c["id"]: c for c in get_cameras()}
    now = time.time()
    total, files = recordings_usage()
    limit = float(settings["storage_limit_gb"]) * 1e9
    deleted = 0
    for mtime, path, size in files:
        rel = os.path.relpath(path, DATA_DIR)
        m = re.match(r"(?:recordings|events)/cam(\d+)/", rel)
        retention = cameras.get(int(m.group(1)), {}).get("retention_days", 15) if m else 30
        too_old = mtime < now - int(retention) * 86400
        over_quota = settings["auto_delete_old"] and total > limit
        if (too_old or over_quota) and not is_protected(path):
            try:
                os.remove(path)
                total -= size
                deleted += 1
            except OSError:
                pass
    if deleted:
        log("Limpeza: %d gravação(ões) antiga(s) apagada(s)" % deleted)
    return total

def cleanup_loop():
    while True:
        try:
            cleanup_once()
        except Exception as exc:
            log("Limpeza: %s" % exc)
        time.sleep(3600)

def disk_status():
    settings = get_settings()
    used, _files = recordings_usage()
    try:
        free = shutil.disk_usage(DATA_DIR).free
    except OSError:
        free = 0
    limit = float(settings["storage_limit_gb"]) * 1e9
    return {
        "recordings_gb": round(used / 1e9, 2),
        "limit_gb": settings["storage_limit_gb"],
        "disk_free_gb": round(free / 1e9, 2),
        "warning": bool(settings["space_warning"] and (used > 0.9 * limit or free < 2e9)),
    }

# --------------------------------------------------------------------------
# Google Drive via rclone (configurado pelo próprio Diego)
# --------------------------------------------------------------------------
def rclone_configured():
    return os.path.exists(RCLONE_CONF) and os.path.getsize(RCLONE_CONF) > 0

def rclone_run(args, timeout=600):
    env = dict(os.environ, RCLONE_CONFIG=RCLONE_CONF)
    return subprocess.run([RCLONE] + args, timeout=timeout, env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)

# --- Assistente fácil de conexão (v1.3) -----------------------------------
# Diego cria a própria chave no Google Cloud uma vez (a chave compartilhada
# do rclone bateu o limite de login do Google) e cola ID + chave secreta
# SÓ aqui no painel. O painel gera o link de autorização, Diego autoriza
# na tela do Google, cola de volta o endereço da página final (que dá erro
# de conexão, como esperado) e o painel troca o código pelo token e grava
# o rclone.conf sozinho. Segredo, código e token nunca vão para log nem
# voltam para a interface.
GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_REDIRECT_URI = "http://127.0.0.1:53682/"
GOOGLE_DRIVE_SCOPE = "https://www.googleapis.com/auth/drive"
_oauth_pending = {"state": "", "expires": 0.0}
_oauth_lock = threading.Lock()

def _clean_credential(value):
    # Remove espaços/quebras que vêm junto ao copiar e colar.
    return re.sub(r"\s+", "", str(value or ""))

def validate_client_credentials(client_id, client_secret):
    """Valida ID/chave colados; devolve (id, segredo) limpos ou ValueError
    com mensagem amigável em português (sem mostrar os valores)."""
    cid = _clean_credential(client_id)
    secret = _clean_credential(client_secret)
    if not cid:
        raise ValueError("Cole o ID do cliente (o código comprido que "
                         "termina em .apps.googleusercontent.com).")
    if not secret:
        raise ValueError("Cole a chave secreta do cliente (ela aparece "
                         "junto do ID quando você cria a credencial).")
    if cid.startswith("GOCSPX-") or secret.endswith(
            ".apps.googleusercontent.com"):
        raise ValueError("Parece que o ID e a chave secreta estão "
                         "trocados: o ID é o código comprido que termina "
                         "em .apps.googleusercontent.com e a chave secreta "
                         "costuma começar com GOCSPX-.")
    if not re.fullmatch(r"[A-Za-z0-9._-]+\.apps\.googleusercontent\.com",
                        cid):
        raise ValueError("O ID do cliente não parece completo: ele é um "
                         "código comprido que termina em "
                         ".apps.googleusercontent.com. Copie ele inteiro "
                         "da página Credenciais do Google Cloud e cole de "
                         "novo, sem cortar o começo nem o fim.")
    if len(secret) < 10:
        raise ValueError("A chave secreta parece incompleta. Copie ela "
                         "inteira da página Credenciais e cole de novo.")
    return cid, secret

def build_google_auth_url(client_id, state):
    params = {
        "client_id": client_id,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "response_type": "code",
        "scope": GOOGLE_DRIVE_SCOPE,
        "access_type": "offline",
        "prompt": "consent",
        "state": state,
    }
    return GOOGLE_AUTH_URL + "?" + urllib.parse.urlencode(params)

def translate_google_error(error):
    messages = {
        "invalid_client": "O Google não reconheceu a chave (erro "
                          "invalid_client). Confira se o ID do cliente foi "
                          "copiado inteiro da página Credenciais — ele "
                          "termina em .apps.googleusercontent.com — e se a "
                          "chave secreta é a do mesmo cliente. Depois "
                          "autorize de novo.",
        "unauthorized_client": "O Google recusou esta chave. Confira se a "
                               "credencial criada é do tipo App para "
                               "computador (Desktop) e autorize de novo.",
        "redirect_uri_mismatch": "A credencial criada não é do tipo certo. "
                                 "Crie uma nova credencial do tipo App "
                                 "para computador (Desktop) e use o ID e a "
                                 "chave dela.",
        "access_denied": "A autorização foi cancelada na tela do Google. "
                         "Toque em Autorizar no Google e permita o acesso "
                         "para conectar.",
        "invalid_grant": "O código de autorização expirou ou já foi usado. "
                         "Toque em Autorizar no Google, autorize de novo e "
                         "cole o endereço novo logo em seguida.",
        "invalid_request": "O Google achou o pedido incompleto. Autorize "
                           "de novo e cole o endereço inteiro da página "
                           "final.",
        "org_internal": "A conta usada não pode autorizar este app. Entre "
                        "com a sua conta pessoal do Google e autorize de "
                        "novo.",
    }
    return messages.get(str(error or ""), "O Google recusou a conexão "
                        "(erro %s). Confira a chave colada e autorize de "
                        "novo." % (str(error or "desconhecido")[:40]))

def extract_oauth_return(text):
    """Extrai (code, state) do endereço colado da página final do Google
    ou de um código colado sozinho. ValueError com mensagem amigável."""
    raw = str(text or "").strip()
    if not raw:
        raise ValueError("Cole aqui o endereço inteiro da página final do "
                         "Google (a que dá erro de conexão depois de "
                         "autorizar).")
    params = {}
    if "://" in raw or "code=" in raw or "error=" in raw:
        parsed = urllib.parse.urlparse(raw)
        for source in (parsed.query, parsed.fragment):
            for key, values in urllib.parse.parse_qs(source).items():
                if values:
                    params[key] = values[0]
        if not params and "=" in raw:
            for key, values in urllib.parse.parse_qs(
                    raw.split("?", 1)[-1]).items():
                if values:
                    params[key] = values[0]
    if params.get("error"):
        raise ValueError(translate_google_error(params["error"]))
    code = (params.get("code") or "").strip()
    if not code:
        # Código colado sozinho (sem endereço): aceita se parecer um código.
        if re.fullmatch(r"[A-Za-z0-9._\-/]{10,}", raw):
            return raw, ""
        raise ValueError("Não achei o código de autorização nesse texto. "
                         "Depois de autorizar, a página final dá erro de "
                         "conexão — copie o endereço inteiro dela, lá da "
                         "barra do navegador, e cole aqui.")
    return code, (params.get("state") or "").strip()

def exchange_code_for_token(client_id, client_secret, code):
    """Troca o código pelo token no Google. Nunca loga segredo/código."""
    token_url = os.environ.get("GOOGLE_OAUTH_TOKEN_URL",
                               "https://oauth2.googleapis.com/token")
    body = urllib.parse.urlencode({
        "code": code,
        "client_id": client_id,
        "client_secret": client_secret,
        "redirect_uri": GOOGLE_REDIRECT_URI,
        "grant_type": "authorization_code",
    }).encode("utf-8")
    request = urllib.request.Request(
        token_url, data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        with urllib.request.urlopen(request, timeout=30) as resp:
            token = json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        error = ""
        try:
            error = json.loads(exc.read().decode("utf-8")).get("error", "")
        except Exception:
            pass
        raise ValueError(translate_google_error(error))
    except Exception:
        raise ValueError("Não consegui falar com o Google para concluir a "
                         "conexão. Confira a internet do Umbrel e tente "
                         "autorizar de novo.")
    if not token.get("refresh_token"):
        raise ValueError("O Google não devolveu a permissão permanente. "
                         "Toque em Autorizar no Google e autorize de novo, "
                         "permitindo o acesso.")
    return token

def write_rclone_conf(client_id, client_secret, token, remote="gdrive"):
    """Grava a seção do remote no rclone.conf (600), preservando outras
    seções que já existam. Nunca loga os valores."""
    remote = re.sub(r"[^A-Za-z0-9_-]", "", str(remote or "")) or "gdrive"
    expires_in = int(token.get("expires_in") or 3600)
    expiry = (datetime.now(timezone.utc)
              + timedelta(seconds=expires_in)).strftime(
                  "%Y-%m-%dT%H:%M:%S.000000000Z")
    token_json = json.dumps({
        "access_token": token.get("access_token", ""),
        "token_type": token.get("token_type", "Bearer"),
        "refresh_token": token.get("refresh_token", ""),
        "expiry": expiry,
    }, separators=(",", ":"))
    section = ("[%s]\n"
               "type = drive\n"
               "client_id = %s\n"
               "client_secret = %s\n"
               "scope = drive\n"
               "token = %s\n" % (remote, client_id, client_secret,
                                  token_json))
    existing = ""
    if os.path.exists(RCLONE_CONF):
        with open(RCLONE_CONF) as f:
            existing = f.read()
    # Remove a seção antiga do mesmo remote, mantendo as outras.
    kept, skipping = [], False
    for line in existing.splitlines():
        header = re.match(r"^\s*\[([^\]]+)\]\s*$", line)
        if header:
            skipping = header.group(1).strip() == remote
        if not skipping:
            kept.append(line)
    content = "\n".join(kept).strip()
    content = (content + "\n\n" if content else "") + section
    tmp_path = RCLONE_CONF + ".tmp"
    with open(tmp_path, "w") as f:
        f.write(content)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, RCLONE_CONF)
    os.chmod(RCLONE_CONF, 0o600)
    log("Drive: conta conectada pelo assistente do painel")
    return remote

def drive_destination(settings, cam_id, filename, when=None):
    when = when or datetime.now()
    cam = get_camera(cam_id) or {}
    fallback = (settings.get("doorbell_name") or "Campainha") if cam_id == 0 \
        else ("Câmera %d" % cam_id)
    name = re.sub(r"[^\w\- ]", "", cam.get("name") or fallback).strip() or fallback
    return "%s:%s/%s/%s/%s" % (settings["drive_remote"], settings["drive_folder"],
                               name, when.strftime("%Y-%m-%d"), filename)

def drive_kind_allowed(kind, settings):
    """Quais tipos de alerta vão para o Drive (drive_send_kinds).
    Padrão 'pessoa' = comportamento antigo. 'todos' inclui carro/animal;
    'nenhum' não envia clipe de alerta (gravação 24h do modo 'tudo' segue
    a regra dela)."""
    choice = settings.get("drive_send_kinds") or "pessoa"
    if choice == "todos":
        return True
    if choice == "nenhum":
        return False
    return (kind or "pessoa") == "pessoa"

def maybe_enqueue_drive_event(event_id):
    settings = get_settings()
    if not settings["drive_enabled"]:
        return
    with db() as c:
        row = c.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
    if not row:
        return
    if row["camera_id"] == 0:
        # Campainha: o liga/desliga próprio manda (não o drive_send_kinds
        # das câmeras); vai a foto, já que não há clipe.
        if settings.get("doorbell_drive_enabled") and row["snapshot"]:
            with _db_lock, db() as c:
                c.execute("UPDATE events SET drive_status='pendente' WHERE id=?",
                          (event_id,))
        return
    if not row["clip"]:
        return
    mode = settings["drive_mode"]
    if mode == "protegidos" and not row["protected"]:
        return
    if not drive_kind_allowed(row["kind"], settings):
        return
    # modos "alertas" e "tudo" incluem o clipe do evento (tipos escolhidos)
    with _db_lock, db() as c:
        c.execute("UPDATE events SET drive_status='pendente' WHERE id=?", (event_id,))

def drive_upload(local_rel, dest):
    local = os.path.join(DATA_DIR, local_rel)
    if not os.path.exists(local):
        return False, "arquivo local não encontrado"
    result = rclone_run(["copyto", local, dest, "--retries", "3"])
    if result.returncode == 0:
        return True, ""
    tail = (result.stderr or result.stdout or "").strip().splitlines()
    return False, tail[-1][:300] if tail else "rclone falhou"

# --- Ver vídeos já guardados no Drive (v1.3.2, para o APK) ---------------
DRIVE_VIDEO_EXTS = (".mp4", ".mkv", ".mov", ".avi", ".webm", ".m4v")

def drive_browse_root(settings):
    folder = str(settings.get("drive_folder") or "").strip().strip("/")
    remote = str(settings.get("drive_remote") or "gdrive").strip().rstrip(":")
    return "%s:%s" % (remote, folder) if folder else "%s:" % remote

def validate_drive_rel_path(rel):
    """Caminho relativo dentro da pasta do Drive; None se inválido.
    Bloqueia traversal, caminho absoluto, remote embutido e não-vídeo."""
    rel = str(rel or "").strip().replace("\\", "/")
    if not rel or rel.startswith("/") or ":" in rel.split("/")[0]:
        return None
    parts = [p for p in rel.split("/") if p not in ("", ".")]
    if not parts or any(p == ".." for p in parts):
        return None
    if not parts[-1].lower().endswith(DRIVE_VIDEO_EXTS):
        return None
    return "/".join(parts)

def _drive_browse_guard(settings):
    if not settings.get("drive_browse_enabled", True):
        raise ValueError("Ver vídeos do Drive está desligado nas opções "
                         "do painel (aba Google Drive).")
    if not rclone_configured():
        raise ValueError("Google Drive ainda não conectado. Conecte na aba "
                         "Google Drive do painel para ver os vídeos.")

def list_drive_videos(limit=None):
    settings = get_settings()
    _drive_browse_guard(settings)
    if limit is None:
        limit = settings.get("drive_browse_limit", 200)
    try:
        limit = max(1, min(1000, int(limit)))
    except (TypeError, ValueError):
        limit = 200
    root = drive_browse_root(settings)
    try:
        result = rclone_run(["lsjson", "--recursive", "--files-only", root],
                            timeout=120)
    except Exception:
        raise ValueError("Não consegui falar com o Google Drive agora. "
                         "Confira a internet do Umbrel e tente de novo.")
    if result.returncode != 0:
        # Pasta ainda não existe = nenhum vídeo enviado ainda.
        err = (result.stderr or "").lower()
        if "not found" in err or "directory not found" in err:
            return []
        raise ValueError("Não consegui listar os vídeos do Google Drive. "
                         "Toque em Testar conexão na aba Google Drive.")
    try:
        entries = json.loads(result.stdout or "[]")
    except Exception:
        raise ValueError("O Google Drive respondeu de um jeito inesperado. "
                         "Tente de novo em instantes.")
    items = []
    for e in entries:
        if e.get("IsDir"):
            continue
        rel = validate_drive_rel_path(e.get("Path") or "")
        if not rel:
            continue
        parts = rel.split("/")
        size = int(e.get("Size") or 0)
        items.append({
            "path": rel,
            "name": e.get("Name") or parts[-1],
            "camera": parts[0] if len(parts) > 1 else "",
            "date": parts[1] if len(parts) > 2 else "",
            "size": size,
            "size_mb": round(size / 1e6, 1),
            "modified": e.get("ModTime") or "",
        })
    items.sort(key=lambda x: x["modified"], reverse=True)
    return items[:limit]

def drive_video_size(rel):
    """Tamanho do vídeo no Drive (para Range), ou None se não achar."""
    settings = get_settings()
    dest = drive_browse_root(settings) + "/" + rel
    try:
        result = rclone_run(["lsjson", dest], timeout=60)
        entries = json.loads(result.stdout or "[]")
    except Exception:
        return None
    if result.returncode != 0 or not entries:
        return None
    return int(entries[0].get("Size") or 0)

def drive_worker_once():
    settings = get_settings()
    if not settings["drive_enabled"] or not rclone_configured():
        return
    # Eventos pendentes
    with db() as c:
        pending = [dict(r) for r in c.execute(
            "SELECT * FROM events WHERE drive_status='pendente' AND "
            "(clip!='' OR (camera_id=0 AND snapshot!='')) ORDER BY id LIMIT 5")]
    for ev in pending:
        if ev.get("camera_id") == 0:
            if not settings.get("doorbell_drive_enabled"):
                with _db_lock, db() as c:
                    c.execute("UPDATE events SET drive_status='nao-enfileirado' "
                              "WHERE id=?", (ev["id"],))
                continue
            when = datetime.fromisoformat(ev["created_at"])
            dest = drive_destination(settings, 0,
                                     os.path.basename(ev["snapshot"]), when)
            ok, error = drive_upload(ev["snapshot"], dest)
            with _db_lock, db() as c:
                c.execute("UPDATE events SET drive_status=?, drive_error=? WHERE id=?",
                          ("enviado" if ok else "erro", error, ev["id"]))
            if ok:
                log("Drive: foto da campainha do evento %d enviada" % ev["id"])
            continue
        if not drive_kind_allowed(ev.get("kind"), settings):
            with _db_lock, db() as c:
                c.execute("UPDATE events SET drive_status='nao-enfileirado' "
                          "WHERE id=?", (ev["id"],))
            continue
        when = datetime.fromisoformat(ev["created_at"])
        dest = drive_destination(settings, ev["camera_id"],
                                 os.path.basename(ev["clip"]), when)
        ok, error = drive_upload(ev["clip"], dest)
        with _db_lock, db() as c:
            c.execute("UPDATE events SET drive_status=?, drive_error=? WHERE id=?",
                      ("enviado" if ok else "erro", error, ev["id"]))
        if ok:
            log("Drive: evento %d enviado" % ev["id"])
            if settings["drive_delete_local_after"] and not ev["protected"]:
                try:
                    os.remove(os.path.join(DATA_DIR, ev["clip"]))
                except OSError:
                    pass
    # Modo "tudo": também as gravações contínuas novas
    if settings["drive_mode"] == "tudo":
        _total, files = recordings_usage()
        sent = 0
        for _mtime, path, _size in files:
            if sent >= 3:
                break
            rel = os.path.relpath(path, DATA_DIR)
            if not rel.startswith("recordings/"):
                continue
            with db() as c:
                row = c.execute("SELECT drive_status FROM recordings_meta WHERE path=?",
                                (rel,)).fetchone()
            if row and row["drive_status"] in ("enviado", "pendente"):
                continue
            m = re.match(r"recordings/cam(\d+)/", rel)
            dest = drive_destination(settings, int(m.group(1)) if m else 0,
                                     os.path.basename(rel))
            ok, error = drive_upload(rel, dest)
            with _db_lock, db() as c:
                c.execute("INSERT OR REPLACE INTO recordings_meta(path,protected,drive_status,drive_error) "
                          "VALUES(?,COALESCE((SELECT protected FROM recordings_meta WHERE path=?),0),?,?)",
                          (rel, rel, "enviado" if ok else "erro", error))
            sent += 1
    # Retenção no Drive (apaga envios antigos da pasta do app)
    days = int(settings["drive_retention_days"] or 0)
    if days > 0:
        rclone_run(["delete", "%s:%s" % (settings["drive_remote"], settings["drive_folder"]),
                    "--min-age", "%dd" % days], timeout=300)

def drive_loop():
    while True:
        try:
            drive_worker_once()
        except Exception as exc:
            log("Drive: %s" % exc)
        time.sleep(60)

# --------------------------------------------------------------------------
# Campainha LiveHome/EKEN (v1.5.0; extração reforçada na v1.5.1)
#
# O Umbrel entra na nuvem LiveHome com uma CONTA SECUNDÁRIA (outro e-mail,
# criada por Diego no app LiveHome) para quem a conta proprietária
# compartilhou a campainha (QR ou e-mail). Assim o celular dele continua
# logado como proprietário e a sessão daqui não derruba a dele (e vice-versa;
# se alguém logar na conta secundária no celular, a nuvem manda kickout-app
# e aqui vira erro claro + espera maior antes de reconectar).
#
# Implementação própria, só biblioteca padrão (urllib + socket). As duas
# chaves do cliente (assinatura do login e login do socket) NÃO vêm no app:
# Diego envia o pacote oficial APK/XAPK/DEX baixado por ele e a extração
# acontece localmente, neste Umbrel; ou cola as chaves no painel. E-mail,
# senha da conta secundária, chaves, código QR e identificadores ficam
# cifrados (encrypt_text) em chaves próprias da tabela settings, fora de
# DEFAULT_SETTINGS, e nunca voltam para a interface (só flags has_* e
# valores mascarados) nem vão para o log.
#
# Transporte HTTP e socket são substituíveis (DOORBELL_HTTP_REQUEST /
# DOORBELL_SOCKET_FACTORY) e os relógios/delays são injetáveis, para os
# testes rodarem com nuvem simulada, sem rede.
# --------------------------------------------------------------------------
DOORBELL_API_BASE = "https://api.v2.gdxp.com/"
# Duas variantes na mesma nuvem: a do Diego é a Kement (com.eken.kement,
# app "LiveHome" v2.3.2, privacidade em /privacy_agreement/kement); a outra
# é com.eken.doorbell (Aiwit renomeado, v2.6.2). A variante detectada no
# pacote enviado fica guardada e manda nos headers; sem detecção, o padrão
# é Kement. Se o login for recusado, a outra identidade é tentada uma vez
# e a que funcionar é promovida (sem expor chave nenhuma).
DOORBELL_VARIANTS = {
    "kement": {"app_name": "Kement", "app_version": "2.3.2",
               "package": "com.eken.kement"},
    "doorbell": {"app_name": "LiveHome", "app_version": "2.6.2",
                 "package": "com.eken.doorbell"},
}
DOORBELL_DEFAULT_VARIANT = "kement"
DOORBELL_APP_VERSION = DOORBELL_VARIANTS[DOORBELL_DEFAULT_VARIANT]["app_version"]
# Identidades plausíveis do cliente (AppName/AppVersion). A variante
# Kement pode se apresentar como "Kement" ou "LiveHome" (o nome visível do
# app); a outra variante como "LiveHome" ou "Aiwit". Tentamos combinações
# ORDENADAS e LIMITADAS com as candidatas e promovemos a que funcionar.
DOORBELL_IDENTITIES = (
    {"variant": "kement", "app_name": "LiveHome", "app_version": "2.3.2"},
    {"variant": "kement", "app_name": "Kement", "app_version": "2.3.2"},
    {"variant": "doorbell", "app_name": "LiveHome", "app_version": "2.6.2"},
    {"variant": "doorbell", "app_name": "Aiwit", "app_version": "2.6.2"},
)
# Grupo do app (v1.5.5): o login é app_group/login e a sessão pode cair
# num grupo sem os aparelhos compartilhados no grupo Kement. Variações
# ordenadas de parâmetros/headers de grupo no REST e campos no canal;
# a que trouxer aparelhos é promovida e guardada cifrada.
DOORBELL_GROUP_VARIANTS = (
    {"name": "sem-grupo", "form": {}, "headers": {}, "socket": {}},
    {"name": "grupo-kement",
     "form": {"app_group": "kement", "group": "kement"},
     "headers": {"AppGroup": "kement", "X-App-Group": "kement"},
     "socket": {"app_group": "kement", "group": "kement"}},
    {"name": "pacote-kement",
     "form": {"app_id": "com.eken.kement",
              "package": "com.eken.kement",
              "bundle": "com.eken.kement"},
     "headers": {"AppPackage": "com.eken.kement",
                 "X-App-Package": "com.eken.kement"},
     "socket": {"app_id": "com.eken.kement",
                "package": "com.eken.kement"}},
    {"name": "grupo-pacote-kement",
     "form": {"app_group": "kement", "group": "kement",
              "app_id": "com.eken.kement",
              "package": "com.eken.kement"},
     "headers": {"AppGroup": "kement",
                 "AppPackage": "com.eken.kement"},
     "socket": {"app_group": "kement",
                "package": "com.eken.kement"}},
    {"name": "grupo-livehome",
     "form": {"app_group": "LiveHome", "group": "LiveHome"},
     "headers": {"AppGroup": "LiveHome"},
     "socket": {"app_group": "LiveHome", "group": "LiveHome"}},
)
DOORBELL_ATTEMPT_PAUSE = 0.35       # pausa entre tentativas (anti-tempestade)
DOORBELL_REST_TIMEOUT = 15
DOORBELL_SOCKET_CONNECT_TIMEOUT = 8
DOORBELL_SOCKET_RESPONSE_TIMEOUT = 8
DOORBELL_DEVICE_QUERY_TIMEOUT = 0.8   # espera da lista após login vazio
DOORBELL_MAX_REST_ATTEMPTS = 18
DOORBELL_MAX_SOCKET_ATTEMPTS = 28
DOORBELL_DEDUP_SECONDS = 20
DOORBELL_NO_DEVICE_GUIDANCE = (
    "A nuvem aceitou o login e o canal, mas devolveu a lista vazia "
    "mesmo depois das variações de grupo do app, candidatas de login, "
    "payload/transporte e aceite do QR salvo tentadas. Se a campainha "
    "APARECE no app logado na conta secundária, NÃO refaça o "
    "compartilhamento: ele já está certo. Me mande um print do resumo "
    "deste diagnóstico (sem senha/chave). Como diagnóstico extra, o "
    "passo 2 tem a opção de testar com a conta proprietária — ela "
    "pode derrubar o login do seu celular, então só ligue se quiser "
    "testar isso; a conta secundária salva não é apagada.")
DOORBELL_PHOTO_DELAYS = (10, 10, 20, 30, 20)   # ~10s após o evento, até ~90s
DOORBELL_PACKAGE_LIMIT = 120 * 1024 * 1024
DOORBELL_QR_IMAGE_LIMIT = 15 * 1024 * 1024
DOORBELL_SETTINGS_KEYS = (
    "doorbell_enabled", "doorbell_name", "doorbell_call_enabled",
    "doorbell_motion_alert", "doorbell_save_photos", "doorbell_drive_enabled",
    "doorbell_battery_alert", "doorbell_battery_limit",
    "doorbell_quiet_enabled", "doorbell_quiet_start", "doorbell_quiet_end")
# Segredos: chave na tabela settings -> campo interno.
DOORBELL_SECRET_KEYS = {
    "email": "doorbell_secret_email",
    "password": "doorbell_secret_password",
    "login_key": "doorbell_secret_login_key",
    "login_candidates": "doorbell_secret_login_candidates",
    "socket_key": "doorbell_secret_socket_key",
    "app_variant": "doorbell_secret_app_variant",
    "app_identity": "doorbell_secret_app_identity",
    "socket_variant": "doorbell_secret_socket_variant",
    "socket_candidates": "doorbell_secret_socket_candidates",
    "qr": "doorbell_secret_qr",
    "qr_fields": "doorbell_secret_qr_fields",
    "app_udid": "doorbell_secret_app_udid",
    "owner_email": "doorbell_secret_owner_email",
    "owner_password": "doorbell_secret_owner_password",
    "account_mode": "doorbell_secret_account_mode",
    "app_group_variant": "doorbell_secret_app_group_variant",
    "device_udid": "doorbell_secret_device_udid",
}
DOORBELL_DEVICE_STATE_KEY = "doorbell_device_state_enc"
DOORBELL_HTTP_REQUEST = None      # injetável p/ teste: fn(method,url,headers,data,timeout)->(status,bytes)
DOORBELL_SOCKET_FACTORY = None    # injetável p/ teste: fn(host,port,timeout)->socket-like
_doorbell_cond = threading.Condition()   # acorda o long-poll /api/doorbell/wait

class DoorbellError(Exception):
    """Erro da campainha com mensagem pronta em português (sem segredos)."""

class DoorbellKickout(DoorbellError):
    """A nuvem derrubou a sessão (kickout-app): outra entrada na conta."""

# --- Diagnóstico seguro da conexão (v1.5.2) --------------------------------
# Registra em que etapa parou (login REST, check_session, socket, aparelho)
# e o resultado de cada tentativa por ÍNDICE de candidata/identidade, com
# códigos da nuvem e tempos. Nunca guarda e-mail, senha, chaves, sessão, QR
# nem identificador de aparelho; host público do servidor de avisos pode
# aparecer (é endereço da nuvem, não dado do Diego), host privado é
# mascarado.
_doorbell_diag_lock = threading.Lock()
_doorbell_last_diagnostic = {}

def _diag_safe_code(value):
    text = str(value if value is not None else "").strip()
    return text if re.fullmatch(r"-?\d{1,8}(\.\d+)?", text) else ""

def _diag_safe_cmd(value):
    text = str(value or "").strip()
    return text if re.fullmatch(r"[A-Za-z0-9_\-]{1,40}", text) else ""

def _diag_safe_host(host):
    host = str(host or "").strip().strip("[]")
    if not host:
        return ""
    try:
        ip = ipaddress.ip_address(host)
        return host if ip.is_global else "***"
    except ValueError:
        pass
    return host if re.fullmatch(
        r"[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+)+", host) else "***"

_ERR_TEXT_KEYS = ("err_txt", "err_text", "err_msg", "error_msg",
                  "error_message", "result_msg", "resultMsg", "msg",
                  "message", "reason", "detail")

def _sanitize_err_text(value):
    """Texto de recusa do servidor, saneado para diagnóstico/print.

    err_txt é texto do servidor (não é segredo), mas pode ecoar
    e-mail/identificador: removemos e-mails, URLs e tokens longos,
    cortamos o tamanho e só mantemos texto legível."""
    text = str(value or "").strip()
    if not text or text.lower() in ("ok", "success", "succeed", "true"):
        return ""
    text = re.sub(r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
                  "<e-mail>", text)
    text = re.sub(r"https?://\S+", "<link>", text)
    text = re.sub(r"[A-Za-z0-9_\-]{16,}", "<código>", text)
    text = re.sub(r"[^\w\s.,;:!?()\[\]/+\-<>@]", " ", text,
                  flags=re.UNICODE)
    text = re.sub(r"\s+", " ", text).strip()
    if len(text) < 3 or not any(c.isalpha() for c in text):
        return ""
    return text[:120]

def _payload_err_text(payload):
    """Primeiro err_txt/msg legível da resposta (saneado), ou ''."""
    if not isinstance(payload, dict):
        return ""
    for node in _walk_payload(payload):
        for key in _ERR_TEXT_KEYS:
            if key in node:
                text = _sanitize_err_text(node.get(key))
                if text:
                    return text
    return ""

def doorbell_new_diagnostic(origin="conexão"):
    return {"origin": origin, "started_at": datetime.now().isoformat(
                timespec="seconds"),
            "stage": "início", "ok": False, "attempts": [],
            "summary_pt": "", "guidance_pt": ""}

def _diag_attempt(diag, stage, result, identity="", candidate_index=None,
                  server_index=None, host="", port=0, code="", cmd="",
                  elapsed_ms=None, detail="", structure="", variant="",
                  err_text=""):
    if diag is None:
        return
    entry = {"stage": stage, "result": result}
    if identity:
        entry["identity"] = identity
    if variant and re.fullmatch(r"[A-Za-z0-9_\-]{1,48}", str(variant)):
        entry["variant"] = str(variant)
    if candidate_index is not None:
        entry["candidate"] = int(candidate_index) + 1
    if server_index is not None:
        entry["server"] = int(server_index) + 1
    safe_host = _diag_safe_host(host)
    if safe_host:
        entry["host"] = safe_host
    if port:
        entry["port"] = int(port)
    if _diag_safe_code(code):
        entry["code"] = _diag_safe_code(code)
    if _diag_safe_cmd(cmd):
        entry["cmd"] = _diag_safe_cmd(cmd)
    if elapsed_ms is not None:
        entry["elapsed_ms"] = int(elapsed_ms)
    if detail:
        entry["detail"] = str(detail)[:160]
    safe_err = _sanitize_err_text(err_text)
    if safe_err:
        entry["err_text"] = safe_err
    if structure:
        # Só nomes de chaves/tipos/tamanhos (ver _payload_structure);
        # nunca valores. Teto para a linha continuar legível no print.
        entry["structure"] = str(structure)[:420]
    diag["attempts"].append(entry)

_STAGE_PT = {"rest": "login da conta (REST)",
             "check": "preparação da conexão (check_session)",
             "socket": "canal de avisos (socket)",
             "device": "aparelho na conta",
             "share": "aceite do QR de compartilhamento",
             "config": "configuração"}

def doorbell_diagnostic_lines(diag):
    """Linhas em português do diagnóstico, seguras para print."""
    if not diag:
        return []
    lines = []
    for entry in diag.get("attempts") or []:
        stage = _STAGE_PT.get(entry.get("stage"), entry.get("stage") or "")
        bits = [stage]
        if entry.get("identity"):
            bits.append("identidade %s" % entry["identity"])
        if entry.get("variant"):
            bits.append("variação %s" % entry["variant"])
        if entry.get("candidate"):
            bits.append("candidata %d" % entry["candidate"])
        if entry.get("server"):
            bits.append("servidor %d" % entry["server"])
        if entry.get("host"):
            bits.append("%s:%s" % (entry["host"], entry.get("port") or "?"))
        bits.append(str(entry.get("result") or ""))
        if entry.get("code"):
            bits.append("código %s" % entry["code"])
        if entry.get("cmd"):
            bits.append("comando %s" % entry["cmd"])
        if entry.get("elapsed_ms") is not None:
            bits.append("%d ms" % entry["elapsed_ms"])
        if entry.get("err_text"):
            bits.append("texto do servidor: %s" % entry["err_text"])
        if entry.get("detail"):
            bits.append(str(entry["detail"]))
        if entry.get("structure"):
            bits.append("estrutura da resposta (sem valores): %s"
                        % entry["structure"])
        lines.append(" • ".join(b for b in bits if b))
    if diag.get("summary_pt"):
        lines.append(diag["summary_pt"])
    if diag.get("guidance_pt"):
        lines.append(diag["guidance_pt"])
    return lines

def doorbell_diagnostic_summary_lines(diag):
    """Resumo curto do diagnóstico: uma linha por etapa + recusas.

    O detalhe tentativa a tentativa continua em lines_pt, expansível
    na interface; o resumo é o que aparece primeiro (e no print)."""
    if not diag:
        return []
    lines = []
    by_stage = {}
    err_texts = []
    for entry in diag.get("attempts") or []:
        by_stage.setdefault(entry.get("stage") or "", []).append(entry)
        text = entry.get("err_text") or ""
        if text and text not in err_texts:
            err_texts.append(text)
    for stage in ("config", "rest", "check", "socket", "share",
                  "device"):
        entries = by_stage.get(stage)
        if not entries:
            continue
        results = []
        for entry in entries:
            result = str(entry.get("result") or "")
            if result and result not in results:
                results.append(result)
        label = _STAGE_PT.get(stage, stage)
        lines.append("%s: %s (%d tentativa(s))" % (
            label, "; ".join(results[:3]), len(entries)))
    for text in err_texts[:4]:
        lines.append("Texto do servidor: %s" % text)
    if diag.get("summary_pt"):
        lines.append(diag["summary_pt"])
    if diag.get("guidance_pt"):
        lines.append(diag["guidance_pt"])
    return lines

def doorbell_store_diagnostic(diag):
    """Guarda o último diagnóstico (memória) e loga o resumo seguro."""
    if not diag:
        return
    diag["lines_pt"] = doorbell_diagnostic_lines(diag)
    diag["summary_lines_pt"] = doorbell_diagnostic_summary_lines(diag)
    with _doorbell_diag_lock:
        _doorbell_last_diagnostic.clear()
        _doorbell_last_diagnostic.update(diag)
    for line in diag["summary_lines_pt"]:
        log("Campainha diagnóstico: %s" % line)

def doorbell_last_diagnostic():
    with _doorbell_diag_lock:
        return dict(_doorbell_last_diagnostic)

def _settings_raw_get(key):
    try:
        return _settings_raw_get_inner(key)
    except Exception:
        return None      # banco ainda não criado (importação do módulo)

def _settings_raw_get_inner(key):
    with db() as c:
        row = c.execute("SELECT value FROM settings WHERE key=?",
                        (key,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["value"])
    except Exception:
        return None

def _settings_raw_set(key, value):
    with _db_lock, db() as c:
        if value is None:
            c.execute("DELETE FROM settings WHERE key=?", (key,))
        else:
            c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                      (key, json.dumps(value)))

def doorbell_secrets():
    """Segredos decifrados (só uso interno; nunca devolver na API)."""
    out = {}
    for field, key in DOORBELL_SECRET_KEYS.items():
        stored = _settings_raw_get(key)
        plain = decrypt_text(stored) if isinstance(stored, str) else ""
        if field in ("socket_candidates", "login_candidates", "qr_fields"):
            try:
                out[field] = json.loads(plain) if plain else (
                    {} if field == "qr_fields" else [])
            except Exception:
                out[field] = {} if field == "qr_fields" else []
        else:
            out[field] = plain
    return out

def doorbell_account_mode(secrets_map=None):
    """'proprietaria' só se Diego ligou a opção de diagnóstico."""
    mode = str((secrets_map or {}).get("account_mode") or "").strip()
    return "proprietaria" if mode == "proprietaria" else "secundaria"

def doorbell_active_secrets(secrets_map=None):
    """Segredos com a conta EM USO em email/password.

    Padrão: conta secundária (recomendada). Se Diego ligar a conta
    proprietária para diagnóstico, email/password passam a ser os do
    proprietário NESTA cópia — a secundária salva não é apagada nem
    alterada, e desligar a opção volta para ela."""
    secrets_map = dict(secrets_map) if secrets_map is not None \
        else doorbell_secrets()
    if secrets_map.get("_active_account_applied"):
        return secrets_map
    mode = doorbell_account_mode(secrets_map)
    secrets_map["_account_mode"] = mode
    if mode == "proprietaria":
        secrets_map["email"] = (secrets_map.get("owner_email") or "").strip()
        secrets_map["password"] = secrets_map.get("owner_password") or ""
    secrets_map["_active_account_applied"] = True
    return secrets_map

def doorbell_group_variant(name=""):
    for variant in DOORBELL_GROUP_VARIANTS:
        if variant["name"] == name:
            return variant
    return DOORBELL_GROUP_VARIANTS[0]

def doorbell_save_secret(field, value):
    key = DOORBELL_SECRET_KEYS[field]
    if field in ("socket_candidates", "login_candidates", "qr_fields"):
        value = json.dumps(value or ({} if field == "qr_fields" else []))
    _settings_raw_set(key, encrypt_text(str(value)) if value else None)

def doorbell_erase_secrets():
    for key in DOORBELL_SECRET_KEYS.values():
        _settings_raw_set(key, None)
    _settings_raw_set(DOORBELL_DEVICE_STATE_KEY, None)

def doorbell_app_udid(secrets_map=None):
    """Identificador deste 'app' perante a nuvem; gerado uma vez e guardado
    cifrado (trocar a cada login faria a nuvem tratar como aparelho novo)."""
    secrets_map = secrets_map if secrets_map is not None else doorbell_secrets()
    udid = (secrets_map.get("app_udid") or "").strip()
    if not udid:
        udid = str(uuid.uuid4())
        doorbell_save_secret("app_udid", udid)
    return udid

def doorbell_reset_app_udid():
    """Gera novo identificador do app (UUID com hífens), sem apagar
    conta, chaves, QR nem histórico."""
    udid = str(uuid.uuid4())
    doorbell_save_secret("app_udid", udid)
    return udid

def mask_email(email):
    email = (email or "").strip()
    if "@" not in email:
        return "***" if email else ""
    local, domain = email.split("@", 1)
    return (local[:1] or "*") + "***@" + domain

def mask_value(value):
    value = str(value or "").strip()
    if not value:
        return ""
    if len(value) <= 4:
        return "***"
    return value[:2] + "***" + value[-2:]

def doorbell_settings(settings=None):
    settings = settings if settings is not None else get_settings()
    return {k: settings.get(k, DEFAULT_SETTINGS[k])
            for k in DOORBELL_SETTINGS_KEYS}

def _parse_hhmm(value):
    m = re.match(r"^\s*(\d{1,2}):(\d{2})\s*$", str(value or ""))
    if not m:
        return None
    hour, minute = int(m.group(1)), int(m.group(2))
    if hour > 23 or minute > 59:
        return None
    return hour * 60 + minute

def doorbell_quiet_active(settings, now=None):
    """Horário de silêncio (pode atravessar a meia-noite, ex. 22:00-07:00)."""
    if not settings.get("doorbell_quiet_enabled"):
        return False
    start = _parse_hhmm(settings.get("doorbell_quiet_start"))
    end = _parse_hhmm(settings.get("doorbell_quiet_end"))
    if start is None or end is None or start == end:
        return False
    now = now or datetime.now()
    cur = now.hour * 60 + now.minute
    if start < end:
        return start <= cur < end
    return cur >= start or cur < end

def doorbell_event_flags(settings, kind, now=None):
    """Se o celular deve tocar/alertar. Silêncio e liga/desliga NÃO apagam o
    histórico: o evento é sempre registrado; só estas flags mudam."""
    quiet = doorbell_quiet_active(settings, now)
    enabled = bool(settings.get("doorbell_enabled"))
    ring = bool(enabled and kind == "campainha"
                and settings.get("doorbell_call_enabled") and not quiet)
    if kind == "campainha":
        alert = bool(enabled and not quiet
                     and (settings.get("doorbell_call_enabled")
                          or settings.get("doorbell_motion_alert")))
    elif kind == "movimento":
        alert = bool(enabled and settings.get("doorbell_motion_alert")
                     and not quiet)
    elif kind == "bateria":
        alert = bool(enabled and settings.get("doorbell_battery_alert")
                     and not quiet)
    else:
        alert = False
    return {"ring_phone": ring, "alert_phone": alert, "quiet": quiet}

def decode_battery_level(raw):
    """battery_level: byte baixo = % (255 = desconhecido), byte alto != 0
    = carregando. Devolve (percentual ou None, carregando)."""
    try:
        raw = int(raw)
    except (TypeError, ValueError):
        return None, False
    pct = raw & 0xFF
    charging = bool((raw >> 8) & 0xFF)
    if pct >= 255:
        return None, charging
    return max(0, min(100, pct)), charging

def doorbell_next_backoff(current, kickout=False):
    """Espera entre reconexões: 5s dobrando até 300s; kickout espera mais
    (outra entrada está usando a conta secundária)."""
    if kickout:
        return min(300, max(60, int(current or 5) * 4))
    return min(300, max(5, int(current or 5) * 2)) if current else 5

# --- QR de compartilhamento: interpretação do código -----------------------
def parse_doorbell_qr(code):
    """Interpreta o código do QR do proprietário (JSON, URL, identificador
    solto ou texto). Devolve {kind, fields, device_hint} — fields guarda os
    pedaços úteis (udid/sn/token...) para a tentativa de aceitar o
    compartilhamento; nada disso volta sem máscara para a interface."""
    text = str(code or "").strip()
    fields = {}

    def harvest(obj):
        if isinstance(obj, dict):
            for k, v in obj.items():
                lk = str(k).strip().lower()
                if isinstance(v, (dict, list)):
                    harvest(v)
                elif lk in ("udid", "device_udid", "deviceudid", "peer",
                            "sn", "serial", "serial_number", "token",
                            "share_token", "sharetoken", "code", "id",
                            "device_id", "deviceid"):
                    fields.setdefault(lk, str(v).strip())

    kind = "texto"
    if text.startswith("{"):
        try:
            harvest(json.loads(text))
            kind = "json"
        except Exception:
            pass
    if kind == "texto" and re.match(r"^https?://", text, re.I):
        kind = "url"
        parsed = urllib.parse.urlparse(text)
        harvest({k: v[0] for k, v in
                 urllib.parse.parse_qs(parsed.query).items()})
        if parsed.fragment:
            harvest({k: v[0] for k, v in
                     urllib.parse.parse_qs(parsed.fragment).items()})
        if not fields:
            tail = [p for p in parsed.path.split("/") if p]
            if tail and re.fullmatch(r"[A-Za-z0-9_\-]{8,}", tail[-1]):
                fields["udid"] = tail[-1]
    if kind == "texto" and re.fullmatch(r"[A-Za-z0-9_\-]{8,64}", text) \
            and any(ch.isdigit() for ch in text):
        kind = "udid"
        fields.setdefault("udid", text)
    hint = (fields.get("udid") or fields.get("device_udid")
            or fields.get("sn") or fields.get("device_id") or "")
    return {"kind": kind, "fields": fields, "device_hint": hint}

def decode_qr_image(data, cv2_module=None):
    """Lê o QR de uma foto/print com o OpenCV que já vem no app. Sem OpenCV
    ou sem QR legível, erro claro pedindo colar o código ou print nítido."""
    module = cv2_module
    if module is None:
        if not HAS_CV2:
            raise DoorbellError(
                "Este Umbrel está sem o leitor de imagem (OpenCV), então não "
                "consigo ler o QR da foto. Cole o código do QR no campo ao "
                "lado, ou compartilhe por e-mail para a conta secundária.")
        module = cv2
    try:
        frame = module.imdecode(
            np.frombuffer(data, dtype=np.uint8), module.IMREAD_COLOR)
    except Exception:
        frame = None
    if frame is None:
        raise DoorbellError(
            "Não consegui abrir essa imagem. Envie uma foto ou print em "
            "PNG/JPG do QR de compartilhamento, ou cole o código.")
    detector = module.QRCodeDetector()
    candidates = [frame]
    try:
        gray = module.cvtColor(frame, module.COLOR_BGR2GRAY)
        candidates.append(gray)
        candidates.append(module.resize(
            gray, None, fx=2, fy=2, interpolation=module.INTER_CUBIC))
    except Exception:
        pass
    for img in candidates:
        try:
            ok, decoded, _points, _straight = detector.detectAndDecodeMulti(img)
            if ok:
                for text in decoded or []:
                    if str(text).strip():
                        return str(text).strip()
        except Exception:
            pass
        try:
            text, _points, _straight = detector.detectAndDecode(img)
            if str(text or "").strip():
                return str(text).strip()
        except Exception:
            pass
    raise DoorbellError(
        "Não achei um QR legível nessa imagem. Tente um print mais nítido, "
        "com o QR inteiro e sem reflexo, ou cole o código do QR no campo "
        "ao lado.")

# --- Extração local das chaves do pacote oficial (APK/XAPK/DEX) ------------
# Leitor DEX próprio e mínimo: só a tabela de strings, os valores estáticos
# das classes e as strings carregadas por método (const-string).
#
# v1.5.1: o pacote da variante Kement (com.eken.kement, a do Diego) não
# casava com as heurísticas da v1.5.0, que só conheciam a variante
# com.eken.doorbell ("LiveHome" no grupo estático e chave EKDB_...). Agora:
# - o pacote pode ser APK, XAPK, APKS, APKM, ZIP com splits ou DEX solto,
#   com APKs aninhados em qualquer pasta/profundidade razoável e splits
#   (base.apk, split_config.*.apk...) lidos também, com limites anti
#   zip-bomb (entradas, tamanho por arquivo/total, profundidade, razão de
#   compressão) e leitura em fluxo com teto;
# - nomes de app aceitos nos grupos: LiveHome, Aiwit, Kement/kement,
#   doorbell e variações de caixa, além de marcadores da nuvem
#   (api.v2.gdxp.com, app_group/login, privacy_agreement/kement,
#   com.eken.kement/doorbell, check_session, kickout-app...);
# - chave de login E chave do socket viram listas de candidatas PONTUADAS
#   (formato de assinatura %s/...<chave>, prefixo EKDB_/outros, constante
#   estática junto de nome do app/marcador da nuvem, const-string no mesmo
#   método que "login"/comandos do socket). As candidatas são tentadas em
#   ordem no login e a que funcionar é promovida; confiança é registrada
#   no diagnóstico, sem nunca mostrar as chaves.
_DOORBELL_APP_NAMES = {"livehome", "aiwit", "kement", "doorbell",
                       "live home", "kemoo"}
_DOORBELL_CLOUD_MARKERS = (
    "api.v2.gdxp.com", "app_group/login", "privacy_agreement/kement",
    "privacy_agreement", "install_agreement", "com.eken.kement",
    "com.eken.doorbell", "com.kement.doorbell", "check_session",
    "kickout-app", "cmd_servers", "oss_get_files", "wakeup_type")
_DOORBELL_SOCKET_MARKERS = ("kickout-app", "device-info", "wakeup_type",
                            "cmd_servers", "check_session")
_SECRET_CHARS = set("&^%$#@!*+=~?|")
_SECRET_RE = re.compile(r"^[A-Za-z0-9&^%$#@!*+=~?|_\-]{8,48}$")
_SECRET_WORDS = {"password", "username", "login", "logout", "android",
                 "androidx", "livehome", "kement", "aiwit", "doorbell",
                 "pushToken", "session_id", "device_udid"}

def _secret_shape_score(text):
    """Pontos pela 'cara de segredo' (0 = não parece chave)."""
    text = text or ""
    if not _SECRET_RE.match(text):
        return 0
    if text.lower() in _SECRET_WORDS or text.startswith(("%s", "android",
                                                         "androidx", "com.",
                                                         "org.", "http")):
        return 0
    if text.count(".") >= 2 or "/" in text or " " in text:
        return 0
    specials = sum(c in _SECRET_CHARS for c in text)
    has_digit = any(c.isdigit() for c in text)
    has_alpha = any(c.isalpha() for c in text)
    mixed_case = any(c.islower() for c in text) and any(c.isupper()
                                                        for c in text)
    if not has_alpha:
        return 0
    if specials == 0 and not (has_digit and (mixed_case or "_" in text)):
        return 0
    score = 2
    if 12 <= len(text) <= 32:
        score += 2
    if specials >= 2:
        score += 2
    elif specials == 1:
        score += 1
    if has_digit and mixed_case:
        score += 1
    if re.match(r"^[A-Z]{2,10}_", text):
        score += 2
    return score

def _looks_like_secret(text):
    return _secret_shape_score(text) >= 4

def _group_markers(group):
    """(tem_nome_do_app, tem_marcador_da_nuvem, tem_comando_do_socket)"""
    lowered = [str(t).strip().lower() for t in group]
    joined = "\n".join(lowered)
    has_app = any(t in _DOORBELL_APP_NAMES for t in lowered) or any(
        name in joined for name in ("eken", "kement", "livehome", "aiwit"))
    has_cloud = any(m in joined for m in _DOORBELL_CLOUD_MARKERS)
    has_socket = any(m in joined for m in _DOORBELL_SOCKET_MARKERS)
    return has_app, has_cloud, has_socket

def _variant_from_texts(texts):
    joined = "\n".join(str(t).lower() for t in texts)
    if "com.eken.kement" in joined or "privacy_agreement/kement" in joined \
            or "com.kement.doorbell" in joined:
        return "kement"
    if "com.eken.doorbell" in joined or "aiwit" in joined:
        return "doorbell"
    if "kement" in joined:
        return "kement"
    return ""

class _DexStrings:
    """Strings + constantes estáticas + const-string por método de um DEX."""

    def __init__(self, data):
        if data[:4] != b"dex\n" or len(data) < 0x70:
            raise ValueError("não é um arquivo DEX")
        self.data = data
        self.n_strings, self.strings_off = struct.unpack_from("<II", data, 0x38)
        self.n_types, self.types_off = struct.unpack_from("<II", data, 0x40)
        self.n_classes, self.classes_off = struct.unpack_from("<II", data, 0x60)
        if self.n_strings > 2_000_000 or self.n_classes > 500_000:
            raise ValueError("DEX grande demais")
        self.strings = [self._read_string(i) for i in range(self.n_strings)]
        self.index = {}
        for i, s in enumerate(self.strings):
            self.index.setdefault(s, i)

    def _uleb(self, off):
        result = shift = 0
        while True:
            byte = self.data[off]
            off += 1
            result |= (byte & 0x7F) << shift
            shift += 7
            if not byte & 0x80:
                return result, off

    def _skip_encoded_value(self, off):
        """Pula um encoded_value (array/anotação aninhados inclusive)."""
        header = self.data[off]
        off += 1
        vtype, arg = header & 0x1F, header >> 5
        if vtype == 0x1C:
            size, off = self._uleb(off)
            for _ in range(size):
                off = self._skip_encoded_value(off)
            return off
        if vtype == 0x1D:
            _type_idx, off = self._uleb(off)
            size, off = self._uleb(off)
            for _ in range(size):
                _name_idx, off = self._uleb(off)
                off = self._skip_encoded_value(off)
            return off
        if vtype in (0x1E, 0x1F):
            return off
        return off + arg + 1

    def _read_string(self, i):
        off = struct.unpack_from("<I", self.data,
                                 self.strings_off + 4 * i)[0]
        _length, off = self._uleb(off)
        end = self.data.index(b"\x00", off)
        return self.data[off:end].decode("utf-8", "replace")

    def _class_name(self, class_idx):
        """Descritor da classe (ex.: Lcom/eken/.../Login;), se legível."""
        try:
            if class_idx >= self.n_types:
                return ""
            string_idx = struct.unpack_from(
                "<I", self.data, self.types_off + 4 * class_idx)[0]
            if string_idx < self.n_strings:
                return self.strings[string_idx]
        except (IndexError, struct.error):
            pass
        return ""

    def static_string_groups(self):
        """Uma lista de strings por classe (valores static final).
        O descritor da classe entra no grupo como marcador de contexto."""
        data = self.data
        for c in range(self.n_classes):
            base = self.classes_off + 32 * c
            class_idx = struct.unpack_from("<I", data, base)[0]
            values_off = struct.unpack_from("<I", data, base + 28)[0]
            if not values_off or class_idx >= self.n_types:
                continue
            try:
                count, off = self._uleb(values_off)
                found = []
                for _ in range(count):
                    header = data[off]
                    off += 1
                    vtype, arg = header & 0x1F, header >> 5
                    if vtype == 0x17:            # string
                        idx = int.from_bytes(data[off:off + arg + 1], "little")
                        off += arg + 1
                        if idx < self.n_strings:
                            found.append(self.strings[idx])
                    elif vtype in (0x1E, 0x1F):  # null / boolean: sem bytes
                        pass
                    elif vtype in (0x00, 0x02, 0x03, 0x04, 0x06, 0x10,
                                   0x11, 0x18, 0x19, 0x1A, 0x1B):
                        off += arg + 1
                    elif vtype == 0x1C:          # array: pula os itens
                        size, off = self._uleb(off)
                        for _i in range(size):
                            off = self._skip_encoded_value(off)
                    elif vtype == 0x1D:          # anotação: pula elementos
                        _type_idx, off = self._uleb(off)
                        size, off = self._uleb(off)
                        for _i in range(size):
                            _name_idx, off = self._uleb(off)
                            off = self._skip_encoded_value(off)
                    else:
                        break
            except (IndexError, struct.error):
                continue
            if found:
                name = self._class_name(class_idx)
                yield ([name] + found) if name else found

    def method_string_groups(self):
        """Conjunto de strings carregadas (const-string) em cada método."""
        data = self.data
        for c in range(self.n_classes):
            class_idx = struct.unpack_from(
                "<I", data, self.classes_off + 32 * c)[0]
            class_name = self._class_name(class_idx)
            class_data_off = struct.unpack_from(
                "<I", data, self.classes_off + 32 * c + 24)[0]
            if not class_data_off:
                continue
            try:
                static_fields, off = self._uleb(class_data_off)
                instance_fields, off = self._uleb(off)
                direct_methods, off = self._uleb(off)
                virtual_methods, off = self._uleb(off)
                for _ in range(static_fields + instance_fields):
                    _diff, off = self._uleb(off)
                    _flags, off = self._uleb(off)
                for count in (direct_methods, virtual_methods):
                    for _ in range(count):
                        _diff, off = self._uleb(off)
                        _flags, off = self._uleb(off)
                        code_off, off = self._uleb(off)
                        if code_off:
                            group = self._const_strings(code_off)
                            if class_name:
                                group.add(class_name)
                            yield group
            except (IndexError, struct.error):
                continue

    def _const_strings(self, code_off):
        data = self.data
        size = struct.unpack_from("<I", data, code_off + 12)[0]
        base = code_off + 16
        found = set()
        for unit in range(size):
            pos = base + 2 * unit
            if pos >= len(data):
                break
            opcode = data[pos]
            if opcode == 0x1A and unit + 1 < size:       # const-string
                idx = struct.unpack_from("<H", data, pos + 2)[0]
            elif opcode == 0x1B and unit + 2 < size:     # const-string/jumbo
                idx = struct.unpack_from("<I", data, pos + 2)[0]
            else:
                continue
            if idx < self.n_strings:
                found.add(self.strings[idx])
        return found

# Limites do leitor de pacote (anti zip-bomb, sem explodir a memória do
# Umbrel de 700 MB): profundidade, entradas, tamanho por arquivo e total.
_PKG_MAX_DEPTH = 4
_PKG_MAX_ENTRIES = 3000
_PKG_MAX_NESTED_APKS = 40
_PKG_MAX_DEX_BYTES = 120 * 1024 * 1024
_PKG_MAX_TOTAL_DEX = 250 * 1024 * 1024
_PKG_MAX_NESTED_BYTES = 300 * 1024 * 1024
_PKG_MAX_DECLARED_TOTAL = 900 * 1024 * 1024
_PKG_MAX_TEXT_FILES = 80
_PKG_MAX_TEXT_FILE = 40 * 1024 * 1024
_PKG_MAX_TOTAL_TEXT = 120 * 1024 * 1024

def _read_zip_entry_capped(archive, info, cap):
    """Lê uma entrada em fluxo, parando no teto (cabeçalho pode mentir)."""
    chunks = []
    total = 0
    with archive.open(info) as handle:
        while True:
            chunk = handle.read(256 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if total > cap:
                return None
            chunks.append(chunk)
    return b"".join(chunks)

def _package_blobs(data, filename=""):
    """Varre o pacote e devolve (DEXs, textos, diagnóstico).

    Aceita DEX solto e ZIP/APK/XAPK/APKS/APKM com classes*.dex na raiz ou
    em subpasta e APKs aninhados (base/splits) em qualquer pasta, até a
    profundidade e os tetos acima. v1.5.2: também recolhe bibliotecas
    nativas (lib/*.so) e recursos de texto (assets/, res/raw) para leitura
    de strings — as chaves podem morar fora do DEX. Só leitura, com tetos.
    O diagnóstico nunca traz as chaves."""
    meta = {"format": "desconhecido", "entries": 0, "nested_apks": 0,
            "splits": 0, "dex_count": 0, "dex_bytes": 0, "skipped": 0,
            "native_files": 0, "asset_files": 0,
            "variant": "", "warnings": []}
    ext = os.path.splitext(str(filename or ""))[1].lower()
    if data[:4] == b"dex\n":
        meta.update(format="DEX solto", dex_count=1, dex_bytes=len(data))
        return [("classes.dex", data)], [], meta
    if data[:2] != b"PK":
        meta["warnings"].append(
            "O arquivo não parece um pacote Android (APK/XAPK/APKS/APKM/"
            "ZIP/DEX). Confira se baixou o pacote oficial do LiveHome/"
            "Kement e envie sem descompactar.")
        return [], [], meta
    dexes = []
    texts = []
    state = {"entries": 0, "nested": 0, "nested_bytes": 0,
              "dex_bytes": 0, "declared": 0, "text_bytes": 0}
    hints = []

    def walk(blob, depth, prefix):
        try:
            archive = zipfile.ZipFile(io.BytesIO(blob))
        except Exception:
            meta["warnings"].append(
                "Uma parte do pacote não abriu como ZIP/APK e foi pulada.")
            return
        with archive:
            for info in archive.infolist():
                state["entries"] += 1
                if state["entries"] > _PKG_MAX_ENTRIES:
                    meta["warnings"].append(
                        "Pacote com arquivos demais; parei a leitura por "
                        "segurança. Envie só o pacote oficial do app.")
                    return
                name = info.filename.replace("\\", "/")
                base = name.rsplit("/", 1)[-1]
                lower = name.lower()
                state["declared"] += max(0, info.file_size)
                if state["declared"] > _PKG_MAX_DECLARED_TOTAL:
                    meta["warnings"].append(
                        "Pacote descompactado grande demais; parei a "
                        "leitura por segurança (proteção contra zip-bomb).")
                    return
                if info.is_dir():
                    continue
                # Razão de compressão absurda em arquivo grande: pula.
                if info.file_size > 10 * 1024 * 1024 and info.compress_size \
                        and info.file_size > 200 * info.compress_size:
                    meta["skipped"] += 1
                    continue
                if base == "AndroidManifest.xml" and info.file_size < 4_000_000:
                    raw = _read_zip_entry_capped(archive, info, 4_000_000)
                    if raw:
                        for needle in (b"com.eken.kement",
                                       b"com.eken.doorbell"):
                            if needle in raw or needle.decode().encode(
                                    "utf-16-le") in raw:
                                hints.append(needle.decode())
                    continue
                if re.fullmatch(r"classes\d*\.dex", base, re.I):
                    if info.file_size > _PKG_MAX_DEX_BYTES \
                            or state["dex_bytes"] + info.file_size \
                            > _PKG_MAX_TOTAL_DEX:
                        meta["skipped"] += 1
                        continue
                    blob_dex = _read_zip_entry_capped(
                        archive, info, _PKG_MAX_DEX_BYTES)
                    if blob_dex is None:
                        meta["skipped"] += 1
                        continue
                    state["dex_bytes"] += len(blob_dex)
                    dexes.append((prefix + name, blob_dex))
                elif (lower.endswith(".so")
                        or "/assets/" in "/" + lower
                        or lower.startswith("assets/")
                        or "/res/raw/" in "/" + lower) \
                        and not lower.endswith((".png", ".jpg", ".jpeg",
                                                ".gif", ".webp", ".mp3",
                                                ".mp4", ".ttf", ".otf",
                                                ".woff", ".woff2")):
                    if len(texts) >= _PKG_MAX_TEXT_FILES \
                            or info.file_size > _PKG_MAX_TEXT_FILE \
                            or state["text_bytes"] + info.file_size \
                            > _PKG_MAX_TOTAL_TEXT:
                        meta["skipped"] += 1
                        continue
                    blob_text = _read_zip_entry_capped(
                        archive, info, _PKG_MAX_TEXT_FILE)
                    if blob_text is None:
                        meta["skipped"] += 1
                        continue
                    state["text_bytes"] += len(blob_text)
                    kind = "native" if lower.endswith(".so") else "asset"
                    texts.append((prefix + name, kind, blob_text))
                    meta["native_files" if kind == "native"
                         else "asset_files"] += 1
                elif lower.endswith((".apk", ".xapk", ".apks", ".apkm")):
                    if depth >= _PKG_MAX_DEPTH \
                            or state["nested"] >= _PKG_MAX_NESTED_APKS:
                        meta["skipped"] += 1
                        continue
                    if info.file_size > DOORBELL_PACKAGE_LIMIT \
                            or state["nested_bytes"] + info.file_size \
                            > _PKG_MAX_NESTED_BYTES:
                        meta["skipped"] += 1
                        meta["warnings"].append(
                            "Um APK de dentro do pacote é grande demais e "
                            "foi pulado; se as chaves não aparecerem, "
                            "envie o arquivo base (base.apk) sozinho.")
                        continue
                    inner = _read_zip_entry_capped(
                        archive, info, DOORBELL_PACKAGE_LIMIT)
                    if inner is None:
                        meta["skipped"] += 1
                        continue
                    state["nested"] += 1
                    state["nested_bytes"] += len(inner)
                    if base.lower().startswith(("split", "config")):
                        meta["splits"] += 1
                    walk(inner, depth + 1, prefix + name + "!/")
    walk(data, 0, "")
    meta["entries"] = state["entries"]
    meta["nested_apks"] = state["nested"]
    meta["dex_count"] = len(dexes)
    meta["dex_bytes"] = state["dex_bytes"]
    meta["variant"] = _variant_from_texts(hints)
    if ext in (".xapk", ".apks", ".apkm", ".apk", ".zip"):
        meta["format"] = ext[1:].upper()
    elif state["nested"]:
        meta["format"] = "pacote com APKs dentro (XAPK/APKS/APKM/ZIP)"
    elif dexes:
        meta["format"] = "APK/ZIP com DEX dentro"
    if meta["splits"]:
        meta["warnings"].append(
            "Pacote dividido (splits) detectado: li o base e os splits.")
    return dexes, texts, meta

def _package_dex_blobs(data, filename=""):
    """Compatibilidade: ([(nome, bytes DEX)], diagnóstico)."""
    dexes, _texts, meta = _package_blobs(data, filename)
    return dexes, meta

def _dex_blobs_from_package(data, depth=0):
    """Compatibilidade: (nome, bytes) de cada classes*.dex do pacote."""
    dexes, _meta = _package_dex_blobs(data)
    yield from dexes

def _ranked_candidates(scores, limit=16):
    return [k for k, _v in sorted(scores.items(),
                                  key=lambda kv: (-kv[1], kv[0]))[:limit]]

_PRINTABLE_RE = re.compile(rb"[\x20-\x7e]{6,200}")
_UTF16_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,200}")

def _blob_strings(blob, cap=60000):
    """Strings imprimíveis (ASCII e UTF-16LE) de um .so/asset, só leitura."""
    out = []
    for match in _PRINTABLE_RE.finditer(blob):
        try:
            out.append(match.group(0).decode("ascii"))
        except Exception:
            pass
        if len(out) >= cap:
            return out
    for match in _UTF16_RE.finditer(blob):
        try:
            out.append(match.group(0).decode("utf-16-le"))
        except Exception:
            pass
        if len(out) >= cap:
            break
    return out

def _score_text_blob(strings, kind, add, login_scores, socket_scores):
    """Pontua candidatas perto de marcadores da nuvem/app/socket.

    Janela de strings vizinhas: constante com cara de segredo a poucos
    itens de "login"/gdxp/nome do app/comando do socket ganha pontos;
    formato de assinatura e prefixo EKDB_ valem onde quer que estejam."""
    lowered = [t.lower() for t in strings]
    marker_at = []
    for i, low in enumerate(lowered):
        if low.strip() in _DOORBELL_APP_NAMES or "login" in low \
                or any(m in low for m in _DOORBELL_CLOUD_MARKERS) \
                or any(m in low for m in _DOORBELL_SOCKET_MARKERS) \
                or "eken" in low or "kement" in low:
            marker_at.append(i)
    near = set()
    for i in marker_at:
        for j in range(max(0, i - 8), min(len(strings), i + 9)):
            near.add(j)
    base = 10 if kind == "native" else 8
    for i, text in enumerate(strings):
        for token in re.split(r"[^A-Za-z0-9&^%$#@!*+=~?|_\-]+", text):
            if not token:
                continue
            m = re.fullmatch(r"EKDB_\S{8,48}", token)
            if m:
                add(login_scores, token, 22)
            if i in near:
                add(socket_scores, token, base)
                add(login_scores, token, base - 3)
        m = re.search(r"%s(?:/%s){1,2}/?(\S{6,48})", text)
        if m:
            add(login_scores, m.group(1).strip("\"' ,;"), 20)


def extract_doorbell_keys_detailed(package_bytes, filename=""):
    """Extração completa com diagnóstico (sem as chaves no diagnóstico).

    Devolve dict com login_candidates/socket_candidates (listas ordenadas
    por pontuação, só para guardar cifrado), variant e diagnostics."""
    dexes, texts, meta = _package_blobs(package_bytes, filename)
    login_scores = {}
    socket_scores = {}
    app_names_found = set()
    cloud_marker_found = False
    dex_failed = 0

    def add(scores, text, points):
        shape = _secret_shape_score(text)
        if shape:
            scores[text] = max(scores.get(text, 0), points + shape)

    for _name, blob in dexes:
        try:
            dex = _DexStrings(blob)
        except Exception:
            dex_failed += 1
            continue
        pool = set(dex.strings)
        variant = _variant_from_texts(dex.strings)
        if variant and not meta["variant"]:
            meta["variant"] = variant
        for text in dex.strings:
            low = text.strip().lower()
            if low in _DOORBELL_APP_NAMES:
                app_names_found.add(text.strip())
            if any(m in low for m in _DOORBELL_CLOUD_MARKERS):
                cloud_marker_found = True
            # Formato de assinatura do login: "%s/%s/%s<chave>",
            # "%s/%s<chave>", "%s%s<chave>" (a chave também costuma
            # existir sozinha na tabela de strings).
            m = re.fullmatch(r"%s(?:/%s){1,2}/?(\S{6,48})", text) \
                or re.fullmatch(r"%s%s(\S{6,48})", text)
            if m:
                tail = m.group(1)
                add(login_scores, tail, 24 if tail in pool else 18)
            if re.fullmatch(r"EKDB_\S{8,48}", text):
                add(login_scores, text, 22)
            elif re.fullmatch(r"[A-Z]{2,10}_[A-Za-z0-9&^%$#@!*+=~?|_\-]{8,40}",
                              text):
                add(login_scores, text, 6)
        for group in dex.static_string_groups():
            has_app, has_cloud, has_socket = _group_markers(group)
            has_login = any("login" in str(t).lower() for t in group)
            if not (has_app or has_cloud or has_socket or has_login):
                continue
            exact_livehome = "LiveHome" in group
            for text in group:
                if exact_livehome and not text.startswith("EKDB_") \
                        and sum(c in _SECRET_CHARS for c in text) >= 2:
                    # Regra clássica da família: constante static final na
                    # mesma classe que o nome exato do app.
                    add(socket_scores, text, 30)
                if has_app or has_cloud:
                    add(socket_scores, text, 14 if has_app else 10)
                    add(login_scores, text, 7 if has_cloud else 5)
                if has_socket:
                    add(socket_scores, text, 10)
                if has_login:
                    add(login_scores, text, 8)
                    add(socket_scores, text, 6)
        # Método que carrega "login"/comandos junto de uma constante:
        # varre sempre (a candidata certa pode estar só aqui, mesmo com
        # outras fortes); teto de métodos protege o Umbrel.
        if True:
            scanned = 0
            for group in dex.method_string_groups():
                scanned += 1
                if scanned > 400_000:
                    break
                has_app, has_cloud, has_socket = _group_markers(group)
                has_login = "login" in group
                if not (has_login or has_socket or has_cloud):
                    continue
                for text in group:
                    if has_login and (has_app or has_cloud):
                        add(login_scores, text, 14)
                        add(socket_scores, text, 12)
                    elif has_login:
                        add(socket_scores, text, 8)
                        add(login_scores, text, 6)
                    if has_socket:
                        add(socket_scores, text, 8)
    for _name, kind, blob in texts:
        strings = _blob_strings(blob)
        if not meta["variant"]:
            meta["variant"] = _variant_from_texts(strings)
        for text in strings:
            low = text.strip().lower()
            if low in _DOORBELL_APP_NAMES:
                app_names_found.add(text.strip())
            if any(m in low for m in _DOORBELL_CLOUD_MARKERS):
                cloud_marker_found = True
        _score_text_blob(strings, kind, add, login_scores, socket_scores)
    login_candidates = _ranked_candidates(login_scores)
    socket_candidates = _ranked_candidates(socket_scores)
    # A mesma constante pode pontuar nos dois papéis; se ela é a melhor
    # candidata de login com folga, não a deixe liderar o socket também.
    if login_candidates and socket_candidates \
            and login_candidates[0] == socket_candidates[0] \
            and len(socket_candidates) > 1 \
            and login_scores[login_candidates[0]] \
            >= socket_scores[socket_candidates[0]] + 8:
        socket_candidates = socket_candidates[1:] + socket_candidates[:1]
    best_login = login_scores.get(login_candidates[0], 0) \
        if login_candidates else 0
    confidence = ("alta" if best_login >= 24 else
                  "média" if best_login >= 14 else
                  "baixa" if login_candidates else "nenhuma")
    diagnostics = dict(meta)
    diagnostics.update({
        "dex_failed": dex_failed,
        "app_names_found": sorted(app_names_found),
        "cloud_marker_found": cloud_marker_found,
        "login_candidates_count": len(login_candidates),
        "socket_candidates_count": len(socket_candidates),
        "login_confidence": confidence,
    })
    return {"login_candidates": login_candidates,
            "socket_candidates": socket_candidates,
            "variant": meta["variant"],
            "diagnostics": diagnostics}

def extract_doorbell_keys(package_bytes, filename=""):
    """Compatibilidade: (melhor chave de login, candidatas do socket)."""
    result = extract_doorbell_keys_detailed(package_bytes, filename)
    login = result["login_candidates"][0] if result["login_candidates"] else ""
    return login, result["socket_candidates"]

def doorbell_package_message(result):
    """Mensagem em português do que foi achado no pacote (sem chaves)."""
    diag = result["diagnostics"]
    variant = result["variant"]
    variant_pt = {"kement": "Kement (com.eken.kement)",
                  "doorbell": "LiveHome/Aiwit (com.eken.doorbell)"}.get(
                      variant, "não identificada")
    parts = ["Pacote lido: %s, %d arquivo(s) de código (DEX) lidos"
             % (diag["format"], diag["dex_count"])]
    if diag["nested_apks"]:
        parts.append("%d APK(s) dentro do pacote" % diag["nested_apks"])
    if diag.get("native_files") or diag.get("asset_files"):
        parts.append("%d biblioteca(s) nativa(s) e %d recurso(s) também "
                     "lidos" % (diag.get("native_files") or 0,
                                diag.get("asset_files") or 0))
    parts.append("variante %s" % variant_pt)
    parts.append("chave de login: %s" % (
        "encontrada (confiança %s, %d candidata(s) guardadas para tentar "
        "em ordem)" % (diag["login_confidence"],
                       diag["login_candidates_count"])
        if diag["login_candidates_count"] else "NÃO encontrada"))
    parts.append("chave do socket: %s" % (
        "%d candidata(s) guardadas para tentar em ordem"
        % diag["socket_candidates_count"]
        if diag["socket_candidates_count"] else "NÃO encontrada"))
    message = "; ".join(parts) + "."
    for warning in diag.get("warnings") or []:
        message += " " + warning
    if not diag["dex_count"]:
        message += (" Não achei o código do app (classes.dex) nesse "
                    "arquivo. Envie o pacote oficial do LiveHome/Kement "
                    "(APK, XAPK, APKS ou APKM) sem descompactar — ou "
                    "selecione de uma vez todos os arquivos divididos "
                    "(base.apk + splits).")
    elif not diag["cloud_marker_found"] and not diag["app_names_found"]:
        message += (" Esse pacote não tem cara do LiveHome/Kement (não "
                    "achei o nome do app nem o endereço da nuvem dele). "
                    "Confira se baixou o app certo: o da sua campainha é "
                    "o LiveHome da variante Kement (com.eken.kement).")
    elif not diag["login_candidates_count"] \
            or not diag["socket_candidates_count"]:
        message += (" Faltou parte das chaves. Tente o pacote oficial "
                    "mais recente da variante Kement, sem descompactar; "
                    "se o download vier dividido, selecione todos os "
                    "arquivos de uma vez (base + splits) ou envie o ZIP "
                    "com eles. Também dá para colar a chave que falta.")
    else:
        message += (" Chaves guardadas cifradas neste Umbrel. Agora teste "
                    "o login da conta secundária: se a primeira candidata "
                    "não servir, tento as outras em ordem sozinho.")
    return message

# --- Nuvem LiveHome: REST ---------------------------------------------------
def doorbell_http_request(method, url, headers=None, data=None, timeout=15):
    """Transporte HTTP substituível nos testes. Devolve (status, bytes)."""
    if DOORBELL_HTTP_REQUEST is not None:
        return DOORBELL_HTTP_REQUEST(method, url, headers or {}, data, timeout)
    request = urllib.request.Request(url, data=data, method=method,
                                     headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read() if hasattr(exc, "read") else b""

def doorbell_variant(secrets_map=None):
    variant = str((secrets_map or {}).get("app_variant") or "").strip()
    return variant if variant in DOORBELL_VARIANTS else DOORBELL_DEFAULT_VARIANT

def doorbell_identities(secrets_map=None, variant_first=False):
    """Identidades ordenadas.

    Padrão (login REST): a salva primeiro, depois as da variante
    detectada. Com variant_first (lista de aparelhos no socket): as da
    variante detectada primeiro — a do nome da variante (Kement) antes
    do nome visível (LiveHome) — porque a nuvem pode aceitar o login
    com outra identidade mas devolver a lista de aparelhos vazia."""
    secrets_map = secrets_map or {}
    saved = str(secrets_map.get("app_identity") or "").strip()
    variant = doorbell_variant(secrets_map)
    variant_name = DOORBELL_VARIANTS[variant]["app_name"]
    if variant_first:
        def rank(ident):
            if ident["variant"] != variant:
                return 2
            return 0 if ident["app_name"] == variant_name else 1
    else:
        def rank(ident):
            return (0 if ident["app_name"] == saved else
                    1 if ident["variant"] == variant else 2)
    ordered = sorted(DOORBELL_IDENTITIES, key=rank)
    # sorted é estável: dentro do mesmo grupo mantém a ordem declarada.
    return [dict(ident) for ident in ordered]

def _doorbell_headers(app_udid, variant=None, identity=None):
    if identity:
        app_name = identity["app_name"]
        app_version = identity["app_version"]
    else:
        info = DOORBELL_VARIANTS.get(variant or DOORBELL_DEFAULT_VARIANT,
                                     DOORBELL_VARIANTS[DOORBELL_DEFAULT_VARIANT])
        app_name, app_version = info["app_name"], info["app_version"]
    return {
        "AppName": app_name,
        "AppLang": "en",
        "AppVersion": app_version,
        "AppID": app_udid,
        "OS": "2",
        "User-Agent": "okhttp/4.9.0",
    }

def doorbell_login_candidates(secrets_map):
    candidates = [str(c) for c in (secrets_map.get("login_candidates") or [])
                  if str(c).strip()]
    single = (secrets_map.get("login_key") or "").strip()
    if single and single not in candidates:
        candidates.insert(0, single)
    return candidates

def _promote_login_candidate(candidate, variant, secrets_map, identity=None):
    candidates = doorbell_login_candidates(secrets_map)
    if candidates and candidates[0] != candidate:
        candidates = [candidate] + [c for c in candidates if c != candidate]
        doorbell_save_secret("login_candidates", candidates)
    if (secrets_map.get("login_key") or "") != candidate:
        doorbell_save_secret("login_key", candidate)
    if variant and (secrets_map.get("app_variant") or "") != variant:
        doorbell_save_secret("app_variant", variant)
    if identity and (secrets_map.get("app_identity") or "") != identity:
        doorbell_save_secret("app_identity", identity)

def _doorbell_json(method, url, headers=None, data=None, timeout=15):
    status, body = doorbell_http_request(method, url, headers, data, timeout)
    try:
        payload = json.loads(body.decode("utf-8", "replace")) if body else {}
    except Exception:
        payload = {}
    return status, payload if isinstance(payload, dict) else {}

def _walk_payload(node, depth=0):
    """Todos os dicts aninhados da resposta (parse tolerante a variantes)."""
    if depth > 6:
        return
    if isinstance(node, dict):
        yield node
        for value in node.values():
            yield from _walk_payload(value, depth + 1)
    elif isinstance(node, list):
        for item in node[:50]:
            yield from _walk_payload(item, depth + 1)

def _payload_code(payload):
    for node in _walk_payload(payload):
        for key in ("resultCode", "result_code", "err_no", "error_code",
                    "code", "status"):
            if key in node and _diag_safe_code(node.get(key)):
                return _diag_safe_code(node.get(key))
    return ""

def _result_ok(payload):
    code = _payload_code(payload)
    return code in ("0", "0.0")

def _payload_session(payload):
    for node in _walk_payload(payload):
        for key in ("session_id", "sessionId", "session", "sid",
                    "access_token", "token"):
            value = node.get(key)
            if isinstance(value, str) and len(value.strip()) >= 8:
                return value.strip()
    return ""

def _payload_account(payload):
    """uid/username da sessão (uso interno; nunca diagnóstico/UI)."""
    out = {}
    for node in _walk_payload(payload):
        for key in ("uid", "user_id", "userId"):
            value = node.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                out.setdefault("uid", str(value).strip())
        value = node.get("username")
        if isinstance(value, str) and value.strip():
            out.setdefault("username", value.strip())
    return out

_SESSION_FLAG_KEYS = ("master", "is_guest", "chat_role", "login_platform",
                      "is_tools", "enable_encryption", "mute")

def _payload_session_flags(payload):
    """Bandeiras NÃO sensíveis da sessão para o diagnóstico.

    Só chaves conhecidas e valores bool/número/texto curto seguro;
    uid, username, sessão e qualquer outro valor ficam fora."""
    flags = {}
    for node in _walk_payload(payload):
        for key in _SESSION_FLAG_KEYS:
            if key in flags or key not in node:
                continue
            value = node.get(key)
            if isinstance(value, bool):
                flags[key] = "sim" if value else "não"
            elif isinstance(value, (int, float)) and abs(value) < 100000:
                flags[key] = str(value)
            elif isinstance(value, str) and re.fullmatch(
                    r"[A-Za-z0-9_\-]{1,24}", value.strip()):
                flags[key] = value.strip()
    return flags

def _flags_detail(flags):
    if not flags:
        return ""
    return "bandeiras da sessão: " + ", ".join(
        "%s=%s" % (k, flags[k]) for k in _SESSION_FLAG_KEYS if k in flags)

def _parse_server_entry(entry):
    """(host, porta) de um item de servidor em formatos variados, ou None."""
    parsed = _parse_server_entry_full(entry)
    return (parsed["host"], parsed["port"]) if parsed else None

def _parse_server_entry_full(entry):
    """{host, port, ssl_port} de um servidor de comando, ou None."""
    if isinstance(entry, str):
        text = entry.strip()
        m = re.match(r"^(?:tcp://)?\[?([A-Za-z0-9.\-]+)\]?:(\d{2,5})$", text)
        if m:
            return {"host": m.group(1), "port": int(m.group(2)),
                    "ssl_port": 0}
        return None
    if not isinstance(entry, dict):
        return None
    host = ""
    for key in ("ip", "host", "hostname", "address", "server_ip",
                "server_host", "domain", "url"):
        value = entry.get(key)
        if isinstance(value, str) and value.strip():
            host = value.strip()
            break
    def _port(keys):
        for key in keys:
            try:
                value = int(entry.get(key) or 0)
            except (TypeError, ValueError):
                value = 0
            if 0 < value < 65536:
                return value
        return 0
    port = _port(("port", "server_port", "tcp_port", "cmd_port"))
    ssl_port = _port(("ssl_port", "sslPort", "tls_port", "tlsPort",
                      "secure_port"))
    if host and not port:
        parsed = _parse_server_entry_full(host)
        if parsed:
            parsed["ssl_port"] = ssl_port or parsed["ssl_port"]
            return parsed
    host = re.sub(r"^tcp://", "", host).split("/")[0].strip("[]")
    if host and port:
        return {"host": host, "port": port, "ssl_port": ssl_port}
    return None

def _payload_server_entries(payload):
    """Somente servidores de COMANDO (cmd_servers e sinônimos).

    p2p_servers/push_server/p2p_encrypt_servers NÃO são canal de avisos:
    tentá-los só gera timeout. O fallback genérico (server/servers) só
    entra quando nenhum cmd_server foi indicado."""
    entries = []
    def add(item):
        parsed = _parse_server_entry_full(item)
        if parsed and parsed not in entries:
            entries.append(parsed)
    for node in _walk_payload(payload):
        for key in ("cmd_servers", "cmdServers", "socket_servers",
                    "tcp_servers", "cmd_server", "socket_server"):
            value = node.get(key)
            for item in value if isinstance(value, list) else [value]:
                add(item)
    if entries:
        return entries[:4]
    for node in _walk_payload(payload):
        for key in ("server_list", "servers", "server"):
            value = node.get(key)
            for item in value if isinstance(value, list) else [value]:
                add(item)
    return entries[:4]

def _payload_servers(payload):
    """Servidores do canal como tuplas (host, porta), só comando."""
    return [(e["host"], e["port"]) for e in _payload_server_entries(payload)]

# --- Aparelhos na resposta da nuvem: parse profundo (v1.5.3) ---------------
# A variante Kement pode devolver a lista de aparelhos aninhada e com
# outros nomes de campo (shared_devices, data.user.devices, mapa
# id->aparelho, device_id/deviceId/dev_sn...). Em vez de procurar só
# "devices" com "udid" direto, varremos a resposta inteira atrás de
# objetos com cara de aparelho e normalizamos para udid/name. O
# identificador só vive cifrado/mascarado fora daqui.
_DEVICE_ID_KEYS = ("udid", "device_udid", "deviceUdid", "device_id",
                   "deviceId", "dev_id", "devId", "device_sn", "deviceSn",
                   "dev_sn", "serial_number", "serialNumber", "peer_id",
                   "peerId")
_DEVICE_WEAK_ID_KEYS = ("id", "peer", "sn", "uuid", "device_uuid")
_DEVICE_MARKER_KEYS = (
    "name", "device_name", "deviceName", "dev_name", "devName", "alias",
    "nick_name", "nickname", "type", "device_type", "deviceType",
    "dev_type", "model", "product", "product_name", "battery",
    "battery_level", "batteryLevel", "power", "charging", "rssi",
    "wifi_rssi", "wifiRssi", "signal", "ssid", "firmware", "firmware_ver",
    "firmwareVer", "fw_version", "fwVersion", "online", "is_online",
    "state", "status", "shared", "is_shared", "share", "owner",
    "owner_id", "is_owner", "wakeup_type", "pir", "doorbell")
_DEVICE_NAME_KEYS = ("name", "device_name", "deviceName", "dev_name",
                     "devName", "alias", "nick_name", "nickname", "title")

def _device_id_of(node):
    """Identificador do aparelho num dict, ou "" se não tiver cara."""
    for key in _DEVICE_ID_KEYS:
        value = node.get(key)
        if isinstance(value, (str, int)) and str(value).strip():
            return str(value).strip()
    markers = sum(1 for key in _DEVICE_MARKER_KEYS if key in node)
    if markers >= 2:
        for key in _DEVICE_WEAK_ID_KEYS:
            value = node.get(key)
            if isinstance(value, (str, int)) and str(value).strip():
                return str(value).strip()
    return ""

def _normalize_device(node, device_id):
    device = dict(node)
    device["udid"] = device_id
    if not device.get("name"):
        for key in _DEVICE_NAME_KEYS:
            if isinstance(node.get(key), str) and node[key].strip():
                device["name"] = node[key].strip()
                break
    return device

def _payload_devices(payload, exclude_ids=()):
    """Aparelhos em qualquer estrutura da resposta (socket ou REST).

    Recursivo: listas, dicts aninhados, mapa id->aparelho, lista de
    identificadores em texto e JSON dentro de texto. Deduplica pelo
    identificador e ignora os ids em exclude_ids (ex.: o app_udid)."""
    excluded = {str(i).strip() for i in (exclude_ids or ()) if str(i).strip()}
    found = []
    seen = set()

    def add(node, device_id):
        device_id = str(device_id or "").strip()
        if not device_id or device_id in seen or device_id in excluded:
            return
        seen.add(device_id)
        found.append(_normalize_device(
            node if isinstance(node, dict) else {}, device_id))

    def walk(node, depth=0, parent_key=""):
        if depth > 8 or len(found) >= 32:
            return
        if isinstance(node, str):
            text = node.strip()
            # Lista de identificadores ou JSON embutido em texto.
            if parent_key in ("devices", "device_list", "dev_list",
                              "shared_devices", "sharedDevices") \
                    and 4 <= len(text) <= 128 and " " not in text:
                add({}, text)
            elif text[:1] in "{[" and len(text) <= 200000:
                try:
                    walk(json.loads(text), depth + 1, parent_key)
                except Exception:
                    pass
            return
        if isinstance(node, list):
            for item in node[:100]:
                walk(item, depth + 1, parent_key)
            return
        if not isinstance(node, dict):
            return
        device_id = _device_id_of(node)
        # A raiz da resposta do login pode trazer o udid do próprio app;
        # só conta como aparelho se tiver marcadores de aparelho ou
        # estiver dentro de uma lista/mapa de aparelhos.
        markers = sum(1 for key in _DEVICE_MARKER_KEYS if key in node)
        if device_id and (depth > 0 or markers >= 1):
            add(node, device_id)
        for key, value in list(node.items())[:100]:
            # Mapa id -> aparelho: {"devices": {"<id>": {...}}}
            if isinstance(value, dict) and key in (
                    "devices", "device_list", "dev_list", "shared_devices",
                    "sharedDevices", "device_map", "deviceMap"):
                for map_id, info in list(value.items())[:100]:
                    if isinstance(info, dict):
                        add(info, _device_id_of(info) or map_id)
                        walk(info, depth + 2, key)
                    elif isinstance(info, str):
                        add({}, map_id)
                continue
            walk(value, depth + 1, str(key))

    walk(payload)
    return found

def _merge_devices(*lists):
    merged = []
    seen = set()
    for devices in lists:
        for device in devices or []:
            if not isinstance(device, dict):
                continue
            device_id = str(device.get("udid") or "").strip()
            if device_id and device_id not in seen:
                seen.add(device_id)
                merged.append(device)
    return merged

def _payload_structure(payload, max_chars=420):
    """Estrutura da resposta SEM valores: chaves, tipos e tamanhos.

    Serve para o diagnóstico mostrar o formato que a nuvem devolveu
    (ex.: cmd:texto, content{shared_devices:lista[1]}) sem vazar
    e-mail, chave, sessão ou identificador. Chave com cara de
    identificador vira <chave>."""
    budget = [90]          # nós restantes, para não explodir a linha

    def safe_key(key):
        text = str(key)
        # Sem hífen: identificador de aparelho/UUID usado como chave de
        # mapa não pode aparecer; nomes de campo da nuvem usam _/camel.
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,31}", text) \
                and not re.fullmatch(r"[0-9a-fA-F]{16,}", text):
            return text
        return "<chave>"

    def describe(node, depth=0):
        if budget[0] <= 0:
            return "…"
        budget[0] -= 1
        if isinstance(node, dict):
            if depth >= 4:
                return "objeto[%d]" % len(node)
            parts = []
            for key, value in list(node.items())[:14]:
                parts.append("%s:%s" % (safe_key(key),
                                        describe(value, depth + 1)))
            if len(node) > 14:
                parts.append("+%d chaves" % (len(node) - 14))
            return "{" + ", ".join(parts) + "}"
        if isinstance(node, list):
            if not node:
                return "lista[0]"
            return "lista[%d de %s]" % (len(node),
                                        describe(node[0], depth + 1))
        if isinstance(node, bool):
            return "sim/não"
        if isinstance(node, (int, float)):
            return "número"
        if isinstance(node, str):
            return "texto"
        if node is None:
            return "vazio"
        return type(node).__name__

    text = describe(payload)
    return text[:max_chars]

def doorbell_missing_parts(secrets_map):
    secrets_map = doorbell_active_secrets(secrets_map)
    conta = ("proprietária" if secrets_map.get("_account_mode")
             == "proprietaria" else "secundária")
    missing = []
    if not (secrets_map.get("email") or "").strip():
        missing.append("o e-mail da conta %s" % conta)
    if not secrets_map.get("password"):
        missing.append("a senha da conta %s" % conta)
    if not secrets_map.get("login_key") \
            and not secrets_map.get("login_candidates"):
        missing.append("a chave de assinatura do login (passo 3)")
    if not secrets_map.get("socket_key") \
            and not secrets_map.get("socket_candidates"):
        missing.append("a chave do canal de avisos/socket (passo 3)")
    return missing

def doorbell_configured(secrets_map=None):
    secrets_map = secrets_map if secrets_map is not None else doorbell_secrets()
    return not doorbell_missing_parts(secrets_map)

def doorbell_rest_login_detailed(secrets_map=None, diag=None,
                                 preferred_identity="",
                                 push_token_mode="literal",
                                 app_udid_override="",
                                 group_variant_name="",
                                 candidate_start=0,
                                 promote=True):
    """Login REST + check_session com diagnóstico por etapa.

    Tenta combinações limitadas identidade x candidata de login (a
    identidade preferida com todas as candidatas; as outras com as
    primeiras), promovendo a combinação que funcionar. Devolve dict com
    session_id, servers [(host, porta)], check, identity e índices.
    Erros separam claramente: REST recusado x sem resposta x check sem
    servidor. Nenhum segredo no diagnóstico."""
    secrets_map = doorbell_active_secrets(secrets_map)
    diag = diag if diag is not None else doorbell_new_diagnostic()
    group = doorbell_group_variant(
        group_variant_name or secrets_map.get("app_group_variant") or "")
    missing = doorbell_missing_parts(secrets_map)
    if missing:
        diag["stage"] = "config"
        _diag_attempt(diag, "config", "falta configurar",
                      detail=", ".join(missing))
        raise DoorbellError(
            "Falta configurar: " + ", ".join(missing) + ". Siga os passos "
            "da aba Campainha aqui no painel.")
    email = secrets_map["email"].strip()
    app_udid = (app_udid_override or "").strip() or doorbell_app_udid(secrets_map)
    candidates = doorbell_login_candidates(secrets_map)
    # A chave do socket também entra no fim da fila do login (papéis podem
    # ter sido trocados na extração), sem duplicar.
    for extra in doorbell_socket_candidates(secrets_map):
        if extra not in candidates:
            candidates.append(extra)
    if candidate_start and candidates:
        start = int(candidate_start) % len(candidates)
        candidates = candidates[start:] + candidates[:start]
        candidate_offset = start
    else:
        candidate_offset = 0
    identities = doorbell_identities(secrets_map)
    if preferred_identity:
        identities.sort(key=lambda ident: 0 if ident["app_name"]
                        == preferred_identity else 1)
    session_id = ""
    used = None
    attempts = 0
    network_errors = 0
    last_code = ""
    for ident_index, identity in enumerate(identities):
        pool = candidates if ident_index == 0 else candidates[:4]
        for cand_index, candidate in enumerate(pool):
            if attempts >= DOORBELL_MAX_REST_ATTEMPTS:
                break
            if attempts and DOORBELL_ATTEMPT_PAUSE:
                time.sleep(DOORBELL_ATTEMPT_PAUSE)
            attempts += 1
            started = time.time()
            sign_source = "%s/%s%s" % (email, secrets_map["password"],
                                       candidate)
            form_fields = {
                "username": email,
                "password": secrets_map["password"],
                "sign": hashlib.md5(sign_source.encode("utf-8")).hexdigest(),
                "appSn": app_udid,
            }
            if push_token_mode == "literal":
                form_fields["pushToken"] = "pushToken"
            elif push_token_mode == "empty":
                form_fields["pushToken"] = ""
            form_fields.update(group["form"])
            form = urllib.parse.urlencode(form_fields).encode("utf-8")
            headers = dict(_doorbell_headers(app_udid, identity=identity),
                           **{"Content-Type":
                              "application/x-www-form-urlencoded"})
            headers.update(group["headers"])
            try:
                status, payload = _doorbell_json(
                    "POST", DOORBELL_API_BASE + "app_group/login",
                    headers, form, timeout=DOORBELL_REST_TIMEOUT)
            except Exception:
                network_errors += 1
                _diag_attempt(diag, "rest", "sem resposta da nuvem",
                              identity=identity["app_name"],
                              candidate_index=candidate_offset + cand_index,
                              variant=group["name"]
                              if group["name"] != "sem-grupo" else "",
                              elapsed_ms=(time.time() - started) * 1000)
                if network_errors >= 3 and not last_code:
                    break
                continue
            code = _payload_code(payload)
            last_code = code or last_code
            found_session = _payload_session(payload)
            elapsed = (time.time() - started) * 1000
            if found_session and code in ("", "0", "0.0"):
                session_id = found_session
                used = (identity, cand_index, candidate, payload)
                _diag_attempt(
                    diag, "rest", "login aceito",
                    identity=identity["app_name"],
                    candidate_index=candidate_offset + cand_index,
                    code=code,
                    elapsed_ms=elapsed,
                    variant=group["name"]
                    if group["name"] != "sem-grupo" else
                    ("push-" + push_token_mode
                     if push_token_mode != "literal" else ""),
                    detail=_flags_detail(_payload_session_flags(payload)),
                    structure=_payload_structure(payload))
                break
            _diag_attempt(diag, "rest", "login recusado",
                          identity=identity["app_name"],
                          candidate_index=candidate_offset + cand_index,
                          code=code, elapsed_ms=elapsed,
                          variant=group["name"]
                          if group["name"] != "sem-grupo" else "",
                          err_text=_payload_err_text(payload),
                          structure=_payload_structure(payload),
                          detail="HTTP %s" % status if status != 200 else "")
        if session_id or attempts >= DOORBELL_MAX_REST_ATTEMPTS:
            break
    if not session_id:
        diag["stage"] = "rest"
        if network_errors and network_errors == attempts:
            raise DoorbellError(
                "Não consegui falar com a nuvem LiveHome no login da "
                "conta secundária (sem resposta em %d tentativa(s)). "
                "Confira a internet do Umbrel e toque em Testar conexão "
                "no passo 5." % attempts)
        raise DoorbellError(
            "A nuvem LiveHome recusou o LOGIN da conta secundária %s "
            "(etapa REST, antes do canal de avisos%s). Confira o e-mail "
            "e a senha DA CONTA SECUNDÁRIA (a nova, não a do "
            "proprietário). Se estiverem certos, reenvie o pacote "
            "oficial Kement no passo 3 — a leitura atual também varre as "
            "bibliotecas nativas dele — e toque em Testar conexão."
            % (mask_email(email),
               ", código %s" % last_code if last_code else ""))
    identity, cand_index, candidate, login_payload = used
    cand_index = candidate_offset + cand_index
    if promote:
        _promote_login_candidate(candidate, identity["variant"],
                                 secrets_map, identity["app_name"])
        if (secrets_map.get("app_group_variant") or "") != group["name"]:
            doorbell_save_secret("app_group_variant", group["name"])
    server_entries = _payload_server_entries(login_payload)
    servers = [(e["host"], e["port"]) for e in server_entries]
    check = {}
    if servers:
        _diag_attempt(diag, "check", "servidor veio na resposta do login",
                      identity=identity["app_name"],
                      server_index=0, host=servers[0][0],
                      port=servers[0][1])
    # check_session: caminho conhecido e variantes plausíveis, em ordem,
    # só até achar servidor. Cada tentativa fica no diagnóstico.
    check_paths = [
        "check_session/%s/%s" % (urllib.parse.quote(session_id, safe=""),
                                 urllib.parse.quote(app_udid, safe="")),
        "app_group/check_session/%s/%s" % (
            urllib.parse.quote(session_id, safe=""),
            urllib.parse.quote(app_udid, safe="")),
    ]
    for path_index, path in enumerate(check_paths):
        if servers and path_index:
            break
        started = time.time()
        try:
            check_headers = _doorbell_headers(app_udid, identity=identity)
            check_headers.update(group["headers"])
            status, payload = _doorbell_json(
                "GET", DOORBELL_API_BASE + path, check_headers,
                timeout=DOORBELL_REST_TIMEOUT)
        except Exception:
            _diag_attempt(diag, "check", "sem resposta da nuvem",
                          identity=identity["app_name"],
                          elapsed_ms=(time.time() - started) * 1000,
                          detail="caminho %d" % (path_index + 1))
            continue
        check = payload
        found_entries = _payload_server_entries(payload)
        found = [(e["host"], e["port"]) for e in found_entries]
        for entry in found_entries:
            if entry not in server_entries:
                server_entries.append(entry)
        for server in found:
            if server not in servers:
                servers.append(server)
        _diag_attempt(
            diag, "check",
            "servidor de avisos indicado" if found else
            "resposta sem servidor de avisos",
            identity=identity["app_name"], code=_payload_code(payload),
            host=found[0][0] if found else "",
            port=found[0][1] if found else 0,
            elapsed_ms=(time.time() - started) * 1000,
            detail=" ".join(x for x in (
                "caminho %d" % (path_index + 1),
                _flags_detail(_payload_session_flags(payload))) if x),
            err_text=_payload_err_text(payload)
            if not _result_ok(payload) else "",
            structure=_payload_structure(payload))
        if found:
            break
    if not servers:
        diag["stage"] = "check"
        raise DoorbellError(
            "O login da conta secundária %s FUNCIONOU, mas a nuvem não "
            "indicou o servidor do canal de avisos (check_session). "
            "Toque em Testar conexão no passo 5; se repetir, confira se "
            "a campainha já foi compartilhada com essa conta e me mande "
            "um print do diagnóstico." % mask_email(email))
    return {"session_id": session_id, "servers": servers[:4],
            "server_entries": server_entries[:4],
            "account": _payload_account(login_payload),
            "session_flags": _payload_session_flags(login_payload),
            "app_udid": app_udid,
            "check": check, "identity": identity,
            "login_candidate_index": cand_index,
            "login_candidate": candidate,
            "group_variant": group["name"],
            "account_mode": secrets_map.get("_account_mode",
                                            "secundaria"),
            "devices_hint": _merge_devices(
                _payload_devices(check, exclude_ids=(app_udid,)),
                _payload_devices(login_payload,
                                 exclude_ids=(app_udid,)))}

def doorbell_rest_login(secrets_map=None, diag=None):
    """Compatibilidade: (session_id, host, porta, payload do check)."""
    result = doorbell_rest_login_detailed(secrets_map, diag)
    host, port = result["servers"][0]
    return result["session_id"], host, port, result["check"]

def doorbell_socket_candidates(secrets_map):
    candidates = [str(c) for c in (secrets_map.get("socket_candidates") or [])
                  if str(c).strip()]
    single = (secrets_map.get("socket_key") or "").strip()
    if single and single not in candidates:
        candidates.insert(0, single)
    return candidates

def _open_doorbell_socket(host, port, timeout=15, use_tls=False):
    if DOORBELL_SOCKET_FACTORY is not None:
        try:
            return DOORBELL_SOCKET_FACTORY(host, port, timeout, use_tls)
        except TypeError:
            return DOORBELL_SOCKET_FACTORY(host, port, timeout)
    raw = socket.create_connection((host, port), timeout=timeout)
    if not use_tls:
        return raw
    context = ssl.create_default_context()
    try:
        return context.wrap_socket(raw, server_hostname=host)
    except Exception:
        try:
            raw.close()
        except Exception:
            pass
        raise

def _doorbell_socket_payload(variant, candidate, app_udid, email,
                             identity, session_id="", account=None,
                             group_fields=None):
    """Payload do login do canal por variação nomeada (sem segredos no
    nome). A nuvem aceita o login mas devolve lista vazia quando a
    sessão não amarra nos aparelhos, então variamos sessão/uid,
    pushToken e a fórmula do token k, de forma limitada."""
    account = account or {}
    uid = str(account.get("uid") or "")
    username = str(account.get("username") or "")
    def token(source, prefix="0"):
        return prefix + hashlib.md5(source.encode("utf-8")).hexdigest()
    base = {"cmd": "login", "udid": app_udid, "username": email,
            "pushToken": "pushToken", "lang": "en",
            "AppName": identity["app_name"],
            "k": token(candidate + app_udid + "login")}
    if variant == "atual":
        return base
    if variant == "tls-atual":
        return base
    payload = dict(base)
    if variant in ("sessao-uid", "tls-sessao-uid", "completo"):
        payload.pop("pushToken", None)
        if session_id:
            payload["session_id"] = session_id
        if uid:
            payload["uid"] = uid
        payload["AppVersion"] = identity["app_version"]
        payload["version"] = identity["app_version"]
        payload["os"] = "2"
        payload["platform"] = "android"
        if variant == "completo":
            payload["appName"] = identity["app_name"]
            payload["appVersion"] = identity["app_version"]
            payload["AppLang"] = "en"
        return payload
    if variant == "uid-username":
        payload.pop("pushToken", None)
        payload["username"] = uid or username or email
        if uid:
            payload["uid"] = uid
        if session_id:
            payload["session_id"] = session_id
        payload["k"] = token(candidate + (uid or app_udid) + "login")
        return payload
    if variant == "sem-push":
        payload.pop("pushToken", None)
        if session_id:
            payload["session_id"] = session_id
        return payload
    if variant == "push-vazio":
        payload["pushToken"] = ""
        if session_id:
            payload["session_id"] = session_id
        return payload
    if variant == "k-sem-prefixo":
        if session_id:
            payload["session_id"] = session_id
        payload["k"] = token(candidate + app_udid + "login", prefix="")
        return payload
    if variant == "k-username":
        if session_id:
            payload["session_id"] = session_id
        if uid:
            payload["uid"] = uid
        payload["k"] = token(candidate + email + "login")
        return payload
    if variant == "criptografia":
        # check_session indica enable_encryption=1: declara a
        # criptografia no login do canal, com sessão/uid.
        payload.pop("pushToken", None)
        if session_id:
            payload["session_id"] = session_id
        if uid:
            payload["uid"] = uid
        payload["enable_encryption"] = 1
        payload["encryption"] = 1
        payload["AppVersion"] = identity["app_version"]
        return payload
    return base

class _LineSocket:
    """Socket TCP com mensagens JSON em fluxo.

    A nuvem pode responder sem quebra de linha final, com separadores
    \n\r\0 entre objetos, vários objetos num chunk só ou um objeto
    partido entre chunks. Por isso a leitura é um decodificador JSON
    incremental sobre o buffer, não "uma linha por mensagem". O envio
    continua JSON compacto + \n."""

    def __init__(self, sock):
        self.sock = sock
        self.buffer = ""
        self.pending = []
        self.decoder = json.JSONDecoder()
        self.send_lock = threading.Lock()

    def send_json(self, obj):
        line = (json.dumps(obj, separators=(",", ":")) + "\n").encode("utf-8")
        with self.send_lock:
            self.sock.sendall(line)

    def _drain_buffer(self):
        """Extrai todos os objetos JSON completos já no buffer."""
        while True:
            text = self.buffer.lstrip("\n\r\0 \t")
            if not text:
                self.buffer = ""
                return
            try:
                obj, end = self.decoder.raw_decode(text)
            except ValueError:
                self.buffer = text
                return
            self.buffer = text[end:]
            if isinstance(obj, dict):
                self.pending.append(obj)

    def read_json(self, timeout=None):
        """Próxima mensagem, ou None se o timeout estourar sem objeto
        completo. Levanta ConnectionError se a nuvem fechar a conexão."""
        if timeout is not None:
            try:
                self.sock.settimeout(timeout)
            except Exception:
                pass
        while not self.pending:
            self._drain_buffer()
            if self.pending:
                break
            try:
                chunk = self.sock.recv(65536)
            except (socket.timeout, TimeoutError):
                return None
            if not chunk:
                raise ConnectionError("a nuvem fechou a conexão")
            self.buffer += chunk.decode("utf-8", "replace")
        return self.pending.pop(0)

    def close(self):
        try:
            self.sock.close()
        except Exception:
            pass

def _socket_query_devices(line_sock, app_udid, full=False, diag=None,
                          identity_name=""):
    """Pede a lista/estado dos aparelhos após um login sem aparelhos.

    Tenta devices-state e, se vier vazio, comandos plausíveis de lista
    (um por vez, espera curta). Devolve (devices, estrutura, comando)."""
    structure = ""
    last_cmd = ""
    commands = ("devices-state", "device-list", "get-devices",
                "shared-devices", "get-shared-devices",
                "shared-device-list") if full else ("devices-state",)
    for command in commands:
        try:
            line_sock.send_json({"cmd": command, "udid": app_udid})
        except Exception:
            return [], structure, last_cmd
        deadline = time.time() + DOORBELL_DEVICE_QUERY_TIMEOUT
        while time.time() < deadline:
            remaining = max(0.05, deadline - time.time())
            try:
                message = line_sock.read_json(timeout=min(0.5, remaining))
            except ConnectionError:
                return [], structure, last_cmd
            except Exception:
                return [], structure, last_cmd
            if message is None:
                continue
            cmd = _diag_safe_cmd(message.get("cmd"))
            if cmd == "kickout-app":
                raise DoorbellKickout(
                    "A nuvem derrubou esta sessão: alguém entrou na conta "
                    "secundária em outro lugar (celular/app). Use a conta "
                    "secundária SÓ aqui no Umbrel e a do proprietário no "
                    "seu celular.")
            last_cmd = cmd or last_cmd
            structure = _payload_structure(message)
            if diag is not None and not _result_ok(message):
                _diag_attempt(
                    diag, "socket", "consulta de aparelhos recusada",
                    identity=identity_name, cmd=cmd,
                    code=_diag_safe_code(message.get(
                        "err_no", message.get("code"))),
                    err_text=_payload_err_text(message),
                    structure=structure)
            devices = _payload_devices(message, exclude_ids=(app_udid,))
            if devices:
                return devices, structure, last_cmd
            break       # respondeu vazio: próximo comando
    return [], structure, last_cmd

def _socket_login_once(host, port, secrets_map, session_hint="",
                       servers=None, identity=None, diag=None,
                       known_devices=None, only_identity_name="",
                       server_entries=None, account=None,
                       app_udid_override="", group_variant_name="",
                       quick=False):
    """Login no canal tentando combinações limitadas e ordenadas.

    Evidência v1.5.3: a nuvem aceita o login (código 0) em todas as
    identidades mas devolve devices lista[0], mesmo com o aparelho
    visível no app da conta secundária. Login aceito vazio, portanto,
    NÃO é sucesso: variamos payload (sessão/uid, pushToken, token k),
    transporte (porta comum x ssl_port/TLS verificado), identidade
    (variante primeiro) e candidata, promovendo a combinação que
    trouxer aparelhos. Só servidores de comando entram; depois que um
    cmd_server aceita login, outros servidores não são tentados.
    Devolve (_LineSocket, devices, chave_que_funcionou)."""
    secrets_map = doorbell_active_secrets(secrets_map)
    email = secrets_map["email"].strip()
    group = doorbell_group_variant(
        group_variant_name or secrets_map.get("app_group_variant") or "")
    app_udid = (app_udid_override or "").strip() or doorbell_app_udid(secrets_map)
    diag = diag if diag is not None else doorbell_new_diagnostic()
    socket_candidates = doorbell_socket_candidates(secrets_map)
    if not socket_candidates:
        raise DoorbellError(
            "Falta a chave do canal de avisos/socket (passo 3 da aba "
            "Campainha): envie o pacote oficial do LiveHome/Kement ou "
            "cole a chave.")
    cross_candidates = [c for c in doorbell_login_candidates(secrets_map)
                        if c not in socket_candidates]
    entries = []
    for entry in server_entries or []:
        if isinstance(entry, dict) and entry.get("host"):
            entries.append({"host": entry["host"],
                            "port": int(entry.get("port") or port),
                            "ssl_port": int(entry.get("ssl_port") or 0)})
    for item in servers or []:
        if isinstance(item, (list, tuple)) and len(item) >= 2:
            candidate_entry = {"host": item[0], "port": int(item[1]),
                               "ssl_port": 0}
            if candidate_entry not in entries:
                entries.append(candidate_entry)
    if not entries:
        entries = [{"host": host, "port": int(port), "ssl_port": 0}]
    elif entries[0]["host"] != host or entries[0]["port"] != int(port):
        entries.insert(0, {"host": host, "port": int(port), "ssl_port": 0})
    identities = doorbell_identities(secrets_map, variant_first=True)
    if identity and all(i["app_name"] != identity["app_name"]
                        or i["app_version"] != identity["app_version"]
                        for i in identities):
        identities.append(identity)
    if only_identity_name:
        filtered = [i for i in identities
                    if i["app_name"] == only_identity_name]
        if filtered:
            identities = filtered
    variant = doorbell_variant(secrets_map)
    variant_identities = [i for i in identities
                          if i["variant"] == variant] or identities[:1]
    saved_variant = str(secrets_map.get("socket_variant") or "").strip()
    # Plano: (servidor_idx, identidade, candidata_idx, candidata, variação)
    plan = []
    seen = set()

    def add_plan(server_idx, ident, cand_idx, candidate, variation):
        if variation.startswith("tls-") and not entries[server_idx]["ssl_port"]:
            return
        key = (server_idx, ident["app_name"], ident["app_version"],
               candidate, variation)
        if key not in seen:
            seen.add(key)
            plan.append((server_idx, ident, cand_idx, candidate, variation))

    first_variants = ["sessao-uid", "tls-sessao-uid", "atual", "tls-atual"]
    if saved_variant:
        first_variants = [saved_variant] + [
            v for v in first_variants if v != saved_variant]
    # 1a) Candidatas cedo: se a 1ª for errada e a nuvem aceitar vazio,
    #     a certa aparece sem gastar todas as variações na errada.
    for ident in variant_identities:
        for cand_idx, candidate in enumerate(socket_candidates[:4]):
            add_plan(0, ident, cand_idx, candidate, first_variants[0])
    # 1b) Identidades da variante x melhor candidata x payload/transporte.
    for ident in variant_identities:
        for variation in first_variants:
            add_plan(0, ident, 0, socket_candidates[0], variation)
    # 2) Outras identidades, melhor candidata, variações principais.
    for ident in identities:
        if ident in variant_identities:
            continue
        for variation in ("sessao-uid",):
            add_plan(0, ident, 0, socket_candidates[0], variation)
    # 3) Outras candidatas do socket na identidade da variante.
    for cand_idx, candidate in enumerate(socket_candidates[1:5], start=1):
        for variation in ("sessao-uid", "atual"):
            add_plan(0, variant_identities[0], cand_idx, candidate,
                     variation)
    # 4) Variações restantes de payload na melhor candidata.
    for ident in variant_identities[:1]:
        for variation in ("uid-username", "sem-push", "push-vazio",
                          "k-sem-prefixo", "k-username", "completo"):
            add_plan(0, ident, 0, socket_candidates[0], variation)
    # 5) Papéis trocados na extração.
    for cand_idx, candidate in enumerate(cross_candidates[:4]):
        add_plan(0, variant_identities[0],
                 len(socket_candidates) + cand_idx, candidate, "sessao-uid")
    # 6) Outros servidores DE COMANDO, só se o primeiro não aceitar login
    #    (o corte abaixo pula esta fase quando já houve login aceito).
    for server_idx in range(1, len(entries)):
        for variation in ("sessao-uid", "atual"):
            add_plan(server_idx, variant_identities[0], 0,
                     socket_candidates[0], variation)
    if quick:
        # Rodada exploratória (grupo/candidata/QR): só as variações que
        # a nuvem já aceitou, candidata principal, identidades da
        # variante — sem repetir o plano inteiro a cada hipótese.
        quick_plan = []
        seen_quick = set()
        for ident in variant_identities:
            for variation in ("atual", "push-vazio"):
                key = (ident["app_name"], variation)
                if key not in seen_quick:
                    seen_quick.add(key)
                    quick_plan.append((0, ident, 0, socket_candidates[0],
                                       variation))
        plan = quick_plan
    else:
        # variação de criptografia entra no plano completo
        add_plan(0, variant_identities[0], 0, socket_candidates[0],
                 "criptografia")
        plan = plan[:DOORBELL_MAX_SOCKET_ATTEMPTS]

    def promote(ident, candidate, variation):
        _promote_socket_candidate(candidate, secrets_map)
        if (secrets_map.get("app_identity") or "") != ident["app_name"]:
            doorbell_save_secret("app_identity", ident["app_name"])
        if (secrets_map.get("app_variant") or "") != ident["variant"]:
            doorbell_save_secret("app_variant", ident["variant"])
        if (secrets_map.get("socket_variant") or "") != variation:
            doorbell_save_secret("socket_variant", variation)
        if app_udid_override and \
                (secrets_map.get("app_udid") or "") != app_udid_override:
            doorbell_save_secret("app_udid", app_udid_override)

    last_kind = ""
    attempts = 0
    dead_endpoints = set()
    accepted_any = False
    queried_full = False
    best_empty = None
    for server_idx, ident, cand_idx, candidate, variation in plan:
        if accepted_any and server_idx > 0:
            continue        # cmd_server já respondeu: não gastar os outros
        entry = entries[server_idx]
        use_tls = variation.startswith("tls-")
        srv_host = entry["host"]
        srv_port = entry["ssl_port"] if use_tls else entry["port"]
        endpoint = (server_idx, use_tls, srv_port)
        if endpoint in dead_endpoints:
            continue
        if attempts and DOORBELL_ATTEMPT_PAUSE:
            time.sleep(DOORBELL_ATTEMPT_PAUSE)
        attempts += 1
        started = time.time()
        line_sock = None
        keep_open = False
        try:
            line_sock = _LineSocket(_open_doorbell_socket(
                srv_host, srv_port,
                timeout=DOORBELL_SOCKET_CONNECT_TIMEOUT, use_tls=use_tls))
        except ssl.SSLCertVerificationError:
            last_kind = "tls-cert"
            dead_endpoints.add(endpoint)
            _diag_attempt(
                diag, "socket",
                "certificado TLS recusado na verificação (não relaxei)",
                identity=ident["app_name"], candidate_index=cand_idx,
                server_index=server_idx, host=srv_host, port=srv_port,
                variant=variation,
                elapsed_ms=(time.time() - started) * 1000)
            continue
        except ssl.SSLError:
            last_kind = "tls"
            dead_endpoints.add(endpoint)
            _diag_attempt(diag, "socket", "falha TLS ao abrir o canal",
                          identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        except (socket.timeout, TimeoutError):
            last_kind = "timeout"
            dead_endpoints.add(endpoint)
            _diag_attempt(diag, "socket", "servidor não respondeu "
                          "(timeout ao abrir)", identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        except ConnectionRefusedError:
            last_kind = "refused"
            dead_endpoints.add(endpoint)
            _diag_attempt(diag, "socket", "conexão recusada pelo servidor",
                          identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        except Exception:
            last_kind = "open-error"
            _diag_attempt(diag, "socket", "não consegui abrir a conexão",
                          identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        try:
            payload = _doorbell_socket_payload(
                variation, candidate, app_udid, email, ident,
                session_id=session_hint, account=account)
            if group["socket"]:
                payload.update(group["socket"])
            line_sock.send_json(payload)
            deadline = time.time() + DOORBELL_SOCKET_RESPONSE_TIMEOUT
            unexpected = []
            while time.time() < deadline:
                remaining = max(0.1, deadline - time.time())
                message = line_sock.read_json(timeout=min(2, remaining))
                if message is None:
                    continue
                cmd = _diag_safe_cmd(message.get("cmd"))
                if cmd == "kickout-app":
                    _diag_attempt(diag, "socket",
                                  "sessão derrubada (kickout)",
                                  identity=ident["app_name"],
                                  candidate_index=cand_idx,
                                  server_index=server_idx, host=srv_host,
                                  port=srv_port, cmd=cmd, variant=variation,
                                  elapsed_ms=(time.time() - started) * 1000)
                    raise DoorbellKickout(
                        "A nuvem derrubou esta sessão: alguém entrou na "
                        "conta secundária em outro lugar (celular/app). "
                        "Use a conta secundária SÓ aqui no Umbrel e a do "
                        "proprietário no seu celular.")
                if cmd != "login":
                    stray = _payload_devices(message,
                                             exclude_ids=(app_udid,))
                    if stray:
                        devices = _merge_devices(known_devices, stray)
                        _diag_attempt(
                            diag, "socket", "canal de avisos aceito",
                            identity=ident["app_name"],
                            candidate_index=cand_idx,
                            server_index=server_idx, host=srv_host,
                            port=srv_port, cmd=cmd, variant=variation,
                            elapsed_ms=(time.time() - started) * 1000,
                            detail="%d aparelho(s) na conta" % len(devices),
                            structure=_payload_structure(message))
                        if best_empty:
                            best_empty[0].close()
                        promote(ident, candidate, variation)
                        return line_sock, devices, candidate
                    if cmd and cmd not in unexpected:
                        unexpected.append(cmd)
                    continue
                code = _diag_safe_code(message.get("err_no",
                                                   message.get("code")))
                if code in ("0", "0.0", ""):
                    accepted_any = True
                    devices = _merge_devices(
                        known_devices,
                        _payload_devices(message, exclude_ids=(app_udid,)))
                    _diag_attempt(diag, "socket", "canal de avisos aceito",
                                  identity=ident["app_name"],
                                  candidate_index=cand_idx,
                                  server_index=server_idx, host=srv_host,
                                  port=srv_port, code=code, cmd=cmd,
                                  variant=variation,
                                  elapsed_ms=(time.time() - started) * 1000,
                                  detail="%d aparelho(s) na conta"
                                  % len(devices),
                                  structure=_payload_structure(message))
                    if not devices:
                        queried, q_structure, q_cmd = \
                            _socket_query_devices(
                                line_sock, app_udid,
                                full=not queried_full and not quick,
                                diag=diag,
                                identity_name=ident["app_name"])
                        queried_full = True
                        devices = _merge_devices(devices, queried)
                        _diag_attempt(
                            diag, "socket",
                            "consulta de aparelhos após login vazio",
                            identity=ident["app_name"],
                            candidate_index=cand_idx,
                            server_index=server_idx, host=srv_host,
                            port=srv_port, cmd=q_cmd, variant=variation,
                            elapsed_ms=(time.time() - started) * 1000,
                            detail="%d aparelho(s) na conta" % len(devices),
                            structure=q_structure)
                    if devices:
                        if best_empty:
                            best_empty[0].close()
                        promote(ident, candidate, variation)
                        return line_sock, devices, candidate
                    last_kind = "empty"
                    if best_empty is None:
                        best_empty = (line_sock, ident, candidate, variation)
                        keep_open = True
                    break
                last_kind = "rejected"
                _diag_attempt(diag, "socket", "login do canal recusado",
                              identity=ident["app_name"],
                              candidate_index=cand_idx,
                              server_index=server_idx, host=srv_host,
                              port=srv_port, code=code, cmd=cmd,
                              variant=variation,
                              elapsed_ms=(time.time() - started) * 1000,
                              err_text=_payload_err_text(message),
                              structure=_payload_structure(message))
                break
            else:
                last_kind = "timeout"
                _diag_attempt(
                    diag, "socket",
                    "sem resposta ao login do canal (timeout)",
                    identity=ident["app_name"], candidate_index=cand_idx,
                    server_index=server_idx, host=srv_host, port=srv_port,
                    cmd=unexpected[0] if unexpected else "",
                    variant=variation,
                    elapsed_ms=(time.time() - started) * 1000,
                    detail=("resposta inesperada: "
                            + ", ".join(unexpected[:3]))
                    if unexpected else "")
        except DoorbellKickout:
            if line_sock:
                line_sock.close()
            if best_empty:
                best_empty[0].close()
            raise
        except ConnectionError:
            last_kind = "closed"
            _diag_attempt(diag, "socket", "a nuvem fechou a conexão",
                          identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
        except Exception:
            last_kind = "error"
            _diag_attempt(diag, "socket", "falha ao falar com o servidor",
                          identity=ident["app_name"],
                          candidate_index=cand_idx,
                          server_index=server_idx, host=srv_host,
                          port=srv_port, variant=variation,
                          elapsed_ms=(time.time() - started) * 1000)
        if line_sock and not keep_open:
            line_sock.close()
    if best_empty is not None:
        line_sock, ident, candidate, variation = best_empty
        promote(ident, candidate, variation)
        return line_sock, [], candidate
    diag["stage"] = "socket"
    if last_kind == "rejected":
        raise DoorbellError(
            "O login da conta secundária funcionou, mas a nuvem RECUSOU "
            "a chave do canal de avisos/socket em todas as candidatas e "
            "variações tentadas. Reenvie o pacote oficial Kement no "
            "passo 3 e toque em Testar conexão no passo 5. Diagnóstico "
            "detalhado logo abaixo do estado.")
    raise DoorbellError(
        "O login da conta secundária funcionou, mas o canal de avisos "
        "(socket) não respondeu ao login em %d tentativa(s) "
        "(identidades, candidatas, payload e transporte tentados em "
        "ordem). Toque em Testar conexão no passo 5; se repetir, me "
        "mande um print do diagnóstico abaixo do estado." % attempts)

def _promote_socket_candidate(candidate, secrets_map):
    candidates = doorbell_socket_candidates(secrets_map)
    if candidates and candidates[0] != candidate:
        candidates = [candidate] + [c for c in candidates if c != candidate]
        doorbell_save_secret("socket_candidates", candidates)
    if (secrets_map.get("socket_key") or "") != candidate:
        doorbell_save_secret("socket_key", candidate)

def _doorbell_rest_device_query(result, secrets_map, diag):
    """Consulta REST de aparelhos da conta com a sessão (último recurso
    quando o canal loga mas devolve lista vazia). Endpoints plausíveis,
    limitados, diagnóstico só com código/estrutura sem valores."""
    session_id = result.get("session_id") or ""
    app_udid = result.get("app_udid") or doorbell_app_udid(secrets_map)
    identity = result.get("identity")
    paths = [
        "app_group/devices/%s/%s",
        "app_group/device_list/%s/%s",
        "app_group/shared_devices/%s/%s",
        "devices/%s/%s",
    ]
    for path_template in paths:
        path = path_template % (
            urllib.parse.quote(session_id, safe=""),
            urllib.parse.quote(app_udid, safe=""))
        started = time.time()
        try:
            _status, payload = _doorbell_json(
                "GET", DOORBELL_API_BASE + path,
                _doorbell_headers(app_udid, identity=identity),
                timeout=DOORBELL_REST_TIMEOUT)
        except Exception:
            _diag_attempt(diag, "device",
                          "consulta REST de aparelhos sem resposta",
                          identity=(identity or {}).get("app_name", ""),
                          variant=path_template.split("/")[0] + "-rest",
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        devices = _payload_devices(payload, exclude_ids=(app_udid,))
        _diag_attempt(diag, "device", "consulta REST de aparelhos",
                      identity=(identity or {}).get("app_name", ""),
                      code=_payload_code(payload),
                      variant=path_template.split("/")[0] + "-rest",
                      elapsed_ms=(time.time() - started) * 1000,
                      detail="%d aparelho(s) na conta" % len(devices),
                      err_text=_payload_err_text(payload)
                      if not _result_ok(payload) else "",
                      structure=_payload_structure(payload))
        if devices:
            return devices
    return []


def _doorbell_accept_qr_share(result, secrets_map, diag):
    """Tenta aceitar/vincular o QR salvo à sessão/conta em uso.

    Endpoints plausíveis, limitados, diagnóstico por tentativa com
    código/texto do servidor/estrutura sem valores. O QR guardado
    NÃO é apagado, aceito ou não. Devolve True se algum endpoint
    respondeu código 0 (aí quem chama re-consulta os aparelhos)."""
    secrets_map = doorbell_active_secrets(secrets_map)
    qr_code = (secrets_map.get("qr") or "").strip()
    if not qr_code:
        return False
    parsed = parse_doorbell_qr(qr_code)
    hint = parsed.get("device_hint") or ""
    session_id = result.get("session_id") or ""
    app_udid = result.get("app_udid") or doorbell_app_udid(secrets_map)
    identity = result.get("identity")
    group = doorbell_group_variant(result.get("group_variant") or "")
    fields = {"session_id": session_id,
              "username": secrets_map.get("email") or "",
              "appSn": app_udid, "code": qr_code, "qr": qr_code}
    for key, value in (parsed.get("fields") or {}).items():
        fields.setdefault(key, value)
    if hint:
        fields.setdefault("udid", hint)
        fields.setdefault("device_udid", hint)
    fields.update(group["form"])
    headers = dict(_doorbell_headers(app_udid, identity=identity),
                   **{"Content-Type": "application/x-www-form-urlencoded"})
    headers.update(group["headers"])
    endpoints = ("app_group/share_device", "app_group/accept_share",
                 "app_group/accept_shared_device",
                 "app_group/bind_shared_device", "app_share_device",
                 "share_device", "accept_share")
    for endpoint in endpoints:
        started = time.time()
        try:
            _status, payload = _doorbell_json(
                "POST", DOORBELL_API_BASE + endpoint, headers,
                urllib.parse.urlencode(fields).encode("utf-8"),
                timeout=DOORBELL_REST_TIMEOUT)
        except Exception:
            _diag_attempt(diag, "share", "sem resposta da nuvem",
                          identity=(identity or {}).get("app_name", ""),
                          variant=endpoint.replace("/", "-"),
                          elapsed_ms=(time.time() - started) * 1000)
            continue
        ok = _result_ok(payload)
        _diag_attempt(diag, "share",
                      "compartilhamento aceito" if ok
                      else "compartilhamento recusado",
                      identity=(identity or {}).get("app_name", ""),
                      code=_payload_code(payload),
                      variant=endpoint.replace("/", "-"),
                      elapsed_ms=(time.time() - started) * 1000,
                      err_text=_payload_err_text(payload) if not ok else "",
                      structure=_payload_structure(payload))
        if ok:
            return True
    _diag_attempt(diag, "share",
                  "QR não aceito nos endpoints tentados (pode ter "
                  "expirado; o compartilhamento por e-mail continua "
                  "valendo e o QR salvo não foi apagado)")
    return False

def doorbell_open_channel(secrets_map=None, diag=None, exhaustive=False):
    """Abre o canal (REST + socket) procurando aparelhos na conta.

    Rodada normal completa sempre. Com exhaustive=True (Testar
    conexão/sonda, não a reconexão automática), rodadas rápidas e
    limitadas atacam as hipóteses quando a lista vem vazia: outra
    identidade, grupo do app Kement, pacote Kement, outras candidatas
    de login, aceite do QR salvo + re-consulta, login sem pushToken
    e novo identificador do app. A combinação que trouxer aparelhos
    (grupo/candidata/identidade) é promovida e guardada cifrada.
    Devolve (line_sock, devices, result)."""
    secrets_map = doorbell_active_secrets(secrets_map)
    diag = diag if diag is not None else doorbell_new_diagnostic("conexão")
    variant = doorbell_variant(secrets_map)
    login_candidates = doorbell_login_candidates(secrets_map)

    def promote_combo(result):
        candidate = result.get("login_candidate") or ""
        identity = result.get("identity") or {}
        if candidate:
            _promote_login_candidate(candidate, identity.get("variant"),
                                     secrets_map,
                                     identity.get("app_name"))
        group_name = result.get("group_variant") or "sem-grupo"
        if (secrets_map.get("app_group_variant") or "") != group_name:
            doorbell_save_secret("app_group_variant", group_name)
        new_udid = result.get("app_udid") or ""
        if new_udid and (secrets_map.get("app_udid") or "") != new_udid:
            doorbell_save_secret("app_udid", new_udid)

    def run_round(kwargs, only_identity="", quick=False):
        result = doorbell_rest_login_detailed(secrets_map, diag, **kwargs)
        host, port = result["servers"][0]
        line_sock, devices, _cand = _socket_login_once(
            host, port, secrets_map, session_hint=result["session_id"],
            servers=result["servers"], identity=result["identity"],
            diag=diag, known_devices=result.get("devices_hint"),
            only_identity_name=only_identity,
            server_entries=result.get("server_entries"),
            account=result.get("account"),
            app_udid_override=result.get("app_udid", ""),
            group_variant_name=result.get("group_variant") or "",
            quick=quick)
        return line_sock, devices, result

    line_sock, devices, result = run_round({})
    if devices or not exhaustive:
        if devices:
            promote_combo(result)
        return line_sock, devices, result

    # Rodadas exploratórias rápidas, uma hipótese por vez.
    rounds = []
    used_name = (result or {}).get("identity", {}).get("app_name", "")
    others = [ident for ident in DOORBELL_IDENTITIES
              if ident["variant"] == variant
              and ident["app_name"] != used_name]
    if others:
        rounds.append(("outra identidade da variante no login",
                       others[0]["app_name"],
                       {"preferred_identity": others[0]["app_name"],
                        "promote": False}, others[0]["app_name"]))
    for group_name in ("grupo-kement", "pacote-kement",
                       "grupo-pacote-kement", "grupo-livehome"):
        if (result.get("group_variant") or "sem-grupo") == group_name:
            continue
        rounds.append(("grupo do app: %s" % group_name, group_name,
                       {"group_variant_name": group_name,
                        "promote": False}, ""))
    for start in (1, 2, 3):
        if start < len(login_candidates):
            rounds.append(("outra candidata de login (a %d)"
                           % (start + 1), "candidata-%d" % (start + 1),
                           {"candidate_start": start,
                            "promote": False}, ""))
    rounds.append(("login sem pushToken literal", "push-omit",
                   {"push_token_mode": "omit", "promote": False}, ""))
    rounds.append(("identificador do app novo em formato UUID",
                   "app-id-uuid",
                   {"app_udid_override": str(uuid.uuid4()),
                    "promote": False}, ""))

    qr_tried = False
    for label, variant_name, kwargs, only_identity in rounds:
        line_sock.close()
        _diag_attempt(diag, "device",
                      "0 aparelhos; tentando %s" % label,
                      variant=variant_name)
        line_sock, devices, result = run_round(
            kwargs, only_identity=only_identity, quick=True)
        if devices:
            promote_combo(result)
            return line_sock, devices, result
        # QR salvo: tenta aceitar uma vez, no meio das hipóteses, e
        # re-consulta na sequência se a nuvem aceitar.
        if not qr_tried and (secrets_map.get("qr") or "").strip():
            qr_tried = True
            if _doorbell_accept_qr_share(result, secrets_map, diag):
                line_sock.close()
                _diag_attempt(diag, "device",
                              "QR aceito; re-consultando aparelhos",
                              variant="qr-reconsulta")
                line_sock, devices, result = run_round(
                    {"promote": False}, quick=True)
                if devices:
                    promote_combo(result)
                    return line_sock, devices, result
    if not qr_tried and (secrets_map.get("qr") or "").strip():
        if _doorbell_accept_qr_share(result, secrets_map, diag):
            line_sock.close()
            line_sock, devices, result = run_round(
                {"promote": False}, quick=True)
            if devices:
                promote_combo(result)
                return line_sock, devices, result
    rest_devices = _doorbell_rest_device_query(result, secrets_map, diag)
    if rest_devices:
        promote_combo(result)
        return line_sock, rest_devices, result
    return line_sock, devices, result

def doorbell_probe_devices(secrets_map=None, diag=None):
    """Login curto (REST + socket) só para ver quais aparelhos a conta
    secundária já enxerga. Fecha o socket ao sair (não fica persistente)."""
    secrets_map = secrets_map if secrets_map is not None else doorbell_secrets()
    diag = diag if diag is not None else doorbell_new_diagnostic("sonda")
    line_sock, devices, _result = doorbell_open_channel(
        secrets_map, diag, exhaustive=True)
    try:
        return [d for d in devices if isinstance(d, dict)]
    finally:
        line_sock.close()

# --- Eventos da campainha ---------------------------------------------------
def _doorbell_event_row(row, settings=None):
    settings = settings if settings is not None else get_settings()
    try:
        event_time = datetime.fromisoformat(row.get("created_at") or "")
    except Exception:
        event_time = None
    # Flags pelo horário DO EVENTO: toque no silêncio não vira toque depois.
    flags = doorbell_event_flags(settings, row.get("kind") or "", event_time)
    return {
        "id": row["id"],
        "created_at": row["created_at"],
        "camera_id": 0,
        "camera": settings.get("doorbell_name") or "Campainha",
        "kind": row.get("kind") or "",
        "label": row.get("label") or "",
        "snapshot": row.get("snapshot") or "",
        "clip": row.get("clip") or "",
        "photo_status": row.get("photo_status") or (
            "ok" if row.get("snapshot") else "sem-foto"),
        "photo_note": row.get("photo_note") or "",
        "battery": row.get("battery"),
        "protected": bool(row.get("protected")),
        "drive_status": row.get("drive_status") or "nao-enfileirado",
        "drive_error": row.get("drive_error") or "",
        "ring_phone": flags["ring_phone"],
        "alert_phone": flags["alert_phone"],
        "quiet": flags["quiet"],
    }

def doorbell_events(limit=50, since_id=None):
    settings = get_settings()
    with db() as c:
        if since_id is not None:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM events WHERE camera_id=0 AND id>? "
                "ORDER BY id ASC LIMIT 200", (int(since_id),))]
        else:
            rows = [dict(r) for r in c.execute(
                "SELECT * FROM events WHERE camera_id=0 "
                "ORDER BY id DESC LIMIT ?",
                (max(1, min(200, int(limit or 50))),))]
    return [_doorbell_event_row(r, settings) for r in rows]

def _notify_doorbell_waiters():
    with _doorbell_cond:
        _doorbell_cond.notify_all()

def register_doorbell_event(kind, now=None, battery=None, fetch_photo=True):
    """Registra toque/movimento/bateria (sempre, mesmo no silêncio).
    Dedup: mesmo tipo em menos de 20s é o mesmo aviso repetido da nuvem.
    Devolve o id do evento ou None se foi duplicado."""
    now = now or datetime.now()
    labels = {"campainha": "Campainha",
              "movimento": "Movimento na campainha",
              "bateria": "Bateria da campainha"}
    if kind not in labels:
        return None
    settings = get_settings()
    if kind in ("campainha", "movimento"):
        with db() as c:
            row = c.execute(
                "SELECT created_at FROM events WHERE camera_id=0 AND kind=? "
                "ORDER BY id DESC LIMIT 1", (kind,)).fetchone()
        if row:
            try:
                last = datetime.fromisoformat(row["created_at"])
                if 0 <= (now - last).total_seconds() < DOORBELL_DEDUP_SECONDS:
                    return None
            except Exception:
                pass
    save_photos = bool(settings.get("doorbell_save_photos")) \
        and kind in ("campainha", "movimento")
    photo_status = "pendente" if save_photos else "sem-foto"
    photo_note = "" if save_photos else (
        "Sem foto: guardar fotos da campainha está desligado no painel."
        if kind in ("campainha", "movimento") else "")
    with _db_lock, db() as c:
        cur = c.execute(
            "INSERT INTO events(camera_id,created_at,snapshot,kind,label,"
            "photo_status,photo_note,battery) VALUES(0,?,'',?,?,?,?,?)",
            (now.isoformat(timespec="seconds"), kind, labels[kind],
             photo_status, photo_note, battery))
        event_id = cur.lastrowid
    log("Campainha: %s (evento %d)" % (labels[kind].lower(), event_id))
    _notify_doorbell_waiters()
    if save_photos and fetch_photo:
        threading.Thread(target=doorbell_fetch_photo_for_event,
                         args=(event_id, now), daemon=True).start()
    return event_id

def maybe_register_battery_event(battery, charging=False, now=None):
    """Bateria cruzou o limite: evento 'bateria' no máximo 1x por dia."""
    now = now or datetime.now()
    settings = get_settings()
    if battery is None or charging:
        return None
    if not settings.get("doorbell_battery_alert"):
        return None
    try:
        limit = int(settings.get("doorbell_battery_limit") or 20)
    except (TypeError, ValueError):
        limit = 20
    if battery > limit:
        return None
    with db() as c:
        row = c.execute(
            "SELECT created_at FROM events WHERE camera_id=0 AND "
            "kind='bateria' ORDER BY id DESC LIMIT 1").fetchone()
    if row and str(row["created_at"])[:10] == now.strftime("%Y-%m-%d"):
        return None
    return register_doorbell_event("bateria", now=now, battery=battery,
                                   fetch_photo=False)

# --- Foto do evento (miniatura na nuvem, via OSS assinado) ------------------
def _thumbnail_key(file_name):
    base, _ext = os.path.splitext(str(file_name or ""))
    return base + ".jpg"

def _clip_timestamp(file_name):
    m = re.match(r"(\d{14})", os.path.basename(str(file_name or "")))
    if not m:
        return None
    try:
        return datetime.strptime(m.group(1), "%Y%m%d%H%M%S")
    except ValueError:
        return None

def choose_photo_item(items, event_time):
    """Escolhe o clipe/foto da nuvem mais perto do evento (janela de -2min
    a +10min, preferindo logo depois do toque)."""
    best = None
    for item in items or []:
        if not isinstance(item, dict):
            continue
        stamp = _clip_timestamp(item.get("fileName"))
        if stamp is None:
            continue
        delta = (stamp - event_time).total_seconds()
        if delta < -120 or delta > 600:
            continue
        score = abs(delta) + (0 if delta >= -15 else 60)
        if best is None or score < best[0]:
            best = (score, item)
    return best[1] if best else None

def _oss_signed_headers(bucket, key, access_key_id, access_key_secret,
                        security_token, when=None):
    from email.utils import formatdate
    date = formatdate((when or datetime.now(timezone.utc)).timestamp(),
                      usegmt=True)
    to_sign = "GET\n\n\n%s\nx-oss-security-token:%s\n/%s/%s" % (
        date, security_token, bucket, key)
    signature = base64.b64encode(hmac.new(
        access_key_secret.encode("utf-8"), to_sign.encode("utf-8"),
        hashlib.sha1).digest()).decode()
    return {"Date": date,
            "x-oss-security-token": security_token,
            "Authorization": "OSS %s:%s" % (access_key_id, signature)}

def doorbell_download_photo(session_id, app_udid, device_udid, event_time):
    """Procura a miniatura do evento na nuvem e baixa. Devolve bytes JPEG
    ou None se a nuvem não tiver foto/clipe (ex.: sem assinatura)."""
    headers = _doorbell_headers(app_udid,
                                doorbell_variant(doorbell_secrets()))
    items = []
    for day_offset in (0, 1):
        day = (event_time + timedelta(days=day_offset)).strftime("%Y%m%d")
        for page in range(3):
            url = "%soss_get_files_v8/%s/%s/%s/%d/0/0" % (
                DOORBELL_API_BASE, urllib.parse.quote(session_id, safe=""),
                day, urllib.parse.quote(device_udid, safe=""), page)
            _status, payload = _doorbell_json("GET", url, headers)
            found = (payload.get("content") or {}).get("items") or []
            items.extend(found)
            if len(found) < 10:
                break
        if choose_photo_item(items, event_time):
            break
    item = choose_photo_item(items, event_time)
    if not item:
        return None
    bucket = str(item.get("bucket") or "")
    endpoint = str(item.get("endpoint") or "").strip()
    endpoint = re.sub(r"^https?://", "", endpoint).strip("/")
    key = _thumbnail_key(item.get("fileName"))
    if not bucket or not endpoint or not key.strip(".jpg"):
        return None
    sts_url = "%ssts/token/%s/%s/9" % (
        DOORBELL_API_BASE, urllib.parse.quote(session_id, safe=""),
        urllib.parse.quote(endpoint, safe=""))
    _status, payload = _doorbell_json("GET", sts_url, headers)
    content = payload.get("content") or {}
    access_key_id = str(content.get("AccessKeyId") or "")
    access_key_secret = str(content.get("AccessKeySecret") or "")
    security_token = str(content.get("SecurityToken") or "")
    if not (access_key_id and access_key_secret and security_token):
        return None
    signed = _oss_signed_headers(bucket, key, access_key_id,
                                 access_key_secret, security_token)
    url = "https://%s.%s/%s" % (bucket, endpoint,
                                urllib.parse.quote(key, safe="/"))
    status, body = doorbell_http_request("GET", url, signed, None, 30)
    if status != 200 or not body or body[:2] != b"\xff\xd8":
        return None
    return body

def doorbell_fetch_photo_for_event(event_id, event_time, delays=None,
                                   sleep_fn=None):
    """Tenta a foto ~10s após o evento, com novas tentativas até ~90s.
    Sem foto na nuvem, o evento fica 'sem-foto' com nota clara."""
    delays = DOORBELL_PHOTO_DELAYS if delays is None else delays
    sleep_fn = sleep_fn or time.sleep
    secrets_map = doorbell_secrets()
    device_udid = (secrets_map.get("device_udid") or "").strip()
    photo = None
    if device_udid and doorbell_configured(secrets_map):
        session_id = DOORBELL.session_id
        for delay in delays:
            if delay:
                sleep_fn(delay)
            try:
                if not session_id:
                    session_id, _h, _p, _c = doorbell_rest_login(secrets_map)
                photo = doorbell_download_photo(
                    session_id, doorbell_app_udid(secrets_map),
                    device_udid, event_time)
            except Exception:
                photo = None
                session_id = ""      # sessão pode ter vencido: reloga
            if photo:
                break
    if not photo:
        with _db_lock, db() as c:
            c.execute(
                "UPDATE events SET photo_status='sem-foto', photo_note=? "
                "WHERE id=? AND snapshot=''",
                ("Sem foto: a nuvem LiveHome não devolveu imagem deste "
                 "aviso (pode não haver clipe/foto sem assinatura no "
                 "LiveHome). O aviso em si foi registrado.", event_id))
        _notify_doorbell_waiters()
        return False
    with db() as c:
        row = c.execute("SELECT kind FROM events WHERE id=?",
                        (event_id,)).fetchone()
    kind = row["kind"] if row else "campainha"
    rel_dir = os.path.join("events", "doorbell",
                           event_time.strftime("%Y-%m-%d"))
    os.makedirs(os.path.join(DATA_DIR, rel_dir), exist_ok=True)
    rel = os.path.join(rel_dir, "%s-%s-%d.jpg" % (
        event_time.strftime("%H-%M-%S"), kind, event_id))
    with open(os.path.join(DATA_DIR, rel), "wb") as f:
        f.write(photo)
    with _db_lock, db() as c:
        c.execute("UPDATE events SET snapshot=?, photo_status='ok', "
                  "photo_note='' WHERE id=?", (rel, event_id))
    _notify_doorbell_waiters()
    maybe_enqueue_drive_event(event_id)
    return True

# --- Cliente em segundo plano ------------------------------------------------
class DoorbellClient:
    """Thread que mantém o socket de avisos: reconecta com espera crescente
    (5s dobrando até 300s), heartbeat a cada 10s, kickout vira erro claro
    com espera maior. Para quando desligado no painel."""

    def __init__(self):
        self.lock = threading.Lock()
        self.connected = False
        self.connecting = False
        self.last_error = ""
        self.session_id = ""
        self.thread = None
        self.stop_event = threading.Event()
        self.line_sock = None
        self.heartbeat_seconds = 10
        self.device = {
            "found": False, "name_masked": "", "battery": None,
            "charging": False, "rssi": None, "ssid": "", "firmware": "",
            "online": False, "last_seen": "",
        }
        self._load_device_state()

    def _load_device_state(self):
        stored = _settings_raw_get(DOORBELL_DEVICE_STATE_KEY)
        plain = decrypt_text(stored) if isinstance(stored, str) else ""
        if plain:
            try:
                saved = json.loads(plain)
                if isinstance(saved, dict):
                    for key in self.device:
                        if key in saved:
                            self.device[key] = saved[key]
                    self.device["online"] = False
            except Exception:
                pass

    def _save_device_state(self):
        _settings_raw_set(DOORBELL_DEVICE_STATE_KEY,
                          encrypt_text(json.dumps(self.device)))

    def update_device(self, **fields):
        with self.lock:
            self.device.update(fields)
            snapshot = dict(self.device)
        _settings_raw_set(DOORBELL_DEVICE_STATE_KEY,
                          encrypt_text(json.dumps(snapshot)))

    def device_payload(self):
        with self.lock:
            device = dict(self.device)
        secrets_map = doorbell_secrets()
        device["found"] = bool(device.get("found")
                               or secrets_map.get("device_udid"))
        return device

    def start(self):
        with self.lock:
            if self.thread and self.thread.is_alive():
                return False
            self.stop_event = threading.Event()
            self.thread = threading.Thread(target=self._loop, daemon=True,
                                           name="campainha-livehome")
            self.thread.start()
            return True

    def stop(self):
        self.stop_event.set()
        line_sock = self.line_sock
        if line_sock:
            line_sock.close()
        with self.lock:
            self.connected = False
            self.connecting = False
            self.device["online"] = False

    def send(self, obj):
        line_sock = self.line_sock
        if not line_sock or not self.connected:
            return False
        try:
            line_sock.send_json(obj)
            return True
        except Exception:
            return False

    def refresh(self):
        """Acorda a campainha e pede estado/bateria/wifi de novo."""
        secrets_map = doorbell_secrets()
        app_udid = doorbell_app_udid(secrets_map)
        device_udid = (secrets_map.get("device_udid") or "").strip()
        ok = self.send({"cmd": "devices-state", "udid": app_udid})
        if device_udid:
            ok = self.send({"cmd": "wakeup", "udid": app_udid,
                            "peer": device_udid}) or ok
        return ok

    def _loop(self):
        backoff = 5
        while not self.stop_event.is_set():
            settings = get_settings()
            if not settings.get("doorbell_enabled"):
                break
            secrets_map = doorbell_active_secrets()
            if not doorbell_configured(secrets_map):
                with self.lock:
                    self.last_error = (
                        "Falta configurar: "
                        + ", ".join(doorbell_missing_parts(secrets_map))
                        + ". Siga os passos da aba Campainha.")
                    self.connecting = False
                break
            with self.lock:
                self.connecting = True
            try:
                self._connect_once(secrets_map)
                backoff = 5
                if self.stop_event.is_set():
                    break
                raise DoorbellError(
                    "A conexão com a nuvem LiveHome caiu. Vou reconectar "
                    "sozinho; confira a internet do Umbrel se repetir.")
            except DoorbellKickout as exc:
                backoff = doorbell_next_backoff(backoff, kickout=True)
                with self.lock:
                    self.last_error = str(exc)
                log("Campainha: sessão derrubada (kickout); nova tentativa "
                    "em %ds" % backoff)
            except DoorbellError as exc:
                with self.lock:
                    self.last_error = str(exc)
                log("Campainha: %s" % exc)
            except Exception:
                if self.stop_event.is_set():
                    break
                with self.lock:
                    self.last_error = ("Falha inesperada ao falar com a "
                                       "nuvem LiveHome. Vou tentar de novo "
                                       "sozinho.")
                log("Campainha: falha inesperada de conexão")
            finally:
                with self.lock:
                    self.connected = False
                    self.connecting = False
                    self.device["online"] = False
                self.line_sock = None
            if self.stop_event.wait(backoff):
                break
            backoff = doorbell_next_backoff(backoff)

    def _connect_once(self, secrets_map):
        diag = doorbell_new_diagnostic("conexão automática")
        try:
            line_sock, devices, result = doorbell_open_channel(
                secrets_map, diag)
            self.session_id = result["session_id"]
        except DoorbellError as exc:
            diag["summary_pt"] = str(exc)
            doorbell_store_diagnostic(diag)
            raise
        self.line_sock = line_sock
        try:
            device_udid = self._adopt_device(devices, secrets_map)
            if not device_udid:
                diag["stage"] = "device"
                _diag_attempt(diag, "device",
                              "login e canal OK, mas nenhum aparelho "
                              "aparece na conta secundária")
                diag["summary_pt"] = (
                    "Login e canal de avisos funcionaram, mas nenhuma "
                    "campainha aparece compartilhada com a conta "
                    "secundária.")
                diag["guidance_pt"] = DOORBELL_NO_DEVICE_GUIDANCE
                doorbell_store_diagnostic(diag)
                raise DoorbellError(
                    "Login e canal de avisos funcionaram, mas nenhuma "
                    "campainha aparece na conta secundária. "
                    + DOORBELL_NO_DEVICE_GUIDANCE)
            diag["ok"] = True
            diag["stage"] = "device"
            diag["summary_pt"] = ("Conectado: login, canal de avisos e "
                                  "aparelho encontrados.")
            doorbell_store_diagnostic(diag)
            app_udid = doorbell_app_udid(secrets_map)
            with self.lock:
                self.connected = True
                self.connecting = False
                self.last_error = ""
            self.update_device(found=True, online=True,
                               last_seen=datetime.now().isoformat(
                                   timespec="seconds"))
            log("Campainha: conectado à nuvem LiveHome")
            line_sock.send_json({"cmd": "devices-state", "udid": app_udid})
            line_sock.send_json({"cmd": "wakeup", "udid": app_udid,
                                 "peer": device_udid})
            heartbeat_sn = 0
            next_heartbeat = time.time() + self.heartbeat_seconds
            while not self.stop_event.is_set():
                message = line_sock.read_json(timeout=1)
                if time.time() >= next_heartbeat:
                    heartbeat_sn += 1
                    line_sock.send_json({"cmd": "heartbeat",
                                         "udid": app_udid,
                                         "sn": heartbeat_sn})
                    next_heartbeat = time.time() + self.heartbeat_seconds
                if message:
                    self._handle_message(message, device_udid)
        finally:
            line_sock.close()
            self.line_sock = None

    def _adopt_device(self, devices, secrets_map):
        known = (secrets_map.get("device_udid") or "").strip()
        chosen = ""
        name = ""
        for device in devices or []:
            if not isinstance(device, dict):
                continue
            udid = str(device.get("udid") or device.get("device_udid")
                       or "").strip()
            if not udid:
                continue
            if known and udid == known:
                chosen = udid
                name = str(device.get("name") or device.get("dev_name")
                           or "")
                break
            if not chosen:
                chosen = udid
                name = str(device.get("name") or device.get("dev_name")
                           or "")
        if chosen and chosen != known:
            doorbell_save_secret("device_udid", chosen)
        if chosen:
            fields = {"found": True}
            if name:
                fields["name_masked"] = mask_value(name)
            self.update_device(**fields)
        return chosen

    def _handle_message(self, message, device_udid):
        cmd = str(message.get("cmd") or "")
        peer = str(message.get("peer") or message.get("udid") or "")
        if cmd == "kickout-app":
            raise DoorbellKickout(
                "A nuvem derrubou esta sessão: alguém entrou na conta "
                "secundária em outro lugar (celular/app). Use a conta "
                "secundária SÓ aqui no Umbrel e a do proprietário no seu "
                "celular. Vou esperar mais tempo antes de reconectar.")
        if cmd in ("preview-start", "wakeup"):
            wakeup_type = str(message.get("wakeup_type") or "").upper()
            if wakeup_type not in ("RING", "PIR"):
                return
            if peer and device_udid and peer != device_udid:
                return
            kind = "campainha" if wakeup_type == "RING" else "movimento"
            battery = self.device.get("battery")
            register_doorbell_event(kind, battery=battery)
            self.update_device(
                online=True,
                last_seen=datetime.now().isoformat(timespec="seconds"))
            return
        if cmd == "device-info":
            info = message.get("info") if isinstance(
                message.get("info"), dict) else message
            fields = {"online": True,
                      "last_seen": datetime.now().isoformat(
                          timespec="seconds")}
            battery = charging = None
            if "battery_level" in info:
                battery, charging = decode_battery_level(
                    info.get("battery_level"))
                fields["battery"] = battery
                fields["charging"] = charging
            if info.get("rssi") is not None:
                try:
                    fields["rssi"] = int(info["rssi"])
                except (TypeError, ValueError):
                    pass
            self.update_device(**fields)
            if battery is not None:
                maybe_register_battery_event(battery, bool(charging))
            return
        if cmd == "device-properties":
            props = message.get("properties") if isinstance(
                message.get("properties"), dict) else message
            fields = {"online": True,
                      "last_seen": datetime.now().isoformat(
                          timespec="seconds")}
            if props.get("rssi") is not None:
                try:
                    fields["rssi"] = int(props["rssi"])
                except (TypeError, ValueError):
                    pass
            if props.get("ssid"):
                fields["ssid"] = str(props["ssid"])[:64]
            firmware = props.get("firmware_ver") or props.get("firmware")
            if firmware:
                fields["firmware"] = str(firmware)[:64]
            self.update_device(**fields)
            return
        if cmd in ("device-state", "devices-state", "device-heartbeat"):
            online = True
            state = message.get("state")
            if isinstance(state, (int, float)):
                online = bool(state)
            elif isinstance(state, str) and state.lower() in (
                    "offline", "off", "0", "false"):
                online = False
            if message.get("online") is not None:
                online = bool(message["online"])
            self.update_device(
                online=online,
                last_seen=datetime.now().isoformat(timespec="seconds"))
            return

DOORBELL = DoorbellClient()

def doorbell_payload():
    settings = get_settings()
    secrets_map = doorbell_secrets()
    active = doorbell_active_secrets(secrets_map)
    events = doorbell_events(limit=1)
    with DOORBELL.lock:
        connected = DOORBELL.connected
        connecting = DOORBELL.connecting
        last_error = DOORBELL.last_error
    return {
        "configured": doorbell_configured(active),
        "account_mode": doorbell_account_mode(secrets_map),
        "owner_email_masked": mask_email(secrets_map.get("owner_email")),
        "has_owner_password": bool(secrets_map.get("owner_password")),
        "app_group_variant": secrets_map.get("app_group_variant") or "",
        "connected": connected,
        "connecting": connecting,
        "last_error": last_error,
        "account_email_masked": mask_email(secrets_map.get("email")),
        "has_password": bool(secrets_map.get("password")),
        "has_login_key": bool(secrets_map.get("login_key")
                              or secrets_map.get("login_candidates")),
        "login_candidates_count": len(doorbell_login_candidates(secrets_map)),
        "socket_candidates_count": len(doorbell_socket_candidates(secrets_map)),
        "app_variant": doorbell_variant(secrets_map),
        "has_socket_key": bool(secrets_map.get("socket_key")
                               or secrets_map.get("socket_candidates")),
        "has_qr": bool(secrets_map.get("qr")),
        "qr_masked": mask_value(secrets_map.get("qr")),
        "diagnostic": doorbell_last_diagnostic(),
        "device": DOORBELL.device_payload(),
        "settings": doorbell_settings(settings),
        "last_event": events[0] if events else None,
    }

def doorbell_test_login():
    """Só a etapa REST (login + check_session), sem abrir o socket."""
    secrets_map = doorbell_active_secrets()
    diag = doorbell_new_diagnostic("testar login")
    try:
        result = doorbell_rest_login_detailed(secrets_map, diag)
    except DoorbellError as exc:
        diag["summary_pt"] = str(exc)
        doorbell_store_diagnostic(diag)
        return {"ok": False, "stage": diag.get("stage") or "rest",
                "message_pt": str(exc), "devices_found": 0,
                "diagnostic": doorbell_last_diagnostic()}
    host, port = result["servers"][0]
    diag["ok"] = True
    diag["stage"] = "check"
    diag["summary_pt"] = (
        "Login da conta secundária (REST) funcionou e a nuvem indicou "
        "o servidor do canal de avisos. Isso ainda NÃO testa o canal: "
        "toque em Testar conexão no passo 5.")
    doorbell_store_diagnostic(diag)
    return {
        "ok": True, "stage": "check",
        "message_pt": diag["summary_pt"],
        "devices_found": len(result.get("devices_hint") or []),
        "server_host": _diag_safe_host(host), "server_port": port,
        "diagnostic": doorbell_last_diagnostic(),
    }

def doorbell_test_connection():
    """Diagnóstico completo do passo 5: REST -> check -> socket ->
    aparelho, fechando o socket ao sair. Resumo seguro em português."""
    secrets_map = doorbell_active_secrets()
    diag = doorbell_new_diagnostic("testar conexão")
    if DOORBELL.connected:
        diag["ok"] = True
        diag["stage"] = "device"
        diag["summary_pt"] = ("Já está conectado: login, canal de avisos "
                              "e aparelho funcionando.")
        doorbell_store_diagnostic(diag)
        return {"ok": True, "stage": "device", "devices_found": 1,
                "message_pt": diag["summary_pt"],
                "diagnostic": doorbell_last_diagnostic()}
    try:
        devices = doorbell_probe_devices(secrets_map, diag)
    except DoorbellKickout as exc:
        diag["summary_pt"] = str(exc)
        doorbell_store_diagnostic(diag)
        return {"ok": False, "stage": "socket", "devices_found": 0,
                "message_pt": str(exc),
                "diagnostic": doorbell_last_diagnostic()}
    except DoorbellError as exc:
        diag["summary_pt"] = str(exc)
        doorbell_store_diagnostic(diag)
        return {"ok": False, "stage": diag.get("stage") or "rest",
                "devices_found": 0, "message_pt": str(exc),
                "diagnostic": doorbell_last_diagnostic()}
    if not devices:
        diag["stage"] = "device"
        _diag_attempt(diag, "device",
                      "login e canal OK, mas nenhum aparelho aparece")
        diag["summary_pt"] = (
            "Login e canal de avisos funcionaram, mas nenhuma campainha "
            "aparece na conta secundária.")
        diag["guidance_pt"] = DOORBELL_NO_DEVICE_GUIDANCE
        doorbell_store_diagnostic(diag)
        return {"ok": False, "stage": "device", "devices_found": 0,
                "message_pt": diag["summary_pt"] + " "
                + diag["guidance_pt"],
                "diagnostic": doorbell_last_diagnostic()}
    diag["ok"] = True
    diag["stage"] = "device"
    _diag_attempt(diag, "device", "aparelho encontrado na conta",
                  detail="%d aparelho(s)" % len(devices))
    diag["summary_pt"] = (
        "Tudo funcionando: login, canal de avisos e campainha "
        "encontrada na conta secundária. Toque em Conectar para ficar "
        "recebendo os avisos.")
    doorbell_store_diagnostic(diag)
    return {"ok": True, "stage": "device", "devices_found": len(devices),
            "message_pt": diag["summary_pt"],
            "diagnostic": doorbell_last_diagnostic()}


def doorbell_try_accept_share():
    """Aceita o compartilhamento: sonda exaustiva (que já tenta o QR
    salvo no meio das hipóteses) e, se ainda assim nada aparecer,
    orientação clara sem fingir sucesso. QR nunca é apagado."""
    secrets_map = doorbell_active_secrets()
    qr_code = (secrets_map.get("qr") or "").strip()
    diag = doorbell_new_diagnostic("aceitar compartilhamento")
    try:
        devices = doorbell_probe_devices(secrets_map, diag)
    except DoorbellError as exc:
        diag["summary_pt"] = str(exc)
        doorbell_store_diagnostic(diag)
        return {"attempted": True, "ok": False, "message_pt": str(exc),
                "diagnostic": doorbell_last_diagnostic()}
    if devices:
        diag["ok"] = True
        diag["summary_pt"] = ("A campainha já aparece na conta. "
                              "Conectando para receber os avisos.")
        doorbell_store_diagnostic(diag)
        return {"attempted": True, "ok": True,
                "message_pt": diag["summary_pt"],
                "diagnostic": doorbell_last_diagnostic()}
    diag["stage"] = "device"
    diag["summary_pt"] = ("Login e canal funcionaram, mas nenhuma "
                          "campainha aparece na conta.")
    diag["guidance_pt"] = DOORBELL_NO_DEVICE_GUIDANCE
    doorbell_store_diagnostic(diag)
    if not qr_code:
        message = ("Nenhuma campainha aparece ainda na conta. "
                   "Compartilhe da conta proprietária por e-mail ou "
                   "envie o QR de compartilhamento no passo 4. "
                   + DOORBELL_NO_DEVICE_GUIDANCE)
    else:
        message = ("Tentei aceitar o QR salvo e re-consultar, mas a "
                   "campainha ainda não aparece (o QR pode ter "
                   "expirado; ele não foi apagado). "
                   + DOORBELL_NO_DEVICE_GUIDANCE)
    return {"attempted": True, "ok": False, "message_pt": message,
            "diagnostic": doorbell_last_diagnostic()}

# --------------------------------------------------------------------------
# API + interface web
# --------------------------------------------------------------------------
_login_attempts = {}
# Ao vivo (v1.3.1): grade do APK usa ?leve=1 (fps~4, largura ~320) e pode
# abrir as 5 câmeras juntas. Limites para proteger o Umbrel: no máximo
# 6 streams no total e no máximo 2 normais (fps8, 640) ao mesmo tempo.
LIVE_MAX_TOTAL = 6
LIVE_MAX_NORMAL = 2
_live_count = {"n": 0, "normal": 0}   # "n" = total (compatível)
_live_lock = threading.Lock()

def live_filter(leve):
    return "fps=4,scale=320:-2" if leve else "fps=8,scale=640:-2"

def try_acquire_live(leve):
    """Reserva uma vaga de ao vivo. Devolve (True, '') ou
    (False, mensagem em português) quando o limite estoura."""
    with _live_lock:
        if _live_count["n"] >= LIVE_MAX_TOTAL:
            return False, ("já há %d vídeos ao vivo abertos; feche um "
                           "para abrir outro" % LIVE_MAX_TOTAL)
        if not leve and _live_count["normal"] >= LIVE_MAX_NORMAL:
            return False, ("já há %d vídeos ao vivo em qualidade normal "
                           "abertos; feche um ou use a grade leve"
                           % LIVE_MAX_NORMAL)
        _live_count["n"] += 1
        if not leve:
            _live_count["normal"] += 1
        return True, ""

def release_live(leve):
    with _live_lock:
        _live_count["n"] = max(0, _live_count["n"] - 1)
        if not leve:
            _live_count["normal"] = max(0, _live_count["normal"] - 1)

def _camera_probe_target(cam):
    """(host, porta) da porta de vídeo para o probe rápido, ou None.
    Arquivo local (teste) devolve ('', 0) e conta como online se existir."""
    host = (cam.get("host") or "").strip()
    if not host:
        return None
    if host.startswith("/"):
        return ("", 0) if os.path.exists(host) else None
    if host.startswith(("rtsp://", "rtsps://")):
        parsed = urllib.parse.urlparse(host)
        if not parsed.hostname:
            return None
        return parsed.hostname, int(parsed.port or 554)
    return host, int(cam.get("port") or 554)

def status_extra(cameras, probe=None):
    """Campos extras do /api/status (v1.3.1), sem mexer nos atuais.
    Probe rápido (~0,35 s, em paralelo) da porta de vídeo; câmera não
    configurada = False. probe(host, porta, timeout) é injetável p/ teste."""
    probe = probe or _port_open
    targets = {str(c["id"]): _camera_probe_target(c) for c in cameras}

    def check(target):
        if target is None:
            return False
        host, port = target
        if not host:
            return True          # arquivo local existente (teste)
        try:
            return bool(probe(host, port, timeout=0.35))
        except Exception:
            return False

    ids = list(targets)
    if ids:
        with concurrent.futures.ThreadPoolExecutor(
                max_workers=min(5, len(ids))) as pool:
            online = dict(zip(ids, pool.map(
                lambda cam_id: check(targets[cam_id]), ids)))
    else:
        online = {}
    recordings_count = 0
    for base in ("recordings", "events"):
        for _dirpath, _dirs, names in os.walk(os.path.join(DATA_DIR, base)):
            recordings_count += sum(1 for n in names if n.endswith(".mp4"))
    with db() as c:
        events_count = c.execute("SELECT COUNT(*) FROM events").fetchone()[0]
    return {
        "cameras_online": {str(c["id"]): bool(online.get(str(c["id"])))
                           for c in cameras},
        "cameras_configured": sum(
            1 for c in cameras if (c.get("host") or "").strip()),
        "recordings_count": int(recordings_count),
        "events_count": int(events_count),
    }

def list_recordings():
    items = []
    with db() as c:
        meta = {r["path"]: dict(r) for r in c.execute("SELECT * FROM recordings_meta")}
        event_clips = {r["clip"]: dict(r) for r in c.execute(
            "SELECT * FROM events WHERE clip!=''")}
    for base, kind in (("recordings", "24 horas"), ("events", "evento")):
        root = os.path.join(DATA_DIR, base)
        for dirpath, _dirs, names in os.walk(root):
            for name in names:
                if not name.endswith(".mp4"):
                    continue
                path = os.path.join(dirpath, name)
                rel = os.path.relpath(path, DATA_DIR)
                m = re.match(r"(?:recordings|events)/cam(\d+)/", rel)
                cam = get_camera(int(m.group(1))) if m else None
                protected = bool(meta.get(rel, {}).get("protected")
                                 or event_clips.get(rel, {}).get("protected"))
                drive_status = (meta.get(rel, {}).get("drive_status")
                                or event_clips.get(rel, {}).get("drive_status")
                                or "nao-enfileirado")
                ev = event_clips.get(rel, {})
                items.append({
                    "path": rel,
                    "camera": cam["name"] if cam else "?",
                    "kind": kind,
                    "event_kind": ev.get("kind") or ("pessoa" if kind == "evento" else None),
                    "label": ev.get("label") or ("Pessoa" if kind == "evento" else None),
                    "size_mb": round(os.path.getsize(path) / 1e6, 1),
                    "modified": datetime.fromtimestamp(os.path.getmtime(path)).isoformat(timespec="seconds"),
                    "protected": protected,
                    "drive_status": drive_status,
                })
    items.sort(key=lambda x: x["modified"], reverse=True)
    return items[:300]

def safe_data_path(rel):
    path = os.path.normpath(os.path.join(DATA_DIR, rel or ""))
    if not path.startswith(os.path.normpath(DATA_DIR) + os.sep):
        return None
    return path

# --------------------------------------------------------------------------
# PWA (app instalável no Brave/Chrome)
# --------------------------------------------------------------------------
# Em http:// na rede local o navegador NÃO trata a página como contexto
# seguro: não oferece instalação, não registra o service worker e não
# permite notificações. O manifest/SW abaixo funcionam assim que a origem
# for segura (HTTPS do Tailscale ou flag do Brave liberando este endereço);
# as instruções ficam na aba Ajuda do painel. O SW cacheia SÓ o esqueleto
# da página e os ícones — nunca /api/ (autenticado), vídeo ou foto.
PWA_MANIFEST = {
    "name": "Câmeras do Diego",
    "short_name": "Câmeras",
    "description": "Suas câmeras de casa: ao vivo, alertas de pessoa, carro "
                   "e animal, gravações e Google Drive.",
    "lang": "pt-BR",
    "id": "/",
    "start_url": "/",
    "scope": "/",
    "display": "standalone",
    "orientation": "any",
    "background_color": "#fff8f0",
    "theme_color": "#b71c1c",
    "categories": ["utilities"],
    "icons": [
        {"src": "/icons/icon-192.png", "sizes": "192x192",
         "type": "image/png", "purpose": "any"},
        {"src": "/icons/icon-512.png", "sizes": "512x512",
         "type": "image/png", "purpose": "any"},
        {"src": "/icons/icon-maskable-512.png", "sizes": "512x512",
         "type": "image/png", "purpose": "maskable"},
    ],
    "shortcuts": [
        {"name": "Alertas", "url": "/#eventos",
         "icons": [{"src": "/icons/icon-192.png", "sizes": "192x192"}]},
        {"name": "Gravações", "url": "/#gravacoes",
         "icons": [{"src": "/icons/icon-192.png", "sizes": "192x192"}]},
    ],
}

SERVICE_WORKER_JS = r"""
const CACHE = 'cameras-shell-v1.5.5';
const SHELL = ['/', '/manifest.webmanifest', '/icons/icon-192.png',
               '/icons/icon-512.png', '/icons/icon-maskable-512.png'];
self.addEventListener('install', e => {
  e.waitUntil(caches.open(CACHE).then(c => c.addAll(SHELL))
    .then(() => self.skipWaiting()));
});
self.addEventListener('activate', e => {
  e.waitUntil(caches.keys()
    .then(keys => Promise.all(keys.filter(k => k !== CACHE)
      .map(k => caches.delete(k))))
    .then(() => self.clients.claim()));
});
self.addEventListener('fetch', e => {
  const url = new URL(e.request.url);
  // Nunca cachear API autenticada, vídeo ao vivo, fotos ou gravações.
  if (e.request.method !== 'GET' || url.pathname.startsWith('/api/')) return;
  if (e.request.mode === 'navigate') {
    // Página: rede primeiro (painel sempre atual), cache só se cair.
    e.respondWith(fetch(e.request).then(r => {
      const copy = r.clone();
      caches.open(CACHE).then(c => c.put('/', copy));
      return r;
    }).catch(() => caches.match('/')));
    return;
  }
  if (SHELL.includes(url.pathname)) {
    e.respondWith(caches.match(e.request)
      .then(hit => hit || fetch(e.request)));
  }
});
self.addEventListener('notificationclick', e => {
  e.notification.close();
  e.waitUntil(clients.matchAll({type: 'window', includeUncontrolled: true})
    .then(list => {
      for (const c of list) { if ('focus' in c) return c.focus(); }
      return clients.openWindow('/#eventos');
    }));
});
"""

ICONS_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "icons")
PWA_ICONS = {"icon-192.png", "icon-512.png", "icon-maskable-512.png"}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        pass  # sem logs de acesso (evita vazar caminhos/URLs)

    # -- utilidades --------------------------------------------------------
    def send_json(self, obj, status=200, extra_headers=None):
        body = json.dumps(obj, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra_headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > 1_000_000:
            return {}
        try:
            return json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}

    def authed(self):
        header = self.headers.get("Cookie") or ""
        jar = cookies.SimpleCookie()
        try:
            jar.load(header)
        except Exception:
            return False
        morsel = jar.get("cameras_session")
        return bool(morsel and valid_session(morsel.value))

    def require_auth(self):
        if self.authed():
            return True
        self.send_json({"error": "não autorizado"}, 401)
        return False

    # -- rotas -------------------------------------------------------------
    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path in ("/", "/index.html"):
            body = INDEX_HTML.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/manifest.webmanifest":
            body = json.dumps(PWA_MANIFEST, ensure_ascii=False).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/manifest+json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/sw.js":
            body = SERVICE_WORKER_JS.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-cache")
            self.send_header("Service-Worker-Allowed", "/")
            self.end_headers()
            self.wfile.write(body)
            return
        if path.startswith("/icons/") and path[7:] in PWA_ICONS:
            try:
                with open(os.path.join(ICONS_DIR, path[7:]), "rb") as f:
                    body = f.read()
            except OSError:
                self.send_json({"error": "ícone não encontrado"}, 404)
                return
            self.send_response(200)
            self.send_header("Content-Type", "image/png")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "public, max-age=86400")
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/favicon.ico":
            self.send_response(302)
            self.send_header("Location", "/icons/icon-192.png")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == "/api/status":
            if not self.require_auth():
                return
            cameras = get_cameras()
            settings = get_settings()
            payload = {
                "version": APP_VERSION,
                "opencv": HAS_CV2,
                "rclone_configured": rclone_configured(),
                "disk": disk_status(),
                "estimate": estimate(cameras, settings),
                "workers": {str(c["id"]): {
                    "rec24": workers.running(c["id"], "rec24"),
                    "buffer": workers.running(c["id"], "buffer"),
                } for c in cameras},
            }
            payload["detection_model"] = detection_model_status()
            payload.update(status_extra(cameras))
            self.send_json(payload)
            return
        if path == "/api/auth/state":
            self.send_json({"setup_needed": panel_password_hash() is None,
                            "authed": self.authed()})
            return
        if path == "/api/cameras":
            if not self.require_auth():
                return
            self.send_json([public_camera(c) for c in get_cameras()])
            return
        if path == "/api/settings":
            if not self.require_auth():
                return
            self.send_json(get_settings())
            return
        if path == "/api/events":
            if not self.require_auth():
                return
            q = urllib.parse.parse_qs(parsed.query)
            kind_filter = (q.get("kind", [""])[0] or "").strip().lower()
            with db() as c:
                if kind_filter in DETECTION_KINDS + (
                        "campainha", "movimento", "bateria"):
                    rows = [dict(r) for r in c.execute(
                        "SELECT * FROM events WHERE kind=? "
                        "ORDER BY id DESC LIMIT 200", (kind_filter,))]
                else:
                    rows = [dict(r) for r in c.execute(
                        "SELECT * FROM events ORDER BY id DESC LIMIT 200")]
            names = {c["id"]: c["name"] for c in get_cameras()}
            names[0] = get_settings().get("doorbell_name") or "Campainha"
            for r in rows:
                r["camera"] = names.get(r["camera_id"], "?")
                r["protected"] = bool(r["protected"])
                r["kind"] = r.get("kind") or "pessoa"
                r["label"] = r.get("label") or "Pessoa"
                r["confidence"] = float(r.get("confidence") or 0)
                try:
                    box = json.loads(r.get("box") or "")
                    r["box"] = box if isinstance(box, list) and len(box) == 4 else None
                except Exception:
                    r["box"] = None
            self.send_json(rows)
            return
        if path == "/api/doorbell":
            if not self.require_auth():
                return
            self.send_json(doorbell_payload())
            return
        if path == "/api/doorbell/events":
            if not self.require_auth():
                return
            q = urllib.parse.parse_qs(parsed.query)
            try:
                limit = int(q.get("limit", ["50"])[0])
            except (TypeError, ValueError):
                limit = 50
            self.send_json(doorbell_events(limit=limit))
            return
        if path == "/api/doorbell/wait":
            if not self.require_auth():
                return
            q = urllib.parse.parse_qs(parsed.query)
            try:
                since_id = int(q.get("since_id", ["0"])[0])
            except (TypeError, ValueError):
                since_id = 0
            try:
                timeout = float(q.get("timeout", ["25"])[0])
            except (TypeError, ValueError):
                timeout = 25
            timeout = max(0.0, min(25.0, timeout))
            deadline = time.time() + timeout
            events = doorbell_events(since_id=since_id)
            while not events and time.time() < deadline:
                with _doorbell_cond:
                    _doorbell_cond.wait(timeout=min(
                        1.0, max(0.0, deadline - time.time())))
                events = doorbell_events(since_id=since_id)
            payload = doorbell_payload()
            self.send_json({
                "events": events,
                "settings": payload["settings"],
                "device": payload["device"],
                "connected": payload["connected"],
            })
            return
        if path == "/api/recordings":
            if not self.require_auth():
                return
            self.send_json(list_recordings())
            return
        if path == "/api/drive/videos":
            if not self.require_auth():
                return
            q = urllib.parse.parse_qs(parsed.query)
            try:
                items = list_drive_videos(q.get("limit", [None])[0])
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            self.send_json({"videos": items, "count": len(items)})
            return
        if path == "/api/drive/file":
            if not self.require_auth():
                return
            self.stream_drive_file(parsed)
            return
        m = re.match(r"^/api/cameras/(\d+)/snapshot\.jpg$", path)
        if m:
            if not self.require_auth():
                return
            cam = get_camera(int(m.group(1)))
            if not cam or not (cam.get("host") or "").strip():
                self.send_json({"error": "câmera não cadastrada"}, 400)
                return
            tmp = os.path.join(DATA_DIR, "snapshots", "teste-cam%d.jpg" % cam["id"])
            if take_snapshot(cam, tmp):
                if not cam.get("device_id"):
                    threading.Thread(target=learn_device_id, args=(cam,),
                                     daemon=True).start()
                with open(tmp, "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "image/jpeg")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                self.wfile.write(body)
            else:
                searching = maybe_schedule_rediscovery(cam["id"], "foto")
                extra = (" Vou procurar a câmera na rede caso o IP dela "
                         "tenha mudado; aguarde um pouco e teste de novo."
                         if searching else "")
                self.send_json({"error": "não consegui pegar a foto da câmera. "
                                         "Confira IP, senha da Conexão NVR, caminho e transporte (UDP/TCP)." + extra}, 502)
            return
        m = re.match(r"^/api/cameras/(\d+)/live\.mjpg$", path)
        if m:
            if not self.require_auth():
                return
            leve = urllib.parse.parse_qs(parsed.query).get(
                "leve", [""])[0].strip().lower() in ("1", "true", "sim")
            self.stream_live(int(m.group(1)), leve=leve)
            return
        if path == "/api/file":
            if not self.require_auth():
                return
            rel = urllib.parse.parse_qs(parsed.query).get("path", [""])[0]
            full = safe_data_path(rel)
            if not full or not os.path.isfile(full):
                self.send_json({"error": "arquivo não encontrado"}, 404)
                return
            ctype = "image/jpeg" if full.endswith(".jpg") else "video/mp4"
            size = os.path.getsize(full)
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(size))
            if "download" in parsed.query:
                self.send_header("Content-Disposition",
                                 'attachment; filename="%s"' % os.path.basename(full))
            self.end_headers()
            with open(full, "rb") as f:
                shutil.copyfileobj(f, self.wfile, 64 * 1024)
            return
        self.send_json({"error": "não encontrado"}, 404)


    def read_raw_body(self, limit):
        """Corpo bruto (pacote/imagem) com limite; None se estourar."""
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except (TypeError, ValueError):
            length = 0
        if length <= 0:
            return b""
        if length > limit:
            self.close_connection = True
            return None
        return self.rfile.read(length)

    def handle_doorbell_upload(self, path):
        if path == "/api/doorbell/package":
            filename = os.path.basename(
                urllib.parse.unquote(self.headers.get("X-Filename") or ""))
            body = self.read_raw_body(DOORBELL_PACKAGE_LIMIT)
            empty_diag = {"format": "desconhecido", "dex_count": 0,
                          "nested_apks": 0, "splits": 0,
                          "login_candidates_count": 0,
                          "socket_candidates_count": 0,
                          "login_confidence": "nenhuma", "variant": "",
                          "app_names_found": [], "cloud_marker_found": False,
                          "warnings": []}
            if body is None:
                self.send_json({"ok": False, "found_login_key": False,
                                "found_socket_key": False,
                                "socket_candidates_count": 0,
                                "login_candidates_count": 0,
                                "diagnostics": empty_diag,
                                "message_pt": "Arquivo grande demais "
                                "(limite de 120 MB por arquivo). Envie o "
                                "pacote oficial do LiveHome/Kement sem "
                                "descompactar; se ele vier dividido, "
                                "selecione os arquivos menores (base + "
                                "splits) de uma vez."}, 413)
                return
            if not body:
                self.send_json({"ok": False, "found_login_key": False,
                                "found_socket_key": False,
                                "socket_candidates_count": 0,
                                "login_candidates_count": 0,
                                "diagnostics": empty_diag,
                                "message_pt": "Nenhum arquivo recebido. "
                                "Escolha o pacote oficial do LiveHome/"
                                "Kement baixado por você."}, 400)
                return
            try:
                result = extract_doorbell_keys_detailed(body, filename)
            except Exception:
                self.send_json({"ok": False, "found_login_key": False,
                                "found_socket_key": False,
                                "socket_candidates_count": 0,
                                "login_candidates_count": 0,
                                "diagnostics": empty_diag,
                                "message_pt": "Não consegui ler esse "
                                "pacote. Confira se é o pacote oficial do "
                                "LiveHome/Kement (APK, XAPK, APKS ou "
                                "APKM), baixado por você e sem "
                                "descompactar — e me mande um print desta "
                                "mensagem se repetir."})
                return
            # Acumula com o que já havia (vários arquivos/splits enviados
            # em sequência): as candidatas novas vêm primeiro, sem apagar
            # as antigas, e a que funcionar no login é promovida.
            secrets_map = doorbell_secrets()
            def merged(new_list, old_list):
                out = []
                for item in list(new_list) + list(old_list):
                    if item and item not in out:
                        out.append(item)
                return out[:16]
            login_candidates = merged(
                result["login_candidates"],
                doorbell_login_candidates(secrets_map))
            socket_candidates = merged(
                result["socket_candidates"],
                doorbell_socket_candidates(secrets_map))
            if login_candidates:
                doorbell_save_secret("login_candidates", login_candidates)
                doorbell_save_secret("login_key", login_candidates[0])
            if socket_candidates:
                doorbell_save_secret("socket_candidates", socket_candidates)
                doorbell_save_secret("socket_key", socket_candidates[0])
            if result["variant"]:
                doorbell_save_secret("app_variant", result["variant"])
            diag = result["diagnostics"]
            log("Campainha: pacote lido localmente (formato %s, DEX %d, "
                "variante %s, candidatas login %d, socket %d)"
                % (diag["format"], diag["dex_count"],
                   result["variant"] or "?", len(login_candidates),
                   len(socket_candidates)))
            self.send_json({
                "ok": bool(result["login_candidates"]
                           and result["socket_candidates"]),
                "found_login_key": bool(result["login_candidates"]),
                "found_socket_key": bool(result["socket_candidates"]),
                "login_candidates_count": len(login_candidates),
                "socket_candidates_count": len(socket_candidates),
                "variant": result["variant"],
                "diagnostics": diag,
                "message_pt": doorbell_package_message(result)})
            return
        # /api/doorbell/qr-image
        body = self.read_raw_body(DOORBELL_QR_IMAGE_LIMIT)
        if body is None:
            self.send_json({"ok": False, "message_pt":
                            "Imagem grande demais (limite de 15 MB). "
                            "Envie um print do QR ou cole o código."}, 413)
            return
        if not body:
            self.send_json({"ok": False, "message_pt":
                            "Nenhuma imagem recebida. Envie a foto/print "
                            "do QR ou cole o código."}, 400)
            return
        try:
            code = decode_qr_image(body)
        except DoorbellError as exc:
            self.send_json({"ok": False, "message_pt": str(exc)})
            return
        self.save_doorbell_qr(code)

    def save_doorbell_qr(self, code):
        code = str(code or "").strip()
        if not code:
            self.send_json({"ok": False, "message_pt":
                            "Cole o código do QR de compartilhamento ou "
                            "envie a foto/print dele."}, 400)
            return
        parsed = parse_doorbell_qr(code)
        doorbell_save_secret("qr", code)
        doorbell_save_secret("qr_fields", parsed["fields"])
        self.send_json({
            "ok": True,
            "qr_masked": mask_value(code),
            "parsed": {"kind": parsed["kind"],
                       "device_hint_masked": mask_value(
                           parsed["device_hint"])},
            "message_pt": "Código do QR guardado cifrado neste Umbrel. "
                          "Toque em Conectar para eu aceitar o "
                          "compartilhamento na conta secundária."})

    def handle_doorbell_post(self, path, data):
        data = data if isinstance(data, dict) else {}
        if path == "/api/doorbell/config":
            for field in ("email", "password", "login_key", "socket_key",
                          "owner_email", "owner_password"):
                value = str(data.get(field) or "").strip()
                if value:
                    doorbell_save_secret(field, value)
                    if field == "socket_key":
                        doorbell_save_secret("socket_candidates", [value])
                    if field == "login_key":
                        doorbell_save_secret("login_candidates", [value])
            variant = str(data.get("app_variant") or "").strip()
            if variant in DOORBELL_VARIANTS:
                doorbell_save_secret("app_variant", variant)
            mode = str(data.get("account_mode") or "").strip()
            if mode in ("secundaria", "proprietaria"):
                old_mode = doorbell_account_mode(doorbell_secrets())
                if mode != old_mode:
                    # Troca de conta: reconecta com a nova; a outra
                    # conta salva continua guardada, sem apagar nada.
                    DOORBELL.stop()
                    doorbell_save_secret("account_mode", mode)
                    if get_settings().get("doorbell_enabled") \
                            and doorbell_configured(
                                doorbell_active_secrets()):
                        DOORBELL.start()
            new_settings = data.get("settings")
            if isinstance(new_settings, dict):
                picked = {k: v for k, v in new_settings.items()
                          if k in DOORBELL_SETTINGS_KEYS}
                for key in ("doorbell_quiet_start", "doorbell_quiet_end"):
                    if key in picked and not re.match(
                            r"^([01]\d|2[0-3]):[0-5]\d$",
                            str(picked[key] or "")):
                        self.send_json({"error": "Horário de silêncio "
                                        "inválido: use o formato HH:MM, "
                                        "ex.: 22:00 e 07:00."}, 400)
                        return
                if picked:
                    save_settings(picked)
                    if picked.get("doorbell_enabled") is False:
                        DOORBELL.stop()
                    elif picked.get("doorbell_enabled") \
                            and doorbell_configured():
                        DOORBELL.start()
            self.send_json(doorbell_payload())
            return
        if path == "/api/doorbell/test-login":
            self.send_json(doorbell_test_login())
            return
        if path == "/api/doorbell/reset-app-id":
            DOORBELL.stop()
            doorbell_reset_app_udid()
            with _doorbell_diag_lock:
                _doorbell_last_diagnostic.clear()
            payload = doorbell_payload()
            payload["message_pt"] = (
                "Novo identificador do app gerado. Conta, chaves e QR "
                "continuam guardados. Toque em Testar conexão.")
            self.send_json(payload)
            return
        if path == "/api/doorbell/test-connection":
            self.send_json(doorbell_test_connection())
            return
        if path == "/api/doorbell/qr":
            self.save_doorbell_qr(data.get("code"))
            return
        if path == "/api/doorbell/connect":
            save_settings({"doorbell_enabled": True})
            payload = doorbell_payload()
            if not payload["configured"]:
                share = {"attempted": False, "ok": False,
                         "message_pt": "Falta configurar: " + ", ".join(
                             doorbell_missing_parts(doorbell_secrets()))
                         + ". Siga os passos da aba Campainha."}
                payload["share"] = share
                payload["message_pt"] = share["message_pt"]
                self.send_json(payload)
                return
            device_visible = bool(payload["device"].get("found")
                                  and DOORBELL.connected)
            if device_visible:
                share = {"attempted": False, "ok": True,
                         "message_pt": "A campainha já está conectada."}
            elif payload["has_qr"] or not payload["device"].get("found"):
                share = doorbell_try_accept_share()
            else:
                share = {"attempted": False, "ok": True,
                         "message_pt": "Conectando na conta secundária."}
            DOORBELL.start()
            payload = doorbell_payload()
            payload["share"] = share
            payload["message_pt"] = share["message_pt"]
            self.send_json(payload)
            return
        if path == "/api/doorbell/refresh":
            if DOORBELL.connected and DOORBELL.refresh():
                self.send_json(doorbell_payload())
                return
            if doorbell_configured():
                save_settings({"doorbell_enabled": True})
                DOORBELL.stop()
                DOORBELL.start()
            self.send_json(doorbell_payload())
            return
        if path == "/api/doorbell/disconnect":
            DOORBELL.stop()
            save_settings({"doorbell_enabled": False})
            if data.get("erase"):
                doorbell_erase_secrets()
                with _doorbell_diag_lock:
                    _doorbell_last_diagnostic.clear()
                with DOORBELL.lock:
                    DOORBELL.last_error = ""
                    DOORBELL.session_id = ""
                    DOORBELL.device.update({
                        "found": False, "name_masked": "", "battery": None,
                        "charging": False, "rssi": None, "ssid": "",
                        "firmware": "", "online": False, "last_seen": ""})
            self.send_json(doorbell_payload())
            return
        self.send_json({"error": "não encontrado"}, 404)

    def stream_drive_file(self, parsed):
        """Transmite um vídeo do Drive pelo Umbrel (rclone cat), com
        suporte a Range para o player do celular poder avançar."""
        settings = get_settings()
        try:
            _drive_browse_guard(settings)
        except ValueError as exc:
            self.send_json({"error": str(exc)}, 400)
            return
        rel = validate_drive_rel_path(
            urllib.parse.parse_qs(parsed.query).get("path", [""])[0])
        if not rel:
            self.send_json({"error": "vídeo não encontrado no Drive"}, 404)
            return
        size = drive_video_size(rel)
        if size is None:
            self.send_json({"error": "vídeo não encontrado no Drive"}, 404)
            return
        start, end = 0, size - 1
        range_header = self.headers.get("Range") or ""
        m = re.match(r"bytes=(\d*)-(\d*)$", range_header.strip())
        partial = False
        if m and size > 0:
            if m.group(1) == "" and m.group(2) != "":
                start = max(0, size - int(m.group(2)))
            elif m.group(1) != "":
                start = int(m.group(1))
                if m.group(2) != "":
                    end = min(end, int(m.group(2)))
            if start > end or start >= size:
                self.send_response(416)
                self.send_header("Content-Range", "bytes */%d" % size)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            partial = True
        length = end - start + 1
        dest = drive_browse_root(settings) + "/" + rel
        cmd = [RCLONE, "cat"]
        if start:
            cmd += ["--offset", str(start)]
        cmd += ["--count", str(length), dest]
        env = dict(os.environ, RCLONE_CONFIG=RCLONE_CONF)
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL, env=env)
            ext = os.path.splitext(rel)[1].lower()
            ctype = {".mp4": "video/mp4", ".m4v": "video/mp4",
                     ".mov": "video/quicktime", ".webm": "video/webm",
                     ".mkv": "video/x-matroska",
                     ".avi": "video/x-msvideo"}.get(ext, "video/mp4")
            self.send_response(206 if partial else 200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(length))
            self.send_header("Accept-Ranges", "bytes")
            if partial:
                self.send_header("Content-Range",
                                 "bytes %d-%d/%d" % (start, end, size))
            if "download" in parsed.query:
                self.send_header(
                    "Content-Disposition",
                    'attachment; filename="%s"' % os.path.basename(rel))
            self.end_headers()
            remaining = length
            while remaining > 0:
                chunk = proc.stdout.read(min(64 * 1024, remaining))
                if not chunk:
                    break
                self.wfile.write(chunk)
                remaining -= len(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

    def stream_live(self, cam_id, leve=False):
        cam = get_camera(cam_id)
        if not cam or not (cam.get("host") or "").strip():
            self.send_json({"error": "câmera não cadastrada"}, 400)
            return
        ok, error = try_acquire_live(leve)
        if not ok:
            self.send_json({"error": error}, 429)
            return
        cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin"]
        cmd += ffmpeg_input_args(cam, "record")
        cmd += ["-an", "-vf", live_filter(leve),
                "-q:v", "8" if leve else "6",
                "-f", "mpjpeg", "-boundary_tag", "frame", "-"]
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            received = 0
            while True:
                chunk = proc.stdout.read(32 * 1024)
                if not chunk:
                    break
                received += len(chunk)
                self.wfile.write(chunk)
                self.wfile.flush()
            if received == 0:
                maybe_schedule_rediscovery(cam_id, "ao-vivo")
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            if proc and proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
            release_live(leve)

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        if path == "/api/auth/setup":
            if panel_password_hash() is not None:
                self.send_json({"error": "senha já definida"}, 400)
                return
            data = self.read_json()
            password = str(data.get("password") or "")
            if len(password) < 8:
                self.send_json({"error": "use uma senha com pelo menos 8 caracteres"}, 400)
                return
            set_panel_password(password)
            self.send_json({"ok": True}, extra_headers={
                "Set-Cookie": "cameras_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000" % make_session()})
            return
        if path == "/api/auth/login":
            ip = self.client_address[0]
            attempts = _login_attempts.get(ip, [])
            attempts = [t for t in attempts if time.time() - t < 300]
            if len(attempts) >= 10:
                self.send_json({"error": "muitas tentativas; espere alguns minutos"}, 429)
                return
            data = self.read_json()
            if check_panel_password(str(data.get("password") or "")):
                _login_attempts.pop(ip, None)
                self.send_json({"ok": True}, extra_headers={
                    "Set-Cookie": "cameras_session=%s; Path=/; HttpOnly; SameSite=Lax; Max-Age=2592000" % make_session()})
            else:
                attempts.append(time.time())
                _login_attempts[ip] = attempts
                self.send_json({"error": "senha incorreta"}, 401)
            return
        if path == "/api/auth/logout":
            self.send_json({"ok": True}, extra_headers={
                "Set-Cookie": "cameras_session=; Path=/; HttpOnly; "
                              "SameSite=Lax; Max-Age=0"})
            return
        if not self.require_auth():
            return
        if path in ("/api/doorbell/package", "/api/doorbell/qr-image"):
            self.handle_doorbell_upload(path)
            return
        data = self.read_json()
        if path.startswith("/api/doorbell"):
            self.handle_doorbell_post(path, data)
            return
        m = re.match(r"^/api/cameras/(\d+)$", path)
        if m:
            cam_id = int(m.group(1))
            cam = get_camera(cam_id)
            if not cam:
                self.send_json({"error": "câmera não encontrada"}, 404)
                return
            fields = {}
            for key in ("name", "host", "username", "path_mode", "custom_path",
                        "transport", "quality", "schedule", "area", "sensitivity"):
                if key in data:
                    fields[key] = str(data[key]).strip()
            if "port" in data:
                try:
                    fields["port"] = max(1, min(65535, int(data["port"])))
                except Exception:
                    fields["port"] = 554
            if "retention_days" in data:
                try:
                    fields["retention_days"] = max(1, min(365, int(data["retention_days"])))
                except Exception:
                    pass
            for key in ("alert", "rec_event", "rec24", "detect_person",
                        "detect_vehicle", "detect_animal"):
                if key in data:
                    fields[key] = 1 if data[key] else 0
            if "detect_confidence" in data:
                try:
                    fields["detect_confidence"] = min(
                        0.95, max(0.1, float(data["detect_confidence"])))
                except (TypeError, ValueError):
                    pass
            if data.get("password"):
                fields["password_enc"] = encrypt_text(str(data["password"]))
            if data.get("clear_password"):
                fields["password_enc"] = ""
            # Troca manual de IP/senha: a identidade ONVIF guardada pode
            # ser de outra câmera; limpa para reaprender no IP certo.
            if (fields.get("host", cam.get("host")) != cam.get("host")
                    or "password_enc" in fields):
                fields["device_id"] = ""
                fields["ip_notice"] = ""
                fields["ip_updated_at"] = ""
            if fields:
                assignments = ", ".join("%s=?" % k for k in fields)
                with _db_lock, db() as c:
                    c.execute("UPDATE cameras SET %s WHERE id=?" % assignments,
                              list(fields.values()) + [cam_id])
            self.send_json(public_camera(get_camera(cam_id)))
            return
        m = re.match(r"^/api/cameras/(\d+)/rediscover$", path)
        if m:
            if not get_settings().get("auto_rediscover", True):
                self.send_json({"error": "a opção de achar a câmera sozinho "
                                         "está desligada nas Configurações"}, 400)
                return
            started = maybe_schedule_rediscovery(int(m.group(1)), "manual",
                                                 force=True)
            self.send_json({"ok": True, "started": started,
                            "message": "Procurando a câmera na rede. "
                                       "Aguarde um pouco e atualize a página."})
            return
        m = re.match(r"^/api/cameras/(\d+)/ptz$", path)
        if m:
            cam = get_camera(int(m.group(1)))
            if not cam:
                self.send_json({"ok": False, "supported": False,
                                "message": "Câmera não encontrada."}, 404)
                return
            direction = str((data or {}).get("direction") or "")
            result = ptz_camera(cam, direction)
            invalid = direction.strip().lower() not in (
                list(PTZ_DIRECTIONS) + ["stop"])
            self.send_json(result, 400 if invalid else 200)
            return
        m = re.match(r"^/api/cameras/(\d+)/talk-test$", path)
        if m:
            cam = get_camera(int(m.group(1)))
            if not cam:
                self.send_json({"ok": False, "supported": False,
                                "message": "Câmera não encontrada."}, 404)
                return
            self.send_json(talk_test_camera(cam))
            return
        if path == "/api/settings":
            save_settings(data)
            self.send_json(get_settings())
            return
        if path == "/api/recordings/protect":
            rel = str(data.get("path") or "")
            protected = 1 if data.get("protected") else 0
            with _db_lock, db() as c:
                c.execute("INSERT INTO recordings_meta(path,protected) VALUES(?,?) "
                          "ON CONFLICT(path) DO UPDATE SET protected=excluded.protected",
                          (rel, protected))
                c.execute("UPDATE events SET protected=? WHERE clip=?", (protected, rel))
            self.send_json({"ok": True})
            return
        if path == "/api/recordings/delete":
            rel = str(data.get("path") or "")
            full = safe_data_path(rel)
            if not full or not os.path.isfile(full):
                self.send_json({"error": "arquivo não encontrado"}, 404)
                return
            os.remove(full)
            with _db_lock, db() as c:
                c.execute("DELETE FROM recordings_meta WHERE path=?", (rel,))
                c.execute("UPDATE events SET clip='' WHERE clip=?", (rel,))
            self.send_json({"ok": True})
            return
        if path == "/api/drive/config":
            content = str(data.get("rclone_conf") or "").strip()
            if not content or "[" not in content:
                self.send_json({"error": "cole o conteúdo do arquivo rclone.conf gerado no seu computador"}, 400)
                return
            with open(RCLONE_CONF, "w") as f:
                f.write(content + "\n")
            os.chmod(RCLONE_CONF, 0o600)
            self.send_json({"ok": True})
            return
        if path == "/api/drive/oauth/start":
            try:
                cid, _secret = validate_client_credentials(
                    data.get("client_id"), data.get("client_secret"))
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            state = secrets.token_urlsafe(24)
            with _oauth_lock:
                _oauth_pending["state"] = state
                _oauth_pending["expires"] = time.time() + 900
            self.send_json({"ok": True,
                            "auth_url": build_google_auth_url(cid, state)})
            return
        if path == "/api/drive/oauth/finish":
            try:
                cid, secret = validate_client_credentials(
                    data.get("client_id"), data.get("client_secret"))
                code, state = extract_oauth_return(data.get("return_url"))
                with _oauth_lock:
                    expected = _oauth_pending["state"]
                    expires = _oauth_pending["expires"]
                if state and (not expected or state != expected
                              or time.time() > expires):
                    raise ValueError(
                        "Esse endereço é de uma autorização antiga. Toque "
                        "em Autorizar no Google, autorize de novo e cole o "
                        "endereço novo logo em seguida.")
                token = exchange_code_for_token(cid, secret, code)
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            remote = write_rclone_conf(
                cid, secret, token,
                get_settings().get("drive_remote") or "gdrive")
            with _oauth_lock:
                _oauth_pending["state"] = ""
                _oauth_pending["expires"] = 0.0
            self.send_json({"ok": True, "remote": remote, "message":
                            "Google Drive conectado ✅ Agora ligue o envio "
                            "aqui em cima (se quiser) e toque em Testar "
                            "conexão."})
            return
        if path == "/api/drive/test":
            settings = get_settings()
            if not rclone_configured():
                self.send_json({"error": "rclone ainda não configurado"}, 400)
                return
            try:
                result = rclone_run(["lsd", "%s:" % settings["drive_remote"]], timeout=60)
            except Exception as exc:
                self.send_json({"error": "falha ao testar: %s" % exc}, 502)
                return
            if result.returncode == 0:
                self.send_json({"ok": True, "message": "Conexão com o Google Drive funcionando."})
            else:
                tail = (result.stderr or "").strip().splitlines()
                self.send_json({"error": tail[-1][:300] if tail else "rclone falhou"}, 502)
            return
        if path == "/api/drive/retry":
            kinds = get_settings().get("drive_send_kinds") or "pessoa"
            with _db_lock, db() as c:
                if kinds == "todos":
                    c.execute("UPDATE events SET drive_status='pendente' WHERE drive_status='erro' AND clip!=''")
                elif kinds == "pessoa":
                    c.execute("UPDATE events SET drive_status='pendente' WHERE drive_status='erro' AND clip!='' AND kind='pessoa'")
            self.send_json({"ok": True})
            return
        if path == "/api/cleanup":
            total = cleanup_once()
            self.send_json({"ok": True, "recordings_gb": round(total / 1e9, 2)})
            return
        self.send_json({"error": "não encontrado"}, 404)

INDEX_HTML = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="theme-color" content="#b71c1c">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="Câmeras">
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" type="image/png" href="/icons/icon-192.png">
<link rel="apple-touch-icon" href="/icons/icon-192.png">
<title>Câmeras do Diego</title>
<style>
:root{--red:#b71c1c;--dark:#263238;--bg:#fff8f0;--teal:#00695c;--warn:#fff3e0}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--dark)}
header{background:var(--red);color:#fff;padding:14px 16px}header h1{margin:0;font-size:22px}
nav{display:flex;gap:6px;flex-wrap:wrap;padding:10px 12px;background:#fff;border-bottom:1px solid #ddd}
nav button{border:0;border-radius:999px;padding:8px 14px;background:#eee;cursor:pointer;font-size:15px}
nav button.on{background:var(--red);color:#fff}
main{padding:14px;max-width:1400px;margin:auto}
@media(min-width:1100px){.grid{grid-template-columns:repeat(auto-fill,minmax(340px,1fr))}}
header{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
header .hbtns button{border:1px solid #ffcdd2;background:transparent;color:#fff;border-radius:999px;padding:7px 13px;cursor:pointer;font-size:14px;margin-left:6px}
#toast{position:fixed;right:14px;bottom:14px;background:var(--dark);color:#fff;border-radius:12px;padding:13px 16px;max-width:min(92vw,380px);display:none;z-index:20;box-shadow:0 6px 24px rgba(0,0,0,.35);cursor:pointer}
.card{background:#fff;border:1px solid #e0e0e0;border-radius:14px;padding:14px;margin:10px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(260px,1fr));gap:12px}
.banner{background:var(--warn);border-radius:12px;padding:12px;margin:10px 0}
button.act{background:var(--teal);color:#fff;border:0;border-radius:10px;padding:10px 14px;cursor:pointer;margin:4px 4px 4px 0}
button.alt{background:var(--dark)}button.danger{background:var(--red)}
label{display:block;margin:10px 0 4px;font-weight:600}
input,select,textarea{width:100%;padding:10px;border:1px solid #bbb;border-radius:8px;font-size:16px}
.switch{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid #f0f0f0}
.switch input{width:auto;transform:scale(1.4)}
img.snap{width:100%;border-radius:10px;background:#111;aspect-ratio:16/9;object-fit:cover}
small{color:#555}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
#login{position:fixed;inset:0;background:var(--bg);display:flex;align-items:center;justify-content:center;padding:16px;z-index:9}
#login .card{width:100%;max-width:380px}
#live{position:fixed;inset:0;background:#000;display:none;z-index:8}
#live img{width:100%;height:100%;object-fit:contain}
#live button{position:absolute;top:12px;right:12px}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #eee;text-align:left}
</style>
</head>
<body>
<div id="login" style="display:none"><div class="card">
<h2 id="loginTitle">Câmeras do Diego</h2>
<p id="loginText"></p>
<label>Senha do painel</label>
<input id="loginPass" type="password" autocomplete="current-password">
<p><button class="act" onclick="doLogin()">Entrar</button></p>
<p id="loginErr" style="color:var(--red)"></p>
</div></div>

<header><div><h1>📹 Câmeras do Diego</h1><small id="statusLine" style="color:#ffd9d9"></small></div>
<div class="hbtns"><button id="installBtn" onclick="installApp()">📲 Instalar app</button><button onclick="logout()">Sair</button></div></header>
<nav>
<button data-tab="cameras" class="on" onclick="tab('cameras')">Câmeras</button>
<button data-tab="eventos" onclick="tab('eventos')">Alertas</button>
<button data-tab="gravacoes" onclick="tab('gravacoes')">Gravações</button>
<button data-tab="config" onclick="tab('config')">Configurações</button>
<button data-tab="drive" onclick="tab('drive')">Google Drive</button>
<button data-tab="campainha" onclick="tab('campainha')">Campainha</button>
<button data-tab="ajuda" onclick="tab('ajuda')">Ajuda</button>
</nav>
<main>
<section id="tab-cameras">
<div class="banner">Comece testando <b>1 câmera</b>: cadastre o IP e a senha da Conexão NVR, toque em <b>Testar foto</b> e depois em <b>Ao vivo</b>. Seu Umbrel tem pouca memória livre, então a detecção começa leve e em uma câmera só. Depois você liga as outras aqui, uma a uma.</div>
<div id="camGrid" class="grid"></div>
</section>

<section id="tab-eventos" style="display:none"><h2>Alertas (pessoa, carro e animal)</h2>
<div class="card"><label>Mostrar</label>
<select id="eventFilter" onchange="loadEvents()">
<option value="">Todos os tipos</option>
<option value="pessoa">Só pessoa</option>
<option value="carro">Só carro/moto/ônibus/caminhão</option>
<option value="animal">Só animal</option>
<option value="campainha">Só campainha (toque)</option>
<option value="movimento">Só movimento na campainha</option>
<option value="bateria">Só bateria da campainha</option>
</select></div>
<div id="events"></div></section>

<section id="tab-gravacoes" style="display:none">
<h2>Gravações e linha do tempo</h2>
<div id="diskInfo" class="banner"></div>
<div id="recordings"></div>
</section>

<section id="tab-config" style="display:none">
<h2>Configurações gerais</h2>
<div class="card" id="settingsCard"></div>
<div class="card"><h3>Estimativa de espaço</h3><div id="estimate"></div></div>
</section>

<section id="tab-drive" style="display:none">
<h2>Google Drive</h2>
<div class="banner">O envio é feito pelo Umbrel, em segundo plano. Padrão: <b>só alertas de pessoa</b> (você pode incluir carro e animal aqui embaixo). A configuração fica só neste Umbrel — nunca envie sua senha ou chave do Google no chat nem para ninguém.</div>
<div class="card" id="driveCard"></div>
<div class="card">
<h3>Conectar sua conta — assistente fácil</h3>
<p id="driveState"><b>Estado:</b> conferindo…</p>
<p>São 4 passos no site do Google, <b>uma única vez</b>. Faça um de cada vez, sem pressa. Em cada página, confira no topo se o projeto selecionado é o <b>cameras-diego</b>.</p>
<ol>
<li><b>Criar o projeto:</b> abra <a href="https://console.cloud.google.com/projectcreate" target="_blank" rel="noopener">esta página do Google</a>, escreva o nome <b>cameras-diego</b> e clique em <b>Criar</b>. Se já criou, pule este passo.</li>
<li><b>Ligar o Drive:</b> abra <a href="https://console.cloud.google.com/apis/library/drive.googleapis.com" target="_blank" rel="noopener">a página da Google Drive API</a> e clique em <b>Ativar</b> (se já estiver ativada, pule).</li>
<li><b>Tela de consentimento:</b> abra <a href="https://console.cloud.google.com/apis/credentials/consent" target="_blank" rel="noopener">esta página</a>, escolha <b>Externo</b>, nome do app <b>Cameras do Diego</b>, seu e-mail nos dois campos de e-mail, salve até o fim, adicione seu e-mail em <b>Usuários de teste</b> e clique em <b>Publicar app</b> (isso evita autorizar de novo toda semana).</li>
<li><b>Criar a chave:</b> abra <a href="https://console.cloud.google.com/apis/credentials" target="_blank" rel="noopener">a página Credenciais</a> → <b>Criar credenciais → ID do cliente OAuth</b> → tipo <b>App para computador</b> → <b>Criar</b>. Vão aparecer um <b>ID do cliente</b> e uma <b>chave secreta</b>: copie os dois e cole aqui embaixo.</li>
</ol>
<label>ID do cliente (código comprido, termina em .apps.googleusercontent.com)</label>
<input id="oauthClientId" autocomplete="off" placeholder="123456789-abc....apps.googleusercontent.com">
<label>Chave secreta (costuma começar com GOCSPX-)</label>
<input id="oauthClientSecret" type="password" autocomplete="off" placeholder="GOCSPX-...">
<p><button class="act" onclick="startDriveOAuth()">Autorizar no Google</button></p>
<p>Vai abrir a tela do Google em outra aba: entre na sua conta e permita o acesso. Se aparecer “o Google não verificou este app”, clique em <b>Avançado → Acessar Cameras do Diego</b> — é o seu próprio app. No final, a página vai dar <b>erro de conexão</b>: isso é esperado e está tudo certo. Copie o <b>endereço inteiro</b> da barra do navegador dessa página final e cole aqui:</p>
<label>Endereço da página final do Google</label>
<input id="oauthReturn" autocomplete="off" placeholder="http://127.0.0.1:53682/?state=...&amp;code=...">
<p><button class="act" onclick="finishDriveOAuth()">Concluir conexão</button>
<button class="act alt" onclick="testDrive()">Testar conexão</button>
<button class="act alt" onclick="retryDrive()">Reenviar pendentes</button></p>
<p id="driveMsg"></p>
<details><summary><b>Opção avançada: colar rclone.conf pronto</b></summary>
<label>Conteúdo do arquivo rclone.conf</label>
<textarea id="rcloneConf" rows="6" placeholder="[gdrive]&#10;type = drive&#10;..."></textarea>
<p><button class="act alt" onclick="saveRclone()">Salvar configuração</button></p>
</details>
</div>
</section>


<section id="tab-campainha" style="display:none">
<h2>🔔 Campainha LiveHome</h2>
<div class="banner">O Umbrel recebe os avisos da campainha pela nuvem LiveHome usando uma <b>conta secundária</b> (outro e-mail), para quem você compartilha a campainha. Seu celular continua como <b>proprietário</b> — assim um não derruba o outro. Siga os passos na ordem, uma vez só. Senhas e códigos ficam <b>só neste Umbrel, cifrados</b> — nunca envie no chat.</div>
<div class="card" id="doorbellState"><p>Conferindo o estado da campainha…</p></div>
<div class="card">
<h3>Passo 1 — Criar a conta secundária e compartilhar</h3>
<ol>
<li>No app <b>LiveHome</b>, saia da sua conta e crie uma <b>conta nova com outro e-mail</b> (a conta secundária). Anote e-mail e senha dela.</li>
<li>Volte para a sua <b>conta proprietária</b> no LiveHome, abra a campainha e vá em <b>Configurações → Compartilhar</b>. Dá para compartilhar por <b>QR</b> ou por <b>e-mail</b> (até 8 contas). Compartilhar por e-mail para a conta secundária é o caminho mais simples.</li>
<li>Se for por QR, tire um print/foto do QR — você envia no passo 4.</li>
</ol>
<h3>Passo 2 — Conta secundária (só aqui no painel)</h3>
<label>E-mail da conta secundária</label><input id="db-email" autocomplete="off" placeholder="outro-email@exemplo.com">
<label>Senha da conta secundária <span id="db-pass-state"></span></label>
<input id="db-password" type="password" autocomplete="new-password" placeholder="senha da conta nova (não a do proprietário)">
<p><button class="act" onclick="saveDoorbellAccount()">Salvar conta secundária</button>
<button class="act alt" onclick="testDoorbellLogin()">Testar login</button></p>
<details><summary><b>Diagnóstico extra: testar com a conta proprietária</b></summary>
<p>Normalmente o Umbrel usa a <b>conta secundária (recomendada)</b>. Se a campainha aparece no app mas o painel continua com 0 aparelhos, dá para <b>testar com a conta proprietária</b> para saber se a lista aparece com o dono. <b>Aviso:</b> entrar com a conta proprietária aqui <b>pode derrubar o login do seu celular</b> (você precisaria entrar de novo no app). A conta secundária salva <b>não é apagada</b>: desligar a opção volta para ela.</p>
<div class="switch"><span>Usar a conta proprietária neste painel (pode derrubar o login do celular)</span><input type="checkbox" id="db-owner-mode"></div>
<label>E-mail da conta proprietária</label><input id="db-owner-email" autocomplete="off" placeholder="seu-email@exemplo.com">
<label>Senha da conta proprietária <span id="db-owner-pass-state"></span></label>
<input id="db-owner-password" type="password" autocomplete="new-password" placeholder="senha da conta do celular (só aqui no painel)">
<p><button class="act alt" onclick="saveDoorbellOwner()">Salvar opção de conta</button></p>
</details>
<h3>Passo 3 — Chaves do app (extraídas aqui, sem sair do Umbrel)</h3>
<p>A sua campainha usa a variante <b>Kement</b> do LiveHome (pacote <code>com.eken.kement</code>). Baixe você mesmo o pacote oficial dessa variante — por exemplo o <b>XAPK do LiveHome/Kement</b> num site de APKs de sua confiança, conferindo se o pacote é <code>com.eken.kement</code> — e envie aqui <b>sem descompactar</b>: eu extraio as duas chaves <b>localmente, neste Umbrel</b>, e guardo cifradas. O arquivo não é guardado nem enviado para lugar nenhum.</p>
<p>Aceito <b>APK, XAPK, APKS, APKM, ZIP ou DEX</b> (até 120 MB por arquivo). Se o download vier <b>dividido</b> (base.apk + split_*.apk), selecione <b>todos os arquivos de uma vez</b> aqui embaixo, ou envie o ZIP/XAPK com eles dentro. <b>Na leitura atual do pacote</b> (também lê as bibliotecas nativas e recursos do pacote): se a conexão falhou antes, <b>reenvie o mesmo pacote</b> aqui e depois toque em <b>Testar conexão</b> no passo 5. Se der erro, a mensagem diz o que foi achado no pacote — me mande um print dela.</p>
<label>Pacote oficial do LiveHome/Kement (pode selecionar vários arquivos)</label>
<input id="db-package" type="file" multiple accept=".apk,.xapk,.apks,.apkm,.zip,.dex">
<p><button class="act" onclick="uploadDoorbellPackage()">Enviar pacote e extrair chaves</button></p>
<details><summary><b>Ou colar as chaves à mão</b></summary>
<label>Chave de assinatura do login</label><input id="db-login-key" autocomplete="off">
<label>Chave do canal de avisos (socket) — não é o QR de compartilhamento</label><input id="db-socket-key" autocomplete="off">
<p><button class="act alt" onclick="saveDoorbellKeys()">Salvar chaves coladas</button></p>
</details>
<h3>Passo 4 — Receber o compartilhamento</h3>
<p>Se você compartilhou <b>por e-mail</b> no passo 1, pule direto para o botão Conectar. Se foi <b>por QR</b>, envie a foto/print do QR do proprietário ou cole o código dele:</p>
<label>Foto/print do QR de compartilhamento (PNG/JPG, até 15 MB)</label>
<input id="db-qr-image" type="file" accept="image/png,image/jpeg">
<p><button class="act alt" onclick="uploadDoorbellQrImage()">Enviar imagem do QR</button></p>
<label>Ou cole o código do QR</label><input id="db-qr-code" autocomplete="off">
<p><button class="act alt" onclick="saveDoorbellQr()">Salvar código do QR</button></p>
<h3>Passo 5 — Testar e conectar</h3>
<p>Primeiro toque em <b>Testar conexão</b>: ele confere, um por um, o login da conta secundária, o servidor do canal de avisos, o canal em si e se a campainha já aparece compartilhada — e mostra o diagnóstico aqui embaixo, sem nenhuma senha ou chave. Se o login e o canal funcionarem mas <b>nenhum aparelho aparecer</b>, o painel já tentou variações de payload e transporte sozinho: se a campainha <b>aparece no app</b> da conta secundária, <b>não refaça o compartilhamento</b> — me mande um print do diagnóstico. O botão <b>Gerar novo identificador do app</b> troca só a identidade deste painel perante a nuvem, sem apagar conta nem chaves.</p>
<p><button class="act" onclick="testDoorbellConnection()">🩺 Testar conexão</button>
<button class="act" onclick="connectDoorbell()">🔔 Conectar campainha</button>
<button class="act alt" onclick="refreshDoorbell()">Atualizar estado</button>
<button class="act alt" onclick="resetDoorbellAppId()">Gerar novo identificador do app</button>
<button class="act alt" onclick="disconnectDoorbell(false)">Desconectar</button>
<button class="act danger" onclick="disconnectDoorbell(true)">Desconectar e apagar dados</button></p>
<p id="doorbellMsg"></p>
</div>
<div class="card" id="doorbellSettings"></div>
<div class="card"><h3>Últimos avisos da campainha</h3><div id="doorbellEvents"><p>Nenhum aviso ainda.</p></div></div>
</section>

<section id="tab-ajuda" style="display:none">
<h2>Ajuda</h2>
<div class="card" id="appCard">
<h3>📲 Usar como app no Brave (janela própria, sem abas)</h3>
<p id="pwaState">Conferindo o navegador…</p>
<p><button class="act" id="installBtn2" onclick="installApp()">Instalar app</button></p>
<p><b>Jeito rápido (funciona já):</b> no Brave, abra o menu <b>☰</b> (canto superior direito) → <b>Salvar e compartilhar</b> → procure <b>Instalar página como app…</b> (ou <b>Criar atalho…</b>). O app abre numa janela própria, sem abas nem barra de endereço, e fica no menu Iniciar/área de trabalho. A sessão dura 30 dias, então não pede senha toda hora.</p>
<p><b>Por que o botão pode não instalar direto?</b> Este painel roda em <code>http://</code> na rede de casa, e o Brave só libera instalação completa e notificações em endereço “seguro” (HTTPS). Para liberar <b>só este endereço</b> no seu Brave:</p>
<ol>
<li>Abra <code>brave://flags/#unsafely-treat-insecure-origin-as-secure</code> numa aba nova.</li>
<li>Na caixa de texto, cole: <code id="flagOrigins">http://10.0.0.81:8765,http://umbrel.local:8765,http://100.89.113.64:8765</code></li>
<li>Mude a opção para <b>Enabled</b> e clique em <b>Relaunch</b> (o Brave reabre).</li>
<li>Volte a este painel: o botão <b>Instalar app</b> passa a instalar de verdade, e as notificações abaixo são liberadas.</li>
</ol>
<p><small>Isso reduz a proteção do Brave apenas para esses três endereços da sua própria casa/Tailscale — não cole endereço de nenhum outro site ali. Alternativa futura, sem flag: ativar o HTTPS do Tailscale (<code>tailscale serve</code> no Umbrel) e abrir o painel pelo endereço <code>https://…ts.net</code>; aí instala direto, sem liberar nada.</small></p>
<h3>🔔 Notificações de alerta neste computador</h3>
<div class="switch"><span>Avisar aqui quando detectar pessoa, carro ou animal (com o app aberto)</span><input type="checkbox" id="notifyToggle" onchange="setNotify(this.checked)"></div>
<p><small id="notifyState"></small></p>
</div>
<div class="card">
<h3>Cadastrar uma câmera Yoosee</h3>
<ol>
<li>No app Yoosee, abra a câmera e ative <b>Configurações → Mais opções → Conexão NVR</b>, criando uma senha só para essa conexão.</li>
<li>Descubra o IP da câmera nas informações dela no Yoosee ou na lista de aparelhos do roteador (algo como 192.168.0.25).</li>
<li>Aqui, em <b>Editar câmera</b>, preencha nome do local, IP (só o número), porta 554, usuário admin e a senha da Conexão NVR.</li>
<li>Deixe o caminho em <b>Automático</b> e a qualidade <b>Leve</b> para testar. Toque em <b>Testar foto</b>.</li>
<li>Se não funcionar, tente trocar o transporte entre <b>UDP</b> e <b>TCP</b>, ou o caminho para <b>/onvif1</b>.</li>
</ol>
<h3>Se o IP da câmera mudar</h3>
<p>Você não precisa reservar IP no roteador. Com a opção <b>Achar câmera sozinho se o IP mudar</b> ligada (em Configurações), quando uma câmera para de responder o app procura ela de novo na rede de casa, confirma a identidade com a senha e o caminho cadastrados — e, quando a câmera permite, pelo número de série dela — e atualiza o IP sozinho, avisando no cartão da câmera. A procura é leve, no máximo uma vez a cada intervalo configurado. Se duas câmeras aceitarem a <b>mesma senha</b> e não der para distinguir, o app <b>não troca o IP às cegas</b>: ele avisa no painel para você confirmar. Para evitar essa dúvida, use uma senha da Conexão NVR diferente em cada câmera.</p>
<h3>Como a detecção funciona (e o limite dela)</h3>
<p id="modelState"><b>Modelo de detecção:</b> conferindo…</p>
<p>Para caber na memória do Umbrel, o app analisa o vídeo leve em poucos quadros por segundo. Primeiro ele percebe <b>movimento</b>; só então um modelo leve (SSD MobileNet) confere se é <b>pessoa, carro/moto/ônibus/caminhão ou animal</b> (cachorro, gato, pássaro etc.). Em cada câmera você liga quais tipos quer e a <b>confiança mínima</b>: confiança maior = menos alerta falso, mas pode perder quem está longe. Comece com <b>pessoa ligada</b> (padrão) e ligue carro/animal só nas câmeras que veem rua ou quintal, testando um de cada vez. A detecção pode falhar com objeto longe, parcialmente escondido ou à noite. Se o modelo falhar, o app avisa aqui e volta a detectar só pessoa, do jeito antigo.</p>
<h3>Campainha LiveHome</h3>
<p>Na aba <b>Campainha</b> tem o passo a passo completo. Resumo: crie uma <b>conta secundária</b> no LiveHome (outro e-mail), compartilhe a campainha da conta proprietária para ela (Configurações → Compartilhar, por QR ou e-mail, até 8 contas), informe e-mail e senha da conta secundária só no painel, envie o pacote oficial do LiveHome para extrair as chaves localmente (ou cole as chaves), envie o QR se for o caso e toque em Conectar. Use a conta secundária <b>só aqui no Umbrel</b>: se entrar nela no celular, a nuvem derruba esta conexão e o painel avisa. Sem assinatura/clipe no LiveHome, o aviso chega sem foto — o histórico mostra isso com clareza. Horário de silêncio e liga/desliga nunca apagam o histórico.</p>
<h3>Conectar o Google Drive</h3>
<p>Use o <b>assistente fácil</b> na aba <b>Google Drive</b>: ele mostra 4 passos com links diretos para criar sua chave gratuita no Google Cloud (uma única vez), você cola o ID e a chave secreta só no painel, autoriza na tela do Google e cola de volta o endereço da página final. Não precisa instalar nada no computador nem usar terminal. A chave compartilhada antiga do rclone bateu o limite de login do Google, por isso a chave precisa ser sua. Nunca envie senha, chave ou código no chat nem para ninguém.</p>
<h3>Segurança</h3>
<p>Use este painel só na rede de casa ou pelo Tailscale. Não abra portas do roteador para ele nem para as câmeras.</p>
</div>
</section>
</main>

<div id="live"><button class="act" style="right:110px" onclick="liveFullscreen()">⛶ Tela cheia</button><button class="act danger" onclick="closeLive()">Fechar ✕</button><img id="liveImg" alt="Ao vivo"></div>
<div id="toast" onclick="this.style.display='none';tab('eventos')"></div>

<script>
let cameras=[], settings={}, setupNeeded=false;
const $=id=>document.getElementById(id);
async function api(path,opts){
  const r=await fetch(path,opts);
  const data=await r.json().catch(()=>({}));
  if(r.status===401){
    // No login/setup, 401 = senha errada: mostra a mensagem do servidor
    // ("senha incorreta"), sem tratar como sessão expirada.
    if(path.startsWith('/api/auth/')) throw new Error(data.error||'senha incorreta');
    showLogin();throw new Error('sessão expirada — entre de novo');
  }
  if(!r.ok) throw new Error(data.error||('erro '+r.status));
  return data;
}
function showLogin(){
  $('login').style.display='flex';
  $('loginTitle').textContent=setupNeeded?'Criar senha do painel':'Câmeras do Diego';
  $('loginText').textContent=setupNeeded
    ?'Primeira vez aqui: crie a senha que você vai usar para abrir este painel. Guarde bem, ela não tem recuperação automática.'
    :'Digite a senha do painel.';
}
async function doLogin(){
  const pass=$('loginPass').value;
  try{
    await api(setupNeeded?'/api/auth/setup':'/api/auth/login',
      {method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pass})});
    $('login').style.display='none'; loadAll(); startNotifyPolling();
  }catch(e){$('loginErr').textContent=e.message;}
}
function tab(name){
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===name));
  ['cameras','eventos','gravacoes','config','drive','campainha','ajuda'].forEach(t=>
    $('tab-'+t).style.display=t===name?'block':'none');
  if(name==='eventos')loadEvents();
  if(name==='campainha')loadDoorbell();
  if(name==='gravacoes')loadRecordings();
}
function esc(s){return String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));}
function switchRow(label,id,checked){
  return `<div class="switch"><span>${label}</span><input type="checkbox" id="${id}" ${checked?'checked':''}></div>`;
}
function renderCameras(){
  $('camGrid').innerHTML=cameras.map(c=>`
  <div class="card">
    <h3>📹 ${esc(c.name)}</h3>
    <img class="snap" id="snap-${c.id}" alt="" ${c.configured?`src="/api/cameras/${c.id}/snapshot.jpg?t=${Date.now()}" onerror="this.style.display='none'"`:''}>
    <p><small>${c.configured?'Cadastrada':'Ainda não cadastrada'} •
    Alerta ${c.alert?'ligado':'desligado'} • Detecta: ${[c.detect_person?'pessoa':null,c.detect_vehicle?'carro':null,c.detect_animal?'animal':null].filter(Boolean).join(', ')||'nada'} • Grava evento ${c.rec_event?'sim':'não'} • 24h ${c.rec24?'ligado':'desligado'}${c.host?' • IP '+esc(c.host):''}</small></p>
    ${c.ip_notice?`<div class="banner">🔎 ${esc(c.ip_notice)}</div>`:''}
    <div class="row">
      <button class="act" onclick="openLive(${c.id})">▶ Ao vivo</button>
      <button class="act alt" onclick="testSnap(${c.id})">Testar foto</button>
      ${c.configured?`<button class="act alt" onclick="rediscoverNow(${c.id})">Procurar câmera agora</button>`:''}
    </div>
    <details><summary><b>Editar câmera e opções</b></summary>
      <label>Nome do local</label><input id="name-${c.id}" value="${esc(c.name)}">
      <label>IP da câmera (só o número, ex.: 192.168.0.25)</label><input id="host-${c.id}" value="${esc(c.host)}" placeholder="192.168.0.25">
      <label>Porta</label><input id="port-${c.id}" type="number" value="${c.port}">
      <label>Usuário</label><input id="user-${c.id}" value="${esc(c.username)}">
      <label>Senha da Conexão NVR ${c.has_password?'(já salva; deixe em branco para manter)':''}</label>
      <input id="pass-${c.id}" type="password" autocomplete="new-password">
      <label>Caminho do vídeo</label>
      <select id="path-${c.id}">
        <option value="auto" ${c.path_mode==='auto'?'selected':''}>Automático (segue a qualidade)</option>
        <option value="/onvif2" ${c.path_mode==='/onvif2'?'selected':''}>/onvif2 — vídeo leve</option>
        <option value="/onvif1" ${c.path_mode==='/onvif1'?'selected':''}>/onvif1 — vídeo principal</option>
        <option value="custom" ${c.path_mode==='custom'?'selected':''}>Personalizado</option>
      </select>
      <label>Caminho personalizado</label><input id="custom-${c.id}" value="${esc(c.custom_path)}">
      <label>Transporte</label>
      <select id="transport-${c.id}">
        <option value="udp" ${c.transport==='udp'?'selected':''}>UDP (padrão de muitas Yoosee)</option>
        <option value="tcp" ${c.transport==='tcp'?'selected':''}>TCP (tente se o UDP falhar)</option>
      </select>
      ${switchRow('Alertar quando detectar (tipos abaixo)','alert-'+c.id,c.alert)}
      ${switchRow('Detectar pessoa','detperson-'+c.id,c.detect_person)}
      ${switchRow('Detectar carro, moto, ônibus e caminhão','detvehicle-'+c.id,c.detect_vehicle)}
      ${switchRow('Detectar animal (cachorro, gato, pássaro…)','detanimal-'+c.id,c.detect_animal)}
      <label>Confiança mínima da detecção (10 a 95%; padrão 50%)</label>
      <input id="detconf-${c.id}" type="number" min="10" max="95" value="${Math.round((c.detect_confidence??0.5)*100)}">
      ${switchRow('Gravar clipe quando detectar','recevent-'+c.id,c.rec_event)}
      ${switchRow('Gravar 24 horas','rec24-'+c.id,c.rec24)}
      <label>Qualidade de gravação</label>
      <select id="quality-${c.id}">
        <option value="leve" ${c.quality==='leve'?'selected':''}>Leve (economiza espaço e memória)</option>
        <option value="principal" ${c.quality==='principal'?'selected':''}>Principal (mais pesada)</option>
      </select>
      <label>Horário ativo (ex.: 00:00-23:59 ou 18:00-06:00)</label><input id="schedule-${c.id}" value="${esc(c.schedule)}">
      <label>Área de detecção</label>
      <select id="area-${c.id}">
        <option value="tela" ${c.area==='tela'?'selected':''}>Tela toda</option>
        <option value="centro" ${c.area==='centro'?'selected':''}>Centro da imagem</option>
        <option value="baixo" ${c.area==='baixo'?'selected':''}>Parte de baixo (porta/passagem)</option>
        <option value="cima" ${c.area==='cima'?'selected':''}>Parte de cima</option>
      </select>
      <label>Sensibilidade da detecção</label>
      <select id="sens-${c.id}">
        <option value="baixa" ${c.sensitivity==='baixa'?'selected':''}>Baixa (menos alertas falsos)</option>
        <option value="media" ${c.sensitivity==='media'?'selected':''}>Média</option>
        <option value="alta" ${c.sensitivity==='alta'?'selected':''}>Alta (mais alertas)</option>
      </select>
      <label>Guardar gravações desta câmera por (dias)</label>
      <input id="retention-${c.id}" type="number" min="1" max="365" value="${c.retention_days}">
      <p><button class="act" onclick="saveCamera(${c.id})">Salvar câmera</button></p>
      <p id="msg-${c.id}"></p>
    </details>
  </div>`).join('');
}
async function saveCamera(id){
  const body={
    name:$('name-'+id).value,host:$('host-'+id).value,port:$('port-'+id).value,
    username:$('user-'+id).value,path_mode:$('path-'+id).value,custom_path:$('custom-'+id).value,
    transport:$('transport-'+id).value,alert:$('alert-'+id).checked,
    detect_person:$('detperson-'+id).checked,detect_vehicle:$('detvehicle-'+id).checked,
    detect_animal:$('detanimal-'+id).checked,
    detect_confidence:Number($('detconf-'+id).value)/100,
    rec_event:$('recevent-'+id).checked,rec24:$('rec24-'+id).checked,
    quality:$('quality-'+id).value,schedule:$('schedule-'+id).value,area:$('area-'+id).value,
    sensitivity:$('sens-'+id).value,retention_days:$('retention-'+id).value,
    password:$('pass-'+id).value};
  try{
    await api('/api/cameras/'+id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    $('msg-'+id).textContent='Salvo ✅'; loadAll(false);
  }catch(e){$('msg-'+id).textContent=e.message;}
}
async function testSnap(id){
  const img=$('snap-'+id); img.style.display='block';
  img.src='/api/cameras/'+id+'/snapshot.jpg?t='+Date.now();
  img.onerror=()=>{alert('Não consegui pegar a foto. Confira IP, senha da Conexão NVR, caminho e transporte (UDP/TCP).');};
}
async function rediscoverNow(id){
  try{const r=await api('/api/cameras/'+id+'/rediscover',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    alert(r.message);}catch(e){alert(e.message);}
}
function openLive(id){$('live').style.display='block';$('liveImg').src='/api/cameras/'+id+'/live.mjpg?t='+Date.now();}
function closeLive(){$('live').style.display='none';$('liveImg').src='';
  if(document.fullscreenElement)document.exitFullscreen().catch(()=>{});}
function liveFullscreen(){const el=$('live');
  if(el.requestFullscreen)el.requestFullscreen().catch(()=>{});}
const KIND_ICON={pessoa:'🧍',carro:'🚗',animal:'🐶',campainha:'🔔',movimento:'🚶',bateria:'🔋'};
async function loadEvents(){
  const f=$('eventFilter')?$('eventFilter').value:'';
  const rows=await api('/api/events'+(f?'?kind='+f:''));
  $('events').innerHTML=rows.length?rows.map(e=>`
    <div class="card"><b>${KIND_ICON[e.kind]||''} ${esc(e.label||'Pessoa')}</b>${e.confidence?' • confiança '+Math.round(e.confidence*100)+'%':''}<br>
    <b>${esc(e.camera)}</b> • ${esc(e.created_at.replace('T',' '))}
    ${e.snapshot?`<p><img class="snap" src="/api/file?path=${encodeURIComponent(e.snapshot)}"></p>`:''}
    <p><small>Drive: ${esc(e.drive_status)}${e.drive_error?' — '+esc(e.drive_error):''}</small></p>
    ${e.photo_note?`<p><small>${esc(e.photo_note)}</small></p>`:''}
    ${e.battery!==null&&e.battery!==undefined?`<p><small>Bateria: ${e.battery}%</small></p>`:''}
    ${e.clip?`<div class="row">
      <a href="/api/file?path=${encodeURIComponent(e.clip)}"><button class="act">▶ Ver clipe</button></a>
      <a href="/api/file?path=${encodeURIComponent(e.clip)}&download=1"><button class="act alt">Baixar</button></a>
      <button class="act alt" onclick="protect('${e.clip}',${e.protected?'false':'true'})">${e.protected?'🔒 Protegido (toque p/ liberar)':'Proteger clipe'}</button>
    </div>`:(e.camera_id===0?'':'<p><small>Clipe ainda sendo montado ou gravação de evento desligada.</small></p>')}
    </div>`).join(''):'<div class="card">Nenhum alerta desse tipo ainda.</div>';
}
async function loadRecordings(){
  const [rows,status]=await Promise.all([api('/api/recordings'),api('/api/status')]);
  const d=status.disk;
  $('diskInfo').innerHTML=`Gravações usando <b>${d.recordings_gb} GB</b> de um limite de <b>${d.limit_gb} GB</b>. Espaço livre no disco: ${d.disk_free_gb} GB.${d.warning?' <b>⚠ Espaço acabando!</b>':''}`;
  $('recordings').innerHTML=rows.length?`<div class="card"><table>
    <tr><th>Quando</th><th>Câmera</th><th>Tipo</th><th>Tamanho</th><th>Drive</th><th></th></tr>
    ${rows.map(r=>`<tr><td>${esc(r.modified.replace('T',' '))}</td><td>${esc(r.camera)}</td>
      <td>${esc(r.kind)}${r.label?' ('+esc(r.label)+')':''}${r.protected?' 🔒':''}</td><td>${r.size_mb} MB</td><td>${esc(r.drive_status)}</td>
      <td><a href="/api/file?path=${encodeURIComponent(r.path)}">Ver</a> •
      <a href="/api/file?path=${encodeURIComponent(r.path)}&download=1">Baixar</a> •
      <a href="#" onclick="protect('${r.path}',${r.protected?'false':'true'});return false">${r.protected?'Liberar':'Proteger'}</a> •
      <a href="#" onclick="delRec('${r.path}');return false">Apagar</a></td></tr>`).join('')}
    </table></div>`:'<div class="card">Nenhuma gravação ainda.</div>';
}
async function protect(path,prot){
  await api('/api/recordings/protect',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path,protected:prot})});
  loadEvents(); loadRecordings();
}
async function delRec(path){
  if(!confirm('Apagar esta gravação?'))return;
  await api('/api/recordings/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({path})});
  loadRecordings();
}
function renderSettings(){
  const s=settings;
  $('settingsCard').innerHTML=`
    <label>Limite de espaço das gravações (GB)</label><input id="s-limit" type="number" value="${s.storage_limit_gb}">
    ${switchRow('Apagar gravações antigas automaticamente ao passar do limite','s-autodel',s.auto_delete_old)}
    ${switchRow('Avisar quando o espaço estiver acabando','s-warn',s.space_warning)}
    <label>Segundos antes do evento no clipe</label><input id="s-before" type="number" value="${s.seconds_before}">
    <label>Segundos depois do evento no clipe</label><input id="s-after" type="number" value="${s.seconds_after}">
    <label>Quadros por segundo analisados na detecção (1 a 5)</label><input id="s-fps" type="number" min="1" max="5" value="${s.detection_fps}">
    <label>Câmeras detectando ao mesmo tempo (comece com 1)</label><input id="s-maxdet" type="number" min="1" max="5" value="${s.max_detection_cameras}">
    <label>Espera mínima entre alertas da mesma câmera (segundos)</label><input id="s-cooldown" type="number" value="${s.event_cooldown_seconds}">
    <label>Alertas por dia estimados (para a conta de espaço)</label><input id="s-eventsday" type="number" value="${s.events_per_day_estimate}">
    ${switchRow('Achar câmera sozinho se o IP mudar','s-rediscover',s.auto_rediscover)}
    <label>Espera mínima entre procuras da mesma câmera (minutos)</label><input id="s-rediscover-min" type="number" min="1" max="1440" value="${s.rediscover_interval_minutes}">
    <p><small>Se uma câmera parar de responder, o app procura ela de novo na rede de casa e confirma pelas credenciais cadastradas antes de trocar o IP. Se duas câmeras aceitarem a mesma senha, ele não troca sozinho e avisa aqui no painel. Senhas diferentes em cada câmera evitam essa dúvida.</small></p>
    <p><button class="act" onclick="saveSettings()">Salvar configurações</button>
    <button class="act alt" onclick="cleanup()">Limpar antigas agora</button></p><p id="settingsMsg"></p>`;
  const d=s;
  $('driveCard').innerHTML=`
    ${switchRow('Enviar para o Google Drive','d-enabled',d.drive_enabled)}
    <label>O que enviar</label>
    <select id="d-mode">
      <option value="alertas" ${d.drive_mode==='alertas'?'selected':''}>Só alertas (tipos escolhidos abaixo)</option>
      <option value="protegidos" ${d.drive_mode==='protegidos'?'selected':''}>Só clipes protegidos</option>
      <option value="tudo" ${d.drive_mode==='tudo'?'selected':''}>Todas as gravações</option>
    </select>
    <label>Quais tipos de alerta enviar</label>
    <select id="d-kinds">
      <option value="pessoa" ${d.drive_send_kinds==='pessoa'?'selected':''}>Só pessoa (padrão)</option>
      <option value="todos" ${d.drive_send_kinds==='todos'?'selected':''}>Todos: pessoa, carro e animal</option>
      <option value="nenhum" ${d.drive_send_kinds==='nenhum'?'selected':''}>Nenhum alerta</option>
    </select>
    <p><small>O nome do clipe enviado já diz o tipo (termina em -pessoa, -carro ou -animal).</small></p>
    <label>Nome do remote no rclone</label><input id="d-remote" value="${esc(d.drive_remote)}">
    <label>Pasta no Google Drive</label><input id="d-folder" value="${esc(d.drive_folder)}">
    ${switchRow('Ver vídeos do Drive no app do celular','d-browse',d.drive_browse_enabled)}
    <label>Máximo de vídeos do Drive listados no app</label><input id="d-browse-limit" type="number" min="1" max="1000" value="${d.drive_browse_limit}">
    ${switchRow('Apagar a cópia local depois de enviar (clipes protegidos ficam)','d-dellocal',d.drive_delete_local_after)}
    <label>Apagar do Drive após quantos dias (0 = nunca)</label><input id="d-retention" type="number" value="${d.drive_retention_days}">
    <p><button class="act" onclick="saveDriveSettings()">Salvar opções do Drive</button></p>`;
}
async function saveSettings(){
  settings=await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    storage_limit_gb:Number($('s-limit').value),auto_delete_old:$('s-autodel').checked,
    space_warning:$('s-warn').checked,seconds_before:Number($('s-before').value),
    seconds_after:Number($('s-after').value),detection_fps:Number($('s-fps').value),
    max_detection_cameras:Number($('s-maxdet').value),event_cooldown_seconds:Number($('s-cooldown').value),
    events_per_day_estimate:Number($('s-eventsday').value),
    auto_rediscover:$('s-rediscover').checked,
    rediscover_interval_minutes:Number($('s-rediscover-min').value)})});
  $('settingsMsg').textContent='Salvo ✅'; loadStatus();
}
async function saveDriveSettings(){
  settings=await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
    drive_enabled:$('d-enabled').checked,drive_mode:$('d-mode').value,
    drive_send_kinds:$('d-kinds').value,
    drive_remote:$('d-remote').value,drive_folder:$('d-folder').value,
    drive_delete_local_after:$('d-dellocal').checked,drive_retention_days:Number($('d-retention').value),
    drive_browse_enabled:$('d-browse').checked,drive_browse_limit:Number($('d-browse-limit').value)})});
  $('driveMsg').textContent='Opções salvas ✅';
}
async function cleanup(){await api('/api/cleanup',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});alert('Limpeza feita.');}
async function startDriveOAuth(){
  try{
    const r=await api('/api/drive/oauth/start',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({client_id:$('oauthClientId').value,client_secret:$('oauthClientSecret').value})});
    const win=window.open(r.auth_url,'_blank');
    $('driveMsg').innerHTML=win
      ?'Abri a tela do Google em outra aba. Autorize lá, copie o endereço inteiro da página final (a do erro de conexão) e cole aqui embaixo.'
      :'O navegador bloqueou a nova aba. <a href="'+r.auth_url+'" target="_blank" rel="noopener">Toque aqui para autorizar no Google</a>, depois cole o endereço da página final aqui embaixo.';
  }catch(e){$('driveMsg').textContent=e.message;}
}
async function finishDriveOAuth(){
  try{
    const r=await api('/api/drive/oauth/finish',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({client_id:$('oauthClientId').value,client_secret:$('oauthClientSecret').value,
        return_url:$('oauthReturn').value})});
    $('oauthClientSecret').value='';$('oauthReturn').value='';
    $('driveMsg').textContent=r.message;loadStatus();
  }catch(e){$('driveMsg').textContent=e.message;}
}
async function saveRclone(){
  try{await api('/api/drive/config',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({rclone_conf:$('rcloneConf').value})});
    $('rcloneConf').value='';$('driveMsg').textContent='Configuração salva neste Umbrel ✅';loadStatus();
  }catch(e){$('driveMsg').textContent=e.message;}
}
async function testDrive(){
  try{const r=await api('/api/drive/test',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    $('driveMsg').textContent=r.message;}catch(e){$('driveMsg').textContent=e.message;}
}
async function retryDrive(){
  await api('/api/drive/retry',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
  $('driveMsg').textContent='Pendentes serão reenviados em até 1 minuto.';
}

// ---- Campainha LiveHome ----
let doorbellData=null;
function doorbellMsg(text){const el=$('doorbellMsg');if(el)el.textContent=text||'';}
async function loadDoorbell(){
  try{
    doorbellData=await api('/api/doorbell');
    renderDoorbell();
    const rows=await api('/api/doorbell/events?limit=20');
    $('doorbellEvents').innerHTML=rows.length?rows.map(e=>`
      <div class="card"><b>${KIND_ICON[e.kind]||'🔔'} ${esc(e.label)}</b> • ${esc(String(e.created_at).replace('T',' '))}
      ${e.snapshot?`<p><img class="snap" src="/api/file?path=${encodeURIComponent(e.snapshot)}"></p>`:''}
      ${e.photo_note?`<p><small>${esc(e.photo_note)}</small></p>`:''}
      ${e.battery!==null&&e.battery!==undefined?`<p><small>Bateria: ${e.battery}%</small></p>`:''}
      <p><small>Drive: ${esc(e.drive_status)}${e.drive_error?' — '+esc(e.drive_error):''}</small></p></div>`).join('')
      :'<p>Nenhum aviso ainda. Aperte a campainha para testar depois de conectar.</p>';
  }catch(e){doorbellMsg(e.message);}
}
function renderDoorbell(){
  const d=doorbellData;if(!d)return;
  const dev=d.device||{},s=d.settings||{};
  const state=d.connected?'✅ Conectada à nuvem LiveHome'
    :(d.connecting?'⏳ Conectando…':(s.doorbell_enabled?'⚠ Ligada, mas desconectada':'Desligada'));
  $('doorbellState').innerHTML=`
    <h3>${esc(s.doorbell_name||'Campainha')} — ${state}</h3>
    ${d.last_error?`<div class="banner">⚠ ${esc(d.last_error)}</div>`:''}
    <p><small>
    Conta em uso: ${d.account_mode==='proprietaria'?'proprietária (diagnóstico)':'secundária (recomendada)'} •
    Conta secundária: ${d.account_email_masked?esc(d.account_email_masked):'não informada'} •
    Senha: ${d.has_password?'salva':'falta'} •
    Chave de login: ${d.has_login_key?('salva'+(d.login_candidates_count>1?' ('+d.login_candidates_count+' candidatas)':'')):'falta'} •
    Chave do socket: ${d.has_socket_key?('salva'+(d.socket_candidates_count>1?' ('+d.socket_candidates_count+' candidatas)':'')):'falta'} •
    Variante do app: ${d.app_variant==='doorbell'?'LiveHome/Aiwit':'Kement'} •
    QR: ${d.has_qr?('salvo ('+esc(d.qr_masked)+')'):'não enviado'}<br>
    Aparelho: ${dev.found?'encontrado na conta secundária':'ainda não aparece na conta secundária'} •
    ${dev.online?'online':'offline'}${dev.last_seen?' • visto por último '+esc(String(dev.last_seen).replace('T',' ')):''}<br>
    Bateria: ${dev.battery===null||dev.battery===undefined?'—':dev.battery+'%'}${dev.charging?' (carregando)':''} •
    Wi-Fi: ${dev.ssid?esc(dev.ssid):'—'}${dev.rssi!==null&&dev.rssi!==undefined?' ('+dev.rssi+' dBm)':''} •
    Firmware: ${dev.firmware?esc(dev.firmware):'—'}
    ${d.last_event?`<br>Último aviso: ${esc(d.last_event.label)} em ${esc(String(d.last_event.created_at).replace('T',' '))}`:''}
    </small></p>
    ${(d.diagnostic&&d.diagnostic.summary_lines_pt&&d.diagnostic.summary_lines_pt.length)?`<details open><summary><b>Diagnóstico da última tentativa — resumo</b> (sem senhas/chaves — pode mandar print)</summary><pre style="white-space:pre-wrap">${esc(d.diagnostic.summary_lines_pt.join('\n'))}</pre>${(d.diagnostic.lines_pt&&d.diagnostic.lines_pt.length)?`<details><summary>Detalhes tentativa a tentativa</summary><pre style="white-space:pre-wrap">${esc(d.diagnostic.lines_pt.join('\n'))}</pre></details>`:''}</details>`:''}`;
  $('db-pass-state').textContent=d.has_password?'(já salva; deixe em branco para manter)':'';
  const ownerToggle=$('db-owner-mode');if(ownerToggle)ownerToggle.checked=(d.account_mode==='proprietaria');
  const ownerState=$('db-owner-pass-state');if(ownerState)ownerState.textContent=d.has_owner_password?'(já salva; deixe em branco para manter)':'';
  $('doorbellSettings').innerHTML=`
    <h3>Opções da campainha</h3>
    <p><small>Desligar qualquer opção não apaga o que já foi configurado nem o histórico.</small></p>
    ${switchRow('Campainha ligada (receber avisos)','db-enabled',s.doorbell_enabled)}
    <label>Nome da campainha</label><input id="db-name" value="${esc(s.doorbell_name||'Campainha')}">
    ${switchRow('Celular toca quando apertam a campainha','db-call',s.doorbell_call_enabled)}
    ${switchRow('Alertar movimento na campainha','db-motion',s.doorbell_motion_alert)}
    ${switchRow('Guardar foto do aviso (quando a nuvem devolve)','db-photos',s.doorbell_save_photos)}
    ${switchRow('Enviar foto da campainha para o Google Drive','db-drive',s.doorbell_drive_enabled)}
    ${switchRow('Avisar bateria baixa','db-battery-alert',s.doorbell_battery_alert)}
    <label>Avisar quando a bateria cair para (%)</label>
    <input id="db-battery-limit" type="number" min="1" max="100" value="${s.doorbell_battery_limit}">
    ${switchRow('Horário de silêncio (não toca/alerta, mas registra)','db-quiet',s.doorbell_quiet_enabled)}
    <label>Silêncio começa (HH:MM)</label><input id="db-quiet-start" value="${esc(s.doorbell_quiet_start||'22:00')}">
    <label>Silêncio termina (HH:MM)</label><input id="db-quiet-end" value="${esc(s.doorbell_quiet_end||'07:00')}">
    <p><button class="act" onclick="saveDoorbellSettings()">Salvar opções da campainha</button></p>`;
}
async function saveDoorbellAccount(){
  try{
    doorbellData=await api('/api/doorbell/config',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({email:$('db-email').value,password:$('db-password').value})});
    $('db-password').value='';renderDoorbell();
    doorbellMsg('Conta secundária salva cifrada neste Umbrel ✅ Agora o passo 3 (chaves), se ainda não fez.');
  }catch(e){doorbellMsg(e.message);}
}
async function saveDoorbellOwner(){
  const useOwner=$('db-owner-mode').checked;
  if(useOwner&&!confirm('Usar a conta PROPRIETÁRIA neste painel? Isso pode derrubar o login do seu celular no LiveHome (você entra de novo depois). A conta secundária salva não é apagada.'))return;
  try{
    doorbellData=await api('/api/doorbell/config',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({owner_email:$('db-owner-email').value,
        owner_password:$('db-owner-password').value,
        account_mode:useOwner?'proprietaria':'secundaria'})});
    $('db-owner-password').value='';renderDoorbell();
    doorbellMsg(useOwner?'Conta proprietária em uso para diagnóstico ⚠ Agora toque em Testar conexão no passo 5. Para voltar, desligue a opção e salve.':'Voltou para a conta secundária (recomendada) ✅ Toque em Testar conexão no passo 5.');
  }catch(e){doorbellMsg(e.message);}
}
async function saveDoorbellKeys(){
  try{
    doorbellData=await api('/api/doorbell/config',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({login_key:$('db-login-key').value,socket_key:$('db-socket-key').value})});
    $('db-login-key').value='';$('db-socket-key').value='';renderDoorbell();
    doorbellMsg('Chaves salvas cifradas neste Umbrel ✅ Teste o login da conta secundária.');
  }catch(e){doorbellMsg(e.message);}
}
async function testDoorbellLogin(){
  doorbellMsg('Testando o login da conta secundária…');
  try{
    const r=await api('/api/doorbell/test-login',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    doorbellMsg((r.ok?'✅ ':'⚠ ')+r.message_pt);
  }catch(e){doorbellMsg(e.message);}
}
async function testDoorbellConnection(){
  doorbellMsg('Testando login, canal de avisos e aparelho… pode levar alguns segundos.');
  try{
    const r=await api('/api/doorbell/test-connection',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    doorbellMsg((r.ok?'✅ ':'⚠ ')+r.message_pt);
    loadDoorbell();
  }catch(e){doorbellMsg(e.message);}
}
async function uploadDoorbellPackage(){
  const files=[...$('db-package').files];
  if(!files.length){doorbellMsg('Escolha primeiro o pacote oficial do LiveHome/Kement (APK, XAPK, APKS, APKM ou ZIP; pode selecionar vários arquivos divididos de uma vez).');return;}
  let last=null;
  for(let i=0;i<files.length;i++){
    doorbellMsg('Enviando '+(i+1)+' de '+files.length+' ('+files[i].name+') e extraindo as chaves aqui no Umbrel…');
    try{
      last=await api('/api/doorbell/package',{method:'POST',
        headers:{'Content-Type':'application/octet-stream',
                 'X-Filename':encodeURIComponent(files[i].name)},
        body:files[i]});
    }catch(e){doorbellMsg(e.message);return;}
  }
  doorbellMsg((last.ok?'✅ ':'⚠ ')+last.message_pt);loadDoorbell();
}
async function saveDoorbellQr(){
  try{
    const r=await api('/api/doorbell/qr',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({code:$('db-qr-code').value})});
    $('db-qr-code').value='';doorbellMsg('✅ '+r.message_pt);loadDoorbell();
  }catch(e){doorbellMsg(e.message);}
}
async function uploadDoorbellQrImage(){
  const file=$('db-qr-image').files[0];
  if(!file){doorbellMsg('Escolha primeiro a foto/print do QR.');return;}
  doorbellMsg('Lendo o QR da imagem aqui no Umbrel…');
  try{
    const r=await api('/api/doorbell/qr-image',{method:'POST',
      headers:{'Content-Type':file.type||'application/octet-stream'},body:file});
    doorbellMsg('✅ '+r.message_pt);loadDoorbell();
  }catch(e){doorbellMsg(e.message);}
}
async function connectDoorbell(){
  doorbellMsg('Conectando na conta secundária e procurando a campainha…');
  try{
    doorbellData=await api('/api/doorbell/connect',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    renderDoorbell();
    doorbellMsg(doorbellData.message_pt||'Conectando… atualize o estado em alguns segundos.');
    setTimeout(loadDoorbell,4000);
  }catch(e){doorbellMsg(e.message);}
}
async function refreshDoorbell(){
  try{
    doorbellData=await api('/api/doorbell/refresh',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    renderDoorbell();doorbellMsg('Pedi o estado atual à campainha; atualize em alguns segundos.');
    setTimeout(loadDoorbell,3000);
  }catch(e){doorbellMsg(e.message);}
}
async function resetDoorbellAppId(){
  if(!confirm('Gerar um NOVO identificador do app para este painel? Conta, chaves, QR e histórico continuam guardados. Depois toque em Testar conexão.'))return;
  try{
    doorbellData=await api('/api/doorbell/reset-app-id',{method:'POST',
      headers:{'Content-Type':'application/json'},body:'{}'});
    renderDoorbell();
    doorbellMsg(doorbellData.message_pt||'Novo identificador gerado. Toque em Testar conexão.');
  }catch(e){doorbellMsg(e.message);}
}
async function disconnectDoorbell(erase){
  if(erase&&!confirm('Desconectar e APAGAR e-mail, senha, chaves e QR guardados? O histórico de avisos fica.'))return;
  try{
    doorbellData=await api('/api/doorbell/disconnect',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({erase:!!erase})});
    renderDoorbell();
    doorbellMsg(erase?'Desconectado e dados apagados. O histórico de avisos continua.':'Desconectado. Suas configurações continuam guardadas.');
  }catch(e){doorbellMsg(e.message);}
}
async function saveDoorbellSettings(){
  try{
    doorbellData=await api('/api/doorbell/config',{method:'POST',
      headers:{'Content-Type':'application/json'},
      body:JSON.stringify({settings:{
        doorbell_enabled:$('db-enabled').checked,
        doorbell_name:$('db-name').value,
        doorbell_call_enabled:$('db-call').checked,
        doorbell_motion_alert:$('db-motion').checked,
        doorbell_save_photos:$('db-photos').checked,
        doorbell_drive_enabled:$('db-drive').checked,
        doorbell_battery_alert:$('db-battery-alert').checked,
        doorbell_battery_limit:Number($('db-battery-limit').value),
        doorbell_quiet_enabled:$('db-quiet').checked,
        doorbell_quiet_start:$('db-quiet-start').value,
        doorbell_quiet_end:$('db-quiet-end').value}})});
    renderDoorbell();doorbellMsg('Opções da campainha salvas ✅');
  }catch(e){doorbellMsg(e.message);}
}

async function loadStatus(){
  const st=await api('/api/status');
  if(st.detection_model){$('modelState').innerHTML='<b>Modelo de detecção:</b> '+esc(st.detection_model.message);}
  $('statusLine').textContent=`v${st.version} • Gravações ${st.disk.recordings_gb}/${st.disk.limit_gb} GB • Drive ${st.rclone_configured?'configurado':'não configurado'}${st.detection_model&&!st.detection_model.available?' • ⚠ modelo indisponível (só pessoa)':''}${st.disk.warning?' • ⚠ espaço acabando':''}`;
  $('driveState').innerHTML=st.rclone_configured
    ?'<b>Estado:</b> Google Drive conectado ✅ (ligue ou desligue o envio aqui em cima, do seu jeito)'
    :'<b>Estado:</b> ainda não conectado — siga os 4 passos aqui embaixo.';
  const e=st.estimate;
  $('estimate').innerHTML=`Com as opções atuais: <b>${e.total_gb_day} GB/dia</b>
    (24h: ${e.continuous_gb_day} • eventos: ${e.events_gb_day}).
    ${e.days_fit!==null?`Cabem cerca de <b>${e.days_fit} dias</b> no limite de ${e.limit_gb} GB.`:'Nenhuma gravação ligada.'}
    ${e.warning?'<b style="color:var(--red)">⚠ Enche em menos de 1 dia: reduza câmeras em 24h ou use qualidade leve.</b>':''}`;
}
async function loadAll(render=true){
  [cameras,settings]=await Promise.all([api('/api/cameras'),api('/api/settings')]);
  if(render){renderCameras();renderSettings();}
  loadStatus();
}

// ---- App instalável (PWA) + notificações do navegador ----
let deferredInstall=null;
window.addEventListener('beforeinstallprompt',e=>{
  e.preventDefault();deferredInstall=e;renderPwaState();});
window.addEventListener('appinstalled',()=>{deferredInstall=null;renderPwaState();});
function isStandalone(){return window.matchMedia('(display-mode: standalone)').matches
  || window.navigator.standalone===true;}
function renderPwaState(){
  const el=$('pwaState');if(!el)return;
  if(isStandalone())el.innerHTML='✅ Você já está usando o <b>app instalado</b> (janela própria).';
  else if(deferredInstall)el.innerHTML='✅ O Brave liberou a instalação: toque em <b>Instalar app</b>.';
  else if(window.isSecureContext)el.innerHTML='Endereço seguro detectado. Se o botão não instalar, use o menu <b>☰ → Salvar e compartilhar → Instalar página como app…</b>';
  else el.innerHTML='⚠ Este endereço é <code>http://</code> na rede de casa, então o Brave ainda não libera a instalação completa nem as notificações. Siga o passo a passo aqui embaixo (leva 1 minuto, uma vez só) — ou use o atalho do menu, que já abre em janela própria.';
  const label=isStandalone()?'📲 App instalado':(deferredInstall?'📲 Instalar app':'📲 App no Brave');
  $('installBtn').textContent=label;$('installBtn2').textContent=label.replace('📲 ','');
}
async function installApp(){
  if(deferredInstall){deferredInstall.prompt();
    const choice=await deferredInstall.userChoice.catch(()=>null);
    if(choice&&choice.outcome==='accepted')deferredInstall=null;
    renderPwaState();return;}
  tab('ajuda');
  $('appCard').scrollIntoView({behavior:'smooth'});
}
if('serviceWorker' in navigator && window.isSecureContext){
  navigator.serviceWorker.register('/sw.js').catch(()=>{});
}
async function logout(){
  try{await fetch('/api/auth/logout',{method:'POST'});}catch(e){}
  location.reload();
}
// Notificações: liga/desliga guardado neste navegador; permissão só no clique.
let notifyTimer=null,lastEventId=Number(localStorage.getItem('cameras_last_event')||0);
function notifyOn(){return localStorage.getItem('cameras_notify')==='1';}
function renderNotifyState(){
  const t=$('notifyToggle');if(!t)return;
  t.checked=notifyOn();
  const el=$('notifyState');
  if(!('Notification' in window)||!window.isSecureContext)
    el.textContent='Neste endereço http:// o Brave não libera notificações do sistema — libere a origem na flag acima (ou use o HTTPS do Tailscale). Enquanto isso, com a opção ligada, o aviso aparece dentro desta página.';
  else if(Notification.permission==='denied')
    el.textContent='O Brave bloqueou as notificações deste endereço. Libere no cadeado/ícone ao lado da barra de endereço → Notificações → Permitir.';
  else if(notifyOn()&&Notification.permission==='granted')
    el.textContent='Ligado: alerta novo vira notificação do Windows enquanto o app estiver aberto.';
  else el.textContent='Desligado.';
}
async function setNotify(on){
  localStorage.setItem('cameras_notify',on?'1':'0');
  if(on&&('Notification' in window)&&window.isSecureContext
     &&Notification.permission==='default'){
    try{await Notification.requestPermission();}catch(e){}
  }
  renderNotifyState();startNotifyPolling();
}
const NOTIFY_ICON={pessoa:'🧍',carro:'🚗',animal:'🐶',campainha:'🔔',movimento:'🚶',bateria:'🔋'};
async function pollEvents(){
  if(!notifyOn())return;
  let rows;try{rows=await api('/api/events');}catch(e){return;}
  if(!rows.length)return;
  const newest=Math.max(...rows.map(r=>r.id));
  if(!lastEventId){lastEventId=newest;
    localStorage.setItem('cameras_last_event',String(newest));return;}
  const fresh=rows.filter(r=>r.id>lastEventId)
    .sort((a,b)=>a.id-b.id);
  lastEventId=newest;
  localStorage.setItem('cameras_last_event',String(newest));
  for(const r of fresh){
    const title=`${NOTIFY_ICON[r.kind]||'📹'} ${r.label||'Pessoa'} detectado — ${r.camera}`;
    const body=String(r.created_at||'').replace('T',' ');
    if(('Notification' in window)&&window.isSecureContext
       &&Notification.permission==='granted'){
      const n=new Notification(title,{body,icon:'/icons/icon-192.png',
        tag:'cameras-event-'+r.id});
      n.onclick=()=>{window.focus();tab('eventos');n.close();};
    }else{
      const toast=$('toast');
      toast.textContent=title+' • '+body;
      toast.style.display='block';
      setTimeout(()=>{toast.style.display='none';},12000);
    }
  }
}
function startNotifyPolling(){
  if(notifyTimer)clearInterval(notifyTimer);
  if(notifyOn()){pollEvents();notifyTimer=setInterval(pollEvents,30000);}
}
renderPwaState();renderNotifyState();
(async()=>{
  const st=await fetch('/api/auth/state').then(r=>r.json());
  setupNeeded=st.setup_needed;
  if(!st.authed){showLogin();return;}
  loadAll();startNotifyPolling();
  const h=(location.hash||'').replace('#','');
  if(['cameras','eventos','gravacoes','config','drive','campainha','ajuda'].includes(h))tab(h);
})();
</script>
</body>
</html>
"""

def main():
    init_db()
    threading.Thread(target=supervisor_loop, daemon=True).start()
    threading.Thread(target=cleanup_loop, daemon=True).start()
    threading.Thread(target=drive_loop, daemon=True).start()
    threading.Thread(target=rediscovery_monitor_loop, daemon=True).start()
    for cam_id in range(1, 6):
        threading.Thread(target=detection_loop, args=(cam_id,), daemon=True).start()
    if get_settings().get("doorbell_enabled") and doorbell_configured():
        DOORBELL.start()
    def shutdown(signum, _frame):
        with workers.lock:
            for key in list(workers.procs):
                workers._stop(key)
        raise SystemExit(0)
    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    log("Câmeras do Diego v%s ouvindo na porta %d (OpenCV: %s)"
        % (APP_VERSION, PORT, "sim" if HAS_CV2 else "NÃO — detecção desligada"))
    detection_model_status()  # carrega o modelo já na subida e registra
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
