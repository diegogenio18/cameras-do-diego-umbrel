#!/usr/bin/env python3
"""Câmeras do Diego — app completo para o Umbrel (v1.2).

Recebe as 5 câmeras Yoosee via RTSP (Conexão NVR), detecta pessoa de forma
leve (movimento acorda a análise; OpenCV HOG confirma), grava eventos e/ou
24 horas com ffmpeg sem recodificar, controla cota de espaço e envia clipes
ao Google Drive via rclone quando configurado pelo próprio Diego.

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
import ipaddress
import json
import os
import re
import secrets
import shutil
import signal
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timedelta, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_VERSION = "1.2.0"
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
            drive_error TEXT NOT NULL DEFAULT ''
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
    "events_per_day_estimate": 100,
    "auto_rediscover": True,          # achar a câmera sozinho se o IP mudar
    "rediscover_interval_minutes": 10,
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
    return out

def save_settings(data):
    with _db_lock, db() as c:
        for k, v in data.items():
            if k in DEFAULT_SETTINGS:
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
# Detecção de pessoa: movimento acorda, HOG confirma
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

def crop_area(frame, area):
    h = frame.shape[0]
    if area == "centro":
        return frame[h // 4: 3 * h // 4, :]
    if area == "baixo":
        return frame[h // 2:, :]
    if area == "cima":
        return frame[: h // 2, :]
    return frame

def detect_person(frame_gray, cam):
    """Retorna True se o HOG encontrar uma pessoa. Movimento sozinho não conta."""
    hog = get_hog()
    if hog is None:
        return False
    _, hit, scale = SENSITIVITY.get(cam.get("sensitivity") or "media", SENSITIVITY["media"])
    region = crop_area(frame_gray, cam.get("area") or "tela")
    rects, _weights = hog.detectMultiScale(
        region, winStride=(8, 8), padding=(8, 8), scale=scale,
        hitThreshold=hit, groupThreshold=2)
    return len(rects) > 0

def motion_fraction(prev, cur, cam):
    a = crop_area(prev, cam.get("area") or "tela")
    b = crop_area(cur, cam.get("area") or "tela")
    diff = cv2.absdiff(a, b)
    _, mask = cv2.threshold(diff, 25, 255, cv2.THRESH_BINARY)
    mask = cv2.morphologyEx(mask, cv2.MORPH_OPEN, np.ones((3, 3), np.uint8))
    return float(np.count_nonzero(mask)) / float(mask.size)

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

def _onvif_request(url, username, password, use_auth):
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
            % (username, digest, base64.b64encode(nonce).decode(), created))
    envelope = (
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
        "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\">"
        + header +
        "<s:Body><GetDeviceInformation "
        "xmlns=\"http://www.onvif.org/ver10/device/wsdl\"/></s:Body></s:Envelope>"
    ).encode("utf-8")
    request = urllib.request.Request(
        url, data=envelope, method="POST",
        headers={"Content-Type": "application/soap+xml; charset=utf-8"})
    # Direto na rede local, nunca por proxy do ambiente.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=2) as response:
        return response.read(65536)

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

def build_event_clip(cam, event_time, settings):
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
    out_path = os.path.join(out_dir, event_time.strftime("%Y-%m-%d_%H-%M-%S") + ".mp4")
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

def register_event(cam, settings):
    cam_id = cam["id"]
    now = datetime.now()
    snap_rel = ""
    snap_dir = os.path.join(DATA_DIR, "snapshots", "cam%d" % cam_id)
    os.makedirs(snap_dir, exist_ok=True)
    snap_path = os.path.join(snap_dir, now.strftime("%Y-%m-%d_%H-%M-%S") + ".jpg")
    if take_snapshot(cam, snap_path):
        snap_rel = os.path.relpath(snap_path, DATA_DIR)
    with _db_lock, db() as c:
        cur = c.execute(
            "INSERT INTO events(camera_id,created_at,snapshot) VALUES(?,?,?)",
            (cam_id, now.isoformat(timespec="seconds"), snap_rel))
        event_id = cur.lastrowid
    log("Câmera %d: pessoa detectada (evento %d)" % (cam_id, event_id))
    if cam.get("rec_event"):
        def finish():
            clip_rel = build_event_clip(cam, now, settings)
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
    frame_size = width * height
    while True:
        cam = get_camera(cam_id)
        settings = get_settings()
        if (not cam or not (cam.get("host") or "").strip() or not cam.get("alert")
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
                "-pix_fmt", "gray", "-f", "rawvideo", "-"]
        proc = None
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            prev = None
            frames = 0
            last_event = 0.0
            cooldown = int(settings["event_cooldown_seconds"])
            motion_limit = SENSITIVITY.get(cam.get("sensitivity") or "media",
                                           SENSITIVITY["media"])[0]
            while True:
                raw = proc.stdout.read(frame_size)
                if len(raw) < frame_size:
                    break
                frames += 1
                frame = np.frombuffer(raw, dtype=np.uint8).reshape((height, width))
                if prev is not None:
                    frac = motion_fraction(prev, frame, cam)
                    if frac >= motion_limit and time.time() - last_event >= cooldown:
                        with _detection_semaphore:
                            if detect_person(frame, cam):
                                last_event = time.time()
                                register_event(get_camera(cam_id), get_settings())
                prev = frame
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
                if name.endswith(".mp4"):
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
        row = c.execute("SELECT protected FROM events WHERE clip=?", (rel,)).fetchone()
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
        retention = cameras.get(int(m.group(1)), {}).get("retention_days", 15) if m else 15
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

def drive_destination(settings, cam_id, filename, when=None):
    when = when or datetime.now()
    cam = get_camera(cam_id) or {}
    name = re.sub(r"[^\w\- ]", "", cam.get("name") or ("Câmera %d" % cam_id)).strip()
    return "%s:%s/%s/%s/%s" % (settings["drive_remote"], settings["drive_folder"],
                               name, when.strftime("%Y-%m-%d"), filename)

def maybe_enqueue_drive_event(event_id):
    settings = get_settings()
    if not settings["drive_enabled"]:
        return
    with db() as c:
        row = c.execute("SELECT * FROM events WHERE id=?", (event_id,)).fetchone()
    if not row or not row["clip"]:
        return
    mode = settings["drive_mode"]
    if mode == "protegidos" and not row["protected"]:
        return
    # modos "alertas" e "tudo" incluem o clipe do evento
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

def drive_worker_once():
    settings = get_settings()
    if not settings["drive_enabled"] or not rclone_configured():
        return
    # Eventos pendentes
    with db() as c:
        pending = [dict(r) for r in c.execute(
            "SELECT * FROM events WHERE drive_status='pendente' AND clip!='' ORDER BY id LIMIT 5")]
    for ev in pending:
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
# API + interface web
# --------------------------------------------------------------------------
_login_attempts = {}
_live_count = {"n": 0}
_live_lock = threading.Lock()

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
                items.append({
                    "path": rel,
                    "camera": cam["name"] if cam else "?",
                    "kind": kind,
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
        if path == "/api/status":
            if not self.require_auth():
                return
            cameras = get_cameras()
            settings = get_settings()
            self.send_json({
                "version": APP_VERSION,
                "opencv": HAS_CV2,
                "rclone_configured": rclone_configured(),
                "disk": disk_status(),
                "estimate": estimate(cameras, settings),
                "workers": {str(c["id"]): {
                    "rec24": workers.running(c["id"], "rec24"),
                    "buffer": workers.running(c["id"], "buffer"),
                } for c in cameras},
            })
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
            with db() as c:
                rows = [dict(r) for r in c.execute(
                    "SELECT * FROM events ORDER BY id DESC LIMIT 200")]
            names = {c["id"]: c["name"] for c in get_cameras()}
            for r in rows:
                r["camera"] = names.get(r["camera_id"], "?")
                r["protected"] = bool(r["protected"])
            self.send_json(rows)
            return
        if path == "/api/recordings":
            if not self.require_auth():
                return
            self.send_json(list_recordings())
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
            self.stream_live(int(m.group(1)))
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

    def stream_live(self, cam_id):
        cam = get_camera(cam_id)
        if not cam or not (cam.get("host") or "").strip():
            self.send_json({"error": "câmera não cadastrada"}, 400)
            return
        with _live_lock:
            if _live_count["n"] >= 2:
                self.send_json({"error": "já há 2 vídeos ao vivo abertos; feche um para abrir outro"}, 429)
                return
            _live_count["n"] += 1
        cmd = [FFMPEG, "-hide_banner", "-loglevel", "error", "-nostdin"]
        cmd += ffmpeg_input_args(cam, "record")
        cmd += ["-an", "-vf", "fps=8,scale=640:-2", "-q:v", "6",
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
            with _live_lock:
                _live_count["n"] -= 1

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
        if not self.require_auth():
            return
        data = self.read_json()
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
            for key in ("alert", "rec_event", "rec24"):
                if key in data:
                    fields[key] = 1 if data[key] else 0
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
            with _db_lock, db() as c:
                c.execute("UPDATE events SET drive_status='pendente' WHERE drive_status='erro' AND clip!=''")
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
<title>Câmeras do Diego</title>
<style>
:root{--red:#b71c1c;--dark:#263238;--bg:#fff8f0;--teal:#00695c;--warn:#fff3e0}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--dark)}
header{background:var(--red);color:#fff;padding:14px 16px}header h1{margin:0;font-size:22px}
nav{display:flex;gap:6px;flex-wrap:wrap;padding:10px 12px;background:#fff;border-bottom:1px solid #ddd}
nav button{border:0;border-radius:999px;padding:8px 14px;background:#eee;cursor:pointer;font-size:15px}
nav button.on{background:var(--red);color:#fff}
main{padding:14px;max-width:980px;margin:auto}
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

<header><h1>📹 Câmeras do Diego</h1><small id="statusLine" style="color:#ffd9d9"></small></header>
<nav>
<button data-tab="cameras" class="on" onclick="tab('cameras')">Câmeras</button>
<button data-tab="eventos" onclick="tab('eventos')">Alertas de pessoa</button>
<button data-tab="gravacoes" onclick="tab('gravacoes')">Gravações</button>
<button data-tab="config" onclick="tab('config')">Configurações</button>
<button data-tab="drive" onclick="tab('drive')">Google Drive</button>
<button data-tab="ajuda" onclick="tab('ajuda')">Ajuda</button>
</nav>
<main>
<section id="tab-cameras">
<div class="banner">Comece testando <b>1 câmera</b>: cadastre o IP e a senha da Conexão NVR, toque em <b>Testar foto</b> e depois em <b>Ao vivo</b>. Seu Umbrel tem pouca memória livre, então a detecção começa leve e em uma câmera só. Depois você liga as outras aqui, uma a uma.</div>
<div id="camGrid" class="grid"></div>
</section>

<section id="tab-eventos" style="display:none"><h2>Alertas de pessoa</h2><div id="events"></div></section>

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
<div class="banner">O envio é feito pelo Umbrel, em segundo plano. Padrão: <b>só alertas de pessoa</b>. Para conectar sua conta sem passar senha para ninguém, gere a configuração do <b>rclone</b> no seu computador (passo a passo na aba Ajuda) e cole o conteúdo aqui. A configuração fica só neste Umbrel.</div>
<div class="card" id="driveCard"></div>
<div class="card">
<label>Conteúdo do arquivo rclone.conf</label>
<textarea id="rcloneConf" rows="6" placeholder="[gdrive]&#10;type = drive&#10;..."></textarea>
<p><button class="act" onclick="saveRclone()">Salvar configuração</button>
<button class="act alt" onclick="testDrive()">Testar conexão</button>
<button class="act alt" onclick="retryDrive()">Reenviar pendentes</button></p>
<p id="driveMsg"></p>
</div>
</section>

<section id="tab-ajuda" style="display:none">
<h2>Ajuda</h2>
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
<p>Para caber na memória do Umbrel, o app analisa o vídeo leve em poucos quadros por segundo. Primeiro ele percebe <b>movimento</b>; só então confere se é uma <b>pessoa</b> (OpenCV HOG). Movimento de carro, animal ou sombra não vira alerta de pessoa, mas a detecção pode falhar com pessoa longe, de costas, parcialmente escondida ou à noite. Ajuste sensibilidade e área por câmera e teste passando na frente da câmera.</p>
<h3>Conectar o Google Drive (rclone)</h3>
<ol>
<li>No seu computador, instale o rclone (rclone.org/downloads).</li>
<li>Abra o terminal e rode: <code>rclone config</code></li>
<li>Crie um remote chamado <b>gdrive</b>, tipo <b>drive</b> (Google Drive), e autorize na tela do próprio Google que abrir no navegador.</li>
<li>Depois, rode <code>rclone config file</code> para ver onde ficou o arquivo <b>rclone.conf</b>, abra esse arquivo, copie todo o conteúdo e cole na aba Google Drive aqui do painel.</li>
<li>Toque em <b>Testar conexão</b>. Nunca envie sua senha do Google no chat nem para ninguém.</li>
</ol>
<h3>Segurança</h3>
<p>Use este painel só na rede de casa ou pelo Tailscale. Não abra portas do roteador para ele nem para as câmeras.</p>
</div>
</section>
</main>

<div id="live"><button class="act danger" onclick="closeLive()">Fechar ✕</button><img id="liveImg" alt="Ao vivo"></div>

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
    $('login').style.display='none'; loadAll();
  }catch(e){$('loginErr').textContent=e.message;}
}
function tab(name){
  document.querySelectorAll('nav button').forEach(b=>b.classList.toggle('on',b.dataset.tab===name));
  ['cameras','eventos','gravacoes','config','drive','ajuda'].forEach(t=>
    $('tab-'+t).style.display=t===name?'block':'none');
  if(name==='eventos')loadEvents();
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
    Alerta ${c.alert?'ligado':'desligado'} • Grava evento ${c.rec_event?'sim':'não'} • 24h ${c.rec24?'ligado':'desligado'}${c.host?' • IP '+esc(c.host):''}</small></p>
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
      ${switchRow('Alertar quando aparecer uma pessoa','alert-'+c.id,c.alert)}
      ${switchRow('Gravar quando houver pessoa','recevent-'+c.id,c.rec_event)}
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
function closeLive(){$('live').style.display='none';$('liveImg').src='';}
async function loadEvents(){
  const rows=await api('/api/events');
  $('events').innerHTML=rows.length?rows.map(e=>`
    <div class="card"><b>${esc(e.camera)}</b> • ${esc(e.created_at.replace('T',' '))}
    ${e.snapshot?`<p><img class="snap" src="/api/file?path=${encodeURIComponent(e.snapshot)}"></p>`:''}
    <p><small>Drive: ${esc(e.drive_status)}${e.drive_error?' — '+esc(e.drive_error):''}</small></p>
    ${e.clip?`<div class="row">
      <a href="/api/file?path=${encodeURIComponent(e.clip)}"><button class="act">▶ Ver clipe</button></a>
      <a href="/api/file?path=${encodeURIComponent(e.clip)}&download=1"><button class="act alt">Baixar</button></a>
      <button class="act alt" onclick="protect('${e.clip}',${e.protected?'false':'true'})">${e.protected?'🔒 Protegido (toque p/ liberar)':'Proteger clipe'}</button>
    </div>`:'<p><small>Clipe ainda sendo montado ou gravação de evento desligada.</small></p>'}
    </div>`).join(''):'<div class="card">Nenhum alerta de pessoa ainda.</div>';
}
async function loadRecordings(){
  const [rows,status]=await Promise.all([api('/api/recordings'),api('/api/status')]);
  const d=status.disk;
  $('diskInfo').innerHTML=`Gravações usando <b>${d.recordings_gb} GB</b> de um limite de <b>${d.limit_gb} GB</b>. Espaço livre no disco: ${d.disk_free_gb} GB.${d.warning?' <b>⚠ Espaço acabando!</b>':''}`;
  $('recordings').innerHTML=rows.length?`<div class="card"><table>
    <tr><th>Quando</th><th>Câmera</th><th>Tipo</th><th>Tamanho</th><th>Drive</th><th></th></tr>
    ${rows.map(r=>`<tr><td>${esc(r.modified.replace('T',' '))}</td><td>${esc(r.camera)}</td>
      <td>${esc(r.kind)}${r.protected?' 🔒':''}</td><td>${r.size_mb} MB</td><td>${esc(r.drive_status)}</td>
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
      <option value="alertas" ${d.drive_mode==='alertas'?'selected':''}>Só alertas de pessoa (padrão)</option>
      <option value="protegidos" ${d.drive_mode==='protegidos'?'selected':''}>Só clipes protegidos</option>
      <option value="tudo" ${d.drive_mode==='tudo'?'selected':''}>Todas as gravações</option>
    </select>
    <label>Nome do remote no rclone</label><input id="d-remote" value="${esc(d.drive_remote)}">
    <label>Pasta no Google Drive</label><input id="d-folder" value="${esc(d.drive_folder)}">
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
    drive_remote:$('d-remote').value,drive_folder:$('d-folder').value,
    drive_delete_local_after:$('d-dellocal').checked,drive_retention_days:Number($('d-retention').value)})});
  $('driveMsg').textContent='Opções salvas ✅';
}
async function cleanup(){await api('/api/cleanup',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});alert('Limpeza feita.');}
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
async function loadStatus(){
  const st=await api('/api/status');
  $('statusLine').textContent=`v${st.version} • Gravações ${st.disk.recordings_gb}/${st.disk.limit_gb} GB • Drive ${st.rclone_configured?'configurado':'não configurado'}${st.disk.warning?' • ⚠ espaço acabando':''}`;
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
(async()=>{
  const st=await fetch('/api/auth/state').then(r=>r.json());
  setupNeeded=st.setup_needed;
  if(!st.authed){showLogin();return;}
  loadAll();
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
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass

if __name__ == "__main__":
    main()
