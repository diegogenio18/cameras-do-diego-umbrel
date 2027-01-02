#!/usr/bin/env python3
"""Cam D — app completo para o Umbrel (v1.7.0).

Recebe as 5 câmeras Yoosee via RTSP (Conexão NVR), detecta pessoa, carro e
animal de forma leve (movimento acorda a análise; SSD MobileNet v1 COCO no
OpenCV DNN confirma, com HOG de reserva só para pessoa), grava eventos e/ou
24 horas com ffmpeg sem recodificar, controla cota de espaço e envia clipes
ao Google Drive via rclone quando configurado pelo próprio Diego.

v1.7.0: zona de alerta por câmera (polígono desenhado na foto, pontos
0-1; alerta só se qualquer parte da caixa detectada tocar a zona),
monitoramentos 9-16 com liga/desliga global e/ou por câmera (seguir
pessoa entre câmeras, câmera tampada/virada, resumo do dia com vídeo
curto sob demanda, só pessoa desconhecida sem reconhecimento facial,
horário de vigia por câmera, foto antes/depois, gravar clipe só na
zona, pessoa parada muito tempo) e painel recolhido estilo Lírio
(grade com estado por cor, foto grande, botões redondos, tema escuro
automático à noite, linha do tempo, mapa da casa com posições
editáveis). Migração só aditiva: câmeras, senha, gravações, Drive e
detecções existentes preservados; tudo novo desligado ou no padrão
sensato descrito em cada opção, desligar não apaga a configuração.

v1.6.1: hora certa e nome da câmera no alerta. O contêiner roda em UTC,
então nomes de arquivo, horários exibidos e pastas do Drive saíam 3 horas
na frente do horário do Diego. Agora tudo usa o fuso configurado no
painel (padrão America/Sao_Paulo, editável em Configurações), no código
(zoneinfo) e no ffmpeg (TZ do processo + TZ no compose), independente do
relógio do contêiner. Vídeo e foto de alerta ganham o nome da câmera no
arquivo (ex.: entrada_2026-12-26_12-29-38-pessoa.mp4), com liga/desliga.
Arquivos antigos não são renomeados e continuam listando/tocando; na
exibição, o horário antigo (gravado em UTC) é convertido para o fuso
configurado. Comparações internas (cooldown, limpeza, idade) seguem em
tempo absoluto (epoch/mtime), sem misturar relógio de parede.

v1.6.0: campainha removida a pedido do Diego ("desisti dela", 2026-12-25):
aba, assistente, cliente da nuvem, thread de reconexão e rotas da
campainha saíram do painel (rotas antigas respondem 404). Na subida,
cleanup_removed_doorbell() apaga as configurações e os segredos
guardados dela (conta, chaves, QR, identificador, estado), os eventos
dela e as fotos dela, sem tocar câmeras, alertas, gravações nem Drive.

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
import unicodedata
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape as _xml_escape
from datetime import datetime, timedelta, timezone
from zoneinfo import ZoneInfo
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_VERSION = "1.8.0"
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
            ip_notice TEXT NOT NULL DEFAULT '',
            zone_enabled INTEGER NOT NULL DEFAULT 0,
            zone_points TEXT NOT NULL DEFAULT '',
            watch_enabled INTEGER NOT NULL DEFAULT 0,
            watch_start TEXT NOT NULL DEFAULT '22:00',
            watch_end TEXT NOT NULL DEFAULT '06:00',
            mon_tamper INTEGER NOT NULL DEFAULT 1,
            mon_loiter INTEGER NOT NULL DEFAULT 0,
            mon_loiter_seconds INTEGER NOT NULL DEFAULT 120,
            mon_before_after INTEGER NOT NULL DEFAULT 1,
            mon_record_zone_only INTEGER NOT NULL DEFAULT 0,
            map_x REAL NOT NULL DEFAULT -1,
            map_y REAL NOT NULL DEFAULT -1,
            mjpeg_controls INTEGER NOT NULL DEFAULT 1,
            mjpeg_fps INTEGER NOT NULL DEFAULT 10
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
            box TEXT NOT NULL DEFAULT '',
            note TEXT NOT NULL DEFAULT '',
            related TEXT NOT NULL DEFAULT '',
            snapshot_before TEXT NOT NULL DEFAULT '',
            snapshot_after TEXT NOT NULL DEFAULT ''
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
        # Migração v1.7.0 (aditiva): zona, vigia, monitoramento e mapa.
        for column, ddl in (
                ("zone_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("zone_points", "TEXT NOT NULL DEFAULT ''"),
                ("watch_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("watch_start", "TEXT NOT NULL DEFAULT '22:00'"),
                ("watch_end", "TEXT NOT NULL DEFAULT '06:00'"),
                ("mon_tamper", "INTEGER NOT NULL DEFAULT 1"),
                ("mon_loiter", "INTEGER NOT NULL DEFAULT 0"),
                ("mon_loiter_seconds", "INTEGER NOT NULL DEFAULT 120"),
                ("mon_before_after", "INTEGER NOT NULL DEFAULT 1"),
                ("mon_record_zone_only", "INTEGER NOT NULL DEFAULT 0"),
                ("map_x", "REAL NOT NULL DEFAULT -1"),
                ("map_y", "REAL NOT NULL DEFAULT -1")):
            if column not in existing:
                c.execute("ALTER TABLE cameras ADD COLUMN %s %s" % (column, ddl))
        # Migração v1.8.0 (aditiva): câmera MJPEG antiga (Netwave/Foscam).
        for column, ddl in (
                ("mjpeg_controls", "INTEGER NOT NULL DEFAULT 1"),
                ("mjpeg_fps", "INTEGER NOT NULL DEFAULT 10")):
            if column not in existing:
                c.execute("ALTER TABLE cameras ADD COLUMN %s %s" % (column, ddl))
        existing_events = {r[1] for r in c.execute("PRAGMA table_info(events)")}
        for column, ddl in (
                ("kind", "TEXT NOT NULL DEFAULT 'pessoa'"),
                ("label", "TEXT NOT NULL DEFAULT 'Pessoa'"),
                ("confidence", "REAL NOT NULL DEFAULT 0"),
                ("box", "TEXT NOT NULL DEFAULT ''"),
                ("note", "TEXT NOT NULL DEFAULT ''"),
                ("related", "TEXT NOT NULL DEFAULT ''"),
                ("snapshot_before", "TEXT NOT NULL DEFAULT ''"),
                ("snapshot_after", "TEXT NOT NULL DEFAULT ''")):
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
    cleanup_removed_doorbell()


# --------------------------------------------------------------------------
# v1.6.0: campainha removida a pedido do Diego. Na subida, apaga o que ela
# deixou guardado: configurações e segredos cifrados (toda chave
# "doorbell_*" da tabela settings: conta, chaves, QR, identificador do
# app, estado do aparelho), os eventos dela (camera_id=0, tipos
# campainha/movimento/bateria), as fotos dela (events/doorbell/) e as
# colunas só dela na tabela events. Câmeras, alertas das câmeras,
# gravações e Drive não são tocados. Idempotente: sem nada para apagar,
# não faz nada nem registra log. O log traz só contagens, nunca valores.
# --------------------------------------------------------------------------
def cleanup_removed_doorbell():
    removed = {"settings": 0, "events": 0, "files": 0, "meta": 0}
    with _db_lock:
        conn = db()
        try:
            # secure_delete: o SQLite zera o conteúdo apagado nas páginas,
            # em vez de só marcar como livre (segredos cifrados inclusos).
            conn.execute("PRAGMA secure_delete=ON")
            conn.execute(
                "UPDATE settings SET value='' "
                "WHERE substr(key,1,9)='doorbell_'")
            cur = conn.execute(
                "DELETE FROM settings WHERE substr(key,1,9)='doorbell_'")
            removed["settings"] = cur.rowcount if cur.rowcount > 0 else 0
            cur = conn.execute(
                "DELETE FROM events WHERE camera_id=0 OR kind IN "
                "('campainha','movimento','bateria')")
            removed["events"] = cur.rowcount if cur.rowcount > 0 else 0
            cur = conn.execute(
                "DELETE FROM recordings_meta "
                "WHERE substr(path,1,16)='events/doorbell/'")
            removed["meta"] = cur.rowcount if cur.rowcount > 0 else 0
            existing = {r[1] for r in conn.execute(
                "PRAGMA table_info(events)")}
            for column in ("photo_status", "photo_note", "battery"):
                if column in existing:
                    try:
                        conn.execute(
                            "ALTER TABLE events DROP COLUMN %s" % column)
                    except sqlite3.Error:
                        pass  # SQLite antigo: coluna vazia não atrapalha
            conn.commit()
            if any(removed.values()):
                try:
                    conn.execute("VACUUM")  # some com as páginas antigas
                except sqlite3.Error:
                    pass
        finally:
            conn.close()
    # Fotos da campainha moravam só em events/doorbell/ (referenciadas ou
    # órfãs de escrita interrompida); o resto de events/ é das câmeras.
    photo_dir = os.path.join(DATA_DIR, "events", "doorbell")
    if os.path.isdir(photo_dir) and not os.path.islink(photo_dir):
        before = sum(len(names) for _p, _d, names in os.walk(photo_dir))
        shutil.rmtree(photo_dir, ignore_errors=True)
        after = sum(len(names) for _p, _d, names in os.walk(photo_dir)) \
            if os.path.isdir(photo_dir) else 0
        removed["files"] = max(0, before - after)
    if any(removed.values()):
        log("Limpeza v1.6.0 (campainha removida): %d configuração(ões)/"
            "segredo(s), %d evento(s) e %d foto(s) da campainha apagados"
            % (removed["settings"], removed["events"], removed["files"]))
    return removed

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
    "timezone": "America/Sao_Paulo",  # fuso de nomes/horários (editável)
    "alert_name_camera": True,        # nome da câmera no vídeo/foto de alerta
    # v1.7.0 monitoramento (global; por câmera onde faz sentido).
    # Desligar não apaga a configuração guardada.
    "mon_follow_person": True,        # 9: seguir pessoa entre câmeras
    "mon_follow_window_seconds": 300, # janela de correlação (5 min)
    "mon_tamper": True,               # 10: câmera tampada/virada
    "mon_daily_summary": True,        # 11: resumo do dia (+ vídeo curto)
    "mon_unknown_only": False,        # 12: só pessoa desconhecida (sem
                                      # reconhecimento facial: toda pessoa
                                      # é tratada como desconhecida)
    "mon_before_after": True,         # 14: foto antes/depois do alerta
    "dark_mode": "auto",              # auto (noite) | on | off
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
    # Fuso inválido guardado (edição manual do banco etc.) nunca quebra o
    # painel: volta para o padrão na leitura.
    try:
        out["timezone"] = validate_timezone(out.get("timezone"))
    except ValueError:
        out["timezone"] = DEFAULT_TIMEZONE
    out["alert_name_camera"] = bool(out.get("alert_name_camera", True))
    for k in ("mon_follow_person", "mon_tamper", "mon_daily_summary",
              "mon_unknown_only", "mon_before_after"):
        out[k] = bool(out.get(k, DEFAULT_SETTINGS[k]))
    try:
        out["mon_follow_window_seconds"] = max(
            30, min(3600, int(out.get("mon_follow_window_seconds", 300))))
    except (TypeError, ValueError):
        out["mon_follow_window_seconds"] = 300
    if out.get("dark_mode") not in ("auto", "on", "off"):
        out["dark_mode"] = "auto"
    return out

def save_settings(data):
    data = dict(data or {})
    if "dark_mode" in data and data["dark_mode"] not in ("auto", "on", "off"):
        raise ValueError("Tema escuro inválido: use auto, on ou off.")
    if "timezone" in data:
        # Levanta ValueError com mensagem em português; a rota devolve
        # 400 e nada é salvo (o fuso anterior continua valendo).
        data["timezone"] = validate_timezone(data.get("timezone"))
    with _db_lock, db() as c:
        for k, v in data.items():
            if k not in DEFAULT_SETTINGS:
                continue
            if k == "drive_send_kinds" and v not in ("pessoa", "todos", "nenhum"):
                continue
            c.execute("INSERT OR REPLACE INTO settings(key,value) VALUES(?,?)",
                      (k, json.dumps(v)))

# --------------------------------------------------------------------------
# Fuso horário (v1.6.1)
#
# O contêiner roda em UTC; sem isto, nomes de arquivo e horários exibidos
# saíam 3 horas na frente do horário do Diego (America/Sao_Paulo, UTC-3).
# Regra: nome de arquivo, horário exibido, alerta, foto, gravação 24h
# (ffmpeg recebe TZ), pasta/data do Drive e log usam o fuso configurado
# no painel (padrão America/Sao_Paulo). Comparações internas de duração
# e idade (cooldown, limpeza por retenção/cota, buffer) continuam em
# tempo absoluto (time.time()/mtime), que não depende de fuso — assim a
# retenção não muda com a troca de fuso. Instantes novos são guardados
# com o deslocamento (ex.: 2026-12-26T12:29:38-03:00); instantes antigos
# sem deslocamento foram gravados com o relógio UTC do contêiner e, na
# exibição, são interpretados como UTC e convertidos. Arquivos antigos
# NÃO são renomeados.
# --------------------------------------------------------------------------
DEFAULT_TIMEZONE = "America/Sao_Paulo"
_tz_cache = {}

def validate_timezone(name):
    """Nome de fuso válido (ex.: America/Sao_Paulo) ou ValueError com
    mensagem amigável. Não aceita caminho nem texto livre."""
    name = str(name or "").strip()
    if not name:
        raise ValueError("Informe o fuso horário (ex.: America/Sao_Paulo).")
    if not re.fullmatch(r"[A-Za-z0-9_+\-/]+", name) or ".." in name:
        raise ValueError(
            "Fuso horário inválido: %r. Use um nome como "
            "America/Sao_Paulo (cidade do Brasil) ou America/Fortaleza."
            % name)
    try:
        ZoneInfo(name)
    except Exception:
        # Sem base de fusos no contêiner, o padrão ainda funciona pelo
        # deslocamento fixo abaixo; qualquer outro nome é recusado com
        # mensagem clara em vez de quebrar o painel.
        if name != DEFAULT_TIMEZONE:
            raise ValueError(
                "Fuso horário não reconhecido: %r. Confira a grafia "
                "(ex.: America/Sao_Paulo, America/Fortaleza, "
                "America/Manaus) e tente de novo; nada foi salvo." % name)
    return name

def load_timezone(name):
    """tzinfo do nome, com cache. Reserva segura: America/Sao_Paulo sem
    base de fusos vira UTC-3 fixo (o Brasil não tem horário de verão
    desde 2019), para o painel nunca voltar às 3 horas na frente."""
    name = str(name or DEFAULT_TIMEZONE).strip() or DEFAULT_TIMEZONE
    if name not in _tz_cache:
        try:
            _tz_cache[name] = ZoneInfo(name)
        except Exception:
            if name == DEFAULT_TIMEZONE:
                _tz_cache[name] = timezone(timedelta(hours=-3), name)
            else:
                raise
    return _tz_cache[name]

def configured_timezone(settings=None):
    """(nome, tzinfo) do fuso configurado; qualquer problema cai para o
    padrão, sem quebrar quem só quer saber a hora."""
    name = DEFAULT_TIMEZONE
    try:
        if settings is None:
            settings = get_settings()
        name = validate_timezone(settings.get("timezone"))
    except Exception:
        name = DEFAULT_TIMEZONE
    return name, load_timezone(name)

def now_local(settings=None):
    """Agora, no fuso configurado (com deslocamento)."""
    return datetime.now(configured_timezone(settings)[1])

def to_local(dt, settings=None):
    """Converte um instante para o fuso configurado. Sem deslocamento =
    registro antigo, gravado com o relógio UTC do contêiner: interpreta
    como UTC antes de converter (corrige a exibição do histórico)."""
    _name, tz = configured_timezone(settings)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(tz)

def local_iso(dt, settings=None):
    """Instante como texto local sem deslocamento (exibição/APK)."""
    return to_local(dt, settings).replace(tzinfo=None).isoformat(
        timespec="seconds")

def camera_slug(name, cam_id=None):
    """Nome da câmera seguro para arquivo: minúsculas, sem acento,
    espaços e símbolos viram hífen (frente e beco -> frente-e-beco)."""
    text = unicodedata.normalize("NFKD", str(name or ""))
    text = text.encode("ascii", "ignore").decode("ascii").lower()
    slug = re.sub(r"[^a-z0-9]+", "-", text).strip("-")
    slug = re.sub(r"-{2,}", "-", slug)[:40].strip("-")
    if not slug:
        slug = "camera-%d" % cam_id if cam_id else "camera"
    return slug

def alert_base_name(cam, when, kind, settings=None):
    """Base do nome do alerta (sem extensão), ex.:
    entrada_2026-12-26_12-29-38-pessoa. Com o liga/desliga desligado,
    volta ao formato antigo, sem a câmera. `when` com deslocamento é
    convertido para o fuso configurado; sem deslocamento é tratado como
    horário de parede já local (compatível com chamadas antigas)."""
    if when.tzinfo is not None:
        when = to_local(when, settings).replace(tzinfo=None)
    suffix = kind if kind in ("pessoa", "carro", "animal", "camera") else "pessoa"
    stamp = when.strftime("%Y-%m-%d_%H-%M-%S")
    include = True
    if settings is not None:
        include = bool(settings.get("alert_name_camera", True))
    if include:
        return "%s_%s-%s" % (camera_slug(cam.get("name"), cam.get("id")),
                             stamp, suffix)
    return "%s-%s" % (stamp, suffix)

_MEDIA_NAME_RE = re.compile(
    r"^(?:(?P<camera>[a-z0-9][a-z0-9-]*)_)?"
    r"(?P<stamp>\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2})"
    r"(?:-(?P<kind>pessoa|carro|animal|camera))?"
    r"(?:-(?P<seq>\d+))?\.(?P<ext>mp4|jpg)$")

def parse_media_filename(name):
    """Lê nome novo (com câmera) e antigo (sem câmera) de vídeo/foto.
    Devolve dict com camera/stamp/kind/seq/ext ou None se não casar."""
    m = _MEDIA_NAME_RE.match(os.path.basename(str(name or "")))
    if not m:
        return None
    try:
        datetime.strptime(m.group("stamp"), "%Y-%m-%d_%H-%M-%S")
    except ValueError:
        return None
    return {"camera": m.group("camera") or "",
            "stamp": m.group("stamp"),
            "kind": m.group("kind") or "",
            "seq": int(m.group("seq")) if m.group("seq") else 0,
            "ext": m.group("ext")}

def unique_media_path(path):
    """Não sobrescreve: mesmo segundo/câmera/tipo ganha -2, -3..."""
    if not os.path.exists(path):
        return path
    root, ext = os.path.splitext(path)
    n = 2
    while os.path.exists("%s-%d%s" % (root, n, ext)):
        n += 1
    return "%s-%d%s" % (root, n, ext)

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
    # v1.7.0 (APK v3.9 consome estes campos; ver /api/monitoring)
    out["zone_enabled"] = bool(out.get("zone_enabled", 0))
    try:
        pts = json.loads(out.get("zone_points") or "[]")
        out["zone_points"] = pts if isinstance(pts, list) else []
    except Exception:
        out["zone_points"] = []
    out["watch_enabled"] = bool(out.get("watch_enabled", 0))
    out["watch_start"] = out.get("watch_start") or "22:00"
    out["watch_end"] = out.get("watch_end") or "06:00"
    out["mon_tamper"] = bool(out.get("mon_tamper", 1))
    out["mon_loiter"] = bool(out.get("mon_loiter", 0))
    try:
        out["mon_loiter_seconds"] = max(
            15, min(3600, int(out.get("mon_loiter_seconds", 120))))
    except (TypeError, ValueError):
        out["mon_loiter_seconds"] = 120
    out["mon_before_after"] = bool(out.get("mon_before_after", 1))
    out["mon_record_zone_only"] = bool(out.get("mon_record_zone_only", 0))
    out["is_mjpeg"] = (out.get("path_mode") == "mjpeg")
    out["mjpeg_controls"] = bool(out.get("mjpeg_controls", 1))
    try:
        out["mjpeg_fps"] = int(out.get("mjpeg_fps", 10))
    except (TypeError, ValueError):
        out["mjpeg_fps"] = 10
    for k in ("map_x", "map_y"):
        try:
            out[k] = float(out.get(k, -1))
        except (TypeError, ValueError):
            out[k] = -1.0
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
def is_mjpeg(cam):
    """Câmera antiga MJPEG/HTTP (Netwave/Foscam): sem RTSP/ONVIF/áudio,
    vídeo em /videostream.cgi e foto em /snapshot.cgi na porta 80."""
    return bool(cam) and (cam.get("path_mode") or "") == "mjpeg"

# fps pedido -> código "rate" do /videostream.cgi (SDK Foscam/Netwave):
# 0=máximo, 1=20, 3=15, 6=10, 11=5, 14=2, 15=1 fps. O fps do sensor
# (get_camera_params) não muda pelo camera_control.cgi neste firmware
# (testado na Netwave do Diego em 2027-01-02), então o controle de fps
# é a taxa do stream, guardada por câmera (mjpeg_fps).
MJPEG_RATE = {0: 0, 20: 1, 15: 3, 10: 6, 5: 11, 2: 14, 1: 15}

def stream_path(cam, purpose="record"):
    mode = cam.get("path_mode") or "auto"
    if mode == "mjpeg":
        return "/videostream.cgi"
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

def stream_url(cam, purpose="record"):
    host = (cam.get("host") or "").strip()
    if not host:
        return ""
    if host.startswith(("rtsp://", "rtsps://", "http://", "https://")):
        return host  # endereço completo informado por Diego (uso avançado/teste)
    if host.startswith("/"):
        return host  # arquivo local (somente para testes)
    user = urllib.parse.quote(cam.get("username") or "admin", safe="")
    password = decrypt_text(cam.get("password_enc") or "")
    auth = user + ":" + urllib.parse.quote(password, safe="") + "@"
    if is_mjpeg(cam):
        # Senha vazia é permitida neste modo (padrão de fábrica da
        # Netwave após reset); o ffmpeg manda Basic auth com ela vazia.
        try:
            fps = int(cam.get("mjpeg_fps", 10))
        except (TypeError, ValueError):
            fps = 10
        if purpose == "detect":
            fps = min(fps, 5) if fps else 5
        rate = MJPEG_RATE.get(fps, 6)
        return "http://%s%s:%d/videostream.cgi?rate=%d" % (
            auth, host, int(cam.get("port") or 80), rate)
    auth = user + (":" + urllib.parse.quote(password, safe="") if password else "") + "@"
    return "rtsp://%s%s:%d%s" % (auth, host, int(cam.get("port") or 554),
                                 stream_path(cam, purpose))

# Nome antigo mantido: testes e chamadas existentes usam rtsp_url.
def rtsp_url(cam, purpose="record"):
    return stream_url(cam, purpose)

def ffmpeg_input_args(cam, purpose="record"):
    url = stream_url(cam, purpose)
    args = []
    if url.startswith("rtsp"):
        args += ["-rtsp_transport", cam.get("transport") or "udp",
                 "-timeout", "10000000"]
    elif url.startswith("http"):
        # MJPEG/HTTP: sem flags RTSP; timeout de leitura p/ não travar.
        args += ["-rw_timeout", "10000000"]
    elif url.startswith("/"):
        args += ["-stream_loop", "-1", "-re"]
    args += ["-i", url]
    return args

def redact(text):
    return re.sub(r"(rtsp|https?)://[^@\s]+@", r"\1://***@", str(text))

def log(msg):
    try:
        stamp = now_local().strftime("%H:%M:%S")
    except Exception:
        stamp = datetime.now(timezone.utc).strftime("%H:%M:%S")
    print("[%s] %s" % (stamp, redact(msg)), flush=True)

def schedule_active(schedule, now=None):
    # Horário da câmera é horário de parede do Diego: avalia no fuso
    # configurado, não no relógio UTC do contêiner.
    if now is None:
        now = now_local()
    elif now.tzinfo is not None:
        now = to_local(now)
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
        mbps = 0.3 if is_mjpeg(cam) else (2.0 if cam.get("quality") == "principal" else 0.5)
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
# v1.7.0: zona de alerta, vigia e monitoramento (funções puras testáveis)
# --------------------------------------------------------------------------
def validate_zone_points(points):
    """Valida/normaliza o polígono da zona: lista de 3 a 20 pontos
    [x, y] com x/y em 0-1 (fração da imagem). Devolve a lista limpa
    (arredondada em 4 casas) ou levanta ValueError em português.
    Lista vazia = sem zona (válido, volta [])."""
    if points is None or points == [] or points == "":
        return []
    if not isinstance(points, list):
        raise ValueError("Zona inválida: envie a lista de pontos [[x,y],...].")
    if not 3 <= len(points) <= 20:
        raise ValueError("Zona precisa de 3 a 20 pontos (toque na foto "
                         "para marcar os cantos da área).")
    out = []
    for p in points:
        try:
            x, y = float(p[0]), float(p[1])
        except (TypeError, ValueError, IndexError):
            raise ValueError("Ponto da zona inválido: %r (use [x, y] "
                             "entre 0 e 1)." % (p,))
        if not (0.0 <= x <= 1.0 and 0.0 <= y <= 1.0):
            raise ValueError("Ponto da zona fora da imagem: [%.3f, %.3f] "
                             "(x e y vão de 0 a 1)." % (x, y))
        out.append([round(x, 4), round(y, 4)])
    return out

def parse_zone_points(cam):
    """Pontos guardados da câmera (lista) ou [] se não houver/for inválido."""
    raw = (cam or {}).get("zone_points")
    if isinstance(raw, list):
        pts = raw
    else:
        try:
            pts = json.loads(raw or "[]")
        except Exception:
            return []
    try:
        return validate_zone_points(pts)
    except ValueError:
        return []

def point_in_polygon(x, y, points):
    """Ray casting; ponto na borda conta como dentro (aproximação fina)."""
    inside = False
    n = len(points)
    for i in range(n):
        x1, y1 = points[i]
        x2, y2 = points[(i + 1) % n]
        if ((y1 > y) != (y2 > y)):
            x_hit = x1 + (y - y1) * (x2 - x1) / (y2 - y1)
            if x < x_hit:
                inside = not inside
    return inside

def _orient(ax, ay, bx, by, cx, cy):
    v = (bx - ax) * (cy - ay) - (by - ay) * (cx - ax)
    return 0 if abs(v) < 1e-12 else (1 if v > 0 else -1)

def _on_segment(ax, ay, bx, by, cx, cy):
    return (min(ax, cx) - 1e-12 <= bx <= max(ax, cx) + 1e-12
            and min(ay, cy) - 1e-12 <= by <= max(ay, cy) + 1e-12)

def segments_intersect(a, b, c, d):
    o1, o2 = _orient(*a, *b, *c), _orient(*a, *b, *d)
    o3, o4 = _orient(*c, *d, *a), _orient(*c, *d, *b)
    if o1 != o2 and o3 != o4:
        return True
    return ((o1 == 0 and _on_segment(*a, *c, *b))
            or (o2 == 0 and _on_segment(*a, *d, *b))
            or (o3 == 0 and _on_segment(*c, *a, *d))
            or (o4 == 0 and _on_segment(*c, *b, *d)))

def box_intersects_zone(box, points):
    """True se QUALQUER parte da caixa [x,y,w,h] tocar o polígono:
    canto da caixa dentro, ponto da zona dentro da caixa ou borda
    cruzando borda (só parte do corpo na zona já conta)."""
    if not box or len(box) != 4 or len(points) < 3:
        return False
    x, y, w, h = [float(v) for v in box]
    corners = [(x, y), (x + w, y), (x + w, y + h), (x, y + h)]
    if any(point_in_polygon(cx, cy, points) for cx, cy in corners):
        return True
    if any(x <= px <= x + w and y <= py <= y + h for px, py in points):
        return True
    box_edges = list(zip(corners, corners[1:] + corners[:1]))
    zone_edges = list(zip(points, points[1:] + points[:1]))
    return any(segments_intersect(a, b, c, d)
               for a, b in box_edges for c, d in zone_edges)

def detection_in_zone(detection, cam):
    """Sem zona ou zona desligada = comportamento atual (passa tudo).
    Com zona ligada, só passa detecção cuja caixa toca a zona."""
    if not (cam or {}).get("zone_enabled"):
        return True
    points = parse_zone_points(cam)
    if len(points) < 3:
        return True
    return box_intersects_zone((detection or {}).get("box"), points)

def validate_watch_time(value, field="horário"):
    text = str(value or "").strip()
    m = re.fullmatch(r"(\d{1,2}):(\d{2})", text)
    if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
        raise ValueError("%s inválido: %r (use HH:MM, ex.: 22:00)."
                         % (field, value))
    return "%02d:%02d" % (int(m.group(1)), int(m.group(2)))

def watch_active(cam, now=None):
    """Horário de vigia (13): desligado = sempre ativo (atual). Ligado,
    só alerta entre watch_start e watch_end (pode atravessar a
    meia-noite, ex.: 22:00-06:00)."""
    if not (cam or {}).get("watch_enabled"):
        return True
    return schedule_active("%s-%s" % (cam.get("watch_start") or "22:00",
                                      cam.get("watch_end") or "06:00"), now)

def tamper_suspect(mean, std):
    """Câmera tampada/virada (10): quadro quase preto (média muito
    baixa) ou sem variação nenhuma (desvio quase zero, ex.: lente
    coberta/parede lisa). Limiares conservadores p/ não acusar noite
    normal com infravermelho; quem decide é a persistência no laço."""
    return mean < 8.0 or std < 2.5

def correlate_follow(rows, cam_id, when_ts, window_seconds):
    """Seguir pessoa entre câmeras (9): de `rows` (eventos de pessoa
    com id/camera_id/camera/created_ts), devolve os de OUTRAS câmeras
    dentro da janela antes de when_ts, mais recente primeiro."""
    out = []
    for r in rows or []:
        if int(r.get("camera_id") or 0) == int(cam_id):
            continue
        delta = when_ts - float(r.get("created_ts") or 0)
        if 0 <= delta <= window_seconds:
            out.append({"id": r.get("id"),
                        "camera_id": int(r["camera_id"]),
                        "camera": r.get("camera") or "?",
                        "created_at": r.get("created_at") or "",
                        "seconds_before": int(delta)})
    out.sort(key=lambda r: r["seconds_before"])
    return out[:10]

def build_daily_summary(rows, date_str):
    """Resumo do dia (11) a partir dos eventos já filtrados do dia
    (dicts com kind/camera/created_at local). Puro, p/ teste."""
    by_kind, by_camera = {}, {}
    for r in rows:
        by_kind[r.get("kind") or "pessoa"] = \
            by_kind.get(r.get("kind") or "pessoa", 0) + 1
        by_camera[r.get("camera") or "?"] = \
            by_camera.get(r.get("camera") or "?", 0) + 1
    return {"date": date_str, "total": len(rows), "by_kind": by_kind,
            "by_camera": by_camera,
            "first": rows[0]["created_at"] if rows else None,
            "last": rows[-1]["created_at"] if rows else None,
            "events": rows}

# Estado vivo p/ grade do painel/APK (tampada etc.); só memória.
_cam_state = {}
_summary_video_state = {"running": False, "path": "", "error": ""}

def daily_summary(date_str=None):
    """Eventos do dia (fuso configurado) + contagens. None = hoje."""
    settings = get_settings()
    if not date_str:
        date_str = now_local(settings).strftime("%Y-%m-%d")
    names = {c["id"]: c["name"] for c in get_cameras()}
    with db() as c:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM events ORDER BY id ASC")]
    day = []
    for r in rows:
        try:
            local = to_local(datetime.fromisoformat(r["created_at"]),
                             settings)
        except (TypeError, ValueError):
            continue
        if local.strftime("%Y-%m-%d") != date_str:
            continue
        day.append({"id": r["id"], "camera_id": r["camera_id"],
                    "camera": names.get(r["camera_id"], "?"),
                    "kind": r.get("kind") or "pessoa",
                    "label": r.get("label") or "Pessoa",
                    "created_at": local.replace(tzinfo=None).isoformat(
                        timespec="seconds"),
                    "snapshot": r.get("snapshot") or "",
                    "clip": r.get("clip") or "",
                    "note": r.get("note") or ""})
    out = build_daily_summary(day, date_str)
    out["enabled"] = bool(settings.get("mon_daily_summary", True))
    out["video"] = dict(_summary_video_state)
    video_rel = "events/resumo-%s.mp4" % date_str
    if os.path.isfile(os.path.join(DATA_DIR, video_rel)):
        out["video"]["path"] = video_rel
    return out

def build_summary_video(date_str=None):
    """Vídeo curto do dia (11): slideshow das fotos dos alertas
    (1 s cada, máx. 60, 640x360). Sob demanda, um por vez, p/ não
    pesar no i3-2100; roda em thread e o estado vai no resumo."""
    if _summary_video_state["running"]:
        return {"ok": False, "message": "Já estou montando o vídeo do dia."}
    summary = daily_summary(date_str)
    photos = [e["snapshot"] for e in summary["events"] if e["snapshot"]]
    photos = [p for p in photos
              if os.path.isfile(os.path.join(DATA_DIR, p))][-60:]
    if not photos:
        return {"ok": False,
                "message": "Nenhuma foto de alerta neste dia ainda."}
    date_str = summary["date"]
    out_rel = "events/resumo-%s.mp4" % date_str
    _summary_video_state.update(running=True, path="", error="")
    def run():
        list_path = os.path.join(DATA_DIR, "events",
                                 ".resumo-%s.txt" % date_str)
        try:
            with open(list_path, "w") as f:
                for p in photos:
                    f.write("file '%s'\nduration 1\n"
                            % os.path.join(DATA_DIR, p).replace("'", "'\\''"))
                f.write("file '%s'\n"
                        % os.path.join(DATA_DIR, photos[-1]).replace(
                            "'", "'\\''"))
            cmd = [FFMPEG, "-hide_banner", "-loglevel", "error",
                   "-nostdin", "-y", "-f", "concat", "-safe", "0",
                   "-i", list_path, "-vf",
                   "scale=640:360:force_original_aspect_ratio=decrease,"
                   "pad=640:360:(ow-iw)/2:(oh-ih)/2,fps=10,format=yuv420p",
                   "-c:v", "libx264", "-preset", "veryfast", "-crf", "26",
                   "-movflags", "+faststart",
                   os.path.join(DATA_DIR, out_rel)]
            result = subprocess.run(cmd, timeout=300,
                                    stdout=subprocess.DEVNULL,
                                    stderr=subprocess.DEVNULL)
            ok = (result.returncode == 0
                  and os.path.getsize(os.path.join(DATA_DIR, out_rel)) > 0)
            _summary_video_state.update(
                running=False, path=out_rel if ok else "",
                error="" if ok else "ffmpeg não montou o vídeo")
        except Exception as exc:
            _summary_video_state.update(running=False, path="",
                                        error=str(exc)[:200])
        finally:
            try:
                os.remove(list_path)
            except OSError:
                pass
    threading.Thread(target=run, daemon=True).start()
    return {"ok": True, "message": "Montando o vídeo curto do dia "
            "(%d fotos). Atualize o resumo em alguns segundos."
            % len(photos)}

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

    def _signature(self, cam, kind, settings=None):
        # O fuso entra na assinatura: trocar o fuso reinicia o ffmpeg
        # para os nomes dos segmentos já nascerem na hora certa.
        return json.dumps([cam.get("host"), cam.get("port"), cam.get("username"),
                           bool(cam.get("password_enc")), cam.get("path_mode"),
                           cam.get("custom_path"), cam.get("transport"),
                           cam.get("quality"), cam.get("mjpeg_fps"), kind,
                           configured_timezone(settings)[0]], sort_keys=True)

    def _start(self, cam, kind, settings=None):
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
        if is_mjpeg(cam):
            # MJPEG não entra em MP4 por cópia: transcodifica leve
            # (320x240/640x480, 10 fps) para o clipe tocar no celular.
            cmd += ["-an", "-vf", "fps=10", "-c:v", "libx264",
                    "-preset", "veryfast", "-crf", "28", "-g", "50",
                    "-pix_fmt", "yuv420p"]
        else:
            cmd += ["-an", "-c:v", "copy"]
        cmd += ["-f", "segment", "-segment_time", segment,
                "-segment_format", "mp4", "-reset_timestamps", "1",
                "-strftime", "1", pattern]
        # TZ no processo: o -strftime do ffmpeg nomeia os segmentos
        # (24h e buffer) no fuso configurado, mesmo com o contêiner
        # em UTC. O buffer casa com o horário de parede do evento.
        env = dict(os.environ, TZ=configured_timezone(settings)[0])
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, env=env)
        self.procs[(cam_id, kind)] = proc
        self.signatures[(cam_id, kind)] = self._signature(cam, kind, settings)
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
        settings = get_settings()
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
                if cam is None or self.signatures.get(key) != self._signature(cam, key[1], settings):
                    self._stop(key)
                elif self.procs[key].poll() is not None:
                    # ffmpeg caiu (câmera fora do ar etc.): reinicia na próxima volta
                    self._stop(key)
                    maybe_schedule_rediscovery(key[0], "gravacao")
            for key, cam in wanted.items():
                if key not in self.procs:
                    try:
                        self._start(cam, key[1], settings)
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

def annotate_snapshot(path, detection, cam=None):
    """Desenha quadradinho + rótulo na foto do alerta (se houver caixa)."""
    if not HAS_CV2 or not detection:
        return False
    if not detection.get("box"):
        detection = dict(detection, box=[0.0, 0.0, 0.0, 0.0])
    try:
        img = cv2.imread(path)
        if img is None:
            return False
        h, w = img.shape[:2]
        if cam and cam.get("zone_enabled"):
            pts = parse_zone_points(cam)
            if len(pts) >= 3:
                poly = np.array([[int(px * w), int(py * h)]
                                 for px, py in pts], dtype=np.int32)
                cv2.polylines(img, [poly], True, (0, 215, 255),
                              max(2, w // 320))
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

def mjpeg_snapshot(cam, out_path, timeout=8):
    """Foto da câmera MJPEG em /snapshot.cgi com Basic auth (senha
    vazia permitida). Só IP privado da rede de casa."""
    host = (cam.get("host") or "").strip()
    if _ipv4(host) is None:
        return False
    url = "http://%s:%d/snapshot.cgi" % (host, int(cam.get("port") or 80))
    user = cam.get("username") or "admin"
    password = decrypt_text(cam.get("password_enc") or "")
    token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    request = urllib.request.Request(
        url, headers={"Authorization": "Basic " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(request, timeout=timeout) as response:
            data = response.read(2_000_000)
        if not data.startswith(b"\xff\xd8"):
            return False
        with open(out_path, "wb") as f:
            f.write(data)
        return True
    except Exception:
        return False

def take_snapshot(cam, out_path, timeout=20):
    if is_mjpeg(cam):
        return mjpeg_snapshot(cam, out_path, timeout=min(timeout, 10))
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
# Controles da câmera MJPEG antiga (Netwave/Foscam) via CGI (v1.8.0)
#
# Comandos do SDK CGI Foscam/Netwave: decoder_control.cgi (girar,
# centro, patrulha, presets), camera_control.cgi (resolução, brilho,
# contraste, modo, virar), set_misc.cgi (LED), set_alarm.cgi (alarme
# de movimento/som) e reboot.cgi. set_alarm/set_misc reenviam TODOS os
# valores lidos antes, mudando só o pedido — desligar um alarme não
# apaga sensibilidade, agenda nem o resto. Nunca mexemos em Wi-Fi,
# usuários, DDNS/UPnP nem senha da câmera. Senha nunca vai para log
# nem resposta da API; get_params é filtrado (sem usuários/senhas).
# --------------------------------------------------------------------------
def mjpeg_cgi(cam, path, params=None, timeout=6):
    host = (cam.get("host") or "").strip()
    if _ipv4(host) is None:
        raise ValueError("IP da câmera inválido para controle MJPEG.")
    url = "http://%s:%d%s" % (host, int(cam.get("port") or 80), path)
    if params:
        url += "?" + urllib.parse.urlencode(params)
    user = cam.get("username") or "admin"
    password = decrypt_text(cam.get("password_enc") or "")
    token = base64.b64encode(("%s:%s" % (user, password)).encode()).decode()
    request = urllib.request.Request(
        url, headers={"Authorization": "Basic " + token})
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(request, timeout=timeout) as response:
        return response.read(262144).decode("utf-8", "replace")

def _cgi_vars(text):
    return dict(re.findall(r"var (\w+)=([^;]*);", text or ""))

def _cgi_int(values, key, default=0):
    try:
        return int(str(values.get(key, default)).strip().strip("'\""))
    except (TypeError, ValueError):
        return default

def mjpeg_status(cam):
    """Estado atual dos controles (leitura). Sem segredos na resposta."""
    if not is_mjpeg(cam):
        return {"ok": False, "supported": False,
                "message": "Esta câmera não é do tipo MJPEG antigo."}
    try:
        image = _cgi_vars(mjpeg_cgi(cam, "/get_camera_params.cgi"))
        misc = _cgi_vars(mjpeg_cgi(cam, "/get_misc.cgi"))
        params = _cgi_vars(mjpeg_cgi(cam, "/get_params.cgi"))
    except Exception:
        return {"ok": False, "supported": True,
                "message": "Não consegui ler os controles da câmera. "
                           "Confira se ela está ligada e no IP certo."}
    return {
        "ok": True, "supported": True,
        "resolution": _cgi_int(image, "resolution", 8),
        "brightness": _cgi_int(image, "brightness", 100),
        "contrast": _cgi_int(image, "contrast", 4),
        "mode": _cgi_int(image, "mode", 0),
        "flip": _cgi_int(image, "flip", 0),
        "fps": int(cam.get("mjpeg_fps", 10) or 10),
        "led_mode": _cgi_int(misc, "led_mode", 0),
        "motion_armed": bool(_cgi_int(params, "alarm_motion_armed")),
        "motion_sensitivity": _cgi_int(params, "alarm_motion_sensitivity", 5),
        "sound_armed": bool(_cgi_int(params, "alarm_sounddetect_armed")),
        "sound_sensitivity": _cgi_int(
            params, "alarm_sounddetect_sensitivity", 0),
    }

_MJPEG_MOVE = {"up": (0, 1), "down": (2, 3), "left": (4, 5),
               "right": (6, 7)}
_MJPEG_DECODER = {"center": 25, "patrol_v": 26, "patrol_v_stop": 27,
                  "patrol_h": 28, "patrol_h_stop": 29}
_MJPEG_IMAGE = {  # ação -> (param do camera_control, mínimo, máximo)
    "resolution": (0, 8, 32), "brightness": (1, 0, 255),
    "contrast": (2, 0, 6), "mode": (3, 0, 2), "flip": (5, 0, 3),
}

def _mjpeg_set_alarm(cam, changes):
    """set_alarm.cgi preservando tudo: lê get_params e reenvia o
    conjunto completo, mudando só o que foi pedido."""
    params = _cgi_vars(mjpeg_cgi(cam, "/get_params.cgi"))
    send = {
        "motion_armed": _cgi_int(params, "alarm_motion_armed"),
        "motion_sensitivity": _cgi_int(params, "alarm_motion_sensitivity", 5),
        "input_armed": _cgi_int(params, "alarm_input_armed"),
        "iolinkage": _cgi_int(params, "alarm_iolinkage"),
        "mail": _cgi_int(params, "alarm_mail"),
        "upload_interval": _cgi_int(params, "alarm_upload_interval"),
        "schedule_enable": _cgi_int(params, "alarm_schedule_enable"),
        "ioin_level": _cgi_int(params, "alarm_ioin_level", 1),
        "ioout_level": _cgi_int(params, "alarm_ioout_level"),
        "http": _cgi_int(params, "alarm_http"),
        "http_url": str(params.get("alarm_http_url", "")).strip().strip("'\""),
        "preset": _cgi_int(params, "alarm_preset"),
        "sounddetect_armed": _cgi_int(params, "alarm_sounddetect_armed"),
        "sounddetect_sensitivity": _cgi_int(
            params, "alarm_sounddetect_sensitivity"),
    }
    for day in ("sun", "mon", "tue", "wed", "thu", "fri", "sat"):
        for i in range(3):
            send["schedule_%s_%d" % (day, i)] = _cgi_int(
                params, "alarm_schedule_%s_%d" % (day, i))
    send.update(changes)
    return mjpeg_cgi(cam, "/set_alarm.cgi", send)

def _mjpeg_set_misc(cam, changes):
    """set_misc.cgi preservando patrulha/presets: reenvia o que leu."""
    misc = _cgi_vars(mjpeg_cgi(cam, "/get_misc.cgi"))
    send = {k: _cgi_int(misc, k) for k in misc}
    send.update(changes)
    return mjpeg_cgi(cam, "/set_misc.cgi", send)

def mjpeg_control(cam, action, value=None, confirm=False, sleeper=None):
    """Um controle da Netwave. Devolve {ok, supported, message} e,
    quando lê de volta, o estado novo em 'status'."""
    action = str(action or "").strip().lower()
    if not is_mjpeg(cam):
        return {"ok": False, "supported": False,
                "message": "Esta câmera não é do tipo MJPEG antigo."}
    if not cam.get("mjpeg_controls", 1):
        return {"ok": False, "supported": True,
                "message": "Os controles desta câmera estão desligados "
                           "no Cam D. Ligue em Controles para usar."}
    sleeper = sleeper or time.sleep
    try:
        if action in _MJPEG_MOVE:
            start, stop = _MJPEG_MOVE[action]
            mjpeg_cgi(cam, "/decoder_control.cgi", {"command": start})
            sleeper(0.6)  # giro curto, igual ao PTZ ONVIF
            mjpeg_cgi(cam, "/decoder_control.cgi", {"command": stop})
            message = "A câmera aceitou o comando de girar."
        elif action == "stop":
            for stop in (1, 3, 5, 7, 27, 29):
                mjpeg_cgi(cam, "/decoder_control.cgi", {"command": stop})
            message = "Comando de parar enviado para a câmera."
        elif action in _MJPEG_DECODER:
            mjpeg_cgi(cam, "/decoder_control.cgi",
                      {"command": _MJPEG_DECODER[action]})
            message = "Comando enviado para a câmera."
        elif action in ("preset_set", "preset_go"):
            number = int(value)
            if not 1 <= number <= 16:
                raise ValueError("Posição salva inválida: use de 1 a 16.")
            command = 30 + 2 * (number - 1) + (0 if action == "preset_set" else 1)
            mjpeg_cgi(cam, "/decoder_control.cgi", {"command": command})
            message = ("Posição %d salva." % number if action == "preset_set"
                       else "Indo para a posição %d." % number)
        elif action in _MJPEG_IMAGE:
            param, low, high = _MJPEG_IMAGE[action]
            number = int(value)
            if action == "resolution" and number not in (8, 32):
                raise ValueError("Resolução inválida: 320x240 ou 640x480.")
            if not low <= number <= high:
                raise ValueError("Valor fora do limite desta câmera.")
            mjpeg_cgi(cam, "/camera_control.cgi",
                      {"param": param, "value": number})
            message = "Ajuste de imagem enviado para a câmera."
        elif action == "fps":
            number = int(value)
            if number not in MJPEG_RATE:
                raise ValueError("Quadros por segundo inválidos.")
            with _db_lock, db() as c:
                c.execute("UPDATE cameras SET mjpeg_fps=? WHERE id=?",
                          (number, cam["id"]))
            cam = dict(cam, mjpeg_fps=number)
            message = ("Taxa do vídeo ajustada (vale ao reabrir o ao "
                       "vivo/gravação).")
        elif action == "led":
            number = int(value)
            if number not in (0, 1, 2):
                raise ValueError("Modo do LED inválido.")
            _mjpeg_set_misc(cam, {"led_mode": number})
            message = "Modo do LED enviado para a câmera."
        elif action in ("motion_armed", "sound_armed"):
            key = ("motion_armed" if action == "motion_armed"
                   else "sounddetect_armed")
            _mjpeg_set_alarm(cam, {key: 1 if value else 0})
            message = "Alarme da câmera atualizado."
        elif action in ("motion_sensitivity", "sound_sensitivity"):
            number = int(value)
            if not 0 <= number <= 9:
                raise ValueError("Sensibilidade inválida: use de 0 a 9.")
            key = ("motion_sensitivity" if action == "motion_sensitivity"
                   else "sounddetect_sensitivity")
            _mjpeg_set_alarm(cam, {key: number})
            message = "Sensibilidade do alarme atualizada."
        elif action == "reboot":
            if not confirm:
                return {"ok": False, "supported": True,
                        "message": "Confirme para reiniciar a câmera."}
            mjpeg_cgi(cam, "/reboot.cgi", timeout=4)
            message = ("Reiniciando a câmera; ela volta em cerca de "
                       "1 minuto.")
        else:
            return {"ok": False, "supported": True,
                    "message": "Controle desconhecido."}
    except ValueError as exc:
        return {"ok": False, "supported": True, "message": str(exc)}
    except Exception:
        return {"ok": False, "supported": True,
                "message": "A câmera não respondeu ao controle. "
                           "Confira se ela está ligada e no IP certo."}
    log("Câmera %d: controle MJPEG (%s) aceito" % (cam.get("id") or 0, action))
    result = {"ok": True, "supported": True, "message": message}
    if action not in ("reboot",) and action not in _MJPEG_MOVE \
            and action != "stop":
        status = mjpeg_status(cam)
        if status.get("ok"):
            result["status"] = status
    return result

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
    if is_mjpeg(cam):
        # Netwave gira pelo CGI, não pelo ONVIF (APK usa esta rota).
        if direction == "center":
            return mjpeg_control(cam, "center")
        return mjpeg_control(cam, direction)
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
    if is_mjpeg(cam):
        return {"ok": False, "supported": False,
                "message": "Esta câmera antiga não tem áudio, então "
                           "falar por ela não está disponível."}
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

def mjpeg_device_id(cam, ip):
    """Identidade da Netwave: campo id do /get_status.cgi (MAC sem
    dois-pontos). Sem ONVIF nesta câmera."""
    trial = dict(cam, host=ip)
    try:
        text = mjpeg_cgi(trial, "/get_status.cgi", timeout=3)
    except Exception:
        return ""
    found = _cgi_vars(text).get("id", "").strip().strip("'\"").lower()
    return ("netwave|" + found) if found else ""

def learn_device_id(cam, getter=None):
    """Guarda a série ONVIF da câmera enquanto ela está no IP certo,
    para desambiguar uma futura troca de IP. Não sobrescreve série
    já conhecida."""
    if cam.get("device_id") or _ipv4(cam.get("host")) is None:
        return cam.get("device_id") or ""
    getter = getter or (mjpeg_device_id if is_mjpeg(cam) else onvif_device_id)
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
    getter = device_id_getter or (mjpeg_device_id if is_mjpeg(cam)
                                  else onvif_device_id)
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
        when = now_local().strftime("%d/%m/%Y às %H:%M")
        if chosen:
            new_host, device_id = chosen
            notice = ("IP atualizado automaticamente de %s para %s em %s."
                      % (old_host, new_host, when))
            with _db_lock, db() as c:
                c.execute(
                    "UPDATE cameras SET host=?, device_id=?, ip_notice=?, "
                    "ip_updated_at=? WHERE id=?",
                    (new_host, device_id or stored_id, notice,
                     now_local().isoformat(timespec="seconds"), cam_id))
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

def build_event_clip(cam, event_time, settings, kind="pessoa",
                     base_name=None):
    """Monta o clipe do evento a partir do buffer (antes + depois).

    Os segmentos do buffer são nomeados pelo ffmpeg no fuso configurado
    (TZ do processo), então a comparação é de horário de parede local:
    event_time com deslocamento é convertido para esse relógio; sem
    deslocamento já é tratado como horário de parede local."""
    cam_id = cam["id"]
    before = int(settings["seconds_before"])
    after = int(settings["seconds_after"])
    buf_dir = os.path.join(DATA_DIR, "buffer", "cam%d" % cam_id)
    if event_time.tzinfo is not None:
        event_time = to_local(event_time, settings).replace(tzinfo=None)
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
    # Câmera + data/hora local + tipo no nome do arquivo: o alerta pelo
    # Drive já diz onde e o que foi (ex.:
    # entrada_2026-12-26_12-29-38-pessoa.mp4). Sem sobrescrever em
    # colisão de mesmo segundo (ganha -2, -3...).
    base = base_name or alert_base_name(cam, event_time, kind, settings)
    out_path = unique_media_path(os.path.join(out_dir, base + ".mp4"))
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
    now = now_local(settings)
    detection = detection or {"kind": "pessoa", "label": "Pessoa",
                              "confidence": 0, "box": None}
    kind = detection.get("kind") if detection.get("kind") in (
        DETECTION_KINDS + ("camera",)) else "pessoa"
    label = str(detection.get("label") or "Pessoa")
    note = str(detection.get("note") or "")
    # 12: só pessoa desconhecida — sem reconhecimento facial, toda
    # pessoa é tratada como desconhecida (a UI deixa isso claro).
    if kind == "pessoa" and settings.get("mon_unknown_only"):
        label = "Pessoa desconhecida"
        if not note:
            note = ("Sem reconhecimento facial: toda pessoa é tratada "
                    "como desconhecida.")
    # 9: seguir pessoa entre câmeras (correlação por tempo).
    related = []
    if kind == "pessoa" and settings.get("mon_follow_person", True):
        names = {c["id"]: c["name"] for c in get_cameras()}
        with db() as c:
            rows = [dict(r) for r in c.execute(
                "SELECT id,camera_id,created_at FROM events "
                "WHERE kind='pessoa' ORDER BY id DESC LIMIT 100")]
        for r in rows:
            r["camera"] = names.get(r["camera_id"], "?")
            try:
                r["created_ts"] = datetime.fromisoformat(
                    r["created_at"]).timestamp()
            except (TypeError, ValueError):
                r["created_ts"] = 0
        related = correlate_follow(
            rows, cam_id, now.timestamp(),
            int(settings.get("mon_follow_window_seconds", 300)))
        if related and not note:
            note = "Também vista em %s há %d s." % (
                related[0]["camera"], related[0]["seconds_before"])
    try:
        confidence = min(1.0, max(0.0, float(detection.get("confidence") or 0)))
    except (TypeError, ValueError):
        confidence = 0.0
    box = detection.get("box")
    snap_rel = ""
    snap_dir = os.path.join(DATA_DIR, "snapshots", "cam%d" % cam_id)
    os.makedirs(snap_dir, exist_ok=True)
    # Foto com o mesmo nome-base do vídeo (só muda a extensão), para o
    # par casar no Umbrel e no Drive.
    base_name = alert_base_name(cam, now, kind, settings)
    snap_path = unique_media_path(
        os.path.join(snap_dir, base_name + ".jpg"))
    if take_snapshot(cam, snap_path):
        annotate_snapshot(snap_path, detection, cam)
        snap_rel = os.path.relpath(snap_path, DATA_DIR)
    # 14: foto antes (quadro guardado pelo laço, se recente) e depois
    # (nova foto ~3 s após o alerta, em segundo plano).
    before_rel = ""
    want_before_after = bool(settings.get("mon_before_after", True)
                             and cam.get("mon_before_after", 1))
    if want_before_after:
        antes = os.path.join(snap_dir, "_antes.jpg")
        try:
            if (os.path.isfile(antes)
                    and time.time() - os.path.getmtime(antes) < 60):
                before_path = unique_media_path(
                    os.path.join(snap_dir, base_name + "-antes.jpg"))
                shutil.copyfile(antes, before_path)
                before_rel = os.path.relpath(before_path, DATA_DIR)
        except OSError:
            before_rel = ""
    with _db_lock, db() as c:
        cur = c.execute(
            "INSERT INTO events(camera_id,created_at,snapshot,kind,label,"
            "confidence,box,note,related,snapshot_before) "
            "VALUES(?,?,?,?,?,?,?,?,?,?)",
            (cam_id, now.isoformat(timespec="seconds"), snap_rel, kind,
             label, confidence,
             json.dumps(box) if box else "", note,
             json.dumps(related) if related else "", before_rel))
        event_id = cur.lastrowid
    if want_before_after:
        def depois():
            time.sleep(3)
            after_path = unique_media_path(
                os.path.join(snap_dir, base_name + "-depois.jpg"))
            if take_snapshot(cam, after_path):
                with _db_lock, db() as c:
                    c.execute("UPDATE events SET snapshot_after=? "
                              "WHERE id=?",
                              (os.path.relpath(after_path, DATA_DIR),
                               event_id))
        threading.Thread(target=depois, daemon=True).start()
    log("Câmera %d: %s detectado(a) (evento %d, confiança %.0f%%)"
        % (cam_id, label.lower(), event_id, confidence * 100))
    # 15: gravar só na zona — alerta segue a regra da zona; o clipe só
    # é montado se a detecção tocou a zona (sem zona, grava normal).
    record_clip = bool(cam.get("rec_event"))
    if record_clip and cam.get("mon_record_zone_only"):
        # Vale a área desenhada mesmo com a zona de alerta desligada.
        in_drawn = detection.get("in_drawn_zone",
                                 detection.get("in_zone"))
        record_clip = bool(in_drawn or not parse_zone_points(cam))
    if record_clip:
        def finish():
            clip_rel = build_event_clip(cam, now, settings, kind,
                                        base_name=base_name)
            with _db_lock, db() as c:
                c.execute("UPDATE events SET clip=? WHERE id=?", (clip_rel, event_id))
            maybe_enqueue_drive_event(event_id)
        threading.Thread(target=finish, daemon=True).start()
    else:
        maybe_enqueue_drive_event(event_id)
    return event_id

_detection_semaphore = threading.Semaphore(1)
_detection_slots = {"n": 1}

_detection_threads = set()
_detection_threads_lock = threading.Lock()

def ensure_detection_loop(cam_id):
    with _detection_threads_lock:
        if cam_id in _detection_threads:
            return False
        _detection_threads.add(cam_id)
    threading.Thread(target=detection_loop, args=(cam_id,),
                     daemon=True).start()
    return True

def detection_loop(cam_id):
    """Um laço por câmera; o semáforo limita quantas analisam ao mesmo tempo.

    v1.7.0: zona de alerta filtra as detecções; horário de vigia segura
    os alertas fora da janela; câmera tampada/virada e pessoa parada
    muito tempo são vigiados aqui (tudo com liga/desliga; desligado =
    comportamento anterior)."""
    width, height = 320, 180
    frame_size = width * height * 3  # colorido (BGR): o modelo precisa de cor
    while True:
        cam = get_camera(cam_id)
        settings = get_settings()
        wants_alert = bool(cam and cam.get("alert") and any(
            kind_enabled(cam, k) for k in DETECTION_KINDS))
        wants_tamper = bool(cam and settings.get("mon_tamper", True)
                            and cam.get("mon_tamper", 1))
        if (not cam or not (cam.get("host") or "").strip()
                or not (wants_alert or wants_tamper)
                or not schedule_active(cam.get("schedule")) or not HAS_CV2):
            _cam_state[cam_id] = {"tamper": False}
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
        frames = 0
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL)
            prev = None
            last_event = {}  # espera entre alertas por tipo (anti-spam)
            cooldown = int(settings["event_cooldown_seconds"])
            motion_limit = SENSITIVITY.get(cam.get("sensitivity") or "media",
                                           SENSITIVITY["media"])[0]
            tamper_since = 0.0       # desde quando o quadro está suspeito
            tamper_alerted = 0.0     # último alerta de tampada
            loiter_since = 0.0       # pessoa presente desde
            loiter_alerted = False   # já avisou desta permanência
            person_last_seen = 0.0
            last_periodic = 0.0      # detecção periódica (parado)
            last_before_save = 0.0   # foto "antes" guardada
            while True:
                raw = proc.stdout.read(frame_size)
                if len(raw) < frame_size:
                    break
                frames += 1
                frame = np.frombuffer(raw, dtype=np.uint8).reshape(
                    (height, width, 3))
                gray = cv2.cvtColor(frame, cv2.COLOR_BGR2GRAY)
                now_ts = time.time()
                fresh_settings = settings
                # 14: guarda o quadro atual como futura foto "antes"
                # (leve: 320x180 a cada ~5 s, só com a opção ligada).
                if (fresh_settings.get("mon_before_after", True)
                        and cam.get("mon_before_after", 1)
                        and now_ts - last_before_save >= 5):
                    last_before_save = now_ts
                    try:
                        snap_dir = os.path.join(
                            DATA_DIR, "snapshots", "cam%d" % cam_id)
                        os.makedirs(snap_dir, exist_ok=True)
                        cv2.imwrite(os.path.join(snap_dir, "_antes.jpg"),
                                    frame)
                    except Exception:
                        pass
                # 10: câmera tampada/virada (quadro escuro/sem variação
                # por 60 s seguidos; realerta no máximo a cada 30 min).
                if wants_tamper:
                    suspect = tamper_suspect(float(gray.mean()),
                                             float(gray.std()))
                    if suspect:
                        if not tamper_since:
                            tamper_since = now_ts
                        elif (now_ts - tamper_since >= 60
                              and now_ts - tamper_alerted >= 1800
                              and watch_active(cam)):
                            tamper_alerted = now_ts
                            register_event(
                                get_camera(cam_id), get_settings(),
                                {"kind": "camera",
                                 "label": "Câmera tampada ou virada",
                                 "confidence": 0, "box": None,
                                 "note": "Quadro escuro ou sem variação "
                                         "por mais de 1 minuto."})
                    else:
                        tamper_since = 0.0
                    _cam_state[cam_id] = {
                        "tamper": bool(tamper_since
                                       and now_ts - tamper_since >= 60)}
                if prev is not None and wants_alert:
                    frac = motion_fraction(prev, gray, cam)
                    # 16: pessoa parada não gera movimento; com a opção
                    # ligada, analisa também a cada ~10 s sem movimento.
                    loiter_on = bool(cam.get("mon_loiter")
                                     and kind_enabled(cam, "pessoa"))
                    periodic = loiter_on and now_ts - last_periodic >= 10
                    ready = [k for k in DETECTION_KINDS
                             if kind_enabled(cam, k)
                             and now_ts - last_event.get(k, 0.0) >= cooldown]
                    if ((frac >= motion_limit and ready) or periodic) \
                            and watch_active(cam):
                        if periodic:
                            last_periodic = now_ts
                        with _detection_semaphore:
                            fresh_cam = get_camera(cam_id)
                            dets = detect_objects(frame, fresh_cam)
                            drawn = parse_zone_points(fresh_cam)
                            for det in dets:
                                det["in_zone"] = detection_in_zone(
                                    det, fresh_cam)
                                det["in_drawn_zone"] = (
                                    box_intersects_zone(det.get("box"),
                                                        drawn)
                                    if len(drawn) >= 3 else True)
                            # 16: permanência de pessoa (na zona, se
                            # houver; senão na cena).
                            if loiter_on:
                                present = any(
                                    d["kind"] == "pessoa" and d["in_zone"]
                                    for d in dets)
                                if present:
                                    person_last_seen = now_ts
                                    if not loiter_since:
                                        loiter_since = now_ts
                                        loiter_alerted = False
                                    limit = int(fresh_cam.get(
                                        "mon_loiter_seconds") or 120)
                                    if (not loiter_alerted
                                            and now_ts - loiter_since
                                            >= limit):
                                        loiter_alerted = True
                                        det = next(
                                            d for d in dets
                                            if d["kind"] == "pessoa"
                                            and d["in_zone"])
                                        register_event(
                                            fresh_cam, get_settings(),
                                            dict(det, note=(
                                                "Pessoa parada há mais "
                                                "de %d min %s."
                                                % (max(1, limit // 60),
                                                   "na zona de alerta"
                                                   if fresh_cam.get(
                                                       "zone_enabled")
                                                   else "na cena"))))
                                        last_event["pessoa"] = now_ts
                                elif now_ts - person_last_seen > 30:
                                    loiter_since = 0.0
                                    loiter_alerted = False
                            # Alerta normal: só o que toca a zona (1).
                            for det in dets:
                                if det["kind"] in ready and det["in_zone"]:
                                    last_event[det["kind"]] = time.time()
                                    register_event(fresh_cam,
                                                   get_settings(), det)
                                    break
                prev = gray
                # Reavalia a configuração a cada ~30 s sem derrubar o fluxo
                if int(time.time()) % 30 == 0:
                    fresh = get_camera(cam_id)
                    settings = get_settings()
                    if (fresh.get("host") != cam.get("host")
                            or not schedule_active(fresh.get("schedule"))):
                        break
                    cam = fresh
                    wants_alert = bool(cam.get("alert") and any(
                        kind_enabled(cam, k) for k in DETECTION_KINDS))
                    wants_tamper = bool(settings.get("mon_tamper", True)
                                        and cam.get("mon_tamper", 1))
                    if not (wants_alert or wants_tamper):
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
    # Pasta de data no fuso configurado. `when` antigo sem deslocamento
    # (gravado em UTC) é convertido; sem `when`, usa o agora local.
    when = to_local(when, settings) if when is not None else now_local(settings)
    cam = get_camera(cam_id) or {}
    fallback = "Câmera %d" % cam_id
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
            "modified": _drive_modified_local(e.get("ModTime"), settings),
        })
    items.sort(key=lambda x: x["modified"], reverse=True)
    return items[:limit]

def _drive_modified_local(mod_time, settings):
    """ModTime do rclone (UTC, com Z) -> texto no fuso configurado."""
    text = str(mod_time or "").strip()
    if not text:
        return ""
    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
    except ValueError:
        return text
    return local_iso(dt, settings)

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
            "clip!='' ORDER BY id LIMIT 5")]
    for ev in pending:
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
        for mtime, path, _size in files:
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
            dest = drive_destination(
                settings, int(m.group(1)) if m else 0,
                os.path.basename(rel),
                datetime.fromtimestamp(mtime, timezone.utc))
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
    settings = get_settings()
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
                # Nome novo (com câmera) e antigo (sem) são reconhecidos;
                # o tipo pode vir do nome quando não há evento no banco.
                parsed = parse_media_filename(name) or {}
                mtime = os.path.getmtime(path)
                items.append({
                    "path": rel,
                    "name": name,
                    "camera": cam["name"] if cam else "?",
                    "kind": kind,
                    "event_kind": ev.get("kind") or parsed.get("kind")
                    or ("pessoa" if kind == "evento" else None),
                    "label": ev.get("label") or ("Pessoa" if kind == "evento" else None),
                    "size_mb": round(os.path.getsize(path) / 1e6, 1),
                    # Instante real do arquivo, exibido no fuso
                    # configurado (arquivo antigo também mostra certo).
                    "modified": local_iso(
                        datetime.fromtimestamp(mtime, timezone.utc),
                        settings),
                    "protected": protected,
                    "drive_status": drive_status,
                    "_mtime": mtime,
                })
    items.sort(key=lambda x: x["_mtime"], reverse=True)
    for item in items:
        item.pop("_mtime", None)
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
const CACHE = 'cameras-shell-v1.8.0';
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
        # v1.6.0: campainha removida — rotas antigas respondem 404 limpo.
        if path == "/api/doorbell" or path.startswith("/api/doorbell/"):
            self.close_connection = True
            self.send_json({"error": "não encontrado"}, 404)
            return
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
                "timezone": configured_timezone(settings)[0],
                "now_local": now_local(settings).strftime(
                    "%d/%m/%Y às %H:%M:%S"),
                "opencv": HAS_CV2,
                "rclone_configured": rclone_configured(),
                "disk": disk_status(),
                "estimate": estimate(cameras, settings),
                "workers": {str(c["id"]): {
                    "rec24": workers.running(c["id"], "rec24"),
                    "buffer": workers.running(c["id"], "buffer"),
                } for c in cameras},
            }
            payload["camera_state"] = {
                str(c["id"]): _cam_state.get(c["id"], {"tamper": False})
                for c in cameras}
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
                if kind_filter in DETECTION_KINDS + ("camera",):
                    rows = [dict(r) for r in c.execute(
                        "SELECT * FROM events WHERE kind=? "
                        "ORDER BY id DESC LIMIT 200", (kind_filter,))]
                else:
                    rows = [dict(r) for r in c.execute(
                        "SELECT * FROM events ORDER BY id DESC LIMIT 200")]
            names = {c["id"]: c["name"] for c in get_cameras()}
            settings = get_settings()
            for r in rows:
                r["camera"] = names.get(r["camera_id"], "?")
                try:
                    r["created_at"] = local_iso(
                        datetime.fromisoformat(r["created_at"]), settings)
                except (TypeError, ValueError):
                    pass
                r["protected"] = bool(r["protected"])
                r["kind"] = r.get("kind") or "pessoa"
                r["label"] = r.get("label") or "Pessoa"
                r["confidence"] = float(r.get("confidence") or 0)
                try:
                    box = json.loads(r.get("box") or "")
                    r["box"] = box if isinstance(box, list) and len(box) == 4 else None
                except Exception:
                    r["box"] = None
                r["note"] = r.get("note") or ""
                try:
                    rel = json.loads(r.get("related") or "[]")
                    r["related"] = rel if isinstance(rel, list) else []
                except Exception:
                    r["related"] = []
                r["snapshot_before"] = r.get("snapshot_before") or ""
                r["snapshot_after"] = r.get("snapshot_after") or "" 
            self.send_json(rows)
            return
        if path == "/api/summary/today":
            if not self.require_auth():
                return
            q = urllib.parse.parse_qs(parsed.query)
            date_str = (q.get("date", [""])[0] or "").strip() or None
            if date_str and not re.fullmatch(r"\d{4}-\d{2}-\d{2}",
                                             date_str):
                self.send_json({"error": "data inválida (use AAAA-MM-DD)"},
                               400)
                return
            self.send_json(daily_summary(date_str))
            return
        if path == "/api/monitoring":
            # Contrato p/ o APK v3.9: globais + por câmera, mesmos
            # campos de /api/settings e /api/cameras.
            if not self.require_auth():
                return
            settings = get_settings()
            self.send_json({
                "version": APP_VERSION,
                "global": {k: settings[k] for k in (
                    "mon_follow_person", "mon_follow_window_seconds",
                    "mon_tamper", "mon_daily_summary", "mon_unknown_only",
                    "mon_before_after", "dark_mode")},
                "cameras": [{
                    "id": c["id"], "name": c["name"],
                    "zone_enabled": c["zone_enabled"],
                    "zone_points": c["zone_points"],
                    "watch_enabled": c["watch_enabled"],
                    "watch_start": c["watch_start"],
                    "watch_end": c["watch_end"],
                    "mon_tamper": c["mon_tamper"],
                    "mon_loiter": c["mon_loiter"],
                    "mon_loiter_seconds": c["mon_loiter_seconds"],
                    "mon_before_after": c["mon_before_after"],
                    "mon_record_zone_only": c["mon_record_zone_only"],
                    "map_x": c["map_x"], "map_y": c["map_y"],
                } for c in (public_camera(c) for c in get_cameras())],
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
                dica = ("Confira IP, usuário e senha da câmera antiga."
                        if is_mjpeg(cam) else
                        "Confira IP, senha da Conexão NVR, caminho e "
                        "transporte (UDP/TCP).")
                self.send_json({"error": "não consegui pegar a foto da "
                                         "câmera. " + dica + extra}, 502)
            return
        m = re.match(r"^/api/cameras/(\d+)/mjpeg-status$", path)
        if m:
            if not self.require_auth():
                return
            cam = get_camera(int(m.group(1)))
            if not cam:
                self.send_json({"ok": False, "supported": False,
                                "message": "Câmera não encontrada."}, 404)
                return
            self.send_json(mjpeg_status(cam))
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
        # v1.6.0: campainha removida — rotas antigas respondem 404 limpo.
        if path == "/api/doorbell" or path.startswith("/api/doorbell/"):
            self.close_connection = True
            self.send_json({"error": "não encontrado"}, 404)
            return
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
        data = self.read_json()
        if path == "/api/cameras/new":
            with _db_lock, db() as c:
                cur = c.execute(
                    "INSERT INTO cameras(name) VALUES(?)",
                    (str(data.get("name") or "Nova câmera")[:60],))
                new_id = cur.lastrowid
            ensure_detection_loop(new_id)
            self.send_json(public_camera(get_camera(new_id)))
            return
        m = re.match(r"^/api/cameras/(\d+)/mjpeg-control$", path)
        if m:
            cam = get_camera(int(m.group(1)))
            if not cam:
                self.send_json({"ok": False, "supported": False,
                                "message": "Câmera não encontrada."}, 404)
                return
            result = mjpeg_control(cam, data.get("action"),
                                   data.get("value"),
                                   confirm=bool(data.get("confirm")))
            self.send_json(result, 200 if result["ok"] else 400)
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
                        "detect_vehicle", "detect_animal",
                        "zone_enabled", "watch_enabled", "mon_tamper",
                        "mon_loiter", "mon_before_after",
                        "mon_record_zone_only", "mjpeg_controls"):
                if key in data:
                    fields[key] = 1 if data[key] else 0
            try:
                if "zone_points" in data:
                    fields["zone_points"] = json.dumps(
                        validate_zone_points(data["zone_points"]))
                if "watch_start" in data:
                    fields["watch_start"] = validate_watch_time(
                        data["watch_start"], "Início da vigia")
                if "watch_end" in data:
                    fields["watch_end"] = validate_watch_time(
                        data["watch_end"], "Fim da vigia")
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            if "mon_loiter_seconds" in data:
                try:
                    fields["mon_loiter_seconds"] = max(
                        15, min(3600, int(data["mon_loiter_seconds"])))
                except (TypeError, ValueError):
                    pass
            for key in ("map_x", "map_y"):
                if key in data:
                    try:
                        v = float(data[key])
                        fields[key] = -1.0 if v < 0 else min(1.0, v)
                    except (TypeError, ValueError):
                        pass
            if "detect_confidence" in data:
                try:
                    fields["detect_confidence"] = min(
                        0.95, max(0.1, float(data["detect_confidence"])))
                except (TypeError, ValueError):
                    pass
            if "mjpeg_fps" in data:
                try:
                    fps = int(data["mjpeg_fps"])
                    if fps in MJPEG_RATE:
                        fields["mjpeg_fps"] = fps
                except (TypeError, ValueError):
                    pass
            if fields.get("path_mode") not in (None, "auto", "/onvif1",
                                               "/onvif2", "custom", "mjpeg"):
                self.send_json({"error": "caminho do vídeo inválido"}, 400)
                return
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
            try:
                save_settings(data)
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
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
        m = re.match(r"^/api/cameras/(\d+)/(zone|monitoring)$", path)
        if m:
            cam_id = int(m.group(1))
            if not get_camera(cam_id):
                self.send_json({"error": "câmera não encontrada"}, 404)
                return
            fields = {}
            try:
                if "zone_points" in data:
                    fields["zone_points"] = json.dumps(
                        validate_zone_points(data["zone_points"]))
                if "watch_start" in data:
                    fields["watch_start"] = validate_watch_time(
                        data["watch_start"], "Início da vigia")
                if "watch_end" in data:
                    fields["watch_end"] = validate_watch_time(
                        data["watch_end"], "Fim da vigia")
            except ValueError as exc:
                self.send_json({"error": str(exc)}, 400)
                return
            for key in ("zone_enabled", "watch_enabled", "mon_tamper",
                        "mon_loiter", "mon_before_after",
                        "mon_record_zone_only"):
                if key in data:
                    fields[key] = 1 if data[key] else 0
            if "mon_loiter_seconds" in data:
                try:
                    fields["mon_loiter_seconds"] = max(
                        15, min(3600, int(data["mon_loiter_seconds"])))
                except (TypeError, ValueError):
                    pass
            for key in ("map_x", "map_y"):
                if key in data:
                    try:
                        v = float(data[key])
                        fields[key] = -1.0 if v < 0 else min(1.0, v)
                    except (TypeError, ValueError):
                        pass
            if fields:
                assignments = ", ".join("%s=?" % k for k in fields)
                with _db_lock, db() as c:
                    c.execute("UPDATE cameras SET %s WHERE id=?"
                              % assignments,
                              list(fields.values()) + [cam_id])
            self.send_json(public_camera(get_camera(cam_id)))
            return
        if path == "/api/summary/video":
            if not get_settings().get("mon_daily_summary", True):
                self.send_json({"error": "resumo do dia está desligado "
                                         "nas Configurações"}, 400)
                return
            date_str = str(data.get("date") or "").strip() or None
            if date_str and not re.fullmatch(r"\d{4}-\d{2}-\d{2}",
                                             date_str):
                self.send_json({"error": "data inválida (use AAAA-MM-DD)"},
                               400)
                return
            result = build_summary_video(date_str)
            self.send_json(result, 200 if result["ok"] else 400)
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
:root{--red:#b71c1c;--dark:#263238;--bg:#fff8f0;--teal:#00695c;--warn:#fff3e0;--card:#fff;--line:#e0e0e0;--muted:#555}
body.dark{--dark:#eceff1;--bg:#12181c;--warn:#3e2723;--card:#1d262c;--line:#37474f;--muted:#b0bec5}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,sans-serif;background:var(--bg);color:var(--dark)}
header{background:var(--red);color:#fff;padding:14px 16px}header h1{margin:0;font-size:22px}
nav{display:flex;gap:6px;flex-wrap:wrap;padding:10px 12px;background:var(--card);border-bottom:1px solid #ddd}
nav button{border:0;border-radius:999px;padding:8px 14px;background:#eee;cursor:pointer;font-size:15px}
nav button.on{background:var(--red);color:#fff}
main{padding:14px;max-width:1400px;margin:auto}
#camGrid{display:flex;flex-direction:column;gap:16px;max-width:760px;margin:0 auto;width:100%}
header{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}
header .hbtns button{border:1px solid #ffcdd2;background:transparent;color:#fff;border-radius:999px;padding:7px 13px;cursor:pointer;font-size:14px;margin-left:6px}
#toast{position:fixed;right:14px;bottom:14px;background:var(--dark);color:#fff;border-radius:12px;padding:13px 16px;max-width:min(92vw,380px);display:none;z-index:20;box-shadow:0 6px 24px rgba(0,0,0,.35);cursor:pointer}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin:10px 0}
.grid{display:flex;flex-direction:column;gap:16px}.camcard{padding:0!important;overflow:hidden;border-radius:18px}.camhead{display:flex;align-items:center;gap:8px;padding:14px 16px}.camhead h3{margin:0;font-size:20px;flex:1}.camhead button{border:0;background:transparent;font-size:22px;cursor:pointer;color:var(--dark)}.camview{position:relative;background:#111;line-height:0}.camview img.snap{border-radius:0;aspect-ratio:16/10}.playbig{position:absolute;inset:0;margin:auto;width:84px;height:84px;border-radius:50%;border:0;background:rgba(255,255,255,.95);color:#1565c0;font-size:38px;cursor:pointer;box-shadow:0 4px 18px rgba(0,0,0,.35)}.camactions{display:grid;grid-template-columns:repeat(4,1fr);padding:10px 6px;text-align:center}.camactions button{border:0;background:transparent;color:var(--dark);cursor:pointer;font-size:14px}.camactions span{display:block;font-size:24px;margin-bottom:4px}.cambody{padding:0 14px 14px}
.banner{background:var(--warn);border-radius:12px;padding:12px;margin:10px 0}
button.act{background:var(--teal);color:#fff;border:0;border-radius:999px;padding:10px 14px;cursor:pointer;margin:4px 4px 4px 0}
button.alt{background:var(--dark)}button.danger{background:var(--red)}
label{display:block;margin:10px 0 4px;font-weight:600}
input,select,textarea{width:100%;padding:10px;border:1px solid #bbb;border-radius:12px;font-size:16px;background:var(--card);color:var(--dark)}
.switch{display:flex;justify-content:space-between;align-items:center;padding:8px 0;border-bottom:1px solid #f0f0f0}
.switch input{width:auto;transform:scale(1.4)}
img.snap{width:100%;border-radius:10px;background:#111;aspect-ratio:16/9;object-fit:cover}
small{color:var(--muted)}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
#login{position:fixed;inset:0;background:var(--bg);display:flex;align-items:center;justify-content:center;padding:16px;z-index:9}
#login .card{width:100%;max-width:380px}
#live{position:fixed;inset:0;background:#000;display:none;z-index:8}
#live img{width:100%;height:100%;object-fit:contain}
#live button{position:absolute;top:12px;right:12px}
table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid var(--line);text-align:left}
details.card>summary,details.fold>summary{cursor:pointer;font-weight:700;font-size:17px;padding:2px 0}
details.fold{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:12px 14px;margin:10px 0}
.dot{display:inline-block;width:13px;height:13px;border-radius:50%;vertical-align:-1px;margin-right:6px}
.dot.on{background:#2e7d32}.dot.off{background:#c62828}.dot.tamper{background:#ef6c00}.dot.none{background:#9e9e9e}
.camcard{border-top:6px solid #9e9e9e}.camcard.on{border-top-color:#2e7d32}.camcard.off{border-top-color:#c62828}.camcard.tamper{border-top-color:#ef6c00}
img.big{width:100%;border-radius:12px;background:#111;aspect-ratio:16/9;object-fit:cover}
.ba{display:grid;grid-template-columns:1fr 1fr;gap:8px}.ba img{width:100%;border-radius:10px;background:#111}
.zonewrap{position:relative;line-height:0}.zonewrap img{width:100%;border-radius:10px;background:#111;aspect-ratio:16/9;object-fit:cover}
.zonewrap canvas{position:absolute;inset:0;width:100%;height:100%;touch-action:none;cursor:crosshair}
#houseMap{position:relative;height:260px;border:2px solid var(--line);border-radius:14px;background:repeating-linear-gradient(0deg,transparent,transparent 31px,var(--line) 32px),repeating-linear-gradient(90deg,transparent,transparent 31px,var(--line) 32px),var(--bg);overflow:hidden}
.mapdot{position:absolute;transform:translate(-50%,-50%);border:0;border-radius:999px;padding:7px 11px;background:var(--teal);color:#fff;cursor:grab;font-size:13px;white-space:nowrap;touch-action:none}
.timeline{position:relative;height:54px;border-bottom:3px solid var(--line);margin:8px 0 2px}
.timeline .tick{position:absolute;bottom:0;width:9px;height:26px;border-radius:5px;background:var(--teal);transform:translateX(-50%)}
.timeline .tick.ev{background:var(--red);height:40px}
.timeline small{position:absolute;bottom:-20px;transform:translateX(-50%)}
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
<div class="hbtns"><button id="darkBtn" onclick="cycleDark()" title="Tema escuro: automático à noite, ligado ou desligado">🌙 Auto</button><button id="installBtn" onclick="installApp()">📲 Instalar app</button><button onclick="logout()">Sair</button></div></header>
<nav>
<button data-tab="cameras" class="on" onclick="tab('cameras')">Câmeras</button>
<button data-tab="eventos" onclick="tab('eventos')">Alertas</button>
<button data-tab="gravacoes" onclick="tab('gravacoes')">Gravações</button>
<button data-tab="config" onclick="tab('config')">Configurações</button>
<button data-tab="drive" onclick="tab('drive')">Google Drive</button>
<button data-tab="ajuda" onclick="tab('ajuda')">Ajuda</button>
</nav>
<main>
<section id="tab-cameras">
<details class="fold"><summary>ℹ️ Como começar</summary><div class="banner">Comece testando <b>1 câmera</b>: cadastre o IP e a senha da Conexão NVR, toque em <b>Testar foto</b> e depois em <b>Ao vivo</b>. Seu Umbrel tem pouca memória livre, então a detecção começa leve e em uma câmera só. Depois você liga as outras aqui, uma a uma.</div></details>
<details class="fold"><summary>🏠 Mapa da casa</summary>
<p><small>Toque numa câmera para abrir o ao vivo. Arraste o botão dela para o lugar certo da casa (a posição fica salva).</small></p>
<div id="houseMap"></div></details>
<div id="camGrid" class="grid"></div>
<p style="text-align:center"><button class="act alt" onclick="addCamera()">➕ Adicionar câmera</button></p>
</section>

<section id="tab-eventos" style="display:none"><h2>Alertas (pessoa, carro e animal)</h2>
<div class="card"><label>Mostrar</label>
<select id="eventFilter" onchange="loadEvents()">
<option value="">Todos os tipos</option>
<option value="pessoa">Só pessoa</option>
<option value="carro">Só carro/moto/ônibus/caminhão</option>
<option value="animal">Só animal</option>
<option value="camera">Só câmera tampada/virada</option>
</select></div>
<details class="fold" ontoggle="if(this.open)loadSummary()"><summary>🗓️ Resumo do dia</summary>
<div id="summaryBox"><small>Toque para abrir…</small></div>
<p><button class="act" onclick="makeSummaryVideo()">🎬 Montar vídeo curto do dia</button></p>
<p id="summaryMsg"></p></details>
<div id="events"></div></section>

<section id="tab-gravacoes" style="display:none">
<h2>Gravações e linha do tempo</h2>
<div id="diskInfo" class="banner"></div>
<details class="fold" open><summary>🕐 Linha do tempo de hoje</summary>
<div id="timeline" class="timeline"></div><p style="margin-top:24px"><small>Verde: gravação 24h • Vermelho: alerta. Da meia-noite (esquerda) às 23:59 (direita).</small></p></details>
<details class="fold"><summary>📼 Todas as gravações</summary>
<div id="recordings"></div></details>
</section>

<section id="tab-config" style="display:none">
<h2>Configurações gerais</h2>
<details class="fold"><summary>⚙️ Opções gerais e monitoramento</summary><div id="settingsCard"></div></details>
<details class="fold"><summary>💾 Estimativa de espaço</summary><div id="estimate"></div></details>
</section>

<section id="tab-drive" style="display:none">
<h2>Google Drive</h2>
<div class="banner">O envio é feito pelo Umbrel, em segundo plano. Padrão: <b>só alertas de pessoa</b> (você pode incluir carro e animal aqui embaixo). A configuração fica só neste Umbrel — nunca envie sua senha ou chave do Google no chat nem para ninguém.</div>
<details class="fold"><summary>☁️ Opções do Google Drive</summary><div id="driveCard"></div></details>
<details class="fold"><summary>🔑 Conectar sua conta — assistente fácil</summary><div>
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
</div></details>
</section>


<section id="tab-ajuda" style="display:none">
<h2>Ajuda</h2>
<details class="fold"><summary>📲 App no Brave, notificações e ajuda</summary>
<div id="appCard">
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
<h3>Conectar o Google Drive</h3>
<p>Use o <b>assistente fácil</b> na aba <b>Google Drive</b>: ele mostra 4 passos com links diretos para criar sua chave gratuita no Google Cloud (uma única vez), você cola o ID e a chave secreta só no painel, autoriza na tela do Google e cola de volta o endereço da página final. Não precisa instalar nada no computador nem usar terminal. A chave compartilhada antiga do rclone bateu o limite de login do Google, por isso a chave precisa ser sua. Nunca envie senha, chave ou código no chat nem para ninguém.</p>
<h3>Hora certa e nome dos arquivos</h3>
<p>O Umbrel roda em horário universal (UTC), que é 3 horas na frente do horário daqui. Por isso, antes, os vídeos saíam nomeados 3 horas adiantados. Agora o painel usa o <b>fuso horário</b> das Configurações (padrão <b>America/Sao_Paulo</b>) nos nomes das gravações 24 horas, dos vídeos e fotos de alerta, nos horários exibidos e nas pastas do Google Drive. Confira a hora atual do painel na barra vermelha, no topo. Vídeo e foto de alerta levam o nome da câmera no arquivo (ex.: <code>entrada_2026-12-26_12-29-38-pessoa.mp4</code>); dá para desligar em Configurações. Os arquivos antigos <b>não foram renomeados</b> — continuam tocando normalmente —, mas o horário exibido deles já aparece corrigido.</p>
<h3>Segurança</h3>
<p>Use este painel só na rede de casa ou pelo Tailscale. Não abra portas do roteador para ele nem para as câmeras.</p>
<h3>Zona de alerta e monitoramento (v1.7.0)</h3>
<p>Em cada câmera, <b>Zona de alerta</b>: toque na foto para marcar os cantos da área (3 ou mais pontos) e salve. Com a zona ligada, só alerta se qualquer parte da pessoa/carro/animal tocar a área. Em <b>Monitoramento</b> ficam horário de vigia, câmera tampada/virada, pessoa parada muito tempo, foto antes/depois e gravar clipe só na zona. Nas Configurações ficam os liga/desliga gerais: seguir pessoa entre câmeras, resumo do dia e <b>só pessoa desconhecida</b> — atenção: <b>não há reconhecimento facial</b>; com essa opção ligada, <b>toda</b> pessoa é tratada como desconhecida. Desligar qualquer opção não apaga o que você configurou.</p>
</div></details>
</section>
</main>

<div id="live"><button class="act" style="right:110px" onclick="liveFullscreen()">⛶ Tela cheia</button><button class="act danger" onclick="closeLive()">Fechar ✕</button><img id="liveImg" alt="Ao vivo"></div>
<div id="toast" onclick="this.style.display='none';tab('eventos')"></div>

<script>
let cameras=[], settings={}, setupNeeded=false, camOnline={}, camState={}, zonePts={};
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
function applyDark(){
  const mode=settings.dark_mode||'auto';
  const h=new Date().getHours();
  const dark=mode==='on'||(mode==='auto'&&(h>=18||h<6));
  document.body.classList.toggle('dark',dark);
  const b=$('darkBtn');
  if(b)b.textContent=mode==='auto'?'🌙 Auto':(mode==='on'?'🌙 Ligado':'☀️ Desligado');
}
async function cycleDark(){
  const order=['auto','on','off'];
  const next=order[(order.indexOf(settings.dark_mode||'auto')+1)%3];
  try{settings=await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({dark_mode:next})});}catch(e){}
  applyDark();
}
setInterval(applyDark,60000);
async function shareCam(id){const c=cameras.find(x=>x.id===id);const t='Câmera '+(c?c.name:id);if(navigator.share){try{await navigator.share({title:t,text:t,url:location.href})}catch(e){}}else{try{await navigator.clipboard.writeText(location.href);alert('Link copiado')}catch(e){alert(location.href)}}}
function camStatus(c){
  if(!c.configured)return['none','não cadastrada'];
  if(camState[c.id]&&camState[c.id].tamper)return['tamper','tampada/virada?'];
  if(camOnline[c.id]===false)return['off','fora do ar'];
  if(camOnline[c.id]===true)return['on','online'];
  return['none','conferindo…'];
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
  $('camGrid').innerHTML=cameras.map(c=>{const st=camStatus(c);return `
  <div class="card camcard ${st[0]}">
    <div class="camhead"><span>📶</span><h3>${esc(c.name)} ${st[0]==='off'?'⛔':''}</h3><small>${st[1]}</small><button title="Compartilhar" onclick="shareCam(${c.id})">↗</button><button title="Ajustes" onclick="document.getElementById('edit-${c.id}').open=true;document.getElementById('edit-${c.id}').scrollIntoView({behavior:'smooth'})">⚙️</button></div>
    <div class="camview"><img class="snap" id="snap-${c.id}" alt="" ${c.configured?`src="/api/cameras/${c.id}/snapshot.jpg?t=${Date.now()}" onerror="this.style.display='none'"`:''}><button class="playbig" title="Ao vivo" onclick="openLive(${c.id})">▶</button></div>
    <div class="camactions"><button onclick="tab('eventos')"><span>🔔</span>Alertas</button><button onclick="tab('drive')"><span>☁️</span>Nuvem</button><button onclick="document.getElementById('zone-${c.id}').open=true;document.getElementById('zone-${c.id}').scrollIntoView({behavior:'smooth'})"><span>🤖</span>Recursos IA</button><button onclick="tab('gravacoes')"><span>🎞️</span>Reprodução</button></div>
    <div class="cambody">
    <p><small>${c.configured?'Cadastrada':'Ainda não cadastrada'} •
    Alerta ${c.alert?'ligado':'desligado'} • Detecta: ${[c.detect_person?'pessoa':null,c.detect_vehicle?'carro':null,c.detect_animal?'animal':null].filter(Boolean).join(', ')||'nada'} • Grava evento ${c.rec_event?'sim':'não'} • 24h ${c.rec24?'ligado':'desligado'}${c.host?' • IP '+esc(c.host):''}</small></p>
    ${c.ip_notice?`<div class="banner">🔎 ${esc(c.ip_notice)}</div>`:''}
    ${st[0]==='tamper'?'<div class="banner">⚠️ Câmera tampada ou virada? O quadro está escuro ou sem variação.</div>':''}
    <div class="row">
      <button class="act" onclick="openLive(${c.id})">▶ Ao vivo</button>
      <button class="act alt" onclick="testSnap(${c.id})">Testar foto</button>
      ${c.configured?`<button class="act alt" onclick="rediscoverNow(${c.id})">Procurar câmera agora</button>`:''}
    </div>
    ${c.path_mode==='mjpeg'?`
    <details class="fold" id="mjpeg-${c.id}" ontoggle="if(this.open)mjpegLoad(${c.id})"><summary>🎛️ Controles da câmera antiga (Netwave)</summary>
      ${switchRow('Controles ligados','mjpegon-'+c.id,c.mjpeg_controls)}
      <p><small>Desligar os controles não apaga nada: só impede girar/ajustar por aqui. Esta câmera não tem áudio e a imagem é 320×240 ou 640×480.</small></p>
      <div class="row">
        <button class="act alt" onclick="mjpegCtl(${c.id},'left')">⬅️</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'up')">⬆️</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'center')">🎯 Centro</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'down')">⬇️</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'right')">➡️</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'stop')">⏹️ Parar</button>
      </div>
      <div class="row">
        <button class="act alt" onclick="mjpegCtl(${c.id},'patrol_h')">↔️ Patrulha horizontal</button>
        <button class="act alt" onclick="mjpegCtl(${c.id},'patrol_v')">↕️ Patrulha vertical</button>
      </div>
      <label>Posição salva (1 a 8)</label>
      <div class="row"><select id="mjpreset-${c.id}">${[1,2,3,4,5,6,7,8].map(n=>`<option value="${n}">${n}</option>`).join('')}</select>
      <button class="act alt" onclick="mjpegCtl(${c.id},'preset_set',Number($('mjpreset-${c.id}').value))">💾 Salvar aqui</button>
      <button class="act alt" onclick="mjpegCtl(${c.id},'preset_go',Number($('mjpreset-${c.id}').value))">▶ Ir</button></div>
      <label>Resolução</label>
      <select id="mjres-${c.id}" onchange="mjpegCtl(${c.id},'resolution',Number(this.value))">
        <option value="8">320×240 (leve)</option><option value="32">640×480</option></select>
      <label>Brilho</label><input id="mjbright-${c.id}" type="range" min="0" max="255" value="100" onchange="mjpegCtl(${c.id},'brightness',Number(this.value))">
      <label>Contraste</label><input id="mjcontrast-${c.id}" type="range" min="0" max="6" value="4" onchange="mjpegCtl(${c.id},'contrast',Number(this.value))">
      <label>Modo de imagem</label>
      <select id="mjmode-${c.id}" onchange="mjpegCtl(${c.id},'mode',Number(this.value))">
        <option value="0">50 Hz (interno)</option><option value="1">60 Hz (interno)</option><option value="2">Externo</option></select>
      <label>Virar imagem</label>
      <select id="mjflip-${c.id}" onchange="mjpegCtl(${c.id},'flip',Number(this.value))">
        <option value="0">Normal</option><option value="1">Virada</option><option value="2">Espelhada</option><option value="3">Virada + espelhada</option></select>
      <label>Quadros por segundo do vídeo</label>
      <select id="mjfps-${c.id}" onchange="mjpegCtl(${c.id},'fps',Number(this.value))">
        ${[[0,'Máximo'],[20,'20'],[15,'15'],[10,'10'],[5,'5'],[2,'2'],[1,'1']].map(o=>`<option value="${o[0]}" ${c.mjpeg_fps===o[0]?'selected':''}>${o[1]}</option>`).join('')}</select>
      <label>LED da câmera</label>
      <select id="mjled-${c.id}" onchange="mjpegCtl(${c.id},'led',Number(this.value))">
        <option value="0">Piscando (padrão)</option><option value="1">Ligado</option><option value="2">Desligado</option></select>
      ${switchRow('Alarme de movimento da própria câmera','mjmotion-'+c.id,false)}
      <label>Sensibilidade do movimento (0 = mais sensível, 9 = menos)</label>
      <input id="mjmotionsens-${c.id}" type="number" min="0" max="9" value="5" onchange="mjpegCtl(${c.id},'motion_sensitivity',Number(this.value))">
      ${switchRow('Alarme de som da própria câmera','mjsound-'+c.id,false)}
      <label>Sensibilidade do som (0 a 9)</label>
      <input id="mjsoundsens-${c.id}" type="number" min="0" max="9" value="0" onchange="mjpegCtl(${c.id},'sound_sensitivity',Number(this.value))">
      <p><small>O alarme da própria câmera é dela (foto por e-mail/FTP dela, se configurado nela). O alerta de pessoa do Cam D é o interruptor em Editar câmera.</small></p>
      <div class="row"><button class="act alt" onclick="mjpegLoad(${c.id})">🔄 Atualizar estado</button>
      <button class="act alt" onclick="mjpegReboot(${c.id})">🔁 Reiniciar câmera</button></div>
      <p id="mjmsg-${c.id}"></p>
    </details>`:''}
    <details class="fold" id="zone-${c.id}" ontoggle="if(this.open)initZone(${c.id})"><summary>🎯 Zona de alerta ${c.zone_enabled?'(ligada)':'(desligada)'}</summary>
      <p><small>Toque na foto para marcar os cantos da área (3 ou mais pontos). Com a zona ligada, só alerta se <b>qualquer parte</b> da pessoa, carro ou animal tocar a área. Sem zona ou desligada, alerta como antes.</small></p>
      <div class="zonewrap"><img id="zoneimg-${c.id}" alt="" ${c.configured?`src="/api/cameras/${c.id}/snapshot.jpg?t=${Date.now()}"`:''}><canvas id="zonecv-${c.id}"></canvas></div>
      ${switchRow('Zona de alerta ligada','zoneon-'+c.id,c.zone_enabled)}
      <div class="row"><button class="act alt" onclick="zoneUndo(${c.id})">↩ Desfazer ponto</button>
      <button class="act alt" onclick="zoneClear(${c.id})">Limpar</button>
      <button class="act" onclick="saveZone(${c.id})">Salvar zona</button></div>
      <p id="zonemsg-${c.id}"></p>
    </details>
    <details class="fold"><summary>👁️ Monitoramento desta câmera</summary>
      ${switchRow('Horário de vigia (fora dele não alerta)','watchon-'+c.id,c.watch_enabled)}
      <label>Começa às</label><input id="watchstart-${c.id}" type="time" value="${esc(c.watch_start||'22:00')}">
      <label>Termina às</label><input id="watchend-${c.id}" type="time" value="${esc(c.watch_end||'06:00')}">
      ${switchRow('Avisar se a câmera for tampada ou virada','montamper-'+c.id,c.mon_tamper)}
      ${switchRow('Avisar se a pessoa ficar parada muito tempo','monloiter-'+c.id,c.mon_loiter)}
      <label>Parada por mais de (segundos)</label><input id="loitersec-${c.id}" type="number" min="15" max="3600" value="${c.mon_loiter_seconds||120}">
      ${switchRow('Foto antes e depois do alerta','monba-'+c.id,c.mon_before_after)}
      ${switchRow('Gravar clipe só quando entrar na zona','monreczone-'+c.id,c.mon_record_zone_only)}
      <p><small>Desligar não apaga o que você configurou. O horário de vigia pode atravessar a meia-noite (ex.: 22:00 até 06:00).</small></p>
      <p><button class="act" onclick="saveMonitoring(${c.id})">Salvar monitoramento</button></p>
      <p id="monmsg-${c.id}"></p>
    </details>
    <details class="fold" id="edit-${c.id}"><summary><b>Editar câmera e opções</b></summary>
      <label>Nome do local</label><input id="name-${c.id}" value="${esc(c.name)}">
      <label>IP da câmera (só o número, ex.: 192.168.0.25)</label><input id="host-${c.id}" value="${esc(c.host)}" placeholder="192.168.0.25">
      <label>Porta</label><input id="port-${c.id}" type="number" value="${c.port}">
      <label>Usuário</label><input id="user-${c.id}" value="${esc(c.username)}">
      <label>Senha da câmera ${c.has_password?'(já salva; deixe em branco para manter)':'(na Netwave após reset, pode ser vazia)'}</label>
      <input id="pass-${c.id}" type="password" autocomplete="new-password">
      ${switchRow('Senha vazia (apagar a senha salva)','clearpass-'+c.id,false)}
      <label>Caminho do vídeo</label>
      <select id="path-${c.id}">
        <option value="auto" ${c.path_mode==='auto'?'selected':''}>Automático (segue a qualidade)</option>
        <option value="/onvif2" ${c.path_mode==='/onvif2'?'selected':''}>/onvif2 — vídeo leve</option>
        <option value="/onvif1" ${c.path_mode==='/onvif1'?'selected':''}>/onvif1 — vídeo principal</option>
        <option value="custom" ${c.path_mode==='custom'?'selected':''}>Personalizado</option>
        <option value="mjpeg" ${c.path_mode==='mjpeg'?'selected':''}>Câmera antiga MJPEG (Netwave/Foscam, porta 80)</option>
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
    </div>
  </div>`;}).join('');
  renderMap();
}
function renderMap(){
  const el=$('houseMap');if(!el)return;
  el.innerHTML=cameras.map((c,i)=>{
    const x=c.map_x>=0?c.map_x*100:12+i*19, y=c.map_y>=0?c.map_y*100:50;
    return `<button class="mapdot" data-cam="${c.id}" style="left:${x}%;top:${y}%">📹 ${esc(c.name)}</button>`;
  }).join('');
  el.querySelectorAll('.mapdot').forEach(dot=>{
    let moved=false;
    dot.addEventListener('pointerdown',e=>{
      moved=false;dot.setPointerCapture(e.pointerId);
      const move=ev=>{
        const r=el.getBoundingClientRect();
        const x=Math.min(100,Math.max(0,(ev.clientX-r.left)/r.width*100));
        const y=Math.min(100,Math.max(0,(ev.clientY-r.top)/r.height*100));
        if(Math.abs(x-parseFloat(dot.style.left))>1||Math.abs(y-parseFloat(dot.style.top))>1)moved=true;
        dot.style.left=x+'%';dot.style.top=y+'%';
      };
      const up=async()=>{
        dot.removeEventListener('pointermove',move);
        dot.removeEventListener('pointerup',up);
        if(moved){
          const id=Number(dot.dataset.cam);
          try{await api('/api/cameras/'+id+'/monitoring',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({map_x:parseFloat(dot.style.left)/100,map_y:parseFloat(dot.style.top)/100})});
          const c=cameras.find(k=>k.id===id);if(c){c.map_x=parseFloat(dot.style.left)/100;c.map_y=parseFloat(dot.style.top)/100;}}catch(err){}
        }else openLive(Number(dot.dataset.cam));
      };
      dot.addEventListener('pointermove',move);
      dot.addEventListener('pointerup',up);
    });
  });
}
function drawZone(id){
  const cv=$('zonecv-'+id);if(!cv)return;
  const r=cv.parentElement.getBoundingClientRect();
  cv.width=Math.max(300,r.width);cv.height=Math.max(170,r.height);
  const ctx=cv.getContext('2d');const pts=zonePts[id]||[];
  ctx.clearRect(0,0,cv.width,cv.height);
  if(pts.length){
    ctx.beginPath();
    pts.forEach((p,i)=>i?ctx.lineTo(p[0]*cv.width,p[1]*cv.height):ctx.moveTo(p[0]*cv.width,p[1]*cv.height));
    if(pts.length>=3){ctx.closePath();ctx.fillStyle='rgba(255,193,7,.30)';ctx.fill();}
    ctx.strokeStyle='#ffc107';ctx.lineWidth=3;ctx.stroke();
    pts.forEach(p=>{ctx.beginPath();ctx.arc(p[0]*cv.width,p[1]*cv.height,7,0,7);ctx.fillStyle='#ffc107';ctx.fill();});
  }
  const m=$('zonemsg-'+id);
  if(m&&!m.dataset.saved)m.textContent=pts.length?pts.length+' ponto(s) marcados'+(pts.length<3?' — marque pelo menos 3.':' — toque em Salvar zona.'):'Nenhum ponto: toque na foto para marcar a área.';
}
function initZone(id){
  const c=cameras.find(k=>k.id===id);
  zonePts[id]=(c&&c.zone_points?c.zone_points:[]).map(p=>[p[0],p[1]]);
  const cv=$('zonecv-'+id);
  if(cv&&!cv.dataset.bound){
    cv.dataset.bound='1';
    cv.addEventListener('pointerdown',e=>{
      const r=cv.getBoundingClientRect();
      zonePts[id]=zonePts[id]||[];
      if(zonePts[id].length>=20)return;
      zonePts[id].push([Math.round((e.clientX-r.left)/r.width*10000)/10000,
                        Math.round((e.clientY-r.top)/r.height*10000)/10000]);
      const m=$('zonemsg-'+id);if(m)delete m.dataset.saved;
      drawZone(id);
    });
  }
  setTimeout(()=>drawZone(id),60);
}
function zoneUndo(id){(zonePts[id]||[]).pop();drawZone(id);}
function zoneClear(id){zonePts[id]=[];drawZone(id);}
async function saveZone(id){
  try{
    const c=await api('/api/cameras/'+id+'/zone',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({zone_enabled:$('zoneon-'+id).checked,zone_points:zonePts[id]||[]})});
    const i=cameras.findIndex(k=>k.id===id);if(i>=0)cameras[i]=c;
    const m=$('zonemsg-'+id);m.dataset.saved='1';
    m.textContent='Zona salva ✅ '+(c.zone_enabled?'Ligada: só alerta dentro da área.':'Desligada: alerta como antes (a área fica guardada).');
  }catch(e){$('zonemsg-'+id).textContent='⚠ '+e.message;}
}
async function saveMonitoring(id){
  try{
    const c=await api('/api/cameras/'+id+'/monitoring',{method:'POST',headers:{'Content-Type':'application/json'},
      body:JSON.stringify({watch_enabled:$('watchon-'+id).checked,watch_start:$('watchstart-'+id).value,
        watch_end:$('watchend-'+id).value,mon_tamper:$('montamper-'+id).checked,
        mon_loiter:$('monloiter-'+id).checked,mon_loiter_seconds:Number($('loitersec-'+id).value),
        mon_before_after:$('monba-'+id).checked,mon_record_zone_only:$('monreczone-'+id).checked})});
    const i=cameras.findIndex(k=>k.id===id);if(i>=0)cameras[i]=c;
    $('monmsg-'+id).textContent='Monitoramento salvo ✅';
  }catch(e){$('monmsg-'+id).textContent='⚠ '+e.message;}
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
    password:$('pass-'+id).value,clear_password:$('clearpass-'+id).checked};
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
function mjpegApply(id,st){
  if(!st||!st.ok)return;
  const set=(k,v)=>{const el=$(k+'-'+id);if(el)el.value=v;};
  set('mjres',st.resolution);set('mjbright',st.brightness);
  set('mjcontrast',st.contrast);set('mjmode',st.mode);set('mjflip',st.flip);
  set('mjfps',st.fps);set('mjled',st.led_mode);
  set('mjmotionsens',st.motion_sensitivity);set('mjsoundsens',st.sound_sensitivity);
  const mo=$('mjmotion-'+id);if(mo)mo.checked=!!st.motion_armed;
  const so=$('mjsound-'+id);if(so)so.checked=!!st.sound_armed;
}
function mjpegBind(id){
  const on=$('mjpegon-'+id);
  if(on&&!on.dataset.bound){on.dataset.bound='1';
    on.onchange=async()=>{try{await api('/api/cameras/'+id,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({mjpeg_controls:on.checked})});
      $('mjmsg-'+id).textContent=on.checked?'Controles ligados ✅':'Controles desligados (nada foi apagado).';
      const c=cameras.find(k=>k.id===id);if(c)c.mjpeg_controls=on.checked;
    }catch(e){$('mjmsg-'+id).textContent='⚠ '+e.message;}};}
  const mo=$('mjmotion-'+id);
  if(mo&&!mo.dataset.bound){mo.dataset.bound='1';mo.onchange=()=>mjpegCtl(id,'motion_armed',mo.checked);}
  const so=$('mjsound-'+id);
  if(so&&!so.dataset.bound){so.dataset.bound='1';so.onchange=()=>mjpegCtl(id,'sound_armed',so.checked);}
}
async function mjpegLoad(id){
  mjpegBind(id);
  try{const st=await api('/api/cameras/'+id+'/mjpeg-status');
    if(st.ok){mjpegApply(id,st);$('mjmsg-'+id).textContent='Estado lido da câmera ✅';}
    else $('mjmsg-'+id).textContent='⚠ '+(st.message||'sem resposta');
  }catch(e){$('mjmsg-'+id).textContent='⚠ '+e.message;}
}
async function mjpegCtl(id,action,value,confirm){
  const m=$('mjmsg-'+id);if(m)m.textContent='Enviando…';
  try{const r=await api('/api/cameras/'+id+'/mjpeg-control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:action,value:value,confirm:!!confirm})});
    if(m)m.textContent=(r.ok?'✅ ':'⚠ ')+(r.message||'');
    if(r.status)mjpegApply(id,r.status);
    if(action==='fps'){const c=cameras.find(k=>k.id===id);if(c)c.mjpeg_fps=value;}
  }catch(e){if(m)m.textContent='⚠ '+e.message;}
}
function mjpegReboot(id){
  if(confirm('Reiniciar esta câmera agora? Ela some por cerca de 1 minuto.'))mjpegCtl(id,'reboot',null,true);
}
async function addCamera(){
  try{const c=await api('/api/cameras/new',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:'Nova câmera'})});
    await loadAll(true);
    const el=document.getElementById('edit-'+c.id);
    if(el){el.open=true;el.scrollIntoView({behavior:'smooth'});}
    alert('Câmera adicionada. Preencha IP, porta, usuário, senha e o caminho do vídeo, depois Salvar câmera.');
  }catch(e){alert(e.message);}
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
const KIND_ICON={pessoa:'🧍',carro:'🚗',animal:'🐶',camera:'⚠️'};
async function loadEvents(){
  const f=$('eventFilter')?$('eventFilter').value:'';
  const rows=await api('/api/events'+(f?'?kind='+f:''));
  $('events').innerHTML=rows.length?rows.map((e,i)=>`
    <div class="card"><b>${KIND_ICON[e.kind]||''} ${esc(e.label||'Pessoa')}</b>${e.confidence?' • confiança '+Math.round(e.confidence*100)+'%':''}<br>
    <b>${esc(e.camera)}</b> • ${esc(e.created_at.replace('T',' '))}
    ${e.note?`<p>📌 ${esc(e.note)}</p>`:''}
    ${e.related&&e.related.length?`<p><small>👣 Seguindo entre câmeras: ${e.related.map(r=>esc(r.camera)+' ('+r.seconds_before+'s antes)').join(' → ')} → ${esc(e.camera)}</small></p>`:''}
    ${e.snapshot?`<p><img class="${i===0?'big':'snap'}" src="/api/file?path=${encodeURIComponent(e.snapshot)}"></p>`:''}
    ${(e.snapshot_before||e.snapshot_after)?`<div class="ba">
      ${e.snapshot_before?`<div><small>Antes</small><img src="/api/file?path=${encodeURIComponent(e.snapshot_before)}"></div>`:'<div></div>'}
      ${e.snapshot_after?`<div><small>Depois</small><img src="/api/file?path=${encodeURIComponent(e.snapshot_after)}"></div>`:'<div></div>'}
    </div>`:''}
    <p><small>Drive: ${esc(e.drive_status)}${e.drive_error?' — '+esc(e.drive_error):''}</small></p>
    ${e.clip?`<div class="row">
      <a href="/api/file?path=${encodeURIComponent(e.clip)}"><button class="act">▶ Ver clipe</button></a>
      <a href="/api/file?path=${encodeURIComponent(e.clip)}&download=1"><button class="act alt">Baixar</button></a>
      <button class="act alt" onclick="protect('${e.clip}',${e.protected?'false':'true'})">${e.protected?'🔒 Protegido (toque p/ liberar)':'Proteger clipe'}</button>
    </div>`:('<p><small>Clipe ainda sendo montado ou gravação de evento desligada.</small></p>')}
    </div>`).join(''):'<div class="card">Nenhum alerta desse tipo ainda.</div>';
}
async function loadSummary(){
  try{
    const r=await api('/api/summary/today');
    const kinds=Object.entries(r.by_kind).map(([k,v])=>(KIND_ICON[k]||'')+' '+k+': '+v).join(' • ')||'nenhum alerta';
    const cams=Object.entries(r.by_camera).map(([k,v])=>esc(k)+': '+v).join(' • ');
    $('summaryBox').innerHTML=`<p><b>${esc(r.date)}</b> — ${r.total} alerta(s)${r.first?' • primeiro '+esc(r.first.slice(11,16))+' • último '+esc(r.last.slice(11,16)):''}</p>
    <p>${kinds}</p>${cams?`<p><small>${cams}</small></p>`:''}
    ${r.video&&r.video.path?`<p><a href="/api/file?path=${encodeURIComponent(r.video.path)}"><button class="act">▶ Ver vídeo curto do dia</button></a></p>`:''}
    ${r.video&&r.video.running?'<p><small>Montando o vídeo curto…</small></p>':''}
    ${r.video&&r.video.error?`<p><small>⚠ ${esc(r.video.error)}</small></p>`:''}`;
  }catch(e){$('summaryBox').textContent='⚠ '+e.message;}
}
async function makeSummaryVideo(){
  try{
    const r=await api('/api/summary/video',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
    $('summaryMsg').textContent=r.message;
    setTimeout(loadSummary,6000);
  }catch(e){$('summaryMsg').textContent='⚠ '+e.message;}
}
async function loadRecordings(){
  const [rows,status]=await Promise.all([api('/api/recordings'),api('/api/status')]);
  const d=status.disk;
  $('diskInfo').innerHTML=`Gravações usando <b>${d.recordings_gb} GB</b> de um limite de <b>${d.limit_gb} GB</b>. Espaço livre no disco: ${d.disk_free_gb} GB.${d.warning?' <b>⚠ Espaço acabando!</b>':''}`;
  const today=new Date().toISOString().slice(0,10);
  const ticks=rows.filter(r=>r.modified.slice(0,10)===today).map(r=>{
    const h=Number(r.modified.slice(11,13)),m=Number(r.modified.slice(14,16));
    const left=((h*60+m)/1440*100).toFixed(1);
    return `<span class="tick ${r.kind==='evento'?'ev':''}" style="left:${left}%" title="${esc(r.camera)} ${esc(r.modified.slice(11,16))}"></span>`;
  }).join('');
  $('timeline').innerHTML=ticks+'<small style="left:2%">00h</small><small style="left:25%">06h</small><small style="left:50%">12h</small><small style="left:75%">18h</small><small style="left:97%">23h</small>';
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
    <label>Fuso horário (nomes dos arquivos e horários exibidos)</label><input id="s-timezone" type="text" value="${esc(s.timezone||'America/Sao_Paulo')}" placeholder="America/Sao_Paulo">
    <p><small>O Umbrel roda em horário universal (UTC), 3 horas na frente do seu. Este fuso corrige nomes de gravações, alertas, fotos e pastas do Drive. Padrão: <b>America/Sao_Paulo</b>. Outros exemplos: America/Fortaleza, America/Manaus, America/Rio_Branco. Se digitar errado, nada é salvo e aparece o motivo aqui embaixo.</small></p>
    ${switchRow('Nome da câmera no vídeo e na foto de alerta (ex.: entrada_2026-12-26_12-29-38-pessoa.mp4)','s-alertname',s.alert_name_camera)}
    <h3>👁️ Monitoramento (geral)</h3>
    ${switchRow('Seguir pessoa entre câmeras (mostra onde ela foi vista antes)','s-follow',s.mon_follow_person)}
    <label>Janela para ligar os alertas entre câmeras (segundos)</label><input id="s-follow-window" type="number" min="30" max="3600" value="${s.mon_follow_window_seconds||300}">
    ${switchRow('Avisar câmera tampada ou virada','s-tamper',s.mon_tamper)}
    ${switchRow('Resumo do dia (com vídeo curto sob demanda)','s-summary',s.mon_daily_summary)}
    ${switchRow('Só pessoa desconhecida','s-unknown',s.mon_unknown_only)}
    <p><small>⚠️ <b>Não há reconhecimento facial.</b> Com “só pessoa desconhecida” ligado, <b>toda</b> pessoa é tratada como desconhecida (o alerta diz “Pessoa desconhecida”).</small></p>
    ${switchRow('Foto antes e depois do alerta','s-beforeafter',s.mon_before_after)}
    <p><small>Por câmera (na aba Câmeras): zona de alerta, horário de vigia, pessoa parada muito tempo e gravar clipe só na zona. Desligar não apaga a configuração.</small></p>
    <label>Tema escuro</label>
    <select id="s-dark">
      <option value="auto" ${s.dark_mode==='auto'?'selected':''}>Automático (escuro à noite, 18h–6h)</option>
      <option value="on" ${s.dark_mode==='on'?'selected':''}>Sempre ligado</option>
      <option value="off" ${s.dark_mode==='off'?'selected':''}>Desligado</option>
    </select>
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
    <p><small>O nome do clipe enviado já diz a câmera, a data/hora e o tipo (ex.: entrada_2026-12-26_12-29-38-pessoa.mp4), e a pasta do dia usa o fuso das Configurações.</small></p>
    <label>Nome do remote no rclone</label><input id="d-remote" value="${esc(d.drive_remote)}">
    <label>Pasta no Google Drive</label><input id="d-folder" value="${esc(d.drive_folder)}">
    ${switchRow('Ver vídeos do Drive no app do celular','d-browse',d.drive_browse_enabled)}
    <label>Máximo de vídeos do Drive listados no app</label><input id="d-browse-limit" type="number" min="1" max="1000" value="${d.drive_browse_limit}">
    ${switchRow('Apagar a cópia local depois de enviar (clipes protegidos ficam)','d-dellocal',d.drive_delete_local_after)}
    <label>Apagar do Drive após quantos dias (0 = nunca)</label><input id="d-retention" type="number" value="${d.drive_retention_days}">
    <p><button class="act" onclick="saveDriveSettings()">Salvar opções do Drive</button></p>`;
}
async function saveSettings(){
  try{
    settings=await api('/api/settings',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({
      storage_limit_gb:Number($('s-limit').value),auto_delete_old:$('s-autodel').checked,
      space_warning:$('s-warn').checked,seconds_before:Number($('s-before').value),
      seconds_after:Number($('s-after').value),detection_fps:Number($('s-fps').value),
      max_detection_cameras:Number($('s-maxdet').value),event_cooldown_seconds:Number($('s-cooldown').value),
      events_per_day_estimate:Number($('s-eventsday').value),
      timezone:$('s-timezone').value.trim(),alert_name_camera:$('s-alertname').checked,
      auto_rediscover:$('s-rediscover').checked,
      rediscover_interval_minutes:Number($('s-rediscover-min').value),
      mon_follow_person:$('s-follow').checked,
      mon_follow_window_seconds:Number($('s-follow-window').value),
      mon_tamper:$('s-tamper').checked,mon_daily_summary:$('s-summary').checked,
      mon_unknown_only:$('s-unknown').checked,
      mon_before_after:$('s-beforeafter').checked,
      dark_mode:$('s-dark').value})});
    $('settingsMsg').textContent='Salvo ✅'; applyDark(); loadStatus();
  }catch(e){$('settingsMsg').textContent='⚠ '+e.message;}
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

async function loadStatus(){
  const st=await api('/api/status');
  camOnline=st.cameras_online||{};camState=st.camera_state||{};
  renderCameras();
  if(st.detection_model){$('modelState').innerHTML='<b>Modelo de detecção:</b> '+esc(st.detection_model.message);}
  $('statusLine').textContent=`v${st.version} • ${st.now_local||''} (${st.timezone||''}) • Gravações ${st.disk.recordings_gb}/${st.disk.limit_gb} GB • Drive ${st.rclone_configured?'configurado':'não configurado'}${st.detection_model&&!st.detection_model.available?' • ⚠ modelo indisponível (só pessoa)':''}${st.disk.warning?' • ⚠ espaço acabando':''}`;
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
  applyDark();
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
const NOTIFY_ICON={pessoa:'🧍',carro:'🚗',animal:'🐶'};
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
  if(['cameras','eventos','gravacoes','config','drive','ajuda'].includes(h))tab(h);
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
    for cam in get_cameras():
        ensure_detection_loop(cam["id"])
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
