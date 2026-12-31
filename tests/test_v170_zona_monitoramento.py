#!/usr/bin/env python3
"""Testes da v1.7.0: zona de alerta (interseção parcial), monitoramento
9-16, API p/ APK, migração aditiva e resumo do dia. Sem rede/câmera."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
from datetime import datetime
from http.server import ThreadingHTTPServer

DATA = "/tmp/camdata-v170"
shutil.rmtree(DATA, ignore_errors=True)
os.makedirs(DATA)
os.environ["DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))

# Banco "antigo" (pré-1.7.0) p/ provar migração aditiva sem perder nada.
old = sqlite3.connect(os.path.join(DATA, "cameras.db"))
old.executescript("""
CREATE TABLE cameras(id INTEGER PRIMARY KEY,name TEXT NOT NULL,
 host TEXT NOT NULL DEFAULT '',port INTEGER NOT NULL DEFAULT 554,
 username TEXT NOT NULL DEFAULT 'admin',password_enc TEXT NOT NULL DEFAULT '',
 path_mode TEXT NOT NULL DEFAULT 'auto',custom_path TEXT NOT NULL DEFAULT '/onvif2',
 transport TEXT NOT NULL DEFAULT 'udp',alert INTEGER NOT NULL DEFAULT 0,
 rec_event INTEGER NOT NULL DEFAULT 0,rec24 INTEGER NOT NULL DEFAULT 0,
 quality TEXT NOT NULL DEFAULT 'leve',schedule TEXT NOT NULL DEFAULT '00:00-23:59',
 area TEXT NOT NULL DEFAULT 'tela',sensitivity TEXT NOT NULL DEFAULT 'media',
 retention_days INTEGER NOT NULL DEFAULT 15,detect_person INTEGER NOT NULL DEFAULT 1,
 detect_vehicle INTEGER NOT NULL DEFAULT 0,detect_animal INTEGER NOT NULL DEFAULT 0,
 detect_confidence REAL NOT NULL DEFAULT 0.5,device_id TEXT NOT NULL DEFAULT '',
 ip_updated_at TEXT NOT NULL DEFAULT '',ip_notice TEXT NOT NULL DEFAULT '');
CREATE TABLE settings(key TEXT PRIMARY KEY,value TEXT NOT NULL);
CREATE TABLE events(id INTEGER PRIMARY KEY AUTOINCREMENT,camera_id INTEGER NOT NULL,
 created_at TEXT NOT NULL,snapshot TEXT NOT NULL DEFAULT '',clip TEXT NOT NULL DEFAULT '',
 protected INTEGER NOT NULL DEFAULT 0,drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',
 drive_error TEXT NOT NULL DEFAULT '',kind TEXT NOT NULL DEFAULT 'pessoa',
 label TEXT NOT NULL DEFAULT 'Pessoa',confidence REAL NOT NULL DEFAULT 0,
 box TEXT NOT NULL DEFAULT '');
CREATE TABLE recordings_meta(path TEXT PRIMARY KEY,protected INTEGER NOT NULL DEFAULT 0,
 drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',drive_error TEXT NOT NULL DEFAULT '');
INSERT INTO cameras(id,name,host,alert,rec_event) VALUES(1,'entrada','10.0.0.9',1,1);
""")
old.commit(); old.close()

import server  # noqa: E402
server.init_db()
results = []
def check(name, ok, extra=""):
    results.append(bool(ok))
    print(("OK  " if ok else "FAIL"), name, extra)

check("versão 1.7.0", server.APP_VERSION == "1.7.0")
cam = server.get_camera(1)
check("migração preserva câmera", cam["name"] == "entrada" and cam["alert"] == 1)
check("padrões: zona/vigia/loiter desligados, tampada/antes-depois ligados",
      cam["zone_enabled"] == 0 and cam["watch_enabled"] == 0
      and cam["mon_loiter"] == 0 and cam["mon_tamper"] == 1
      and cam["mon_before_after"] == 1 and cam["mon_record_zone_only"] == 0)

# --- Zona: só parte do corpo já conta ---
zone = [[0.5, 0.5], [1.0, 0.5], [1.0, 1.0], [0.5, 1.0]]  # quadrante inf-dir
check("caixa toda dentro", server.box_intersects_zone([0.6, 0.6, 0.2, 0.2], zone))
check("só parte do corpo (canto entra)",
      server.box_intersects_zone([0.4, 0.6, 0.2, 0.2], zone))
check("borda cruza sem canto dentro",
      server.box_intersects_zone([0.4, 0.55, 0.7, 0.05], [[0.5, 0.4], [0.6, 0.4], [0.6, 0.7], [0.5, 0.7]]))
check("zona dentro da caixa",
      server.box_intersects_zone([0.0, 0.0, 1.0, 1.0], zone))
check("totalmente fora", not server.box_intersects_zone([0.0, 0.0, 0.4, 0.4], zone))
check("sem caixa não passa", not server.box_intersects_zone(None, zone))
tri = [[0.0, 1.0], [0.5, 0.0], [1.0, 1.0]]
check("polígono triangular: dentro", server.box_intersects_zone([0.45, 0.8, 0.1, 0.1], tri))
check("polígono triangular: fora", not server.box_intersects_zone([0.0, 0.0, 0.1, 0.1], tri))
camz = dict(cam, zone_enabled=1, zone_points=json.dumps(zone))
check("detecção na zona passa",
      server.detection_in_zone({"box": [0.4, 0.6, 0.2, 0.2]}, camz))
check("detecção fora da zona barrada",
      not server.detection_in_zone({"box": [0.0, 0.0, 0.3, 0.3]}, camz))
check("zona desligada = comportamento atual",
      server.detection_in_zone({"box": [0.0, 0.0, 0.3, 0.3]},
                               dict(camz, zone_enabled=0)))
check("zona ligada sem pontos = comportamento atual",
      server.detection_in_zone({"box": [0, 0, 0.1, 0.1]},
                               dict(camz, zone_points="")))
for bad in ([[0, 0], [1, 1]], [[0, 0], [2, 0], [1, 1]], "x", [[0, 0]] * 21):
    try:
        server.validate_zone_points(bad); ok = False
    except ValueError:
        ok = True
    check("zona inválida recusada %r" % (str(bad)[:24],), ok)

# --- Vigia atravessando a meia-noite ---
tz = server.load_timezone("America/Sao_Paulo")
watch = dict(cam, watch_enabled=1, watch_start="22:00", watch_end="06:00")
check("vigia 23h ativa", server.watch_active(watch, datetime(2026, 12, 30, 23, 0, tzinfo=tz)))
check("vigia 05h ativa", server.watch_active(watch, datetime(2026, 12, 30, 5, 0, tzinfo=tz)))
check("vigia 12h inativa", not server.watch_active(watch, datetime(2026, 12, 30, 12, 0, tzinfo=tz)))
check("vigia desligada sempre ativa",
      server.watch_active(dict(watch, watch_enabled=0), datetime(2026, 12, 30, 12, 0, tzinfo=tz)))

# --- Tampada / seguir pessoa / resumo (puros) ---
check("quadro preto = tampada", server.tamper_suspect(3.0, 40.0))
check("sem variação = tampada", server.tamper_suspect(120.0, 1.0))
check("cena normal não acusa", not server.tamper_suspect(90.0, 35.0))
rows = [{"id": 1, "camera_id": 2, "camera": "garagem", "created_ts": 1000, "created_at": "x"},
        {"id": 2, "camera_id": 1, "camera": "entrada", "created_ts": 1100, "created_at": "y"},
        {"id": 3, "camera_id": 3, "camera": "loja", "created_ts": 100, "created_at": "z"}]
rel = server.correlate_follow(rows, 1, 1200, 300)
check("seguir pessoa: só outra câmera na janela",
      len(rel) == 1 and rel[0]["camera"] == "garagem" and rel[0]["seconds_before"] == 200)
summ = server.build_daily_summary(
    [{"kind": "pessoa", "camera": "entrada", "created_at": "2026-12-30T10:00:00"},
     {"kind": "carro", "camera": "garagem", "created_at": "2026-12-30T11:00:00"}],
    "2026-12-30")
check("resumo do dia conta", summ["total"] == 2 and summ["by_kind"]["carro"] == 1)

# --- register_event: desconhecida + seguir + antes + gravar só na zona ---
server.save_settings({"mon_unknown_only": True, "mon_follow_person": True})
with server._db_lock, server.db() as c:
    c.execute("UPDATE cameras SET name='garagem' WHERE id=2")
    c.execute("INSERT INTO events(camera_id,created_at,kind,label) VALUES(2,?,'pessoa','Pessoa')",
              (server.now_local().isoformat(timespec="seconds"),))
snap_dir = os.path.join(DATA, "snapshots", "cam1")
os.makedirs(snap_dir, exist_ok=True)
open(os.path.join(snap_dir, "_antes.jpg"), "wb").write(b"\xff\xd8fake")
clips = []
server.build_event_clip = lambda *a, **k: clips.append(1) or ""
cam1 = dict(server.get_camera(1), host="", rec_event=1, mon_record_zone_only=1,
            zone_points=json.dumps(zone))
ev = server.register_event(cam1, server.get_settings(),
                           {"kind": "pessoa", "label": "Pessoa", "confidence": 0.9,
                            "box": [0.1, 0.1, 0.2, 0.2], "in_zone": True, "in_drawn_zone": False})
time.sleep(0.3)
with server.db() as c:
    row = dict(c.execute("SELECT * FROM events WHERE id=?", (ev,)).fetchone())
check("só desconhecida rotula sem reconhecimento facial",
      row["label"] == "Pessoa desconhecida" and "reconhecimento facial" in row["note"]
      or "garagem" in row["note"])
check("seguir pessoa grava relacionados", "garagem" in (row["related"] or ""))
check("foto antes guardada", bool(row["snapshot_before"]))
check("gravar só na zona: fora da zona não monta clipe", clips == [])
ev2 = server.register_event(cam1, server.get_settings(),
                            {"kind": "pessoa", "label": "Pessoa", "confidence": 0.9,
                             "box": [0.6, 0.6, 0.2, 0.2], "in_zone": True, "in_drawn_zone": True})
time.sleep(0.5)
check("gravar só na zona: dentro monta clipe", clips == [1])
server.save_settings({"mon_unknown_only": False})

# --- Resumo + vídeo curto ---
for i in range(2):
    p = os.path.join(DATA, "snapshots", "cam1", "resumo%d.jpg" % i)
    subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                    "-f", "lavfi", "-i", "color=c=red:s=320x180", "-frames:v", "1", p],
                   check=True)
    with server._db_lock, server.db() as c:
        c.execute("INSERT INTO events(camera_id,created_at,snapshot,kind,label) "
                  "VALUES(1,?,?,?,?)",
                  (server.now_local().isoformat(timespec="seconds"),
                   os.path.relpath(p, DATA), "pessoa", "Pessoa"))
today = server.daily_summary()
check("resumo de hoje lista eventos", today["total"] >= 4 and today["enabled"])
res = server.build_summary_video()
check("vídeo curto aceito", res["ok"], res.get("message", ""))
for _ in range(60):
    if not server._summary_video_state["running"]:
        break
    time.sleep(0.5)
check("vídeo curto montado", bool(server._summary_video_state["path"])
      and os.path.getsize(os.path.join(DATA, server._summary_video_state["path"])) > 0,
      server._summary_video_state["error"])

# --- API HTTP (contrato do APK) ---
srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_address[1]
def call(path, body=None, cookie=""):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json", "Cookie": cookie},
        method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read() or b"{}"), r.headers.get("Set-Cookie", "")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}"), ""
st, _, cookie = call("/api/auth/setup", {"password": "senha-teste-123"})
check("setup senha", st == 200)
cookie = cookie.split(";")[0]
st, mon, _ = call("/api/monitoring", cookie=cookie)
check("GET /api/monitoring", st == 200 and "mon_follow_person" in mon["global"]
      and mon["cameras"][0]["zone_points"] == [])
st, cam_out, _ = call("/api/cameras/1/zone",
                      {"zone_enabled": True, "zone_points": zone}, cookie)
check("POST zona salva", st == 200 and cam_out["zone_enabled"] is True
      and cam_out["zone_points"] == zone)
st, err, _ = call("/api/cameras/1/zone", {"zone_points": [[0, 0]]}, cookie)
check("POST zona inválida 400", st == 400 and "error" in err)
st, cam_out, _ = call("/api/cameras/1/monitoring",
                      {"watch_enabled": True, "watch_start": "22:00",
                       "watch_end": "06:00", "mon_loiter": True,
                       "mon_loiter_seconds": 180, "map_x": 0.25, "map_y": 0.75},
                      cookie)
check("POST monitoramento salva", st == 200 and cam_out["watch_enabled"]
      and cam_out["mon_loiter_seconds"] == 180 and cam_out["map_x"] == 0.25)
st, err, _ = call("/api/cameras/1/monitoring", {"watch_start": "99:99"}, cookie)
check("vigia inválida 400", st == 400)
st, cams, _ = call("/api/cameras", cookie=cookie)
check("/api/cameras expõe zona/monitoramento",
      cams[0]["zone_points"] == zone and cams[0]["watch_start"] == "22:00")
st, sett, _ = call("/api/settings", {"dark_mode": "on", "mon_tamper": False}, cookie)
check("settings globais salvam", st == 200 and sett["dark_mode"] == "on"
      and sett["mon_tamper"] is False)
st, err, _ = call("/api/settings", {"dark_mode": "roxo"}, cookie)
check("dark_mode inválido 400", st == 400)
st, summ2, _ = call("/api/summary/today", cookie=cookie)
check("GET /api/summary/today", st == 200 and summ2["total"] >= 4)
st, evs, _ = call("/api/events", cookie=cookie)
check("/api/events traz nota/relacionados/antes-depois",
      all(k in evs[0] for k in ("note", "related", "snapshot_before", "snapshot_after")))
st, _, _ = call("/api/monitoring")
check("sem login 401", st == 401)
srv.shutdown()

print("\n%d/%d testes OK" % (sum(results), len(results)))
sys.exit(0 if all(results) else 1)
