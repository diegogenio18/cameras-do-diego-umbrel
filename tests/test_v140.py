#!/usr/bin/env python3
"""Testes da v1.4.0 (pessoa/carro/animal): migração aditiva, regras de
tipos/confiança, filtro do Drive, API, foto anotada, reserva HOG e o
modelo real nas imagens livres de tests/fixtures/ (ver ATRIBUICAO.md).
Sem câmera real e sem rede."""
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import threading
import time
import urllib.request
import http.cookiejar
from datetime import datetime, timedelta
from http.server import ThreadingHTTPServer

DATA = "/tmp/camdata-v140"
shutil.rmtree(DATA, ignore_errors=True)
os.makedirs(DATA)
os.environ["DATA_DIR"] = DATA

# Banco no formato antigo (v1.3.x), com dados do Diego, ANTES da migração.
old = sqlite3.connect(os.path.join(DATA, "cameras.db"))
old.executescript("""
CREATE TABLE cameras(
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, host TEXT NOT NULL DEFAULT '',
    port INTEGER NOT NULL DEFAULT 554, username TEXT NOT NULL DEFAULT 'admin',
    password_enc TEXT NOT NULL DEFAULT '', path_mode TEXT NOT NULL DEFAULT 'auto',
    custom_path TEXT NOT NULL DEFAULT '/onvif2',
    transport TEXT NOT NULL DEFAULT 'udp', alert INTEGER NOT NULL DEFAULT 0,
    rec_event INTEGER NOT NULL DEFAULT 0, rec24 INTEGER NOT NULL DEFAULT 0,
    quality TEXT NOT NULL DEFAULT 'leve',
    schedule TEXT NOT NULL DEFAULT '00:00-23:59',
    area TEXT NOT NULL DEFAULT 'tela', sensitivity TEXT NOT NULL DEFAULT 'media',
    retention_days INTEGER NOT NULL DEFAULT 15,
    device_id TEXT NOT NULL DEFAULT '', ip_updated_at TEXT NOT NULL DEFAULT '',
    ip_notice TEXT NOT NULL DEFAULT '');
CREATE TABLE settings(key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE events(
    id INTEGER PRIMARY KEY AUTOINCREMENT, camera_id INTEGER NOT NULL,
    created_at TEXT NOT NULL, snapshot TEXT NOT NULL DEFAULT '',
    clip TEXT NOT NULL DEFAULT '', protected INTEGER NOT NULL DEFAULT 0,
    drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',
    drive_error TEXT NOT NULL DEFAULT '');
CREATE TABLE recordings_meta(
    path TEXT PRIMARY KEY, protected INTEGER NOT NULL DEFAULT 0,
    drive_status TEXT NOT NULL DEFAULT 'nao-enfileirado',
    drive_error TEXT NOT NULL DEFAULT '');
INSERT INTO cameras(id,name,host,alert,rec_event) VALUES(1,'Frente','192.168.0.25',1,1);
INSERT INTO settings(key,value) VALUES('drive_enabled','true');
INSERT INTO settings(key,value) VALUES('drive_mode','"alertas"');
INSERT INTO events(camera_id,created_at,snapshot,clip)
    VALUES(1,'2026-12-24T10:00:00','snapshots/cam1/antiga.jpg',
           'events/cam1/2026-12-24_10-00-00.mp4');
""")
old.commit()
old.close()

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402

results = []


def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)


server.init_db()
check("versão é 1.4.0", server.APP_VERSION == "1.4.0", server.APP_VERSION)

cam1 = server.get_camera(1)
check("migração preserva câmera e padrões (só pessoa, 0.5)",
      cam1["name"] == "Frente" and cam1["host"] == "192.168.0.25"
      and cam1["detect_person"] == 1 and cam1["detect_vehicle"] == 0
      and cam1["detect_animal"] == 0
      and abs(cam1["detect_confidence"] - 0.5) < 1e-9, str(cam1))
check("migração preserva settings; drive_send_kinds padrão pessoa",
      server.get_settings()["drive_enabled"] is True
      and server.get_settings()["drive_send_kinds"] == "pessoa")
with server.db() as c:
    ev = dict(c.execute("SELECT * FROM events WHERE id=1").fetchone())
check("evento antigo vira pessoa/Pessoa, clipe preservado",
      ev["kind"] == "pessoa" and ev["label"] == "Pessoa"
      and ev["clip"].endswith("2026-12-24_10-00-00.mp4"), str(ev))
pub = server.public_camera(cam1)
check("public_camera expõe detect_* como bool/float",
      pub["detect_person"] is True and pub["detect_vehicle"] is False
      and pub["detect_animal"] is False and pub["detect_confidence"] == 0.5)

# --- Regras puras: mapa COCO, toggles, confiança ---------------------------
raw = [
    {"class_id": 1, "confidence": 0.9, "box": [0.1, 0.1, 0.2, 0.5]},
    {"class_id": 3, "confidence": 0.8, "box": [0.3, 0.4, 0.3, 0.2]},
    {"class_id": 4, "confidence": 0.7, "box": [0, 0, 0.1, 0.1]},
    {"class_id": 6, "confidence": 0.95, "box": [0, 0, 0.5, 0.5]},
    {"class_id": 8, "confidence": 0.6, "box": [0, 0, 0.5, 0.5]},
    {"class_id": 18, "confidence": 0.85, "box": [0.2, 0.2, 0.2, 0.2]},
    {"class_id": 23, "confidence": 0.55, "box": [0, 0, 0.2, 0.2]},
    {"class_id": 17, "confidence": 0.4, "box": [0, 0, 0.2, 0.2]},
    {"class_id": 62, "confidence": 0.99, "box": [0, 0, 0.2, 0.2]},  # cadeira
]
cam_all = {"detect_person": 1, "detect_vehicle": 1, "detect_animal": 1,
           "detect_confidence": 0.5, "area": "tela"}
dets = server.filter_detections(raw, cam_all)
labels = [d["label"] for d in dets]
check("mapa COCO completo, ordenado, sem classe fora da lista",
      labels == ["Ônibus", "Pessoa", "Cachorro", "Carro", "Moto",
                 "Caminhão", "Urso"], str(labels))
check("gato abaixo da confiança mínima fica fora", "Gato" not in labels)
cam_person = dict(cam_all, detect_vehicle=0, detect_animal=0)
check("só pessoa ligada: carro/animal não alertam",
      [d["kind"] for d in server.filter_detections(raw, cam_person)]
      == ["pessoa"])
cam_strict = dict(cam_all, detect_confidence=0.9)
check("confiança mínima alta filtra",
      [d["label"] for d in server.filter_detections(raw, cam_strict)]
      == ["Ônibus", "Pessoa"])

# --- Drive: quais tipos enviar ---------------------------------------------
for choice, expected in (("pessoa", [True, False, False]),
                         ("todos", [True, True, True]),
                         ("nenhum", [False, False, False])):
    got = [server.drive_kind_allowed(k, {"drive_send_kinds": choice})
           for k in ("pessoa", "carro", "animal")]
    check("drive_send_kinds=%s" % choice, got == expected, str(got))

server.save_settings({"drive_send_kinds": "todos"})
ids = {}
with server._db_lock, server.db() as c:
    for kind in ("pessoa", "carro", "animal"):
        cur = c.execute(
            "INSERT INTO events(camera_id,created_at,clip,kind,label) "
            "VALUES(1,'2026-12-25T10:00:00',?,?,?)",
            ("events/cam1/x-%s.mp4" % kind, kind, kind.title()))
        ids[kind] = cur.lastrowid
for kind in ids:
    server.maybe_enqueue_drive_event(ids[kind])
with server.db() as c:
    status = {r["kind"]: r["drive_status"] for r in c.execute(
        "SELECT kind,drive_status FROM events WHERE id>1")}
check("Drive 'todos': os 3 tipos enfileiram",
      all(v == "pendente" for v in status.values()), str(status))
server.save_settings({"drive_send_kinds": "pessoa"})
with server._db_lock, server.db() as c:
    c.execute("UPDATE events SET drive_status='nao-enfileirado' WHERE id>1")
for kind in ids:
    server.maybe_enqueue_drive_event(ids[kind])
with server.db() as c:
    status = {r["kind"]: r["drive_status"] for r in c.execute(
        "SELECT kind,drive_status FROM events WHERE id>1")}
check("Drive 'pessoa': só pessoa enfileira (padrão antigo)",
      status == {"pessoa": "pendente", "carro": "nao-enfileirado",
                 "animal": "nao-enfileirado"}, str(status))
server.save_settings({"drive_send_kinds": "invalido"})
check("drive_send_kinds inválido é ignorado",
      server.get_settings()["drive_send_kinds"] == "pessoa")

# --- register_event + nome do clipe -----------------------------------------
cam = dict(server.get_camera(1), host="", rec_event=0)
eid = server.register_event(
    cam, server.get_settings(),
    {"kind": "carro", "label": "Moto", "confidence": 0.77,
     "box": [0.1, 0.2, 0.3, 0.4]})
with server.db() as c:
    row = dict(c.execute("SELECT * FROM events WHERE id=?", (eid,)).fetchone())
check("register_event grava kind/label/confidence/box",
      row["kind"] == "carro" and row["label"] == "Moto"
      and abs(row["confidence"] - 0.77) < 1e-9
      and json.loads(row["box"]) == [0.1, 0.2, 0.3, 0.4], str(row))

if shutil.which("ffmpeg"):
    buf = os.path.join(DATA, "buffer", "cam1")
    os.makedirs(buf, exist_ok=True)
    now = datetime.now()
    seg = os.path.join(buf, (now - timedelta(seconds=5)).strftime(
        "%Y-%m-%d_%H-%M-%S.mp4"))
    subprocess.run(["ffmpeg", "-hide_banner", "-loglevel", "error", "-y",
                    "-f", "lavfi", "-i", "color=c=black:s=320x180:r=5",
                    "-t", "12", "-c:v", "libx264", seg], check=True)
    open(os.path.join(buf, (now + timedelta(seconds=20)).strftime(
        "%Y-%m-%d_%H-%M-%S.mp4")), "wb").close()  # segmento seguinte (aberto)
    clip = server.build_event_clip(
        cam, now, dict(server.get_settings(), seconds_before=5,
                       seconds_after=5), "animal")
    check("nome do clipe inclui o tipo (-animal.mp4)",
          clip.endswith("-animal.mp4") and os.path.isfile(
              os.path.join(DATA, clip)), clip)
else:
    print("SKIP clipe (sem ffmpeg)")

# --- API: câmera, eventos com filtro, status --------------------------------
os.environ["PANEL_PASSWORD"] = "senha-de-teste-123"
httpd = ThreadingHTTPServer(("127.0.0.1", 18766), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(
    urllib.request.HTTPCookieProcessor(jar))


def req(path, data=None):
    r = urllib.request.Request(
        "http://127.0.0.1:18766" + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json"})
    with opener.open(r, timeout=30) as resp:
        return json.loads(resp.read() or b"{}")


req("/api/auth/login", {"password": "senha-de-teste-123"})
saved = req("/api/cameras/1", {"detect_vehicle": True, "detect_animal": True,
                               "detect_confidence": 0.65})
check("API câmera aceita/devolve detect_*",
      saved["detect_vehicle"] is True and saved["detect_animal"] is True
      and saved["detect_person"] is True
      and abs(saved["detect_confidence"] - 0.65) < 1e-9, str(saved))
saved = req("/api/cameras/1", {"detect_confidence": 5})
check("API câmera limita confiança a 0.95",
      saved["detect_confidence"] == 0.95)
req("/api/cameras/1", {"detect_confidence": 0.5})
events = req("/api/events")
check("API eventos traz kind/label/confidence/box",
      all(k in events[0] for k in ("kind", "label", "confidence", "box"))
      and isinstance(events[0]["box"], list), str(events[0]))
carros = req("/api/events?kind=carro")
check("API eventos filtra por tipo",
      carros and all(e["kind"] == "carro" for e in carros), str(carros))
status = req("/api/status")
check("API status traz detection_model",
      "detection_model" in status
      and "available" in status["detection_model"],
      str(status.get("detection_model")))
settings = req("/api/settings", {"drive_send_kinds": "todos"})
check("API settings aceita drive_send_kinds",
      settings["drive_send_kinds"] == "todos")
httpd.shutdown()

# --- Modelo real nas imagens livres -----------------------------------------
FIX = os.path.join(os.path.dirname(__file__), "fixtures")
if server.HAS_CV2:
    import cv2
    st = server.detection_model_status()
    check("modelo carrega (SSD MobileNet COCO)", st["available"], str(st))
    cam_test = {"detect_person": 1, "detect_vehicle": 1, "detect_animal": 1,
                "detect_confidence": 0.4, "area": "tela",
                "sensitivity": "media"}
    expected = {"pessoa.jpg": ("pessoa", "Pessoa"),
                "carro.jpg": ("carro", "Carro"),
                "cachorro.jpg": ("animal", "Cachorro")}
    for fname, (kind, label) in expected.items():
        img = cv2.imread(os.path.join(FIX, fname))
        dets = server.detect_objects(img, cam_test)
        print("     %s -> %s" % (fname, dets[:3]))
        check("modelo detecta %s em %s" % (label, fname),
              any(d["kind"] == kind and d["label"] == label for d in dets),
              str(dets[:2]))
    img = cv2.imread(os.path.join(FIX, "cachorro.jpg"))
    check("cachorro não alerta com animal desligado",
          server.detect_objects(img, cam_person) == [])
    # tempo de inferência (mediana, já aquecido)
    img = cv2.imread(os.path.join(FIX, "carro.jpg"))
    times = []
    for _ in range(20):
        t0 = time.time()
        server.detect_objects(img, cam_test)
        times.append((time.time() - t0) * 1000)
    times.sort()
    print("     inferência mediana local: %.0f ms/frame (300x300)"
          % times[len(times) // 2])
    # foto anotada
    snap = os.path.join(DATA, "snapshots", "anotada.jpg")
    os.makedirs(os.path.dirname(snap), exist_ok=True)
    shutil.copy(os.path.join(FIX, "cachorro.jpg"), snap)
    before = open(snap, "rb").read()
    ok = server.annotate_snapshot(
        snap, {"kind": "animal", "label": "Cachorro", "confidence": 0.98,
               "box": [0.14, 0.17, 0.71, 0.74]})
    check("foto do alerta ganha quadradinho+rótulo",
          ok and open(snap, "rb").read() != before)
    # reserva sem modelo: não quebra, só pessoa (ou nada)
    real_dir = server.MODEL_DIR
    server.MODEL_DIR = os.path.join(DATA, "sem-modelo")
    server._dnn = None
    server._dnn_state.update({"tried": False, "ok": False, "error": ""})
    st = server.detection_model_status()
    check("sem modelo: status avisa reserva HOG",
          not st["available"] and st["fallback"] == "hog-pessoa", str(st))
    dets = server.detect_objects(
        cv2.imread(os.path.join(FIX, "cachorro.jpg")), cam_test)
    check("sem modelo: nenhum carro/animal inventado",
          all(d["kind"] == "pessoa" for d in dets), str(dets))
    server.MODEL_DIR = real_dir
    server._dnn = None
    server._dnn_state.update({"tried": False, "ok": False, "error": ""})
    check("modelo volta ao restaurar a pasta",
          server.detection_model_status()["available"])
else:
    print("SKIP modelo real (sem OpenCV neste ambiente)")

failed = [n for n, ok in results if not ok]
print("\n%d/%d testes OK" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
