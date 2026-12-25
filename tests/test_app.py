#!/usr/bin/env python3
"""Testes locais da v1 (sem câmera real): sobe o servidor, usa um vídeo
de teste como fonte e confere API, foto, ao vivo, gravação, evento,
limpeza por cota e detecção (movimento sem pessoa não vira alerta)."""
import json
import os
import subprocess
import sys
import time
import urllib.request
import http.cookiejar

BASE = "http://127.0.0.1:18765"
DATA = "/tmp/camdata"
APP = os.path.join(os.path.dirname(__file__), "..", "app", "server.py")
results = []

def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)

jar = http.cookiejar.CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))

def req(path, data=None, raw=False):
    r = urllib.request.Request(BASE + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json"})
    with opener.open(r, timeout=30) as resp:
        body = resp.read()
        return body if raw else json.loads(body or b"{}")

env = dict(os.environ, DATA_DIR=DATA, PORT="18765")
proc = subprocess.Popen([sys.executable, APP], env=env,
                        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
try:
    for _ in range(50):
        try:
            state = req("/api/auth/state"); break
        except Exception:
            time.sleep(0.3)
    check("servidor sobe e pede criar senha", state.get("setup_needed") is True)
    req("/api/auth/setup", {"password": "senha-de-teste-123"})
    check("cria senha do painel e entra", req("/api/auth/state").get("authed") is True)
    cams = req("/api/cameras")
    check("5 câmeras, só a 1ª com alerta/gravar evento ligados",
          len(cams) == 5 and cams[0]["alert"] and cams[0]["rec_event"]
          and not any(c["alert"] for c in cams[1:]))
    check("senha da câmera nunca volta na API", "password_enc" not in cams[0])
    # Cadastra a câmera de teste (arquivo local em loop) com tudo ligado
    cam = req("/api/cameras/1", {"name": "Teste", "host": "/tmp/test-cam.mp4",
                                 "password": "segredo-teste", "alert": True,
                                 "rec_event": True, "rec24": True})
    check("cadastro salva e marca has_password", cam["configured"] and cam["has_password"])
    settings = req("/api/settings", {"seconds_before": 5, "seconds_after": 5,
                                     "storage_limit_gb": 20})
    check("configurações salvam", settings["seconds_after"] == 5)
    status = req("/api/status")
    check("estimativa presente", status["estimate"]["total_gb_day"] > 0,
          str(status["estimate"]))
    snap = req("/api/cameras/1/snapshot.jpg", raw=True)
    check("foto de teste (snapshot) vem JPEG", snap[:2] == b"\xff\xd8", "%d bytes" % len(snap))
    # Ao vivo MJPEG: lê os primeiros bytes
    r = urllib.request.Request(BASE + "/api/cameras/1/live.mjpg")
    with opener.open(r, timeout=20) as resp:
        chunk = resp.read(20000)
    check("ao vivo MJPEG transmite", b"--frame" in chunk or b"\xff\xd8" in chunk,
          "%d bytes" % len(chunk))
    # Espera buffer + gravação 24h produzirem segmentos
    deadline = time.time() + 45
    recs = []
    while time.time() < deadline:
        recs = req("/api/recordings")
        buf = os.path.join(DATA, "buffer", "cam1")
        if recs and os.path.isdir(buf) and len(os.listdir(buf)) >= 2:
            break
        time.sleep(2)
    check("gravação 24h gera segmento", len(recs) >= 1, str([r["path"] for r in recs[:2]]))
    check("buffer de eventos gera segmentos",
          os.path.isdir(os.path.join(DATA, "buffer", "cam1"))
          and len(os.listdir(os.path.join(DATA, "buffer", "cam1"))) >= 2)
    events = req("/api/events")
    check("movimento sem pessoa NÃO vira alerta", len(events) == 0,
          "%d eventos" % len(events))
finally:
    proc.terminate()
    try:
        out, _ = proc.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        proc.kill(); out, _ = proc.communicate()
    check("logs sem senha da câmera", "segredo-teste" not in out)
    print("--- log do servidor (últimas linhas) ---")
    print("\n".join(out.splitlines()[-8:]))

# Evento + clipe + limpeza, direto no módulo (mesmo DATA_DIR)
sys.path.insert(0, os.path.dirname(APP))
os.environ["DATA_DIR"] = DATA
import server  # noqa: E402
server.init_db()
cam = server.get_camera(1)
settings = server.get_settings()
event_id = server.register_event(cam, settings)
# build_event_clip espera os segundos depois + o segmento fechar (até
# seconds_after+30); a espera do teste precisa ser maior que isso.
deadline = time.time() + 60
clip = ""
while time.time() < deadline:
    with server.db() as c:
        row = c.execute("SELECT clip FROM events WHERE id=?", (event_id,)).fetchone()
    clip = row["clip"]
    if clip:
        break
    time.sleep(1)
check("clipe de evento montado do buffer (antes+depois)",
      bool(clip) and os.path.exists(os.path.join(DATA, clip)), clip)
# Limpeza: arquivo velho desprotegido some; protegido fica
old = os.path.join(DATA, "recordings", "cam1", "2000-01-01_00-00-00.mp4")
prot = os.path.join(DATA, "recordings", "cam1", "2000-01-02_00-00-00.mp4")
for p in (old, prot):
    with open(p, "wb") as f:
        f.write(b"x" * 1000)
    os.utime(p, (946684800, 946684800))
with server.db() as c:
    c.execute("INSERT OR REPLACE INTO recordings_meta(path,protected) VALUES(?,1)",
              (os.path.relpath(prot, DATA),))
server.cleanup_once()
check("limpeza apaga antigo desprotegido", not os.path.exists(old))
check("limpeza respeita protegido", os.path.exists(prot))
# HOG roda sem erro num quadro qualquer
import numpy as np  # noqa: E402
frame = np.zeros((180, 320), dtype=np.uint8)
check("HOG executa e não inventa pessoa no quadro vazio",
      server.detect_person(frame, cam) is False)

failed = [n for n, ok in results if not ok]
print("\n%d/%d testes passaram" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
