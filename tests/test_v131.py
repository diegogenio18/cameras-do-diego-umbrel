#!/usr/bin/env python3
"""Testes da v1.3.1 (apoio ao APK v3), sem rede real: tudo mockado.

Cobre: limites do ao vivo leve/normal (6 no total, 2 normais), filtro
leve (fps4/320) x normal (fps8/640), campos novos do /api/status
(cameras_online/configured, recordings_count, events_count), PTZ ONVIF
sem suporte e com sucesso simulado (ContinuousMove + Stop, stop sozinho),
talk-test sem suporte (e com saída anunciada), e senha da câmera fora
de log e de resposta.
"""
import contextlib
import io
import json
import os
import shutil
import sys
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

DATA = "/tmp/camdata-v131"
shutil.rmtree(DATA, ignore_errors=True)
os.environ["DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402

results = []
SECRET = "segredo-v131-nao-vazar"


def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)


server.init_db()
check("versão >= 1.3.1", tuple(map(int, server.APP_VERSION.split("."))) >= (1,3,1), server.APP_VERSION)

# Câmera 1 configurada (IP fictício; rede é toda mockada), 2..5 não.
with server.db() as c:
    c.execute("UPDATE cameras SET host='192.168.0.50', port=554, "
              "username='admin', password_enc=? WHERE id=1",
              (server.encrypt_text(SECRET),))
    c.execute("INSERT INTO events(camera_id,created_at) "
              "VALUES(1,'2026-12-25T00:00:00')")
    c.execute("INSERT INTO events(camera_id,created_at) "
              "VALUES(1,'2026-12-25T00:01:00')")
cam = server.get_camera(1)

# --- Ao vivo: filtro leve x normal ---------------------------------------
check("filtro leve é fps4/320",
      server.live_filter(True) == "fps=4,scale=320:-2",
      server.live_filter(True))
check("filtro normal segue fps8/640",
      server.live_filter(False) == "fps=8,scale=640:-2",
      server.live_filter(False))

# --- Ao vivo: limites -----------------------------------------------------
# Grade: 5 leves + 1 normal = 6 no total; o 7º (leve ou normal) é 429.
acquired = []
for _ in range(5):
    ok, _err = server.try_acquire_live(leve=True)
    acquired.append(ok)
ok, _err = server.try_acquire_live(leve=False)
acquired.append(ok)
check("5 leves + 1 normal cabem (total 6)", all(acquired), str(acquired))
ok, err = server.try_acquire_live(leve=True)
check("7º stream leve é recusado em português",
      not ok and "ao vivo" in err, err)
ok, err = server.try_acquire_live(leve=False)
check("7º stream normal também é recusado", not ok and bool(err), err)
for _ in range(5):
    server.release_live(leve=True)
server.release_live(leve=False)

# No máximo 2 normais, mesmo com vaga no total; leve continua cabendo.
ok1, _ = server.try_acquire_live(leve=False)
ok2, _ = server.try_acquire_live(leve=False)
ok3, err3 = server.try_acquire_live(leve=False)
check("3º normal é recusado (máx. 2 normais)",
      ok1 and ok2 and not ok3 and "normal" in err3, err3)
ok_leves = [server.try_acquire_live(leve=True)[0] for _ in range(4)]
check("leves cabem até completar 6 no total", all(ok_leves))
ok_extra, _ = server.try_acquire_live(leve=True)
check("acima de 6 no total, leve também é recusado", not ok_extra)
for _ in range(4):
    server.release_live(leve=True)
server.release_live(leve=False)
server.release_live(leve=False)
check("contadores zeram ao liberar",
      server._live_count == {"n": 0, "normal": 0}, str(server._live_count))

# --- Status: campos novos --------------------------------------------------
for rel in ("recordings/cam1/a.mp4", "recordings/cam1/b.mp4",
            "events/cam1/c.mp4", "events/cam1/ignora.txt"):
    path = os.path.join(DATA, rel)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(b"x")
probed = []


def fake_probe(host, port, timeout=0.35):
    probed.append((host, port, timeout))
    return host == "192.168.0.50"


extra = server.status_extra(server.get_cameras(), probe=fake_probe)
check("cameras_online: configurada online, demais false",
      extra["cameras_online"] == {"1": True, "2": False, "3": False,
                                  "4": False, "5": False},
      str(extra["cameras_online"]))
check("probe só na câmera configurada, timeout ~0,35 s",
      probed == [("192.168.0.50", 554, 0.35)], str(probed))
check("cameras_configured conta só quem tem host",
      extra["cameras_configured"] == 1, str(extra))
check("recordings_count conta mp4 de gravações+eventos",
      extra["recordings_count"] == 3, str(extra))
check("events_count conta os eventos do banco",
      extra["events_count"] == 2, str(extra))

# --- PTZ sem suporte (mock de falha total) --------------------------------
def failing_requester(url, username, password, use_auth, body_xml):
    raise OSError("sem ONVIF aqui")


out = io.StringIO()
with contextlib.redirect_stdout(out):
    res = server.ptz_camera(cam, "left", requester=failing_requester,
                            port_checker=lambda h, p, timeout=0.3: True,
                            sleeper=lambda s: None)
check("PTZ sem suporte: ok=false, supported=false, mensagem honesta",
      res["ok"] is False and res["supported"] is False
      and "não aceitou girar pelo ONVIF" in res["message"], str(res))
check("PTZ sem suporte: senha fora da resposta e do log",
      SECRET not in json.dumps(res) and SECRET not in out.getvalue())

# Porta nenhuma aberta: nem tenta ONVIF.
res = server.ptz_camera(cam, "right", requester=failing_requester,
                        port_checker=lambda h, p, timeout=0.3: False,
                        sleeper=lambda s: None)
check("PTZ com portas ONVIF fechadas: supported=false",
      res["ok"] is False and res["supported"] is False, str(res))

# Direção inválida e câmera não cadastrada.
res = server.ptz_camera(cam, "diagonal", requester=failing_requester)
check("PTZ direção inválida é recusada",
      res["ok"] is False and "Direção inválida" in res["message"], str(res))
res = server.ptz_camera(server.get_camera(2), "left",
                        requester=failing_requester)
check("PTZ câmera não cadastrada: supported=false",
      res["ok"] is False and res["supported"] is False, str(res))

# --- PTZ com sucesso simulado ----------------------------------------------
PROFILE_XML = (
    b'<s:Envelope><s:Body><GetProfilesResponse '
    b'xmlns="http://www.onvif.org/ver10/media/wsdl">'
    b'<Profiles token="perfil-1"><Name>main</Name></Profiles>'
    b'</GetProfilesResponse></s:Body></s:Envelope>')
FAULT_XML = (b'<s:Envelope><s:Body><s:Fault><s:Code>'
             b'<s:Value>s:Sender</s:Value></s:Code></s:Fault>'
             b'</s:Body></s:Envelope>')


def make_ptz_requester(calls):
    def requester(url, username, password, use_auth, body_xml):
        calls.append((url, use_auth, body_xml))
        if "GetProfiles" in body_xml:
            return PROFILE_XML
        if "ContinuousMove" in body_xml:
            return b"<ContinuousMoveResponse/>"
        if "<Stop" in body_xml:
            return b"<StopResponse/>"
        return FAULT_XML
    return requester


calls, sleeps = [], []
out = io.StringIO()
with contextlib.redirect_stdout(out):
    res = server.ptz_camera(cam, "left",
                            requester=make_ptz_requester(calls),
                            port_checker=lambda h, p, timeout=0.3: p == 80,
                            sleeper=sleeps.append)
bodies = [c[2] for c in calls]
check("PTZ sucesso simulado: ok=true, supported=true",
      res["ok"] is True and res["supported"] is True, str(res))
check("PTZ: GetProfiles -> ContinuousMove -> Stop, nessa ordem",
      "GetProfiles" in bodies[0]
      and "ContinuousMove" in bodies[1]
      and "<Stop" in bodies[2], str(bodies))
check("PTZ: token do perfil e vetor da esquerda (x=-0.50)",
      all("perfil-1" in b for b in bodies[1:])
      and 'x="-0.50"' in bodies[1] and 'y="0.00"' in bodies[1])
check("PTZ: movimento curto (~0,6 s) antes do Stop", sleeps == [0.6],
      str(sleeps))
check("PTZ: comando vai para /onvif/ptz_service",
      "/onvif/ptz_service" in calls[1][0], calls[1][0])
check("PTZ sucesso: senha fora de resposta, log e envelopes",
      SECRET not in json.dumps(res) and SECRET not in out.getvalue()
      and all(SECRET not in b for b in bodies))

calls = []
res = server.ptz_camera(cam, "stop", requester=make_ptz_requester(calls),
                        port_checker=lambda h, p, timeout=0.3: p == 8899,
                        sleeper=lambda s: None)
bodies = [c[2] for c in calls]
check("PTZ stop: só Stop, sem ContinuousMove",
      res["ok"] is True
      and any("<Stop" in b for b in bodies)
      and not any("ContinuousMove" in b for b in bodies), str(bodies))
check("PTZ stop: achou a câmera na porta 8899",
      any(":8899/" in c[0] for c in calls), str(calls))

# Perfil existe, mas o comando de giro é recusado (Fault): não finge.
def refusing_requester(url, username, password, use_auth, body_xml):
    return PROFILE_XML if "GetProfiles" in body_xml else FAULT_XML


res = server.ptz_camera(cam, "up", requester=refusing_requester,
                        port_checker=lambda h, p, timeout=0.3: p == 80,
                        sleeper=lambda s: None)
check("PTZ recusado pela câmera: ok=false, supported=false",
      res["ok"] is False and res["supported"] is False
      and "não aceitou girar pelo ONVIF" in res["message"], str(res))

# --- Talk-test --------------------------------------------------------------
out = io.StringIO()
with contextlib.redirect_stdout(out):
    res = server.talk_test_camera(cam, requester=failing_requester,
                                  port_checker=lambda h, p, timeout=0.3: True)
check("talk-test sem suporte: supported=false, mensagem honesta",
      res["ok"] is False and res["supported"] is False
      and "não está disponível/testado" in res["message"], str(res))
check("talk-test: senha fora da resposta e do log",
      SECRET not in json.dumps(res) and SECRET not in out.getvalue())

# Só microfone (AudioEncoder) não conta como falar.
def mic_only_requester(url, username, password, use_auth, body_xml):
    if "GetAudioOutputs" in body_xml:
        return b"<GetAudioOutputsResponse/>"
    return (b'<GetProfilesResponse><Profiles token="perfil-1">'
            b'<AudioEncoderConfiguration token="mic"/></Profiles>'
            b'</GetProfilesResponse>')


res = server.talk_test_camera(cam, requester=mic_only_requester,
                              port_checker=lambda h, p, timeout=0.3: p == 80)
check("talk-test só com microfone: supported=false",
      res["ok"] is False and res["supported"] is False, str(res))

# Saída de áudio anunciada: supported=true, sem prometer que falar funciona.
def speaker_requester(url, username, password, use_auth, body_xml):
    if "GetAudioOutputs" in body_xml:
        return (b'<GetAudioOutputsResponse>'
                b'<AudioOutputs token="alto-falante"/></GetAudioOutputsResponse>')
    return PROFILE_XML


res = server.talk_test_camera(cam, requester=speaker_requester,
                              port_checker=lambda h, p, timeout=0.3: p == 80)
check("talk-test com saída anunciada: supported=true sem promessa",
      res["ok"] is True and res["supported"] is True
      and "ainda não foi testado" in res["message"], str(res))

# --- HTTP: rotas novas e status completo ------------------------------------
httpd = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
threading.Thread(target=httpd.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % httpd.server_address[1]
cookie = "cameras_session=" + server.make_session()


def http(path, data=None):
    req = urllib.request.Request(
        base + path,
        data=json.dumps(data).encode() if data is not None else None,
        headers={"Content-Type": "application/json", "Cookie": cookie})
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read() or b"{}")
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read() or b"{}")


status_code, status = http("/api/status")
check("HTTP /api/status mantém campos antigos",
      status_code == 200
      and all(k in status for k in ("version", "opencv",
                                    "rclone_configured", "disk",
                                    "estimate", "workers")),
      str(sorted(status)))
check("HTTP /api/status traz campos novos com tipos certos",
      status["version"] == server.APP_VERSION
      and isinstance(status["cameras_online"], dict)
      and set(status["cameras_online"]) == {"1", "2", "3", "4", "5"}
      and status["cameras_online"]["2"] is False
      and status["cameras_configured"] == 1
      and status["recordings_count"] == 3
      and status["events_count"] == 2, str(status))

# Câmera 2 não cadastrada: PTZ/talk respondem JSON honesto, sem rede.
code, res = http("/api/cameras/2/ptz", {"direction": "left"})
check("HTTP PTZ câmera não cadastrada: JSON ok/supported/message",
      code == 200 and res["ok"] is False and res["supported"] is False
      and bool(res["message"]), str(res))
code, res = http("/api/cameras/2/talk-test", {})
check("HTTP talk-test câmera não cadastrada: supported=false",
      code == 200 and res["ok"] is False and res["supported"] is False,
      str(res))
code, res = http("/api/cameras/1/ptz", {"direction": "diagonal"})
check("HTTP PTZ direção inválida: 400 com JSON do contrato",
      code == 400 and res["ok"] is False and res["supported"] is False,
      str(res))
code, res = http("/api/cameras/99/ptz", {"direction": "left"})
check("HTTP PTZ câmera inexistente: 404 com JSON do contrato",
      code == 404 and res["ok"] is False and res["supported"] is False,
      str(res))
check("HTTP: senha fora de todas as respostas acima",
      SECRET not in json.dumps(status))

# Ao vivo lotado: ?leve=1 também recebe 429 em português.
for _ in range(6):
    server.try_acquire_live(leve=True)
code, res = http("/api/cameras/1/live.mjpg?leve=1")
check("HTTP live.mjpg?leve=1 lotado: 429 em português",
      code == 429 and "ao vivo" in res.get("error", ""), str(res))
for _ in range(6):
    server.release_live(leve=True)
httpd.shutdown()

failed = [n for n, ok in results if not ok]
print("\n%d/%d testes passaram" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
