#!/usr/bin/env python3
"""Testes v1.8.0: câmera antiga MJPEG (Netwave/Foscam), sem câmera real.

Uma câmera simulada em 127.0.0.1 responde snapshot/videostream/CGI e
registra os comandos. Cobre: URL/ffmpeg sem flags RTSP, foto direta
com senha vazia, gravação transcodificada, controles (girar+parar,
centro, patrulha, preset, imagem, LED e alarme preservando o resto,
reiniciar só com confirmação, controles desligados), identidade na
redescoberta e que a Yoosee RTSP continua igual.
"""
import base64
import os
import shutil
import sys
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DATA = "/tmp/camdata-v180"
shutil.rmtree(DATA, ignore_errors=True)
os.environ["DATA_DIR"] = DATA
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import server  # noqa: E402

results = []


def check(name, ok, extra=""):
    results.append((name, ok))
    print(("OK  " if ok else "FAIL"), name, extra)


JPEG = b"\xff\xd8\xff\xe0" + b"\x00" * 200 + b"\xff\xd9"
calls = []
state = {
    "camera": {"resolution": 8, "brightness": 100, "contrast": 4,
               "mode": 0, "flip": 0, "fps": 0},
    "misc": {"led_mode": 0, "ptz_center_onstart": 0,
             "ptz_auto_patrol_interval": 0, "ptz_patrol_h_rounds": 3},
    "params": {"alarm_motion_armed": 0, "alarm_motion_sensitivity": 5,
               "alarm_input_armed": 0, "alarm_ioin_level": 1,
               "alarm_sounddetect_armed": 0,
               "alarm_sounddetect_sensitivity": 2,
               "alarm_iolinkage": 0, "alarm_preset": 0,
               "alarm_ioout_level": 0, "alarm_upload_interval": 0,
               "alarm_http": 0, "alarm_mail": 0,
               "alarm_schedule_enable": 1,
               "alarm_schedule_mon_0": 12345},
}


class FakeNetwave(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        parsed = urllib.parse.urlparse(self.path)
        query = dict(urllib.parse.parse_qsl(parsed.query))
        calls.append((parsed.path, query, self.headers.get("Authorization")))
        body = b"ok."
        if parsed.path == "/snapshot.cgi":
            body = JPEG
        elif parsed.path == "/get_status.cgi":
            body = b"var id='00B8FB0124BB';\nvar alarm_status=0;"
        elif parsed.path == "/get_camera_params.cgi":
            body = "".join("var %s=%s;\n" % kv
                           for kv in state["camera"].items()).encode()
        elif parsed.path == "/get_misc.cgi":
            body = "".join("var %s=%s;\n" % kv
                           for kv in state["misc"].items()).encode()
        elif parsed.path == "/get_params.cgi":
            body = "".join("var %s=%s;\n" % kv
                           for kv in state["params"].items()).encode()
            body += b"var user1_pwd='segredo';\nvar wifi_ssid='casa';"
        elif parsed.path == "/camera_control.cgi":
            names = {0: "resolution", 1: "brightness", 2: "contrast",
                     3: "mode", 5: "flip"}
            key = names.get(int(query["param"]))
            if key:
                state["camera"][key] = int(query["value"])
        elif parsed.path == "/set_misc.cgi":
            for k, v in query.items():
                state["misc"][k] = int(v)
        elif parsed.path == "/set_alarm.cgi":
            mapping = {"motion_armed": "alarm_motion_armed",
                       "motion_sensitivity": "alarm_motion_sensitivity",
                       "sounddetect_armed": "alarm_sounddetect_armed",
                       "sounddetect_sensitivity":
                           "alarm_sounddetect_sensitivity",
                       "schedule_enable": "alarm_schedule_enable",
                       "schedule_mon_0": "alarm_schedule_mon_0"}
            for k, target in mapping.items():
                if k in query:
                    state["params"][target] = int(query[k])
        self.send_response(200)
        self.send_header("Content-Type",
                         "image/jpeg" if body is JPEG else "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


fake = ThreadingHTTPServer(("127.0.0.1", 0), FakeNetwave)
threading.Thread(target=fake.serve_forever, daemon=True).start()
port = fake.server_address[1]

server.init_db()
with server.db() as c:
    c.execute("INSERT INTO cameras(id,name,host,port,username,password_enc,"
              "path_mode,alert,rec_event,rec24) VALUES(6,'Netwave',"
              "'127.0.0.1',?,'admin','','mjpeg',0,0,0)", (port,))
cam = server.get_camera(6)
check("colunas mjpeg existem e controles ligados",
      cam["mjpeg_controls"] == 1 and cam["mjpeg_fps"] == 10)
check("public_camera marca mjpeg sem senha",
      server.public_camera(cam)["is_mjpeg"] is True
      and server.public_camera(cam)["has_password"] is False)

url = server.stream_url(cam)
check("URL do vídeo MJPEG com senha vazia e rate",
      url == "http://admin:@127.0.0.1:%d/videostream.cgi?rate=6" % port, url)
args = server.ffmpeg_input_args(cam)
check("ffmpeg MJPEG sem flags RTSP",
      "-rtsp_transport" not in args and "-rw_timeout" in args, str(args))
check("detecção MJPEG limita a 5 fps",
      server.stream_url(cam, "detect").endswith("rate=11"))
check("redact esconde credencial http",
      "admin" not in server.redact(url))

out = os.path.join(DATA, "foto.jpg")
check("foto direta /snapshot.cgi com Basic auth vazio",
      server.take_snapshot(cam, out)
      and open(out, "rb").read() == JPEG
      and calls[-1][2] == "Basic " + base64.b64encode(b"admin:").decode())

# Gravação: comando do worker transcodifica MJPEG p/ MP4
captured = {}


class FakePopen:
    def __init__(self, cmd, **kw):
        captured["cmd"] = cmd

    def poll(self):
        return None


real_popen = server.subprocess.Popen
server.subprocess.Popen = FakePopen
try:
    workers = server.CameraWorkers()
    workers._start(cam, "buffer", server.get_settings())
finally:
    server.subprocess.Popen = real_popen
cmd = captured["cmd"]
check("gravação MJPEG transcodifica libx264 (não copy)",
      "libx264" in cmd and "copy" not in cmd, " ".join(cmd))

# Controles
calls.clear()
result = server.mjpeg_control(cam, "left", sleeper=lambda _: None)
commands = [q.get("command") for pth, q, _a in calls
            if pth == "/decoder_control.cgi"]
check("girar esquerda manda start+stop", result["ok"]
      and commands == ["4", "5"], str(commands))
def last_decoder():
    return [q.get("command") for pth, q, _a in calls
            if pth == "/decoder_control.cgi"][-1]


result = server.mjpeg_control(cam, "center")
check("centro = comando 25", result["ok"] and last_decoder() == "25")
result = server.mjpeg_control(cam, "patrol_h")
check("patrulha horizontal = 28", result["ok"]
      and last_decoder() == "28")
server.mjpeg_control(cam, "preset_set", 3)
check("salvar preset 3 = 34", last_decoder() == "34")
server.mjpeg_control(cam, "preset_go", 3)
check("ir preset 3 = 35", last_decoder() == "35")

result = server.mjpeg_control(cam, "brightness", 150)
check("brilho via camera_control e lê de volta",
      result["ok"] and state["camera"]["brightness"] == 150
      and result["status"]["brightness"] == 150)
result = server.mjpeg_control(cam, "resolution", 32)
check("resolução 640x480", result["ok"]
      and state["camera"]["resolution"] == 32)
check("resolução inválida recusada",
      not server.mjpeg_control(cam, "resolution", 16)["ok"])

result = server.mjpeg_control(cam, "led", 2)
check("LED desligado preservando patrulha",
      result["ok"] and state["misc"]["led_mode"] == 2
      and state["misc"]["ptz_patrol_h_rounds"] == 3)

result = server.mjpeg_control(cam, "motion_armed", True)
check("alarme movimento ligado preservando agenda/sensibilidade",
      result["ok"] and state["params"]["alarm_motion_armed"] == 1
      and state["params"]["alarm_schedule_enable"] == 1
      and state["params"]["alarm_schedule_mon_0"] == 12345
      and state["params"]["alarm_motion_sensitivity"] == 5)
result = server.mjpeg_control(cam, "sound_sensitivity", 7)
check("sensibilidade do som", result["ok"]
      and state["params"]["alarm_sounddetect_sensitivity"] == 7)
check("status não vaza segredo/wifi",
      "segredo" not in str(server.mjpeg_status(cam))
      and "casa" not in str(server.mjpeg_status(cam)))

calls.clear()
check("reiniciar sem confirmação não chama a câmera",
      not server.mjpeg_control(cam, "reboot")["ok"] and not calls)
check("reiniciar com confirmação chama /reboot.cgi",
      server.mjpeg_control(cam, "reboot", confirm=True)["ok"]
      and calls[-1][0] == "/reboot.cgi")

off = dict(cam, mjpeg_controls=0)
calls.clear()
check("controles desligados não chamam a câmera",
      not server.mjpeg_control(off, "center")["ok"] and not calls)

result = server.mjpeg_control(cam, "fps", 5)
check("fps guardado e vale na URL",
      result["ok"] and server.get_camera(6)["mjpeg_fps"] == 5
      and server.stream_url(server.get_camera(6)).endswith("rate=11"))

check("identidade redescoberta pelo id Netwave",
      server.mjpeg_device_id(cam, "127.0.0.1") == "netwave|00b8fb0124bb")
check("ptz_camera roteia MJPEG p/ CGI",
      server.ptz_camera(cam, "right", sleeper=lambda _: None)["ok"])
check("talk-test MJPEG honesto: sem áudio",
      server.talk_test_camera(cam)["supported"] is False)

# Yoosee RTSP intacta
yoosee = dict(cam, id=1, host="10.0.0.35", port=554, path_mode="auto",
              quality="leve", transport="udp",
              password_enc=server.encrypt_text("x"))
check("Yoosee continua RTSP /onvif2",
      server.stream_url(yoosee).startswith("rtsp://admin:")
      and server.stream_url(yoosee).endswith(":554/onvif2"))
check("ffmpeg Yoosee continua com transporte RTSP",
      "-rtsp_transport" in server.ffmpeg_input_args(yoosee))

failed = [n for n, ok in results if not ok]
print("\n%d/%d testes passaram" % (len(results) - len(failed), len(results)))
sys.exit(1 if failed else 0)
