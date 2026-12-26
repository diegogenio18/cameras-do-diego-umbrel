FROM python:3.12-slim-bookworm

# ffmpeg grava/transmite sem recodificar; rclone envia ao Google Drive.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg rclone ca-certificates curl gosu tzdata \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY app/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app/server.py /app/server.py
# Ícones do app instalável (PWA) servidos pelo painel.
COPY app/icons /app/icons
# Modelo SSD MobileNet COCO (pessoa/carro/animal); ver app/models/README-MODELO.md
# O .pb (29 MB) NÃO fica no repositório (upload web do GitHub recusa >25 MB):
# baixa na build da fonte oficial e confere o SHA-256 registrado no README.
COPY app/models/ssd_mobilenet_v1_coco.pbtxt /app/models/ssd_mobilenet_v1_coco.pbtxt
RUN mkdir -p /app/models \
 && curl -fsSL http://download.tensorflow.org/models/object_detection/ssd_mobilenet_v1_coco_2018_01_28.tar.gz \
    | tar --no-same-owner -xz -C /tmp ssd_mobilenet_v1_coco_2018_01_28/frozen_inference_graph.pb \
 && mv /tmp/ssd_mobilenet_v1_coco_2018_01_28/frozen_inference_graph.pb \
       /app/models/ssd_mobilenet_v1_coco_frozen_inference_graph.pb \
 && echo "0cb4161a6310632814cd25afe11c261cff9a7d55487a813acd54772285b54850  /app/models/ssd_mobilenet_v1_coco_frozen_inference_graph.pb" \
    | sha256sum -c - \
 && rm -rf /tmp/ssd_mobilenet_v1_coco_2018_01_28

RUN useradd --create-home --uid 1000 cameras \
 && mkdir -p /data && chown -R cameras:cameras /data /app
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
# Sem USER aqui: o entrypoint começa como root só para ajustar o dono de
# /data (a pasta do Umbrel pode nascer com outro dono) e em seguida executa
# o servidor como o usuário cameras (uid 1000), nunca como root.

ENV DATA_DIR=/data PORT=8765 PYTHONUNBUFFERED=1 TZ=America/Sao_Paulo
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8765/api/auth/state || exit 1
ENTRYPOINT ["/entrypoint.sh"]
CMD ["python3", "/app/server.py"]
