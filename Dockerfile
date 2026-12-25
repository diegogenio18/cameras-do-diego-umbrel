FROM python:3.12-slim-bookworm

# ffmpeg grava/transmite sem recodificar; rclone envia ao Google Drive.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ffmpeg rclone ca-certificates curl gosu \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY app/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt
COPY app/server.py /app/server.py
# Modelo SSD MobileNet COCO (pessoa/carro/animal); ver app/models/README-MODELO.md
COPY app/models /app/models

RUN useradd --create-home --uid 1000 cameras \
 && mkdir -p /data && chown -R cameras:cameras /data /app
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
# Sem USER aqui: o entrypoint começa como root só para ajustar o dono de
# /data (a pasta do Umbrel pode nascer com outro dono) e em seguida executa
# o servidor como o usuário cameras (uid 1000), nunca como root.

ENV DATA_DIR=/data PORT=8765 PYTHONUNBUFFERED=1
VOLUME ["/data"]
EXPOSE 8765
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8765/api/auth/state || exit 1
ENTRYPOINT ["/entrypoint.sh"]
CMD ["python3", "/app/server.py"]
