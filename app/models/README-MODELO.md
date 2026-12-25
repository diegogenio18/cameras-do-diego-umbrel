# Modelo de detecção (pessoa / carro / animal)

- **Modelo:** SSD MobileNet v1 treinado no COCO (`ssd_mobilenet_v1_coco_2018_01_28`),
  entrada 300×300, rodado pelo OpenCV DNN (`cv2.dnn.readNetFromTensorflow`).
- **Arquivos:**
  - `ssd_mobilenet_v1_coco_frozen_inference_graph.pb` — pesos (grafo congelado),
    baixado do TensorFlow Object Detection Model Zoo:
    http://download.tensorflow.org/models/object_detection/ssd_mobilenet_v1_coco_2018_01_28.tar.gz
    SHA-256: `0cb4161a6310632814cd25afe11c261cff9a7d55487a813acd54772285b54850`
  - `ssd_mobilenet_v1_coco.pbtxt` — grafo em texto que o OpenCV precisa para
    importar o `.pb`, gerado com a ferramenta oficial do OpenCV
    (`samples/dnn/tf_text_graph_ssd.py`, a partir do `pipeline.config` do
    pacote acima).
    SHA-256: `33f9959ef21f6cdfdc5a7ea455c411de97ee6cca536427663423c1747d103b58`
- **Licença:** Apache License 2.0 (TensorFlow / TensorFlow Object Detection API
  e OpenCV). Texto completo em https://www.apache.org/licenses/LICENSE-2.0
- **Por que este formato:** o SSD-MobileNet do ONNX Model Zoo não carrega no
  OpenCV DNN 4.10 (erro de `Shape` dinâmico no importador ONNX) e o
  MobileNet-SSD em Caffe mais comum foi treinado no PASCAL VOC (sem caminhão,
  urso, elefante, zebra e girafa). O grafo TensorFlow acima é o
  MobileNet-SSD COCO oficial, leve (300×300) e funciona no OpenCV DNN.
- Se estes arquivos faltarem ou falharem ao carregar, o app **não quebra**:
  volta para a detecção antiga de pessoa (OpenCV HOG) e mostra o aviso no
  painel (aba Ajuda / linha de status).
