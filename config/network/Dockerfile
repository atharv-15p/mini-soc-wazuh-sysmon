FROM ubuntu:24.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends suricata python3-minimal && rm -rf /var/lib/apt/lists/*
WORKDIR /lab
COPY sensor.py local.rules ./
ENTRYPOINT ["python3","-B","/lab/sensor.py"]
