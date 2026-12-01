FROM python:3.12-slim

# Stdout unbuffered so `docker logs` is live; no .pyc to clutter the layer.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

# Build-time switch:
#   docker build -t osint-scanner .                   # base, no maigret
#   docker build --build-arg DEEP=true -t osint-scanner:deep .
ARG DEEP=false

WORKDIR /app

# System packages:
#  - build-essential / libssl-dev: wheel builds for packages without aarch64
#    sdists (holehe, etc.).
#  - For DEEP=true we also need libxml2 / libxslt headers for lxml and
#    libcurl for curl-cffi — maigret's heaviest native deps.
RUN apt-get update \
 && apt-get install -y --no-install-recommends build-essential libssl-dev \
 && if [ "$DEEP" = "true" ]; then \
      apt-get install -y --no-install-recommends \
        cmake pkg-config libxml2-dev libxslt1-dev libcurl4-openssl-dev ; \
    fi \
 && rm -rf /var/lib/apt/lists/*

COPY requirements.txt requirements-deep.txt ./
RUN pip install -r requirements.txt \
 && if [ "$DEEP" = "true" ]; then pip install -r requirements-deep.txt ; fi

COPY app ./app

ENV HOST=0.0.0.0 PORT=8000
EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
