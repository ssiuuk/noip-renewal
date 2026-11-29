FROM docker.io/library/python:3.13-slim-trixie

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright

# firefox (default) or chromium
ARG BROWSER=firefox

COPY requirements.txt /app/
RUN pip install -r /app/requirements.txt \
 && playwright install --with-deps ${BROWSER} \
 && rm -rf /var/lib/apt/lists/*

COPY noip_confirm.py /app/
WORKDIR /app
ENV DATA_DIR=/data BROWSER=${BROWSER}
VOLUME /data
ENTRYPOINT ["python3", "/app/noip_confirm.py"]
