# NOTE: written but NOT built/tested in the development session (no network, no Docker daemon use).
FROM python:3.13-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SNOWFX_DATA=/data
# Optional external forensic tools. If any fail to install, the engines fall back / report "unavailable".
RUN apt-get update && apt-get install -y --no-install-recommends libimage-exiftool-perl binwalk foremost libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY snowfx ./snowfx
COPY migrations ./migrations
COPY web ./web
RUN useradd --system --uid 10001 snowfx && mkdir /data && chown snowfx /data
USER snowfx
VOLUME /data
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s CMD python -c "import urllib.request as u;u.urlopen('http://127.0.0.1:8000/api/status')"
CMD ["python", "-m", "snowfx", "--data", "/data", "--host", "0.0.0.0", "--port", "8000"]
