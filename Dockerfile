FROM python:3.12-slim

WORKDIR /app

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    ATTESTMCP_HOME=/data/.attestmcp

RUN groupadd -r attestmcp && useradd -r -g attestmcp -d /app attestmcp \
    && mkdir -p /data/.attestmcp && chown -R attestmcp:attestmcp /data

COPY pyproject.toml README.md ./
COPY attestmcp ./attestmcp
COPY tests ./tests

RUN pip install --no-cache-dir .

USER attestmcp

EXPOSE 8765

CMD ["attestmcp", "proxy", "--host", "0.0.0.0", "--port", "8765"]
