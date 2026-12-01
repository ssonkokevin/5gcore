FROM python:3.11-slim
WORKDIR /app
ENV PYTHONPATH=/app
RUN apt-get update && apt-get install -y --no-install-recommends curl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
RUN pip install --no-cache-dir \
    fastapi==0.103.1 uvicorn==0.23.2 \
    pydantic==2.5.0 pydantic-settings==2.1.0 \
    pyyaml==6.0.1 python-dotenv==1.0.0 requests==2.32.3
COPY smf/src /app/src
COPY smf/config /app/config
COPY corelib /app/corelib
EXPOSE 7777/tcp 8805/udp 8805/tcp
CMD ["python", "/app/src/smf_server.py"]
