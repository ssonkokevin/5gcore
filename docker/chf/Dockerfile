FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.103.1 \
    uvicorn==0.23.2 \
    pydantic==2.5.0 \
    pydantic-settings==2.1.0 \
    pyyaml==6.0.1 \
    requests==2.31.0 \
    httpx==0.27.2

COPY ./chf/src/ /app/src/
COPY ./chf/config/ /app/config/
COPY ./ocs/src/ /app/src/
COPY ./corelib/ /app/corelib/

EXPOSE 8080/tcp
CMD ["python", "/app/src/chf_server.py"]