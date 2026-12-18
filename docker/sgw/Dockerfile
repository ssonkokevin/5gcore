FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.103.1 \
    uvicorn==0.23.2 \
    pydantic==2.5.0 \
    pyyaml==6.0.1

COPY ./corelib/ /app/corelib/
COPY ./lib/ /app/lib/
COPY ./sgw/src/ /app/src/
COPY ./sgw/config/ /app/config/

EXPOSE 2123/udp 2152/udp 2124/udp 2153/udp 8076/tcp
CMD ["python", "/app/src/sgw_server.py"]
