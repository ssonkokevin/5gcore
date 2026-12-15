FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.103.1 \
    uvicorn==0.23.2 \
    pydantic==2.5.0 \
    pyyaml==6.0.1 \
    pycrate==0.8.1 \
    pycryptodome==3.19.0 \
    pysctp

COPY ./corelib/ /app/corelib/
COPY ./lib/ /app/lib/
COPY ./amf/src/ /app/src/

EXPOSE 8001/tcp 38412/sctp
CMD ["python", "/app/src/amf_server.py"]
