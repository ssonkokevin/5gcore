FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.103.1 \
    uvicorn==0.23.2 \
    pydantic==2.5.0 \
    pyyaml==6.0.1 \
    pycrate==0.8.1 \
    pycryptodome==3.20.0

COPY ./corelib/ /app/corelib/
COPY ./lib/ /app/lib/
COPY ./mme/src/ /app/src/
COPY ./mme/config/ /app/config/

EXPOSE 3875/tcp 8075/tcp
CMD ["python", "/app/src/mme_server.py"]
