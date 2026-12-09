FROM python:3.11-slim

WORKDIR /app

RUN pip install --no-cache-dir \
    fastapi==0.103.1 \
    uvicorn==0.23.2 \
    pydantic==2.5.0

COPY ./corelib/ /app/corelib/
COPY ./ausf/src/ /app/src/

EXPOSE 8085/tcp
CMD ["python", "/app/src/ausf_server.py"]
