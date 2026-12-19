FROM python:3.11-slim

WORKDIR /app

COPY ./ocs/src/ /app/src/
COPY ./corelib/ /app/corelib/

EXPOSE 3869/tcp
EXPOSE 3869/sctp
CMD ["python", "/app/src/ocs_server.py"]