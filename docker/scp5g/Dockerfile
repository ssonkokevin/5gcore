FROM python:3.11-slim

WORKDIR /app

COPY ./scp5g/src/ /app/src/
COPY ./scp5g/config/ /app/config/

EXPOSE 8080/tcp
HEALTHCHECK --interval=15s --timeout=5s --retries=5 \
    CMD python -c "import urllib.request;urllib.request.urlopen('http://127.0.0.1:8080/health',timeout=2)"
CMD ["python", "/app/src/scp5g_server.py"]
