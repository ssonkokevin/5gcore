FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 iptables \
    && rm -rf /var/lib/apt/lists/*

COPY ./corelib/ /app/corelib/
COPY ./lib/ /app/lib/
COPY ./mme/src/ /app/src_mme/
COPY ./ocs/src/ /app/ocs_src/
COPY ./pgw/src/ /app/src/
COPY docker/pgw/entrypoint.sh /entrypoint.sh

RUN chmod +x /entrypoint.sh

# S5/S8-C GTPv2-C, S5/S8-U GTP-U (UL), PGW HTTP introspection.
EXPOSE 2125/udp 2154/udp 8077/tcp

ENTRYPOINT ["/entrypoint.sh"]
CMD ["python", "/app/src/pgw_server.py"]
