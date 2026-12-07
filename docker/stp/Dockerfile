FROM debian:bookworm-slim

# Use Debian Bookworm's osmo-stp package instead of cloning upstream at build time.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    gettext-base \
    lksctp-tools \
    osmo-stp=1.6.0+dfsg1-3 \
    && rm -rf /var/lib/apt/lists/*

# Create config and log directories
RUN mkdir -p /etc/osmocom/stp /var/log/osmocom

# Template is also bind-mounted from ./stp/config at runtime; this copy is the
# fallback for running the image without the compose volume.
COPY ./stp/config/osmo-stp.cfg.template /etc/osmocom/stp/osmo-stp.cfg.template
COPY ./docker/stp/entrypoint.sh /usr/local/bin/stp-entrypoint.sh
RUN chmod 0755 /usr/local/bin/stp-entrypoint.sh

EXPOSE 2905/sctp 2905/udp
CMD ["/usr/local/bin/stp-entrypoint.sh"]
