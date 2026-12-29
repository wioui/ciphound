# The programs that products.rs repairs, in a small Debian or a small Red Hat.
ARG SYSTEM=debian:trixie-slim
FROM caddy:2-alpine AS caddy
FROM $SYSTEM
RUN if command -v dnf; then \
        dnf install -q -y crypto-policies-scripts nginx openssh-server && dnf clean -q all && ssh-keygen -A; \
    else \
        apt-get update -qq \
        && apt-get install -qq -y --no-install-recommends apache2 haproxy nginx openssh-server \
        && rm -rf /var/lib/apt/lists/* && a2enmod -q ssl; \
    fi \
    && mkdir -p /run/sshd /etc/caddy
COPY --from=caddy /usr/bin/caddy /usr/bin/caddy
