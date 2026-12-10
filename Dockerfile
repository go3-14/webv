# webv — container image with the optional external tools (Nikto, Nmap) included.
#
#   docker build -t webv .
#   docker run --rm -v "$PWD:/work" webv scan https://staging.example.com \
#       --i-have-permission -f html,sarif -o /work/webv-reports/
#
# To reach a server on the host machine, use --network host (Linux) or
# http://host.docker.internal:<port> (Docker Desktop).

FROM python:3.12-slim

ARG NIKTO_VERSION=2.5.0

RUN apt-get update \
    && apt-get install -y --no-install-recommends nmap perl libnet-ssleay-perl libjson-perl ca-certificates curl \
    && curl -fsSL "https://github.com/sullo/nikto/archive/refs/tags/${NIKTO_VERSION}.tar.gz" \
       | tar -xz -C /opt \
    && printf '#!/bin/sh\nexec perl /opt/nikto-%s/program/nikto.pl "$@"\n' "${NIKTO_VERSION}" > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto \
    && apt-get purge -y curl && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md ./
COPY webv ./webv
RUN pip install --no-cache-dir . && rm -rf /src

RUN useradd --create-home webv
USER webv
WORKDIR /work

ENTRYPOINT ["webv"]
CMD ["--help"]
