# xOneRS Hive client. Build context is this directory (clients/xoners).
# Place a Linux (glibc) xone binary next to this Dockerfile before `hive --client xoners`.
FROM debian:trixie-slim

# Engine of the block executor (`--exec.backend`): empty keeps the node default (evm2 in a build
# with the evm2-backend feature), `revm` or `evm2` pins it. evm2-diff.yaml builds one image of each.
ARG exec_backend=
ENV XONE_EXEC_BACKEND=${exec_backend}

RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY xone /usr/local/bin/xone
COPY xone.sh /xone.sh
COPY enode.sh /hive-bin/enode.sh
COPY mapper.py /mapper.py
COPY default_xdpos.json /default_xdpos.json
COPY default-genesis.json /default-genesis.json
COPY exclusions.json /exclusions.json

RUN chmod +x /usr/local/bin/xone /xone.sh /hive-bin/enode.sh /mapper.py \
    && /usr/local/bin/xone version | head -1 > /version.txt

EXPOSE 8545 8546 30303 30303/udp

ENTRYPOINT ["/xone.sh"]
