# Network namespaces with real nftables rules: attacker, sensor and honeypot in one container.
FROM debian:trixie-slim@sha256:faa19aad47c2bab02ff384beff2e98af8a452d6a089015a639b502e123d48979
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends nftables iproute2 python3 python3-yaml conntrack procps >/dev/null && rm -rf /var/lib/apt/lists/*
