# Agent of a sensor and collection of the logs.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
RUN apk add --no-cache iproute2 nftables python3
COPY holoscope /usr/local/lib/holoscope/holoscope
ENV PYTHONPATH=/usr/local/lib/holoscope PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
ENTRYPOINT ["python3", "-P", "-m", "holoscope"]
