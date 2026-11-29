FROM python:3.12-slim

# Run as an unprivileged user: if the honeypot process were ever compromised,
# the attacker would land in a box with no root and (see README) no capabilities.
RUN useradd --system --uid 10001 --no-create-home honeypot \
    && mkdir /data && chown honeypot /data

WORKDIR /app
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir .

USER honeypot
VOLUME ["/data"]
EXPOSE 2222

ENTRYPOINT ["ssh-honeypot"]
CMD ["--host-key", "/data/host_key", "--log-file", "/data/events.jsonl", "--port", "2222"]
