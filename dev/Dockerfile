# Development image. Mount a config folder at /config: the entrypoint copies
# it into /etc/argus with private permissions, because the agent refuses a
# config or key that other users could read (bind mounts from Windows show
# every file as 0777).
#
#   docker run -d -v %cd%\dev\a:/config argus-agent-dev
FROM debian:stable-slim
COPY argus-agent /usr/local/bin/argus-agent
RUN printf '%s\n' '#!/bin/sh' 'set -e' 'mkdir -p /etc/argus' \
      'for f in /config/*; do [ -f "$f" ] && install -m 600 "$f" /etc/argus/; done' \
      'exec /usr/local/bin/argus-agent --config /etc/argus/agent.yaml "$@"' > /entrypoint.sh \
    && chmod 755 /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
