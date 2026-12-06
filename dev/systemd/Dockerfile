FROM debian:stable-slim
RUN apt-get update -qq && apt-get install -y -qq systemd systemd-sysv curl openssl nginx procps >/dev/null && rm -rf /var/lib/apt/lists/*
COPY argus-agent /usr/local/bin/argus-agent
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
