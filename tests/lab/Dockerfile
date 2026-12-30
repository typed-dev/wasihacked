# Local lab only. Nothing here is malware: every "malicious" program is a copy of sleep.
ARG BASE=ubuntu:24.04
FROM ${BASE} AS common
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qqy --no-install-recommends \
      cron openssh-server openssh-client nginx-light procps sudo >/dev/null && rm -rf /var/lib/apt/lists/*
COPY common.sh /lab/common.sh
RUN bash /lab/common.sh

FROM common AS clean
COPY clean-start.sh /lab/start.sh
CMD ["bash", "/lab/start.sh"]

FROM common AS compromised
COPY plant.sh start.sh /lab/
RUN bash /lab/plant.sh
CMD ["bash", "/lab/start.sh"]

# Boots real systemd; logins exist only in the journal, as on a stock Debian 12.
FROM common AS systemd
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qqy systemd systemd-sysv dbus >/dev/null \
      && rm -rf /var/lib/apt/lists/* /var/log/auth.log && mkdir -p /var/log/journal && systemctl enable app ssh cron nginx
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]
