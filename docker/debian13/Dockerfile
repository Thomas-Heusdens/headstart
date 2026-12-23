# Test host: a current Debian 13 that runs systemd, so HeadStart can see which services run.
FROM debian:13

# systemd-sysv provides /sbin/init; dbus lets an account without admin rights ask systemd questions.
RUN apt-get update \
    && apt-get install -y --no-install-recommends systemd systemd-sysv dbus openssh-server \
    && rm -rf /var/lib/apt/lists/*

# Key login only.
RUN printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' \
    > /etc/ssh/sshd_config.d/headstart.conf

# The scan account: no password and no sudo. Compose adds the public key when the container starts.
RUN useradd --uid 2000 --create-home --shell /bin/bash scanuser \
    && install -d -o scanuser -g scanuser -m 700 /home/scanuser/.ssh

EXPOSE 22

# systemd shuts down cleanly on this signal; it ignores the default one.
STOPSIGNAL SIGRTMIN+3
CMD ["/sbin/init"]