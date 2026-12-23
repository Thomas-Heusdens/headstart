# Test host: a current Ubuntu 24.04 without systemd.
FROM ubuntu:24.04

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-server \
    && rm -rf /var/lib/apt/lists/*

# Key login only. sshd needs the folder /run/sshd, which systemd would normally make.
RUN printf 'PasswordAuthentication no\nKbdInteractiveAuthentication no\nPermitRootLogin no\n' \
    > /etc/ssh/sshd_config.d/headstart.conf \
    && mkdir -p /run/sshd

# The scan account: no password and no sudo. Compose adds the public key when the container starts.
RUN useradd --uid 2000 --create-home --shell /bin/bash scanuser \
    && install -d -o scanuser -g scanuser -m 700 /home/scanuser/.ssh

EXPOSE 22

# -D keeps sshd in the foreground, so the container keeps running; -e sends its log to docker logs.
CMD ["/usr/sbin/sshd", "-D", "-e"]