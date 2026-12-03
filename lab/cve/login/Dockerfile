# Debian 12 as it shipped in June 2023, with SSH password login, for trying
# logged in scans. The packages are old on purpose, like glibc before the
# Looney Tunables fix (CVE-2023-4911, known exploited). User lab, password lab.
FROM debian:12.0
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssh-server \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash lab \
 && echo 'lab:lab' | chpasswd \
 && mkdir -p /run/sshd \
 && printf 'PasswordAuthentication yes\nKbdInteractiveAuthentication yes\n' > /etc/ssh/sshd_config.d/lab.conf
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
