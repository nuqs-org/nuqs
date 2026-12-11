# Builds an OpenSSH server that allows password login and two weak algorithms, for the SSH checks.
FROM alpine:3.23@sha256:469c9ea410b9215eaee7976ba6c0639039b444be8e5d638f7abbada189971eb2
# Fail rather than silently changing the SSH version in the expected report.
RUN apk add --no-cache openssh-server=10.2_p1-r1 && ssh-keygen -A
COPY sshd_config /etc/ssh/lab_sshd_config
ENTRYPOINT ["/usr/sbin/sshd", "-D", "-e", "-f", "/etc/ssh/lab_sshd_config"]
