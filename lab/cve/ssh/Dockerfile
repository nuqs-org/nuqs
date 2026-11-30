# Builds an OpenSSH 8.1p1 server from Alpine 3.11, old on purpose for the CVE lab.
FROM alpine:3.11
RUN apk add --no-cache openssh && ssh-keygen -A
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
