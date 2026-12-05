# ntpd 4.2.6 from Debian 7, which still has monlist, for the ntp-monlist check.
FROM debian/eol:wheezy
RUN apt-get -o Acquire::Check-Valid-Until=false update && \
    apt-get install -y --no-install-recommends ntp && \
    rm -rf /var/lib/apt/lists/*
# Serve the local clock, and no "noquery", so anyone can send mode 7 commands like monlist.
RUN printf 'server 127.127.1.0\nfudge 127.127.1.0 stratum 10\nrestrict default\ndriftfile /var/lib/ntp/ntp.drift\n' > /etc/ntp.conf
EXPOSE 123/udp
CMD ["ntpd", "-n", "-g", "-c", "/etc/ntp.conf"]
