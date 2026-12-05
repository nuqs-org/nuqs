# An SNMP agent that still takes the default "public" community, for the snmp-default-community check.
FROM alpine:3.20
RUN apk add --no-cache net-snmp && mkdir -p /etc/snmp && \
    printf 'agentAddress udp:161\nrocommunity public default\nsysLocation nuqs lab\nsysContact lab@example.com\n' > /etc/snmp/snmpd.conf
EXPOSE 161/udp
CMD ["snmpd", "-f", "-Lo", "-C", "-c", "/etc/snmp/snmpd.conf"]
