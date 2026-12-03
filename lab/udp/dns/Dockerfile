# A DNS resolver that looks up any name for anyone, for the dns-open-resolver check.
FROM alpine:3.20
RUN apk add --no-cache dnsmasq
EXPOSE 53/udp
# Forward to a public resolver and answer everyone on the container's network,
# which is where Docker's port forwarding comes in. Not --listen-address=0.0.0.0:
# dnsmasq matches that against each query's destination and drops them all.
# Without internet it still says recursion is available and answers SERVFAIL,
# which the check also reports. --log-queries shows each query in the logs.
CMD ["dnsmasq", "--keep-in-foreground", "--no-resolv", "--server=1.1.1.1", "--interface=eth0", "--log-queries", "--log-facility=-"]
