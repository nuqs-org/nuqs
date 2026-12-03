# A DNS resolver that looks up any name for anyone, for the dns-open-resolver check.
FROM alpine:3.20
RUN apk add --no-cache dnsmasq
EXPOSE 53/udp
# Forward to a public resolver, answer everyone. Without internet it still says
# recursion is available and answers SERVFAIL, which the check also reports.
CMD ["dnsmasq", "--keep-in-foreground", "--no-resolv", "--server=1.1.1.1", "--listen-address=0.0.0.0", "--log-facility=-"]
