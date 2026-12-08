FROM alpine:3.21
RUN apk add --no-cache openssh iproute2 && adduser -D -s /bin/sh lab
COPY services/fixture_ssh/start.sh /start.sh
RUN chmod 755 /start.sh
CMD ["/start.sh"]
