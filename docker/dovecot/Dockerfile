FROM alpine:3.24

# Service users at FIXED IDs, created before any package installs: the ids every
# image up to v0.1.68-rc1 shipped. Left to the packages, the group ids depend on
# install order (busybox 1.37.0-r35 added a klogd user/group during `apk upgrade`
# and shifted them; v0.1.68-rc2 canary, 2026-12-19). The package scripts keep
# users that already exist.
RUN addgroup -S -g 101 dovecot \
 && addgroup -S -g 102 dovenull \
 && adduser -S -D -H -u 90 -G dovecot -h /dev/null -s /sbin/nologin -g dovecot dovecot \
 && adduser -S -D -H -u 91 -G dovenull -h /dev/null -s /sbin/nologin -g dovenull dovenull

# PKG_REFRESH changes on every workflow run (release.yml / trivy.yml pass the
# run id), so the GHA layer cache can never replay a stale package upgrade:
# this layer and the ones after it rebuild; earlier build stages stay cached.
ARG PKG_REFRESH=local
# Upgrade the base's packages too (OpenSSL, zlib, ...): alpine:3.24 is only
# re-tagged now and then, so without this a rebuild ships stale libraries.
RUN echo "package refresh: ${PKG_REFRESH}" && apk upgrade --no-cache && apk add --no-cache \
    dovecot \
    dovecot-lmtpd \
    dovecot-pop3d \
    dovecot-pigeonhole-plugin \
    dovecot-sql \
    dovecot-pgsql \
    ca-certificates \
    && (addgroup -g 5000 vmail 2>/dev/null || true) \
    && (adduser -D -u 5000 -G vmail -h /var/vectis/mail vmail 2>/dev/null || true)

# Fail the build if a package moved a service user off its fixed id.
RUN test "$(id -u dovecot):$(id -g dovecot):$(id -u dovenull):$(id -g dovenull)" = "90:101:91:102" \
 || { echo "service user ids drifted:"; grep -E '^(postfix|postdrop|dovecot|dovenull|rspamd|unbound|clamav|klogd):' /etc/passwd /etc/group; exit 1; }

# Create required directories
RUN mkdir -p /var/vectis/mail && chown vmail:vmail /var/vectis/mail

# Config will be bind-mounted from generated configs
VOLUME ["/etc/dovecot", "/var/vectis/mail", "/etc/ssl/mail"]

# IMAP(S), POP3(S), LMTP, SASL auth for Postfix
EXPOSE 993 995 24 12345

COPY docker/dovecot/docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD doveadm service status 2>/dev/null || exit 1

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["dovecot", "-F"]
