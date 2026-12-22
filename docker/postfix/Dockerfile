FROM alpine:3.25

# Service users at FIXED IDs, created before any package installs. The ids are the
# ones every image up to v0.1.68-rc1 shipped, and existing installs' volumes
# (postfix-spool, postfix-logs) are owned by them. Left to the packages, the ids
# depend on install order: busybox 1.37.0-r35 started adding a klogd system user
# (uid 100) during `apk upgrade`, which shifted postfix to 101 and broke every
# existing queue (v0.1.68-rc2 canary, 2026-12-19). The package scripts keep users
# that already exist.
RUN addgroup -S -g 101 postfix \
 && addgroup -S -g 102 postdrop \
 && adduser -S -D -H -u 100 -G postfix -h /var/spool/postfix -s /sbin/nologin -g postfix postfix

# PKG_REFRESH changes on every workflow run (release.yml / trivy.yml pass the
# run id), so the GHA layer cache can never replay a stale package upgrade:
# this layer and the ones after it rebuild; earlier build stages stay cached.
ARG PKG_REFRESH=local
# Upgrade the base's packages too (OpenSSL, zlib, ...): alpine:3.25 is only
# re-tagged now and then, so without this a rebuild ships stale libraries.
RUN echo "package refresh: ${PKG_REFRESH}" && apk upgrade --no-cache && apk add --no-cache \
    postfix \
    postfix-pgsql \
    ca-certificates \
    curl \
 # Remove any pre-existing vmail user/group the postfix-pgsql package may
 # have created at a system UID (~100). We need vmail at numeric UID 5000
 # so the on-disk ownership matches the dovecot container (mail_uid=5000).
 # If we don't force this, every file touched by vmail inside this container
 # lands at a different uid from dovecot, and Dovecot LMTP can't traverse
 # the maildir → 451 errors on delivery.
 && (deluser vmail 2>/dev/null || true) \
 && (delgroup vmail 2>/dev/null || true) \
 && addgroup -g 5000 vmail \
 && adduser -D -u 5000 -G vmail -h /var/vectis/mail vmail

# Fail the build if a package moved a service user off its fixed id.
RUN test "$(id -u postfix):$(id -g postfix):$(grep '^postdrop:' /etc/group | cut -d: -f3)" = "100:101:102" \
 || { echo "service user ids drifted:"; grep -E '^(postfix|postdrop|dovecot|dovenull|rspamd|unbound|clamav|klogd):' /etc/passwd /etc/group; exit 1; }

# Create required directories
RUN mkdir -p /var/vectis/mail && chown 5000:5000 /var/vectis/mail \
 && mkdir -p /var/log/postfix && chown postfix:postfix /var/log/postfix

# Config will be bind-mounted from generated configs
VOLUME ["/etc/postfix", "/var/vectis/mail", "/etc/ssl/mail", "/var/log/postfix"]

EXPOSE 25 465 587

# Postfix needs to run in foreground
COPY docker/postfix/docker-entrypoint.sh docker/postfix/rotate-maillog.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh /usr/local/bin/rotate-maillog.sh

HEALTHCHECK --interval=30s --timeout=10s --retries=3 \
    CMD /usr/libexec/postfix/master -t 2>/dev/null; [ $? -eq 1 ]

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postfix", "start-fg"]
