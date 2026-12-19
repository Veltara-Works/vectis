FROM alpine:3.24

# Service users at FIXED IDs, created before any package installs: the ids every
# image up to v0.1.68-rc1 shipped. Left to the packages, the ids depend on install
# order (busybox 1.37.0-r35 added a klogd system user during `apk upgrade` and
# shifted rspamd and unbound by one; v0.1.68-rc2 canary, 2026-12-19). The package
# scripts keep users that already exist.
RUN addgroup -S -g 101 rspamd \
 && addgroup -S -g 102 unbound \
 && adduser -S -D -H -u 100 -G rspamd -h /var/lib/rspamd -s /sbin/nologin -g rspamd rspamd \
 && adduser -S -D -H -u 101 -G unbound -h /etc/unbound -s /sbin/nologin -g "Unbound user" unbound

# PKG_REFRESH changes on every workflow run (release.yml / trivy.yml pass the
# run id), so the GHA layer cache can never replay a stale package upgrade:
# this layer and the ones after it rebuild; earlier build stages stay cached.
ARG PKG_REFRESH=local
# Upgrade the base's packages too (OpenSSL, zlib, ...): alpine:3.24 is only
# re-tagged now and then, so without this a rebuild ships stale libraries.
RUN echo "package refresh: ${PKG_REFRESH}" && apk upgrade --no-cache && apk add --no-cache \
    rspamd \
    rspamd-controller \
    rspamd-proxy \
    ca-certificates \
    curl \
    unbound

# Fail the build if a package moved a service user off its fixed id.
RUN test "$(id -u rspamd):$(id -g rspamd):$(id -u unbound):$(id -g unbound)" = "100:101:101:102" \
 || { echo "service user ids drifted:"; grep -E '^(postfix|postdrop|dovecot|dovenull|rspamd|unbound|clamav|klogd):' /etc/passwd /etc/group; exit 1; }

# Config will be bind-mounted from generated configs
VOLUME ["/etc/rspamd/local.d", "/var/vectis/dkim"]

# Milter port for Postfix, controller for management
EXPOSE 11332 11334

# Static image config: module switches for Redis-dependent modules we do not
# run (neural, url_redirector) and the DNS override that points rspamd at the
# bundled resolver (options.inc). override.d, not local.d: local.d is a VOLUME
# and is populated by bind mounts from the config engine.
COPY docker/rspamd/override.d/ /etc/rspamd/override.d/
# Bundled recursion-only resolver for rspamd's DNS (ADR-026, #258).
COPY docker/rspamd/unbound.conf /etc/unbound/unbound.conf
COPY docker/rspamd/docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# Healthcheck via the controller HTTP endpoint (port 11334)
HEALTHCHECK --interval=30s --timeout=10s --retries=3 --start-period=15s \
    CMD curl -sf http://localhost:11334/ping && { [ "$VECTIS_RSPAMD_LOCAL_RESOLVER" = "false" ] || nslookup health.vectis.internal 127.0.0.1 >/dev/null; } || exit 1

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["rspamd", "-f", "-u", "rspamd", "-g", "rspamd"]
