FROM alpine:3.24

# clamav          — base libs + freshclam (signature updater)
# clamav-daemon   — clamd binary
# clamav-clamdscan — used by HEALTHCHECK and sysadmin smoke test
# clamav-libunrar — RAR archive support (commonly used in mail attachments)
# bind-tools      — clamd reverse-DNS lookups + diagnostics
# Service user at a FIXED ID, created before any package installs: the id every
# image up to v0.1.68-rc1 shipped, which owns existing installs' clamav-data
# volume. Left to the packages, the id depends on install order (busybox
# 1.37.0-r35 added a klogd system user during `apk upgrade` and shifted clamav to
# 101; v0.1.68-rc2 canary, 2026-12-19). The package scripts keep users that
# already exist.
RUN addgroup -S -g 101 clamav \
 && adduser -S -D -H -u 100 -G clamav -h /var/lib/clamav -s /sbin/nologin -g clamav clamav

# PKG_REFRESH changes on every workflow run (release.yml / trivy.yml pass the
# run id), so the GHA layer cache can never replay a stale package upgrade:
# this layer and the ones after it rebuild; earlier build stages stay cached.
ARG PKG_REFRESH=local
# Upgrade the base's packages too (OpenSSL, zlib, ...): alpine:3.24 is only
# re-tagged now and then, so without this a rebuild ships stale libraries.
RUN echo "package refresh: ${PKG_REFRESH}" && apk upgrade --no-cache && apk add --no-cache \
    clamav \
    clamav-daemon \
    clamav-clamdscan \
    clamav-libunrar \
    ca-certificates \
    bind-tools

# Fail the build if a package moved a service user off its fixed id.
RUN test "$(id -u clamav):$(id -g clamav)" = "100:101" \
 || { echo "service user ids drifted:"; grep -E '^(postfix|postdrop|dovecot|dovenull|rspamd|unbound|clamav|klogd):' /etc/passwd /etc/group; exit 1; }

# Pre-populate the signature database during image build. ~1.5 GB download
# happens once at build time so a fresh container boots in seconds instead
# of waiting 5-10 minutes for the first freshclam run. The clamav-data
# volume preserves these across restarts; freshclam in the entrypoint keeps
# them current. The `|| true` survives transient mirror flakiness — a
# missing initial DB just means the first runtime freshclam has more to
# pull, not a broken image.
RUN mkdir -p /var/lib/clamav /var/log/clamav /var/run/clamav \
    && chown -R clamav:clamav /var/lib/clamav /var/log/clamav /var/run/clamav \
    && (su -s /bin/sh clamav -c "freshclam --no-warnings --quiet" || true)

# Signature database lives here. Bind to a named volume in compose so a
# container restart doesn't trigger a full re-download.
VOLUME ["/var/lib/clamav"]

# clamd TCP listener — rspamd connects here from vectis-mail.
EXPOSE 3310

COPY docker/clamav/docker-entrypoint.sh /usr/local/bin/
RUN chmod +x /usr/local/bin/docker-entrypoint.sh

# clamdscan --ping=N exits 0 when clamd PONGs within N seconds.
# start_period is generous (180s) because a freshly-mounted empty
# clamav-data volume forces an initial freshclam download before clamd
# can load the DB and start answering. Once warm, ping is sub-second.
HEALTHCHECK --interval=30s --timeout=15s --retries=3 --start-period=180s \
    CMD clamdscan --ping=1 || exit 1

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["clamd", "--foreground=yes"]
