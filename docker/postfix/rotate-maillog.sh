#!/bin/sh
# Keeps the Postfix mail log bounded (#402). Runs in the background for the life
# of the container: rotates mail.log once a day (sooner if it gets big), gzips
# the old file and deletes rotated files after RETAIN_DAYS.
#
# `postfix logrotate` renames the log, reloads Postfix so it opens a new one, and
# compresses the renamed file. The API's log tailer follows the rename.

LOG=${MAILLOG:-/var/log/postfix/mail.log}
RETAIN_DAYS=${MAILLOG_RETAIN_DAYS:-30}
MAX_BYTES=${MAILLOG_MAX_BYTES:-104857600}
INTERVAL=${MAILLOG_CHECK_INTERVAL:-3600}
# Wait past startup so a rotation never lands inside an update's health window.
FIRST_DELAY=${MAILLOG_FIRST_DELAY:-600}

check() {
    # A container stopped mid-compression leaves the renamed file behind, with a
    # partial .gz next to it that would make every later gzip attempt fail.
    for f in "$LOG".*; do
        case "$f" in *.gz|"$LOG.*") continue ;; esac
        rm -f "$f.gz"
        gzip "$f"
    done

    find "$(dirname "$LOG")" -name "$(basename "$LOG").*" -mtime "+$RETAIN_DAYS" -delete

    [ -s "$LOG" ] || return 0
    # The date is in the rotated file's name, so this survives restarts.
    set -- "$LOG.$(date +%Y%m%d)"-*
    if [ -e "$1" ] && [ "$(stat -c %s "$LOG")" -lt "$MAX_BYTES" ]; then
        return 0
    fi
    postfix logrotate
    # Postfix only creates the new file at its next log line, which can be hours
    # away. Until then `tail -F` in the entrypoint would warn every second.
    (umask 077; : >> "$LOG")
}

sleep "$FIRST_DELAY"
while :; do
    check
    sleep "$INTERVAL"
done
