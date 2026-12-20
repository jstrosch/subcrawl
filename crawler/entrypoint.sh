#!/bin/sh
# Container start: root only for what needs it (ownership of writable paths,
# the ClamAV daemon, supervisor), then everything else runs as the
# unprivileged subcrawl user, so crawled content is never parsed as root.
#   no command / "web"   -> the web app (gunicorn), as before
#   anything else        -> that command (subcrawl.py, submit.py, bash, ...)
# ClamAV starts automatically for the web app and for any command that
# mentions ClamAVProcessing. `docker compose exec` still gives root.
set -eu
APP_UID=1500
SOCKET=/var/run/clamav/clamd.ctl

own() {  # hand a writable path to the app user, including files a root-run image left inside
    [ -d "$1" ] || return 0
    # -h: change a symlink itself, never what it points to (the app user could plant one)
    find "$1" ! -uid "$APP_UID" -exec chown -h "$APP_UID:$APP_UID" {} +
}

start_clamd() {
    [ -S "$SOCKET" ] && return 0
    service clamav-daemon start >/dev/null 2>&1 || true
    i=0
    while [ ! -S "$SOCKET" ] && [ "$i" -lt 90 ]; do sleep 2; i=$((i + 1)); done
    [ -S "$SOCKET" ] || echo "[entrypoint] ClamAV did not start; ClamAVProcessing will fail" >&2
}

as_app() {  # replace this shell with the command, as subcrawl, with no way back to root
    exec setpriv --reuid="$APP_UID" --regid="$APP_UID" --init-groups \
        --inh-caps=-all --bounding-set=-all --no-new-privs -- \
        env HOME=/home/subcrawl USER=subcrawl "$@"
}

own /subcrawl/data
own /var/log/subcrawl

if [ "$#" -eq 0 ] || [ "$*" = "web" ]; then
    start_clamd
    service supervisor start
    as_app gunicorn app.main:app -b 0.0.0.0:8000 --reload --workers 4
fi

case "$*" in
    *ClamAVProcessing*) start_clamd ;;
esac
if ! setpriv --reuid="$APP_UID" --regid="$APP_UID" --init-groups test -w /subcrawl/samples; then
    echo "[entrypoint] /subcrawl/samples is not writable by UID $APP_UID: candidates can't be saved" \
         "(on the VM: sudo chown -R $APP_UID:\$(id -g) /srv/samples && sudo chmod 2770 /srv/samples)" >&2
fi
as_app "$@"
