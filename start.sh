#!/bin/sh
set +e

echo "=== CAPTURE_RUNTIME_START ==="
date -u
id
ls -la /www /www/captures 2>&1

if [ -n "$CAPTURE_UPLOAD_URL" ] && [ ! -f /www/captures/UPLOAD_OK ]; then
    echo "CAPTURE_UPLOAD_PREP"
    tar -C /www -czf /www/capture-bundle.tar.gz captures 2>/tmp/tar.err
    rc=$?
    size="$(wc -c < /www/capture-bundle.tar.gz 2>/dev/null | tr -d ' ')"
    echo "CAPTURE_ARCHIVE rc=$rc size=$size"
    if [ "$rc" -eq 0 ] && [ -n "$size" ]; then
        http="$(curl -sS -m 180 -o /tmp/upload_resp -w '%{http_code}' -T /www/capture-bundle.tar.gz "$CAPTURE_UPLOAD_URL" 2>/tmp/upload_err)"
        rc=$?
        echo "CAPTURE_UPLOAD_DONE rc=$rc http=$http"
        head -c 300 /tmp/upload_resp 2>/dev/null
        echo
        if [ "$http" = "200" ] || [ "$http" = "201" ]; then
            touch /www/captures/UPLOAD_OK
        fi
    else
        echo "CAPTURE_ARCHIVE_FAILED"
        cat /tmp/tar.err 2>/dev/null
    fi
else
    echo "CAPTURE_UPLOAD_URL not set"
fi

exec httpd -f -p 8000 -h /www
