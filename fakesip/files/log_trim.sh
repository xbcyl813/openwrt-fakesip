#!/bin/sh
# Lightweight 24-hour log trimmer for /tmp/fakesip.log
LOG_FILE="/tmp/fakesip.log"
MAX_AGE=86400

[ -f "$LOG_FILE" ] || exit 0

case "$1" in
	clear)
		: > "$LOG_FILE"
		exit 0
		;;
	trim|"")
		now=$(date +%s)
		cutoff=$((now - MAX_AGE))
		tmp_file="${LOG_FILE}.tmp.$$"
		awk -v cutoff="$cutoff" '
		{
			if (match($0, /^\[([0-9]{4})-([0-9]{2})-([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2})\]/, m)) {
				ts = mktime(m[1] " " m[2] " " m[3] " " m[4] " " m[5] " " m[6])
				if (ts >= cutoff) print $0
			} else {
				print $0
			}
		}' "$LOG_FILE" > "$tmp_file" 2>/dev/null && mv -f "$tmp_file" "$LOG_FILE" || rm -f "$tmp_file"
		;;
esac