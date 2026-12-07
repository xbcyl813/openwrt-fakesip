#!/bin/sh

LOG_FILE="/tmp/fakesip.log"
TMP_FILE="${LOG_FILE}.trim.$$"
WINDOW_SECS=86400

cleanup_tmp() {
	rm -f "$TMP_FILE"
}
trap cleanup_tmp EXIT INT TERM

parse_epoch() {
	local ts="$1"
	local ep=""

	[ -n "$ts" ] || return 1
	ep=$(date -d "$ts" +%s 2>/dev/null) && [ -n "$ep" ] && {
		printf '%s' "$ep"
		return 0
	}

	if command -v busybox >/dev/null 2>&1; then
		ep=$(busybox date -d "$ts" +%s 2>/dev/null) && [ -n "$ep" ] && {
			printf '%s' "$ep"
			return 0
		}
	fi

	return 1
}

trim_logs() {
	local now_ep cutoff_ep line ts line_ep

	[ -f "$LOG_FILE" ] || return 0
	[ -s "$LOG_FILE" ] || return 0

	now_ep=$(date +%s 2>/dev/null)
	[ -n "$now_ep" ] || return 0
	cutoff_ep=$((now_ep - WINDOW_SECS))

	: > "$TMP_FILE"
	while IFS= read -r line || [ -n "$line" ]; do
		ts=$(printf '%.19s' "$line")
		case "$ts" in
			[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]\ [0-9][0-9]:[0-9][0-9]:[0-9][0-9])
				line_ep=$(parse_epoch "$ts" 2>/dev/null) || {
					printf '%s\n' "$line" >> "$TMP_FILE"
					continue
				}
				if [ "$line_ep" -ge "$cutoff_ep" ]; then
					printf '%s\n' "$line" >> "$TMP_FILE"
				fi
				;;
			*)
				printf '%s\n' "$line" >> "$TMP_FILE"
				;;
		esac
	done < "$LOG_FILE"

	mv "$TMP_FILE" "$LOG_FILE"
}

case "${1:-trim}" in
	clear)
		: > "$LOG_FILE"
		;;
	trim|*)
		trim_logs
		;;
esac