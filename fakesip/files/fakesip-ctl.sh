#!/bin/sh
# fakesip-ctl - FakeSIP local payload template generator & manager for OpenWrt

PAYLOAD_DIR="/etc/fakesip/payloads"
BASE_DIR="/etc/fakesip"
MAX_BYTES=1200

ensure_dir() {
	mkdir -p "$PAYLOAD_DIR" >/dev/null 2>&1
}

is_valid_size() {
	local n="$1"
	[ -n "$n" ] || return 1
	case "$n" in
		*[!0-9]*)
			return 1
			;;
	esac
	[ "$n" -ge 1 ] && [ "$n" -le "$MAX_BYTES" ]
}

rand_bytes_hex() {
	local n="$1"
	if command -v hexdump >/dev/null 2>&1; then
		dd if=/dev/urandom bs=1 count="$n" 2>/dev/null | hexdump -v -e '1/1 "%02x"'
		return 0
	fi
	if command -v od >/dev/null 2>&1; then
		dd if=/dev/urandom bs=1 count="$n" 2>/dev/null | od -An -tx1 -v | tr -d ' \n'
		return 0
	fi
	return 1
}

hex_to_bin() {
	local hex="$1"
	local out="$2"
	local i=0
	local len=${#hex}
	local pair

	: > "$out" || return 1
	while [ "$i" -lt "$len" ]; do
		pair=$(printf '%s' "$hex" | cut -c$((i + 1))-$((i + 2)))
		printf '\\x%s' "$pair"
		i=$((i + 2))
	done | xargs -0 printf > "$out" 2>/dev/null
	[ -s "$out" ]
}

build_stun_payload() {
	local out="$1"
	local target_size="$2"
	local txid_hex=""
	local hdr_hex="000100002112a442"
	local tmp_hdr="/tmp/fakesip_stun_hdr.$$.bin"
	local rc=1

	txid_hex=$(rand_bytes_hex 12 2>/dev/null)
	if [ "${#txid_hex}" -ne 24 ]; then
		txid_hex="4a6b7c8d9e0f123456789abc"
	fi

	if hex_to_bin "${hdr_hex}${txid_hex}" "$tmp_hdr" && [ -s "$tmp_hdr" ]; then
		if [ "$target_size" -le 20 ]; then
			dd if="$tmp_hdr" bs=1 count="$target_size" of="$out" 2>/dev/null && [ -s "$out" ] && rc=0
		else
			{
				cat "$tmp_hdr"
				dd if=/dev/urandom bs=1 count=$((target_size - 20)) 2>/dev/null
			} > "$out" 2>/dev/null && [ -s "$out" ] && rc=0
		fi
	fi

	rm -f "$tmp_hdr"
	return "$rc"
}

build_quic_payload() {
	local out="$1"
	local target_size="$2"
	local dcid_hex=""
	local scid_hex=""
	local dcid_bin="/tmp/fakesip_dcid.$$.bin"
	local scid_bin="/tmp/fakesip_scid.$$.bin"
	local body_bin="/tmp/fakesip_qbody.$$.bin"
	local tmp_full="/tmp/fakesip_qfull.$$.bin"
	local body_len=0
	local rc=1

	dcid_hex=$(rand_bytes_hex 8 2>/dev/null)
	scid_hex=$(rand_bytes_hex 8 2>/dev/null)
	[ "${#dcid_hex}" -eq 16 ] || dcid_hex="8394c8f03e515708"
	[ "${#scid_hex}" -eq 16 ] || scid_hex="0123456789abcdef"

	if [ "$target_size" -gt 24 ]; then
		body_len=$((target_size - 24))
	fi

	if hex_to_bin "$dcid_hex" "$dcid_bin" && \
	   hex_to_bin "$scid_hex" "$scid_bin" && \
	   { [ "$body_len" -eq 0 ] || dd if=/dev/urandom bs=1 count="$body_len" of="$body_bin" 2>/dev/null; }; then
		{
			printf '\xc3\x00\x00\x00\x01'
			printf '\x08'
			cat "$dcid_bin"
			printf '\x08'
			cat "$scid_bin"
			printf '\x00\x44\x75\x00\x00\x00\x00'
			[ "$body_len" -gt 0 ] && cat "$body_bin"
		} > "$tmp_full" 2>/dev/null && \
		dd if="$tmp_full" bs=1 count="$target_size" of="$out" 2>/dev/null && \
		[ -s "$out" ] && rc=0
	fi

	rm -f "$dcid_bin" "$scid_bin" "$body_bin" "$tmp_full"
	return "$rc"
}

cmd_generate() {
	local proto="${1:-quic}"
	local req_size="${2:-}"
	local out_file=""
	local sz=0

	ensure_dir

	case "$proto" in
		quic)
			[ -n "$req_size" ] || req_size=1150
			if ! is_valid_size "$req_size"; then
				echo "ERROR: invalid size $req_size (must be 1..${MAX_BYTES})" >&2
				return 1
			fi
			out_file="${PAYLOAD_DIR}/preset_quic_${req_size}b.bin"
			if ! build_quic_payload "$out_file" "$req_size"; then
				echo "ERROR: failed to build quic payload" >&2
				return 1
			fi
			;;
		stun)
			[ -n "$req_size" ] || req_size=28
			if ! is_valid_size "$req_size"; then
				echo "ERROR: invalid size $req_size (must be 1..${MAX_BYTES})" >&2
				return 1
			fi
			out_file="${PAYLOAD_DIR}/preset_stun_${req_size}b.bin"
			if ! build_stun_payload "$out_file" "$req_size"; then
				echo "ERROR: failed to build stun payload" >&2
				return 1
			fi
			;;
		*)
			echo "ERROR: unsupported payload type: $proto (use quic or stun)" >&2
			return 1
			;;
	esac

	sz=$(wc -c < "$out_file" 2>/dev/null | tr -d '[:space:]')
	if [ -z "$sz" ] || [ "$sz" -le 0 ] || [ "$sz" -gt "$MAX_BYTES" ]; then
		rm -f "$out_file"
		echo "ERROR: generated payload size out of bounds: ${sz:-0}" >&2
		return 1
	fi

	chmod 0644 "$out_file" >/dev/null 2>&1
	printf 'OK|%s|%s|%s|local-template\n' "$out_file" "$sz" "$proto"
	return 0
}

emit_file_entry() {
	local f="$1"
	local base sz proto

	[ -f "$f" ] || return 0
	base=$(basename "$f")
	sz=$(wc -c < "$f" 2>/dev/null | tr -d '[:space:]')
	[ -n "$sz" ] && [ "$sz" -gt 0 ] || return 0

	case "$base" in
		*stun*)
			proto="STUN"
			;;
		*quic*)
			proto="QUIC"
			;;
		*)
			proto="BIN"
			;;
	esac

	printf '%s|%s|%s|%s\n' "$base" "$f" "$sz" "$proto"
}

cmd_list() {
	local f
	ensure_dir

	for f in "$PAYLOAD_DIR"/*.bin; do
		emit_file_entry "$f"
	done

	for f in "$BASE_DIR"/*.bin; do
		emit_file_entry "$f"
	done
}

cmd_delete() {
	local target_path="$1"
	local resolved_dir1 resolved_dir2

	ensure_dir
	if [ -z "$target_path" ]; then
		echo "ERROR: empty file path" >&2
		return 1
	fi

	case "$target_path" in
		*..*)
			echo "ERROR: invalid path" >&2
			return 1
			;;
	esac

	resolved_dir1=$(cd "$PAYLOAD_DIR" 2>/dev/null && pwd -P)
	resolved_dir2=$(cd "$BASE_DIR" 2>/dev/null && pwd -P)

	case "$target_path" in
		"${resolved_dir1}/"*.bin|"${PAYLOAD_DIR}/"*.bin|"${resolved_dir2}/"*.bin|"${BASE_DIR}/"*.bin)
			;;
		*)
			echo "ERROR: only .bin files under /etc/fakesip/ can be deleted" >&2
			return 1
			;;
	esac

	if [ ! -e "$target_path" ]; then
		echo "ERROR: file not found: $target_path" >&2
		return 1
	fi

	if ! rm -f "$target_path"; then
		echo "ERROR: failed to delete: $target_path" >&2
		return 1
	fi

	echo "OK|$target_path"
	return 0
}

case "$1" in
	generate)
		shift
		cmd_generate "$1" "$2"
		;;
	list)
		cmd_list
		;;
	delete)
		shift
		cmd_delete "$1"
		;;
	*)
		echo "Usage: $0 {generate <quic|stun> [1..1200]|list|delete <filepath>}" >&2
		exit 1
		;;
esac