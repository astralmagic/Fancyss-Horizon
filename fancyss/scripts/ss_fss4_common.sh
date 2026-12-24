#!/bin/sh

# Fancyss Horizon 4.0 shared shell utility library (AX86U / BusyBox / POSIX sh safe).
# - Never invokes `command -v` (absent on RT-AX86U 388.11_0 ash; forbidden by test_ax86u_shell_compat.py).
# - Provides safe fallbacks when `mktemp`, `stat`, or fractional `sleep` are absent on firmware.
# - Read-only helper library: sourcing has zero filesystem, DBus, cron, or service side effects.

FSS4_COMMON_LOADED=1

fss4_has_fn() {
	[ -n "${1:-}" ] || return 1
	case "$1" in
		*[!A-Za-z0-9_]*) return 1 ;;
	esac
	type "$1" >/dev/null 2>&1
}

fss4_which() {
	local name="$1" old_ifs dir cand
	[ -n "${name}" ] || return 1
	case "${name}" in
		/*)
			[ -x "${name}" ] && [ ! -d "${name}" ] && { printf '%s\n' "${name}"; return 0; }
			return 1
			;;
	esac
	if type which >/dev/null 2>&1; then
		cand="$(which "${name}" 2>/dev/null | sed -n '1p')"
		if [ -n "${cand}" ] && [ -x "${cand}" ] && [ ! -d "${cand}" ]; then
			printf '%s\n' "${cand}"
			return 0
		fi
	fi
	old_ifs="${IFS}"
	IFS=":"
	for dir in ${PATH:-/usr/bin:/bin}; do
		[ -n "${dir}" ] || dir="."
		cand="${dir}/${name}"
		if [ -x "${cand}" ] && [ ! -d "${cand}" ]; then
			IFS="${old_ifs}"
			printf '%s\n' "${cand}"
			return 0
		fi
	done
	IFS="${old_ifs}"
	return 1
}

fss4_pick_jq() {
	local ksroot="${KSROOT:-/koolshare}" found=""
	if [ -n "${FSS4_JQ_BIN:-}" ] && [ -x "${FSS4_JQ_BIN}" ]; then
		printf '%s\n' "${FSS4_JQ_BIN}"
		return 0
	fi
	if [ -x "${ksroot}/bin/jq" ]; then
		printf '%s\n' "${ksroot}/bin/jq"
		return 0
	fi
	found="$(fss4_which jq)" && [ -n "${found}" ] && { printf '%s\n' "${found}"; return 0; }
	return 1
}

fss4_pick_sha256() {
	local found=""
	if [ -n "${FSS4_SHA256SUM_BIN:-}" ] && [ -x "${FSS4_SHA256SUM_BIN}" ]; then
		printf '%s\n' "${FSS4_SHA256SUM_BIN}"
		return 0
	fi
	found="$(fss4_which sha256sum)" && [ -n "${found}" ] && { printf '%s\n' "${found}"; return 0; }
	if [ -x "/usr/bin/sha256sum" ]; then
		printf '%s\n' "/usr/bin/sha256sum"
		return 0
	fi
	if [ -x "/bin/sha256sum" ]; then
		printf '%s\n' "/bin/sha256sum"
		return 0
	fi
	found="$(fss4_which openssl)" && [ -n "${found}" ] && { printf 'openssl:%s\n' "${found}"; return 0; }
	return 1
}

fss4_sha256_stdin() {
	local sha_bin="${1:-}" out="" h=""
	[ -n "${sha_bin}" ] || sha_bin="$(fss4_pick_sha256 2>/dev/null)" || return 1
	case "${sha_bin}" in
		openssl:*)
			out="$("${sha_bin#openssl:}" dgst -sha256 2>/dev/null)" || return 1
			h="${out##* }"
			;;
		*)
			out="$("${sha_bin}" 2>/dev/null)" || return 1
			h="${out%% *}"
			;;
	esac
	case "${h}" in
		""|*[!0-9a-fA-F]*) return 1 ;;
	esac
	[ "${#h}" -eq 64 ] || return 1
	printf '%s\n' "${h}" | tr 'A-F' 'a-f'
}

fss4_pick_flock() {
	local found=""
	if [ -n "${FSS4_FLOCK_BIN:-}" ] && [ -x "${FSS4_FLOCK_BIN}" ]; then
		printf '%s\n' "${FSS4_FLOCK_BIN}"
		return 0
	fi
	found="$(fss4_which flock)" && [ -n "${found}" ] && { printf '%s\n' "${found}"; return 0; }
	return 1
}

fss4_is_uint() {
	case "${1:-}" in
		""|*[!0-9]*) return 1 ;;
		*) return 0 ;;
	esac
}

fss4_mktemp_dir() {
	local prefix="${1:-fss4}" base="${2:-${TMPDIR:-/tmp}}" mk="" d="" n=0
	base="${base%/}"
	[ -n "${base}" ] || base="/tmp"
	[ -d "${base}" ] || return 1
	mk="$(fss4_which mktemp 2>/dev/null || true)"
	if [ -n "${mk}" ]; then
		d="$("${mk}" -d "${base}/${prefix}.XXXXXX" 2>/dev/null)" || return 1
		if [ -n "${d}" ] && [ -d "${d}" ] && [ ! -L "${d}" ]; then
			chmod 700 "${d}" 2>/dev/null || true
			printf '%s\n' "${d}"
			return 0
		fi
		return 1
	fi
	while [ "${n}" -lt 256 ]; do
		d="${base}/${prefix}.$$.${n}"
		if ( umask 077; mkdir "${d}" 2>/dev/null ); then
			chmod 700 "${d}" 2>/dev/null || true
			printf '%s\n' "${d}"
			return 0
		fi
		[ -e "${d}" ] || return 1
		n=$((n + 1))
	done
	return 1
}

fss4_mktemp_file() {
	local dir="${1:-${TMPDIR:-/tmp}}" prefix="${2:-.tmp}" mk="" f="" n=0
	dir="${dir%/}"
	[ -n "${dir}" ] || dir="/tmp"
	[ -d "${dir}" ] || return 1
	mk="$(fss4_which mktemp 2>/dev/null || true)"
	if [ -n "${mk}" ]; then
		f="$("${mk}" "${dir}/${prefix}.XXXXXX" 2>/dev/null)" || return 1
		if [ -n "${f}" ] && [ -f "${f}" ] && [ ! -L "${f}" ]; then
			chmod 600 "${f}" 2>/dev/null || true
			printf '%s\n' "${f}"
			return 0
		fi
		return 1
	fi
	while [ "${n}" -lt 256 ]; do
		f="${dir}/${prefix}.$$.${n}"
		if ( umask 077; set -C; : > "${f}" ) 2>/dev/null; then
			chmod 600 "${f}" 2>/dev/null || true
			printf '%s\n' "${f}"
			return 0
		fi
		[ -e "${f}" ] || return 1
		n=$((n + 1))
	done
	return 1
}

fss4_stat_size() {
	local p="$1" sz=""
	[ -f "${p}" ] && [ ! -L "${p}" ] || return 1
	sz="$(stat -c %s "${p}" 2>/dev/null || stat -f %z "${p}" 2>/dev/null || true)"
	case "${sz}" in
		""|*[!0-9]*)
			sz="$(wc -c < "${p}" 2>/dev/null | tr -dc '0-9')"
			;;
	esac
	case "${sz}" in
		""|*[!0-9]*) return 1 ;;
	esac
	printf '%s\n' "${sz}"
}

fss4_ls_mode_octal() {
	local perm="$1"
	awk -v s="${perm}" '
	BEGIN {
		if (length(s) < 10) exit 1
		m = 0
		if (substr(s, 2, 1) == "r") m += 400
		if (substr(s, 3, 1) == "w") m += 200
		c = substr(s, 4, 1); if (c == "x" || c == "s") m += 100
		if (substr(s, 5, 1) == "r") m += 40
		if (substr(s, 6, 1) == "w") m += 20
		c = substr(s, 7, 1); if (c == "x" || c == "s") m += 10
		if (substr(s, 8, 1) == "r") m += 4
		if (substr(s, 9, 1) == "w") m += 2
		c = substr(s, 10, 1); if (c == "x" || c == "t") m += 1
		printf "%d\n", m
	}'
}

fss4_stat_mode() {
	local p="$1" m="" ls_line=""
	[ -e "${p}" ] || return 1
	m="$(stat -c %a "${p}" 2>/dev/null || stat -f %Lp "${p}" 2>/dev/null || true)"
	case "${m}" in
		""|*[!0-7]*)
			ls_line="$(ls -ld "${p}" 2>/dev/null || true)"
			m="$(fss4_ls_mode_octal "${ls_line%% *}" 2>/dev/null || true)"
			;;
	esac
	case "${m}" in
		""|*[!0-7]*) return 1 ;;
	esac
	while [ "${#m}" -gt 1 ]; do
		case "${m}" in
			0*) m="${m#0}" ;;
			*) break ;;
		esac
	done
	printf '%s\n' "${m}"
}

fss4_sleep_short() {
	if sleep 0.05 >/dev/null 2>&1; then
		return 0
	fi
	if fss4_which usleep >/dev/null 2>&1 && usleep 50000 >/dev/null 2>&1; then
		return 0
	fi
	sleep 1 >/dev/null 2>&1 || true
}

fss4_path_has_symlink() {
	local p="$1" cur="" rest="" seg=""
	[ -n "${p}" ] || return 1
	case "${p}" in
		*../*|*/../*|*/..|..) return 0 ;;
	esac
	case "${p}" in
		/*) cur=""; rest="${p#/}" ;;
		*) cur="."; rest="${p}" ;;
	esac
	while [ -n "${rest}" ]; do
		case "${rest}" in
			*/*) seg="${rest%%/*}"; rest="${rest#*/}" ;;
			*) seg="${rest}"; rest="" ;;
		esac
		[ -n "${seg}" ] || continue
		[ "${seg}" = ".." ] && return 0
		if [ -z "${cur}" ]; then
			cur="/${seg}"
		elif [ "${cur}" = "." ]; then
			cur="${seg}"
		else
			cur="${cur}/${seg}"
		fi
		if [ -L "${cur}" ]; then
			return 0
		fi
	done
	return 1
}

fss4_write_test_model() {
	local src="$1" out="$2" root="" parent="" base="" real_parent=""
	[ "${FSS4_TEST_MODE:-0}" = "1" ] || return 0
	[ -n "${out}" ] || return 0
	case "${out}" in /*) ;; *) return 0 ;; esac
	case "${out}" in *"/../"*|*"/..") return 0 ;; esac
	parent="${out%/*}"
	base="${out##*/}"
	[ -n "${parent}" ] && [ -n "${base}" ] || return 0
	[ "${base}" != "." ] && [ "${base}" != ".." ] || return 0
	[ -d "${parent}" ] && [ ! -L "${out}" ] || return 0
	root="$(cd "${TMPDIR:-/tmp}" 2>/dev/null && pwd -P)" || return 0
	real_parent="$(cd "${parent}" 2>/dev/null && pwd -P)" || return 0
	[ -w "${real_parent}" ] || return 0
	case "${real_parent}" in "${root}"|"${root}"/*) ;; *) return 0 ;; esac
	( umask 077; set -C; cat "${src}" > "${real_parent}/${base}" ) 2>/dev/null || true
	return 0
}

FSS4_DUPKEY_JQ='
reduce inputs as $e ({stack:[{path:[], keys:{}}], dup:false};
  ($e[0]) as $p
  | if ($e | length) == 1 then
      .stack = .stack[:([0, (($p | length) - 1)] | max)]
    else
      ($p | length) as $l
      | if $l == 0 then .
        else
          (reduce range(1; $l) as $k (.;
            ($p[:$k]) as $pp
            | if ($k < (.stack | length)) and (.stack[$k].path == $pp) then .
              else
                .stack = .stack[:$k]
                | ($p[$k - 1]) as $tok
                | (if ($tok | type) == "string" then
                    if .stack[$k - 1].keys[$tok] == true then .dup = true else . end
                    | .stack[$k - 1].keys[$tok] = true
                  else . end)
                | .stack += [{path:$pp, keys:{}}]
              end
          )) as $st
          | ($p[$l - 1]) as $leafTok
          | ($st | if ($leafTok | type) == "string" then
              if .stack[$l - 1].keys[$leafTok] == true then .dup = true else . end
              | .stack[$l - 1].keys[$leafTok] = true
            else . end)
        end
    end)
| .dup
'
