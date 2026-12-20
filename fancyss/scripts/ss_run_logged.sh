#!/bin/sh

# Preserve the action's exit status across tee on shells without pipefail.
# FD 3 carries only the result, FD 4 carries the live log. Close both for
# the action so delayed recovery and other background jobs cannot hold them.
fss_run_logged() {
	local log="$1" extra="$2" result=""
	shift 2
	{
		result="$(
			{
				{ (exec 3>&- 4>&-; "$@") 2>&1; printf '%s\n' "$?" >&3; } |
					tee -a "${log}" ${extra:+"${extra}"} >&4
			} 3>&1
		)"
	} 4>&1
	# An interrupted pipeline may produce no result.
	case "${result}" in
	''|*[!0-9]*) return 1 ;;
	*) return "${result}" ;;
	esac
}
