#!/bin/sh
# Runs real ux_configure from ss_fss4_workspace.sh per case without entering ux_running/ux_apply.
# Usage: sh tests/fss4_ux_impact_reload.sh <tmpDir>   (cwd must be repository root; tmpDir contains cases.json)
set -u
CASE_DIR="$1"
export PATH="/usr/local/bin:/usr/bin:/bin:$PATH"
SCRIPT_DIR="$PWD/fancyss/scripts"
export FSS4_BR_SCRIPT_DIR="$SCRIPT_DIR"
export FSS4_TEST_MODE=1
export FSS4_TEST_ROOT="$CASE_DIR/root"

. "$SCRIPT_DIR/ss_fss4_runtime.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_retarget.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_workspace.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_devices.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_rule_edit.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_upstreams.sh" || exit 2
. "$SCRIPT_DIR/ss_fss4_family.sh" || exit 2

jq="$(command -v jq)" || exit 2
fss4_pick_jq() { printf '%s\n' "$jq"; }
rt_sha() { sha256sum | awk '{print $1}'; }
rt_hash() { printf '%s' "$1" | sha256sum | awk '{print $1}'; }
fss4_sha256_stdin() { sha256sum | awk '{print $1}'; }
rt_valid_json() { [ -s "$1" ] && "$jq" -e . "$1" >/dev/null 2>&1; }

rt_value() {
	"$jq" -r --arg k "$1" 'if has($k) then (.[$k]|tostring) else "" end' "$KV" 2>/dev/null
}
fss4_br_dbus_key_exists() {
	"$jq" -e --arg k "$1" 'has($k)' "$KV" >/dev/null 2>&1
}
dbus() {
	case "${1:-}" in
	get) rt_value "${2:-}" ;;
	list)
		p="${2:-}"
		"$jq" -r --arg p "$p" 'to_entries[] | select(.key|startswith($p)) | .key + "=" + (.value|tostring)' "$KV"
		;;
	esac
}
fss4_br_legacy_busy() { return 1; }
fss4_br_emit_fault() { :; }
ux_fault() {
	"$jq" -cn --arg err "${1:-UNKNOWN}" '{fault:$err}' > "$w/out.json"
	exit 0
}

count="$("$jq" 'length' "$CASE_DIR/cases.json")"
i=0
while [ "$i" -lt "$count" ]; do
	w="$CASE_DIR/w-$i"
	mkdir -p "$w"
	: > "$w/changes"
	KV="$w/kv.json"
	export w KV
	"$jq" -c --argjson idx "$i" '.[$idx]' "$CASE_DIR/cases.json" > "$w/case.json"
	"$jq" '.kv' "$w/case.json" > "$KV"
	"$jq" '.input' "$w/case.json" > "$w/input.json"
	input="$w/input.json"
	action="$("$jq" -r .action "$w/case.json")"
	schema="$("$jq" -r .schema "$w/case.json")"
	keys="$("$jq" -r '.keys | join(" ")' "$w/case.json")"
	service="$CASE_DIR/root/koolshare/ss/ssconfig.sh"
	config="$CASE_DIR/root/koolshare/ss/xray.json"
	root="$FSS4_TEST_ROOT"
	edition="full"
	export input action schema keys service config root edition

	(
		: > "$w/schedule.before"; : > "$w/schedule.after"
		ux_projection >/dev/null 2>&1 || true
		if [ "${TRACE_UX:-0}" = "1" ]; then set -x; fi
		if ux_configure; then
			[ -f "$w/out.json" ] || "$jq" -cn --arg reload "$reload" '{reload:$reload}' > "$w/out.json"
		else
			printf '{"cfgFail":true}' > "$w/out.json"
		fi
	) >"$w/stdout.log" 2>"$w/stderr.log" || true
	[ ! -f "$w/out.json" ] || : > /dev/null
	if [ ! -f "$w/out.json" ]; then
		printf '{"i":%d,"result":{"cfgFail":true}}\n' "$i"
	elif "$jq" -e '.cfgFail==true' "$w/out.json" >/dev/null; then
		tail -c 1500 "$w/stderr.log" | tr '\n' ' ' > "$w/err.txt"
		"$jq" -cn --argjson r "$(cat "$w/out.json")" --rawfile e "$w/err.txt" --argjson i "$i" '{i:$i, result:($r + {err:$e})}'
	else
		"$jq" -c --argjson idx "$i" '{i:$idx, result:.}' "$w/out.json"
	fi
	i=$((i + 1))
done
