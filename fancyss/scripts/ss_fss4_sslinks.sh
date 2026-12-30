#!/bin/sh
# ssLinks authenticates in the browser against a fixed HTTPS service. No
# email, password or bearer is accepted here. A caller-supplied account digest
# never grants authority to replace an existing profile.
ux_sslinks_bind() {
	local now="" binding="" check=""
	now="$(fss4_br_now_epoch)" || return 1
	"$jq" -e --argjson now "$now" --slurpfile inventory "$w/profile-index" '
		def hash: type=="string" and test("^[0-9a-f]{64}\\z");
		.params as $p | $p.sslinks as $link |
		$p.op=="add" and ($link|type=="object" and keys==["account","binding","expires"] and
			(.account|hash) and (.binding|hash) and
			(.expires|type=="number" and floor==. and .>$now and .<=$now+360)) and
		($p.fields|keys==["enabled","name","ua_custom","ua_mode","url"] and
			.name=="ssLinks" and .enabled==false and .ua_mode=="custom" and .ua_custom=="fancyss_sslinks" and
			(.url|test("^https://ss\\.mba/[A-Za-z0-9_./~-]+\\?token=[A-Za-z0-9_~.=-]{8,512}\\z")
				and (test("/\\.\\.?/|//ss\\.mba//")|not))) and
		all($inventory[0][];.account!=$link.account)
	' "$input" >/dev/null 2>&1 || return 1
	"$jq" -ej '.params|.sslinks.account+"\n"+.fields.url' "$input" > "$w/link-binding" 2>/dev/null || return 1
	binding="$(rt_sha < "$w/link-binding")" && [ -n "$binding" ] || return 1
	check="$("$jq" -er .params.sslinks.binding "$input")" && [ "$check" = "$binding" ] || return 1
	"$jq" -ceS --slurpfile request "$input" '
		select(.enabled==false and .schedule.enabled==false) |
		.sslinks=($request[0].params.sslinks|{account,binding})
	' "$w/profile-next" > "$w/profile-bound" 2>/dev/null &&
		cat "$w/profile-bound" > "$w/profile-next"
}
