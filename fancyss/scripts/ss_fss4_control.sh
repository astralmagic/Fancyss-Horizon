#!/bin/sh
# #91 bridge-only, explicit router SOCKS control measurement. Deliberately
# takes no device, address, proxy or URL input. NOT a LAN path observation.
fss4_router_control() (
	[ "$#" = 1 ] || exit 1
	jq_bin="$1"
	root="$(fss4_rt_root)" || exit 1
	tool="$root/koolshare/bin/curl-fancyss"
	[ -x "$tool" ] || exit 1
	owner="$(fss4_rt_owner)" && [ -n "$owner" ] || exit 1
	conf="$root/koolshare/ss/xray.json"
	digest="$(sha256sum < "$conf")" || exit 1
	before="$(fss4_rt_compare "$jq_bin")" || exit 1
	[ "$(printf '%s' "$before" | "$jq_bin" -r .order)" = matched ] || exit 1
	# No curlrc, ambient proxies, redirects, TLS exceptions, retries or body.
	unset ALL_PROXY all_proxy HTTP_PROXY http_proxy HTTPS_PROXY https_proxy NO_PROXY no_proxy
	code=0
	line="$(printf '%s\n' 'url = "https://www.google.com/generate_204"' |
		"$tool" -q --config - --proto '=https' --socks5-hostname 127.0.0.1:23456 \
		--connect-timeout 2 --max-time 4 --retry 0 --silent --output /dev/null \
		--write-out '%{http_code} %{time_total}')" || code=$?
	after="$(fss4_rt_compare "$jq_bin")" && [ "$before" = "$after" ] &&
		[ "$digest" = "$(sha256sum < "$conf")" ] && [ "$owner" = "$(fss4_rt_owner)" ] || exit 1
	result=failed
	case "$code" in
		0) case "$line" in '204 '*) result=ok ;; *) result=http ;; esac ;;
		28) result=timeout ;;
		35|51|60) result=tls ;;
		5|6) result=dns ;;
		7|97) result=proxy ;;
	esac
	printf '%s\n' "$line" | "$jq_bin" -Rsc --arg result "$result" --argjson now "$(date +%s)" '
		(if test("^[0-9]{3} [0-9]{1,2}\\.[0-9]{1,9}\\n$") then
			(split(" ")[1]|rtrimstr("\n")|tonumber|.*1000|round)
		 else null end) as $elapsed |
		{schema:1,kind:"router-socks-control",target:"google204",sampledAt:$now,
		 result:(if $elapsed==null and $result=="ok" then "failed" else $result end),
		 elapsedMs:$elapsed,samePath:false,writes:0}'
) 2>/dev/null
