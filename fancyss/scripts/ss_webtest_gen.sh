#!/bin/sh
#
# Shared config generators for ss_webtest.sh
# Keep logic consistent with ssconfig.sh where possible.

source /koolshare/scripts/ss_node_common.sh

wt_node_get() {
	fss_get_node_field_legacy "$2" "$1"
}

wt_node_get_plain() {
	fss_get_node_field_plain "$2" "$1"
}

wt_warn_xray_allow_insecure() {
	local node_id="$1"
	local proto_label="$2"
	local ai_val="$3"
	local pcs_val="$4"
	local msg=""

	if [ "${ai_val}" = "1" ] || [ "${ai_val}" = "true" ]; then
		if [ -z "${pcs_val}" ]; then
			msg="⚠️警告：节点#${node_id}(${proto_label})勾选了allowInsecure但未配置pinnedPeerCertSha256，Xray-core v26.6+已移除该字段；自签名或无效证书会导致TLS握手失败。请配置证书指纹或有效证书。"
			if type echo_date >/dev/null 2>&1; then
				echo_date "${msg}" >&2
			else
				printf '%s\n' "${msg}" >&2
			fi
		fi
	fi
}

wt_get_path_empty() {
	if [ -n "$1" ]; then
		echo [\"$1\"]
	else
		echo [\"/\"]
	fi
}

wt_get_host_empty() {
	if [ -n "$1" ]; then
		echo [\"$1\"]
	else
		echo [\"\"]
	fi
}

wt_get_grpc_multimode() {
	case "$1" in
	multi)
		echo true
		;;
	gun|*)
		echo false
		;;
	esac
}

wt_get_ws_header() {
	if [ -n "$1" ]; then
		printf '{"Host": "%s"}\n' "$(wt_json_escape_str "$1")"
	else
		echo null
	fi
}

wt_get_xray_ws_settings() {
	local path="$1"
	local host="$2"
	local path_json="$(wt_get_value_null "${path}")"
	local host_json="$(wt_get_value_null "${host}")"

	if [ -z "${path}" -a -z "${host}" ]; then
		echo "{}"
	else
		cat <<-EOF
			{
				"path": ${path_json},
				"host": ${host_json}
			}
		EOF
	fi
}

wt_get_host() {
	if [ -n "$1" ]; then
		printf '["%s"]\n' "$(wt_json_escape_str "$1")"
	else
		echo null
	fi
}

wt_get_xray_ss_http_obfs_tcp_settings() {
	local host="$1"
	local host_json="[]"

	[ -n "${host}" ] && host_json="[\"$(wt_json_escape_str "${host}")\"]"
	cat <<-EOF
		{
			"header": {
				"type": "http",
				"request": {
					"version": "1.1",
					"method": "GET",
					"path": ["/"],
					"headers": {
						"Host": ${host_json},
						"User-Agent": [
							"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0.2883.75 Safari/537.36"
						],
						"Accept-Encoding": ["gzip, deflate"],
						"Connection": ["Upgrade"],
						"Upgrade": ["websocket"],
						"Pragma": ["no-cache"]
					}
				}
			}
		}
	EOF
}

wt_json_escape_str() {
	if type jq >/dev/null 2>&1; then
		printf '%s' "$1" | jq -Rrs 'tojson[1:-1]'
		return $?
	fi
	_JSON_ESC_IN="$1" awk 'BEGIN {
		# Shell variables can represent every JSON control byte except NUL.
		for (i = 1; i < 32; i++) esc[sprintf("%c", i)] = sprintf("\\u%04x", i)
		esc["\\"] = "\\\\"
		esc["\""] = "\\\""
		s = ENVIRON["_JSON_ESC_IN"]
		n = length(s)
		for (i = 1; i <= n; i++) {
			c = substr(s, i, 1)
			printf "%s", (c in esc ? esc[c] : c)
		}
	}'
}

wt_get_value_null() {
	if [ -n "$1" ]; then
		printf '"%s"\n' "$(wt_json_escape_str "$1")"
	else
		echo null
	fi
}

wt_get_value_speed() {
	if [ -n "$1" ]; then
		printf '"%smbps"\n' "$(wt_json_escape_str "$1")"
	else
		echo null
	fi
}

wt_get_value_empty() {
	if [ -n "$1" ]; then
		printf '"%s"\n' "$(wt_json_escape_str "$1")"
	else
		echo '""'
	fi
}

wt_shell_quote() {
	printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"
}

wt_anytls_hostport() {
	local host="$1"
	local port="$2"

	case "${host}" in
	*:* )
		case "${host}" in
		\[*\])
			printf '%s:%s' "${host}" "${port}"
			;;
		*)
			printf '[%s]:%s' "${host}" "${port}"
			;;
		esac
		;;
	*)
		printf '%s:%s' "${host}" "${port}"
		;;
	esac
}

wt_get_value_congestion() {
	local _up="$1"
	local _down="$2"
	local _cg="$3"
	if [ -n "${_up}" -a -n "${_down}" ]; then
		if [ -z "${_cg}" ]; then
			echo \"brutal\"
		else
			echo \"${_cg}\"
		fi
	elif [ -z "${_up}" -a -z "${_down}" ]; then
		echo \"bbr\"
	else
		echo \"${_cg}\"
	fi
}

wt_get_hy2_port() {
	fss_hy2_first_port "$1"
}

wt_get_hy2_udphop_port() {
	local _norm=""
	_norm="$(fss_hy2_normalize_port_spec "$1")" || return 1
	case "${_norm}" in
	*,*|*-*)
		printf '"%s"\n' "${_norm}"
		;;
	*)
		printf '""\n'
		;;
	esac
}

wt_get_hy2_quic_params() {
	local up="$1"
	local down="$2"
	local cg="$3"
	local congestion="$(wt_get_value_congestion "${up}" "${down}" "${cg}")"
	local brutal_up="$(wt_get_value_speed "${up}")"
	local brutal_down="$(wt_get_value_speed "${down}")"
	local need_comma=""

	if [ "${congestion}" = "null" -a "${brutal_up}" = "null" -a "${brutal_down}" = "null" ]; then
		echo "null"
		return 0
	fi

	echo "{"
	if [ "${congestion}" != "null" ]; then
		echo "						\"congestion\": ${congestion}"
		need_comma=","
	fi
	if [ "${brutal_up}" != "null" ]; then
		echo "						${need_comma}\"brutalUp\": ${brutal_up}"
		need_comma=","
	fi
	if [ "${brutal_down}" != "null" ]; then
		echo "						${need_comma}\"brutalDown\": ${brutal_down}"
	fi
	echo "					}"
}

wt_append_hy2_finalmask() {
	local target_file="$1"
	local up="$2"
	local down="$3"
	local cg="$4"
	local port="$5"
	local obfs_enable="$6"
	local obfs_pass="$7"
	local hop_interval_raw="${8:-}"
	local quic_params="$(wt_get_hy2_quic_params "${up}" "${down}" "${cg}")"
	local hop_ports="$(wt_get_hy2_udphop_port "${port}" 2>/dev/null || echo '""')"
	local has_obfs="0"
	local has_hop="0"
	local wrote_field="0"
	local wrote_udp="0"
	local hop_interval=""

	if [ "${obfs_enable}" = "1" -a -n "${obfs_pass}" ]; then
		has_obfs="1"
	fi
	if [ "${hop_ports}" != "\"\"" ]; then
		has_hop="1"
		hop_interval="$(fss_hy2_hop_seconds "${hop_interval_raw}")"
	fi

	if [ "${quic_params}" = "null" -a "${has_obfs}" = "0" -a "${has_hop}" = "0" ]; then
		return 0
	fi

	cat >>"${target_file}" <<-EOF
					,"finalmask": {
	EOF
	# Xray v26.11.9 requires udphop LAST in finalmask.udp (after salamander) to avoid "incorrect index: 1 *udphop.Config".
	if [ "${has_obfs}" = "1" -o "${has_hop}" = "1" ]; then
		cat >>"${target_file}" <<-EOF
						"udp": [
		EOF
		if [ "${has_obfs}" = "1" ]; then
			cat >>"${target_file}" <<-EOF
						{
							"type": "salamander",
							"settings": {
								"password": "$(wt_json_escape_str "${obfs_pass}")"
							}
						}
			EOF
			wrote_udp="1"
		fi
		if [ "${has_hop}" = "1" ]; then
			if [ "${wrote_udp}" = "1" ]; then
				cat >>"${target_file}" <<-EOF
						,
				EOF
			fi
			cat >>"${target_file}" <<-EOF
						{
							"type": "udphop",
							"settings": {
								"mode": "intervalLocal,intervalRemote",
								"remotePorts": ${hop_ports},
								"interval": ${hop_interval}
							}
						}
			EOF
		fi
		cat >>"${target_file}" <<-EOF
						]
		EOF
		wrote_field="1"
	fi
	if [ "${quic_params}" != "null" ]; then
		if [ "${wrote_field}" = "1" ]; then
			cat >>"${target_file}" <<-EOF
						,
			EOF
		fi
		cat >>"${target_file}" <<-EOF
						"quicParams": ${quic_params}
		EOF
	fi
	cat >>"${target_file}" <<-EOF
					}
	EOF
}

wt_get_out_file_path() {
	local nu="$1"
	local mark="$2"
	if [ -n "${WT_GEN_OUT_FILE}" ]; then
		printf '%s' "${WT_GEN_OUT_FILE}"
	else
		printf '%s' "${TMP2}/conf_${mark}/${nu}_outbounds.json"
	fi
}

wt_get_start_file_path() {
	local nu="$1"
	local mark="$2"
	if [ -n "${WT_GEN_START_FILE}" ]; then
		printf '%s' "${WT_GEN_START_FILE}"
	else
		printf '%s' "${TMP2}/bash_${mark}/start_${nu}.sh"
	fi
}

wt_get_stop_file_path() {
	local nu="$1"
	local mark="$2"
	if [ -n "${WT_GEN_STOP_FILE}" ]; then
		printf '%s' "${WT_GEN_STOP_FILE}"
	else
		printf '%s' "${TMP2}/bash_${mark}/stop_${nu}.sh"
	fi
}

wt_strip_null_keys() {
	local json_file="$1"
	local tmp_file="${json_file}.tmp"

	[ -f "${json_file}" ] || return 1
	run jq '
		def strip_nulls:
			if type == "object" then
				with_entries(select(.value != null) | .value |= strip_nulls)
			elif type == "array" then
				map(strip_nulls)
			else
				.
			end;
		strip_nulls
	' "${json_file}" > "${tmp_file}" || {
		rm -f "${tmp_file}"
		return 1
	}
	mv -f "${tmp_file}" "${json_file}"
}

wt_wrap_user_outbound_json() {
	local json_file="$1"
	local target_addr="$2"
	local out_file="$3"
	local tag_name="$4"
	local extra_file=""

	[ -n "${json_file}" ] || return 1
	[ -f "${json_file}" ] || return 1
	[ -n "${out_file}" ] || return 1
	[ -n "${tag_name}" ] || tag_name="proxy"
	extra_file="${out_file%_outbounds.json}_extra_outbounds.json"
	if type fss_xray_json_extract_namespaced_outbounds >/dev/null 2>&1; then
		fss_xray_json_extract_namespaced_outbounds "${json_file}" "${tag_name}" "${out_file}" "${extra_file}" "" "${target_addr}"
		return $?
	fi
	run jq --arg addr "${target_addr}" --arg tag "${tag_name}" '
		def flatten_legacy_ob($ob):
			($ob.protocol // "") as $protocol
			| if (($ob.settings | type) != "object") then
				$ob
			  elif ($protocol == "vmess" or $protocol == "vless")
				and (($ob.settings.vnext | type) == "array")
				and (($ob.settings.vnext | length) == 1)
				and (($ob.settings.vnext[0] | type) == "object")
				and (
					(($ob.settings.vnext[0] | has("users")) | not)
					or ((($ob.settings.vnext[0].users | type) == "array") and (($ob.settings.vnext[0].users | length) <= 1) and ((($ob.settings.vnext[0].users | length) == 0) or (($ob.settings.vnext[0].users[0] | type) == "object")))
				) then
				($ob.settings.vnext[0]) as $entry
				| (if (($entry.users | type) == "array") and (($entry.users | length) == 1) then $entry.users[0] else {} end) as $user
				| ($ob | .settings = (($entry | del(.users)) + $user + (.settings | del(.vnext))))
			  elif ($protocol == "socks" or $protocol == "shadowsocks" or $protocol == "trojan" or $protocol == "http")
				and (($ob.settings.servers | type) == "array")
				and (($ob.settings.servers | length) == 1)
				and (($ob.settings.servers[0] | type) == "object")
				and (
					(($ob.settings.servers[0] | has("users")) | not)
					or ((($ob.settings.servers[0].users | type) == "array") and (($ob.settings.servers[0].users | length) <= 1) and ((($ob.settings.servers[0].users | length) == 0) or (($ob.settings.servers[0].users[0] | type) == "object")))
				) then
				($ob.settings.servers[0]) as $entry
				| (if (($entry.users | type) == "array") and (($entry.users | length) == 1) then $entry.users[0] else {} end) as $user
				| ($ob | .settings = (($entry | del(.users)) + $user + (.settings | del(.servers))))
			  else
				$ob
			  end;
		def patch_ob_addr($ob; $addr):
			if $addr == "" then
				$ob
			else
				($ob.protocol // "") as $protocol
				| if ($protocol == "vmess" or $protocol == "vless") and (($ob.settings.vnext | type) == "array") and (($ob.settings.vnext | length) > 0) then
					($ob | .settings.vnext[0].address = $addr)
				elif ($protocol == "socks" or $protocol == "shadowsocks" or $protocol == "trojan" or $protocol == "http") and (($ob.settings.servers | type) == "array") and (($ob.settings.servers | length) > 0) then
					($ob | .settings.servers[0].address = $addr)
				elif ($protocol == "vmess" or $protocol == "vless" or $protocol == "socks" or $protocol == "shadowsocks" or $protocol == "trojan" or $protocol == "http" or $protocol == "hysteria" or $protocol == "hysteria2" or $protocol == "masque") and (($ob.settings | type) == "object") then
					($ob | .settings.address = $addr)
				else
					$ob
				end
			end;
		(.outbound // (.outbounds[0] // {})) as $raw_ob
		| if ($raw_ob | type) == "object" and (($raw_ob | keys | length) > 0) then
			(flatten_legacy_ob($raw_ob) | patch_ob_addr(.; $addr) | .tag = $tag)
		else
			empty
		end
	' "${json_file}" > "${out_file}" 2>/dev/null
}

wt_apply_chain_dialer_to_outbound() {
	local nu="$1"
	local out_file="$2"
	local prefix=""
	local extra_file=""
	local start_file=""
	local stop_file=""
	local first_hop=""
	local tmp_extra=""

	[ -n "${nu}" ] && [ -s "${out_file}" ] || return 0
	type fss_chain_resolve_node_hops >/dev/null 2>&1 || return 0
	prefix="${out_file%_outbounds.json}"
	extra_file="${prefix}_extra_outbounds.json"
	start_file="${prefix}_start.sh"
	stop_file="${prefix}_stop.sh"
	if ! fss_chain_resolve_node_hops "${nu}" >/dev/null 2>&1; then
		rm -f "${out_file}" "${extra_file}" "${start_file}" "${stop_file}" >/dev/null 2>&1
		return 1
	fi
	first_hop="$(printf '%s\n' "${FSS_CHAIN_RESOLVED_HOPS}" | sed -n '2p')"
	[ -n "${first_hop}" ] || return 0
	if [ -s "${extra_file}" ]; then
		tmp_extra="${extra_file}.dp.$$"
		if run jq --arg dp "proxy${first_hop}" '
			map(
				if ((.protocol // "") == "freedom" or (.protocol // "") == "blackhole" or (.protocol // "") == "dns") then
					.
				elif ((.streamSettings.sockopt.dialerProxy // "") != "" or (.proxySettings.tag // "") != "") then
					.
				else
					.streamSettings = ((.streamSettings // {}) | if type == "object" then . else {} end)
					| .streamSettings.sockopt = (((.streamSettings.sockopt // {}) | if type == "object" then . else {} end) + {"dialerProxy": $dp})
				end
			)
		' "${extra_file}" > "${tmp_extra}" 2>/dev/null; then
			mv -f "${tmp_extra}" "${extra_file}"
		else
			rm -f "${tmp_extra}" "${out_file}" "${extra_file}" "${start_file}" "${stop_file}" >/dev/null 2>&1
			return 1
		fi
	fi
	fss_xray_inject_dialer_proxy_to_outbound_file "${out_file}" "proxy${first_hop}" || {
		rm -f "${out_file}" "${extra_file}" "${start_file}" "${stop_file}" >/dev/null 2>&1
		return 1
	}
	return 0
}

wt_get_server_addr() {
	local server_host="$1"
	local server_ip=""

	[ -n "${server_host}" ] || return 1
	if wt_server_resolv_mode_is_dynamic; then
		printf '%s' "${server_host}"
		return 0
	fi
	server_ip=$(_get_server_ip "${server_host}")
	if [ -n "${server_ip}" ]; then
		printf '%s' "${server_ip}"
	else
		printf '%s' "${server_host}"
	fi
}

wt_gen_ss_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""
	local start_file=""
	local stop_file=""
	local ss_server=""
	local _server_ip=""
	local ss_port=""
	local ss_pass=""
	local ss_meth=""
	local ss_obfs=""
	local ss_obfs_host=""
	local OBFS_ARG=""
	local _server_ip_tmp=""
	local _server_port_tmp=""
	local _network="raw"
	local _tcp_settings=""
	local _tcp_settings_line=""

	WT_LAST_START_PORT=""
	ss_server=$(wt_node_get_plain server "${nu}")
	_server_ip=$(wt_get_server_addr "${ss_server}")
	ss_port=$(wt_node_get_plain port "${nu}")
	ss_pass=$(wt_node_get_plain password "${nu}")
	ss_meth=$(wt_node_get_plain method "${nu}")
	ss_obfs=$(wt_node_get_plain ss_obfs "${nu}")
	ss_obfs_host=$(wt_node_get_plain ss_obfs_host "${nu}")
	out_file=$(wt_get_out_file_path "${nu}" "${mark}")
	start_file=$(wt_get_start_file_path "${nu}" "${mark}")
	stop_file=$(wt_get_stop_file_path "${nu}" "${mark}")

	if [ "${ss_basic_tfo}" == "1" -a "${LINUX_VER}" != "26" ]; then
		OBFS_ARG="--fast-open"
		echo 3 >/proc/sys/net/ipv4/tcp_fastopen
	fi

	rm -f "${start_file}" "${stop_file}" >/dev/null 2>&1
	if [ "${ss_obfs}" = "http" ]; then
		_server_ip_tmp="${_server_ip}"
		_server_port_tmp="${ss_port}"
		_network="tcp"
		_tcp_settings="$(wt_get_xray_ss_http_obfs_tcp_settings "${ss_obfs_host}")"
		_tcp_settings_line=',"tcpSettings": '"${_tcp_settings}"
	elif [ "${ss_obfs}" = "tls" ]; then
		case "${ss_port}" in
		''|*[!0-9]*) return 1 ;;
		esac
		local obfs_port="${WT_PRESET_START_PORT}"
		[ -n "${obfs_port}" ] || obfs_port=$(wt_get_reserved_port)
		case "${obfs_port}" in
		''|*[!0-9]*) return 1 ;;
		esac
		WT_LAST_START_PORT="${obfs_port}"
		_server_ip_tmp="127.0.0.1"
		_server_port_tmp="${obfs_port}"
		local q_server_ip="" q_ss_port="" q_local_port="" q_ss_obfs="" q_ss_obfs_host=""
		q_server_ip="$(wt_shell_quote "${_server_ip}")"
		q_ss_port="$(wt_shell_quote "${ss_port}")"
		q_local_port="$(wt_shell_quote "${_server_port_tmp}")"
		q_ss_obfs="$(wt_shell_quote "${ss_obfs}")"
		q_ss_obfs_host="$(wt_shell_quote "${ss_obfs_host}")"
		if [ -n "${ss_obfs_host}" ]; then
			cat >"${start_file}" <<-EOF
				#!/bin/sh
				_wt_root=\${WT_RUNTIME_ROOT:-\$(cd "\$(dirname "\$0")/.." && pwd)}
				"\${_wt_root}/wt-obfs" -s ${q_server_ip} -p ${q_ss_port} -l ${q_local_port} --obfs ${q_ss_obfs} --obfs-host ${q_ss_obfs_host} ${OBFS_ARG} >/dev/null 2>&1 &
				_i=20
				while [ \${_i} -gt 0 ]; do
					netstat -nl 2>/dev/null | awk '{print \$4}' | grep -E "[:\\\\.]${_server_port_tmp}\$" >/dev/null 2>&1 && break
					usleep 100000
					_i=\$((\${_i} - 1))
				done
			EOF
		else
			cat >"${start_file}" <<-EOF
				#!/bin/sh
				_wt_root=\${WT_RUNTIME_ROOT:-\$(cd "\$(dirname "\$0")/.." && pwd)}
				"\${_wt_root}/wt-obfs" -s ${q_server_ip} -p ${q_ss_port} -l ${q_local_port} --obfs ${q_ss_obfs} ${OBFS_ARG} >/dev/null 2>&1 &
				_i=20
				while [ \${_i} -gt 0 ]; do
					netstat -nl 2>/dev/null | awk '{print \$4}' | grep -E "[:\\\\.]${_server_port_tmp}\$" >/dev/null 2>&1 && break
					usleep 100000
					_i=\$((\${_i} - 1))
				done
			EOF
		fi
		cat >"${stop_file}" <<-EOF
			#!/bin/sh
			_pid=\$(ps -w | grep "wt-obfs" | grep -Fw -- ${q_server_ip} | grep -Fw -- ${q_ss_port} | grep -Fw -- ${q_local_port} | awk '{print \$1}' | sed -n '1p')
			if [ -n "\${_pid}" ];then
			    kill -9 \${_pid}
			fi
		EOF
	else
		_server_ip_tmp="${_server_ip}"
		_server_port_tmp="${ss_port}"
	fi

	cat >"${out_file}" <<-EOF
		{
			"tag": "proxy${nu}",
			"protocol": "shadowsocks",
			"settings": {
				"address": "${_server_ip_tmp}",
				"port": ${_server_port_tmp},
				"password": "$(wt_json_escape_str "${ss_pass}")",
				"method": "${ss_meth}"
			},
			"streamSettings": {
				"network": "${_network}"
				${_tcp_settings_line}
				,"sockopt": {
					"tcpFastOpen": $(get_function_switch ${ss_basic_tfo}),
					"tcpMptcp": false,
					"tcpcongestion": "bbr"
				}
			}
		}
	EOF
	if [ "${LINUX_VER}" == "26" ]; then
		sed -i '/tcpFastOpen/d' "${out_file}" 2>/dev/null
	fi
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

wt_gen_vmess_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""
	local v2ray_use_json=$(wt_node_get_plain v2ray_use_json ${nu})
	out_file=$(wt_get_out_file_path "${nu}" "${mark}")
	if [ "${v2ray_use_json}" != "1" ]; then
		local v2ray_server=$(wt_node_get_plain server ${nu})
		local _server_ip=$(wt_get_server_addr "${v2ray_server}")

		local tcp="null"
		local kcp="null"
		local ws="null"
		local h2="null"
		local qc="null"
		local gr="null"
		local tls="null"

		local v2ray_network=$(wt_node_get_plain v2ray_network ${nu})
		[ -z "${v2ray_network}" ] && v2ray_network="tcp"
		local v2ray_network_host_raw=$(wt_node_get_plain v2ray_network_host ${nu})
		local v2ray_network_host_list=$(echo ${v2ray_network_host_raw} | sed 's/,/", "/g')
		local v2ray_network_path=$(wt_node_get_plain v2ray_network_path ${nu})
		local v2ray_grpc_authority=$(wt_node_get_plain v2ray_grpc_authority ${nu})
		local v2ray_network_security=$(wt_node_get_plain v2ray_network_security ${nu})
		[ -z "${v2ray_network_security}" ] && v2ray_network_security="none"

		if [ "$(wt_node_get_plain v2ray_mux_enable ${nu})" == "1" -a -z "$(wt_node_get_plain v2ray_mux_concurrency ${nu})" ];then
			local v2ray_mux_concurrency=8
		else
			local v2ray_mux_concurrency=$(wt_node_get_plain v2ray_mux_concurrency ${nu})
		fi
		if [ "$(wt_node_get_plain v2ray_mux_enable ${nu})" != "1" ];then
			local v2ray_mux_concurrency="-1"
		fi

		if [ "${v2ray_network_security}" == "none" ];then
			local v2ray_network_security_ai=""
			local v2ray_network_security_alpn_h2=""
			local v2ray_network_security_alpn_http=""
			local v2ray_network_security_sni=""
		else
			local v2ray_network_security_ai=$(wt_node_get_plain v2ray_network_security_ai ${nu})
			local v2ray_network_security_alpn_h2=$(wt_node_get_plain v2ray_network_security_alpn_h2 ${nu})
			local v2ray_network_security_alpn_http=$(wt_node_get_plain v2ray_network_security_alpn_http ${nu})
			local v2ray_network_security_sni=$(wt_node_get_plain v2ray_network_security_sni ${nu})
		fi

		if [ "${v2ray_network_security}" == "tls" ];then
			wt_warn_xray_allow_insecure "${nu}" "VMess" "${v2ray_network_security_ai}" ""
			if [ "${v2ray_network_security_alpn_h2}" == "1" -a "${v2ray_network_security_alpn_http}" == "1" ];then
				local apln="[\"h2\",\"http/1.1\"]"
			elif [ "${v2ray_network_security_alpn_h2}" != "1" -a "${v2ray_network_security_alpn_http}" == "1" ];then
				local apln="[\"http/1.1\"]"
			elif [ "${v2ray_network_security_alpn_h2}" == "1" -a "${v2ray_network_security_alpn_http}" != "1" ];then
				local apln="[\"h2\"]"
			else
				local apln="null"
			fi

			if [ -z "${v2ray_network_security_sni}" ];then
				if [ -n "${v2ray_network_host_raw}" ];then
					local v2ray_network_security_sni="${v2ray_network_host_raw}"
				else
					__valid_ip "${v2ray_server}"
					if [ "$?" != "0" ]; then
						local v2ray_network_security_sni="${v2ray_server}"
					else
						local v2ray_network_security_sni=""
					fi
				fi
			fi

			local tls="{
				\"alpn\": ${apln}
				,\"serverName\": $(wt_get_value_null ${v2ray_network_security_sni})
				}"
		fi

		case "${v2ray_network}" in
		tcp)
			if [ "$(wt_node_get_plain v2ray_headtype_tcp ${nu})" == "http" ]; then
				local tcp="{
					\"header\": {
					\"type\": \"http\"
					,\"request\": {
					\"version\": \"1.1\"
					,\"method\": \"GET\"
					,\"path\": $(wt_get_path_empty ${v2ray_network_path})
					,\"headers\": {
					\"Host\": $(wt_get_host_empty ${v2ray_network_host_list}),
					\"User-Agent\": [
					\"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0.2883.75 Safari/537.36\"
					,\"Mozilla/5.0 (iPhone; CPU iPhone OS 10_0_2 like Mac OS X) AppleWebKit/601.1 (KHTML, like Gecko) CriOS/53.0.2785.109 Mobile/14A456 Safari/601.1.46\"
					]
					,\"Accept-Encoding\": [\"gzip, deflate\"]
					,\"Connection\": [\"keep-alive\"]
					,\"Pragma\": \"no-cache\"
					}
					}
					}
					}"
			fi
			;;
		kcp)
			local kcp="{
				\"mtu\": 1350
				,\"tti\": 50
				,\"uplinkCapacity\": 12
				,\"downlinkCapacity\": 100
				,\"congestion\": false
				,\"readBufferSize\": 2
				,\"writeBufferSize\": 2
				,\"header\": {
				\"type\": \"$(wt_node_get_plain v2ray_headtype_kcp ${nu})\"
				}
				,\"seed\": $(wt_get_value_null $(wt_node_get_plain v2ray_kcp_seed ${nu}))
				}"
			;;
		ws)
			local ws="$(wt_get_xray_ws_settings "${v2ray_network_path}" "${v2ray_network_host_raw}")"
			;;
		h2)
			local h2="{
				\"path\": $(wt_get_value_empty ${v2ray_network_path})
				,\"host\": $(wt_get_host ${v2ray_network_host_list})
				}"
			;;
		quic)
			local qc="{
				\"security\": $(wt_get_value_empty ${v2ray_network_host_raw}),
				\"key\": $(wt_get_value_empty ${v2ray_network_path}),
				\"header\": {
				\"type\": \"$(wt_node_get_plain v2ray_headtype_quic ${nu})\"
				}
				}"
			;;
		grpc)
			local gr="{
				\"serviceName\": $(wt_get_value_empty ${v2ray_network_path}),
				\"authority\": $(wt_get_value_empty ${v2ray_grpc_authority}),
				\"multiMode\": $(wt_get_grpc_multimode $(wt_node_get_plain v2ray_grpc_mode ${nu}))
				}"
			;;
		esac

		local v2ray_mux_line=""
		if [ "$(wt_node_get_plain v2ray_mux_enable ${nu})" == "1" ];then
			v2ray_mux_line=",
				\"mux\": {
					\"enabled\": true,
					\"concurrency\": ${v2ray_mux_concurrency}
				}"
		fi

		cat >"${out_file}" <<-EOF
			{
				"tag": "proxy${nu}",
				"protocol": "vmess",
				"settings": {
					"address": "${_server_ip}",
					"port": $(wt_node_get_plain port ${nu}),
					"id": "$(wt_node_get_plain v2ray_uuid ${nu})",
					"security": "$(wt_node_get_plain v2ray_security ${nu})"
				},
				"streamSettings": {
					"network": "${v2ray_network}"
					,"security": "${v2ray_network_security}"
					,"tlsSettings": $tls
					,"tcpSettings": $tcp
					,"kcpSettings": $kcp
					,"wsSettings": $ws
					,"httpSettings": $h2
					,"quicSettings": $qc
					,"grpcSettings": $gr
				}${v2ray_mux_line}
			}
		EOF

		wt_strip_null_keys "${out_file}"
	else
		wt_node_get_plain v2ray_json ${nu} >${TMP2}/v2ray_user_${nu}.json
		local user_host=""
		local user_host_addr=""
		{
			read -r user_host
			read -r _
		} <<-EOF
		$(fss_get_node_server_host_port "${nu}")
		EOF
		user_host_addr=$(wt_get_server_addr "${user_host}")
		wt_wrap_user_outbound_json "${TMP2}/v2ray_user_${nu}.json" "${user_host_addr}" "${out_file}" "proxy${nu}" || return 1
	fi
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

wt_gen_vless_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""
	local xray_use_json=$(wt_node_get_plain xray_use_json ${nu})
	out_file=$(wt_get_out_file_path "${nu}" "${mark}")
	if [ "${xray_use_json}" != "1" ]; then
		local xray_server=$(wt_node_get_plain server ${nu})
		local _server_ip=$(wt_get_server_addr "${xray_server}")

		local tcp="null"
		local kcp="null"
		local ws="null"
		local h2="null"
		local qc="null"
		local gr="null"
		local tls="null"
		local xtls="null"
		local reali="null"
		local xht="null"
		local htup="null"

		local xray_network_host_raw=$(wt_node_get_plain xray_network_host ${nu})
		local xray_network_host_list=$(echo ${xray_network_host_raw} | sed 's/,/", "/g')
		local xray_network_path=$(wt_node_get_plain xray_network_path ${nu})
		local xray_grpc_authority=$(wt_node_get_plain xray_grpc_authority ${nu})
		local xray_network_security_sni=$(wt_node_get_plain xray_network_security_sni ${nu})
		if [ -z "${xray_network_security_sni}" ];then
			if [ -n "${xray_network_host_raw}" ];then
				xray_network_security_sni="${xray_network_host_raw}"
			else
				__valid_ip "${xray_server}"
				if [ "$?" != "0" ]; then
					xray_network_security_sni="${xray_server}"
				else
					xray_network_security_sni=""
				fi
			fi
		fi
		local xray_flow=$(wt_node_get_plain xray_flow ${nu})
		local xray_prot=$(wt_node_get_plain xray_prot ${nu})
		local xray_encryption=$(wt_node_get_plain xray_encryption ${nu})
		[ -z "${xray_prot}" ] && xray_prot="vless"
		[ -z "${xray_encryption}" ] && xray_encryption="none"
		local xray_fingerprint=$(wt_node_get_plain xray_fingerprint ${nu})
		[ -z "${xray_fingerprint}" ] && xray_fingerprint="chrome"
		local xray_pcs=$(wt_node_get_plain xray_pcs ${nu})
		local xray_vcn=$(wt_node_get_plain xray_vcn ${nu})
		local xray_network_security=$(wt_node_get_plain xray_network_security ${nu})
		[ -z "${xray_network_security}" ] && xray_network_security="none"
		local xray_network=$(wt_node_get_plain xray_network ${nu})
		[ -z "${xray_network}" ] && xray_network="tcp"
		local xray_xhttp_mode=$(wt_node_get_plain xray_xhttp_mode ${nu})

		if [ "${xray_network_security}" == "none" ];then
			if [ "${xray_prot}" != "vless" ] || [ "${xray_encryption}" = "none" ];then
				xray_flow=""
			fi
		fi

		if [ "${xray_network_security}" == "tls" -o "${xray_network_security}" == "xtls" ];then
			local xray_network_security_ai=$(wt_node_get_plain xray_network_security_ai ${nu})
			wt_warn_xray_allow_insecure "${nu}" "Xray(${xray_prot})" "${xray_network_security_ai}" "${xray_pcs}"
			local xray_network_security_alpn_h2=$(wt_node_get_plain xray_network_security_alpn_h2 ${nu})
			local xray_network_security_alpn_h3=$(wt_node_get_plain xray_network_security_alpn_h3 ${nu})
			local xray_network_security_alpn_ht=$(wt_node_get_plain xray_network_security_alpn_http ${nu})
			local apln=$(fss_xray_alpn_json "${xray_network_security_alpn_h3}" "${xray_network_security_alpn_h2}" "${xray_network_security_alpn_ht}" "${xray_network}" "${xray_network_security}")

			local _tmp="{
					\"alpn\": ${apln}
					,\"serverName\": $(wt_get_value_null ${xray_network_security_sni})
					,\"fingerprint\": $(wt_get_value_empty ${xray_fingerprint})
					,\"pinnedPeerCertSha256\": $(wt_get_value_empty ${xray_pcs})
					,\"verifyPeerCertByName\": $(wt_get_value_empty ${xray_vcn})
					}"
			if [ "${xray_network_security}" == "tls" ];then
				local tls="${_tmp}"
			else
				local xtls="${_tmp}"
			fi
		fi

		if [ "${xray_network_security}" == "reality" ];then
			local xray_show=$(wt_node_get_plain xray_show ${nu})
			local xray_publickey=$(wt_node_get_plain xray_publickey ${nu})
			local xray_shortid=$(wt_node_get_plain xray_shortid ${nu})
			local xray_spiderx=$(wt_node_get_plain xray_spiderx ${nu})
			local reali="{
					\"show\": $(get_function_switch ${xray_show})
					,\"fingerprint\": $(wt_get_value_empty ${xray_fingerprint})
					,\"serverName\": $(wt_get_value_null ${xray_network_security_sni})
					,\"publicKey\": $(wt_get_value_null ${xray_publickey})
					,\"shortId\": $(wt_get_value_empty ${xray_shortid})
					,\"spiderX\": $(wt_get_value_empty ${xray_spiderx})
					}"
		fi

		case "${xray_network}" in
		tcp)
			if [ "$(wt_node_get_plain xray_headtype_tcp ${nu})" == "http" ]; then
				local tcp="{
					\"header\": {
					\"type\": \"http\"
					,\"request\": {
					\"version\": \"1.1\"
					,\"method\": \"GET\"
					,\"path\": $(wt_get_path_empty ${xray_network_path})
					,\"headers\": {
					\"Host\": $(wt_get_host_empty ${xray_network_host_list}),
					\"User-Agent\": [
					\"Mozilla/5.0 (Windows NT 10.0; WOW64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/55.0.2883.75 Safari/537.36\"
					,\"Mozilla/5.0 (iPhone; CPU iPhone OS 10_0_2 like Mac OS X) AppleWebKit/601.1 (KHTML, like Gecko) CriOS/53.0.2785.109 Mobile/14A456 Safari/601.1.46\"
					]
					,\"Accept-Encoding\": [\"gzip, deflate\"]
					,\"Connection\": [\"keep-alive\"]
					,\"Pragma\": \"no-cache\"
					}
					}
					}
					}"
			fi
			;;
		kcp)
			local kcp="{
				\"mtu\": 1350
				,\"tti\": 50
				,\"uplinkCapacity\": 12
				,\"downlinkCapacity\": 100
				,\"congestion\": false
				,\"readBufferSize\": 2
				,\"writeBufferSize\": 2
				,\"header\": {
				\"type\": \"$(wt_node_get_plain xray_headtype_kcp ${nu})\"
				}
				,\"seed\": $(wt_get_value_null $(wt_node_get_plain xray_kcp_seed ${nu}))
				}"
			;;
		ws)
			local ws="$(wt_get_xray_ws_settings "${xray_network_path}" "${xray_network_host_raw}")"
			;;
		h2)
			local h2="{
				\"path\": $(wt_get_value_empty ${xray_network_path})
				,\"host\": $(wt_get_host ${xray_network_host_list})
				}"
			;;
		quic)
			local qc="{
				\"security\": $(wt_get_value_empty ${xray_network_host_raw}),
				\"key\": $(wt_get_value_empty ${xray_network_path}),
				\"header\": {
				\"type\": \"$(wt_node_get_plain xray_headtype_quic ${nu})\"
				}
				}"
			;;
		grpc)
			local gr="{
				\"serviceName\": $(wt_get_value_empty ${xray_network_path}),
				\"authority\": $(wt_get_value_empty ${xray_grpc_authority}),
				\"multiMode\": $(wt_get_grpc_multimode $(wt_node_get_plain xray_grpc_mode ${nu}))
				}"
			;;
		xhttp)
			local xht="{
				\"path\": $(wt_get_value_empty ${xray_network_path})
				,\"host\": $(wt_get_value_empty ${xray_network_host_raw})
				,\"mode\": \"${xray_xhttp_mode}\"
				}"
			;;
		httpupgrade)
			local htup="{
				\"path\": $(wt_get_value_empty ${xray_network_path})
				,\"host\": $(wt_get_value_empty ${xray_network_host_raw})
				}"
			;;
		esac

		local xray_port=$(wt_node_get_plain port ${nu})
		local xray_uuid=$(wt_node_get_plain xray_uuid ${nu})
		local xray_user_json
		if [ "${xray_prot}" = "vless" ];then
			xray_user_json=$(cat <<-EOF
										"id": "${xray_uuid}"
										,"encryption": "${xray_encryption}"
										,"flow": $(wt_get_value_null ${xray_flow})
			EOF
			)
		else
			[ -z "${xray_encryption}" -o "${xray_encryption}" = "none" ] && xray_encryption="auto"
			xray_user_json=$(cat <<-EOF
										"id": "${xray_uuid}"
										,"security": "${xray_encryption}"
			EOF
			)
		fi

		cat >"${out_file}" <<-EOF
			{
				"tag": "proxy${nu}",
				"protocol": "${xray_prot}",
				"settings": {
					"address": "${_server_ip}",
					"port": ${xray_port},
${xray_user_json}
				},
				"streamSettings": {
					"network": "${xray_network}"
					,"security": "${xray_network_security}"
					,"tlsSettings": $tls
					,"xtlsSettings": $xtls
					,"realitySettings": $reali
					,"tcpSettings": $tcp
					,"kcpSettings": $kcp
					,"wsSettings": $ws
					,"httpSettings": $h2
					,"quicSettings": $qc
					,"grpcSettings": $gr
					,"httpupgradeSettings": $htup
					,"xhttpSettings": $xht
					,"sockopt": {"tcpFastOpen": $(get_function_switch ${ss_basic_tfo})}
				}
			}
		EOF

		wt_strip_null_keys "${out_file}"
		if [ "${LINUX_VER}" == "26" ]; then
			sed -i '/tcpFastOpen/d' "${out_file}" 2>/dev/null
		fi
	else
		wt_node_get_plain xray_json ${nu} >${TMP2}/xray_user_${nu}.json
		local user_host=""
		local user_host_addr=""
		{
			read -r user_host
			read -r _
		} <<-EOF
		$(fss_get_node_server_host_port "${nu}")
		EOF
		user_host_addr=$(wt_get_server_addr "${user_host}")
		wt_wrap_user_outbound_json "${TMP2}/xray_user_${nu}.json" "${user_host_addr}" "${out_file}" "proxy${nu}" || return 1
	fi
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

wt_gen_trojan_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""

	local trojan_server=$(wt_node_get_plain server ${nu})
	local trojan_port=$(wt_node_get_plain port ${nu})
	local trojan_uuid=$(wt_node_get_plain trojan_uuid ${nu})
	local trojan_sni=$(wt_node_get_plain trojan_sni ${nu})
	local trojan_pcs=$(wt_node_get_plain trojan_pcs ${nu})
	local trojan_vcn=$(wt_node_get_plain trojan_vcn ${nu})
	local trojan_ai=$(wt_node_get_plain trojan_ai ${nu})
	local trojan_tfo=$(wt_node_get_plain trojan_tfo ${nu})
	wt_warn_xray_allow_insecure "${nu}" "Trojan" "${trojan_ai}" "${trojan_pcs}"

	local _server_ip=$(wt_get_server_addr "${trojan_server}")
	out_file=$(wt_get_out_file_path "${nu}" "${mark}")

	if [ -n "$(wt_node_get_plain trojan_plugin ${nu})" -a "$(wt_node_get_plain trojan_plugin ${nu})" == "obfs-local" -a "$(wt_node_get_plain trojan_obfs ${nu})" == "websocket" ];then
		local _trojan_network="ws"
		local _trojan_ws="{
							\"path\": \"$(wt_node_get_plain trojan_obfsuri ${nu})\",
							\"host\": \"$(wt_node_get_plain trojan_obfshost ${nu})\"
						 }"
	else
		local _trojan_network="tcp"
		local _trojan_ws=null
	fi

	cat >"${out_file}" <<-EOF
		{
			"tag": "proxy${nu}",
			"protocol": "trojan",
			"settings": {
				"address": "${_server_ip}",
				"port": ${trojan_port},
				"password": "$(wt_json_escape_str "${trojan_uuid}")"
			},
			"streamSettings": {
				"network": "${_trojan_network}",
				"security": "tls",
				"tlsSettings": {
					"serverName": $(wt_get_value_null ${trojan_sni}),
					"pinnedPeerCertSha256": $(wt_get_value_empty ${trojan_pcs}),
					"verifyPeerCertByName": $(wt_get_value_empty ${trojan_vcn})
				},
				"wsSettings": ${_trojan_ws},
				"sockopt": {"tcpFastOpen": $(get_function_switch ${trojan_tfo})}
			}
		}
	EOF

	if [ "${LINUX_VER}" == "26" ]; then
		sed -i '/tcpFastOpen/d' "${out_file}" 2>/dev/null
	fi
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

wt_gen_hy2_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""

	local hy2_server=$(wt_node_get_plain hy2_server ${nu})
	local hy2_port=$(wt_node_get_plain hy2_port ${nu})
	local hy2_hop_interval=$(wt_node_get_plain hy2_hop_interval ${nu})
	local hy2_pass=$(wt_node_get_plain hy2_pass ${nu})
	local hy2_up=$(wt_node_get_plain hy2_up ${nu})
	local hy2_dl=$(wt_node_get_plain hy2_dl ${nu})
	local hy2_obfs=$(wt_node_get_plain hy2_obfs ${nu})
	local hy2_obfs_pass=$(wt_node_get_plain hy2_obfs_pass ${nu})
	local hy2_sni=$(wt_node_get_plain hy2_sni ${nu})
	local hy2_pcs=$(wt_node_get_plain hy2_pcs ${nu})
	local hy2_vcn=$(wt_node_get_plain hy2_vcn ${nu})
	local hy2_ai=$(wt_node_get_plain hy2_ai ${nu})
	local hy2_tfo=$(wt_node_get_plain hy2_tfo ${nu})
	local hy2_cg=$(wt_node_get_plain hy2_cg ${nu})
	wt_warn_xray_allow_insecure "${nu}" "Hysteria2" "${hy2_ai}" "${hy2_pcs}"

	hy2_port="$(fss_hy2_normalize_port_spec "${hy2_port}" 2>/dev/null)" || return 1

	if [ -z "${hy2_sni}" ];then
		__valid_ip_silent "${hy2_server}"
		if [ "$?" != "0" ];then
			hy2_sni="${hy2_server}"
		else
			hy2_sni=""
		fi
	fi

	local _server_ip=$(wt_get_server_addr "${hy2_server}")
	out_file=$(wt_get_out_file_path "${nu}" "${mark}")

	cat >"${out_file}" <<-EOF
		{
			"tag": "proxy${nu}",
			"protocol": "hysteria",
			"settings": {
				"version": 2,
				"address": "${_server_ip}",
				"port": $(wt_get_hy2_port "${hy2_port}")
			},
			"streamSettings": {
				"network": "hysteria",
				"hysteriaSettings": {
					"version": 2
					,"auth": $(wt_get_value_empty "${hy2_pass}")
				}
				,"security": "tls"
				,"tlsSettings": {
					"serverName": "$(wt_json_escape_str "${hy2_sni}")"
	EOF
	cat >>"${out_file}" <<-EOF
					,"pinnedPeerCertSha256": $(wt_get_value_empty "${hy2_pcs}")
					,"verifyPeerCertByName": $(wt_get_value_empty "${hy2_vcn}")
	EOF
	cat >>"${out_file}" <<-EOF
						,"alpn": ["h3"]
					}
					,"sockopt": {"tcpFastOpen": $(get_function_switch ${hy2_tfo})}
	EOF
	wt_append_hy2_finalmask "${out_file}" "${hy2_up}" "${hy2_dl}" "${hy2_cg}" "${hy2_port}" "${hy2_obfs}" "${hy2_obfs_pass}" "${hy2_hop_interval}"
	cat >>"${out_file}" <<-EOF
				}
		}
	EOF

	if [ "${LINUX_VER}" == "26" ]; then
		sed -i '/tcpFastOpen/d' "${out_file}" 2>/dev/null
	fi
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

wt_gen_anytls_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""
	local start_file=""
	local stop_file=""
	local pass_file=""
	local pid_file=""
	local anytls_server=""
	local anytls_port=""
	local anytls_pass=""
	local anytls_sni=""
	local anytls_ai=""
	local socks5_port=""
	local server_addr=""
	local sni_arg=""
	local verify_arg=""

	WT_LAST_START_PORT=""
	anytls_server=$(wt_node_get_plain anytls_server "${nu}")
	anytls_port=$(wt_node_get_plain anytls_port "${nu}")
	anytls_pass=$(wt_node_get_plain anytls_pass "${nu}")
	anytls_sni=$(wt_node_get_plain anytls_sni "${nu}")
	anytls_ai=$(wt_node_get_plain anytls_ai "${nu}")
	[ -n "${anytls_server}" ] || return 1
	[ -n "${anytls_port}" ] || anytls_port="443"
	[ -n "${anytls_pass}" ] || return 1

	out_file=$(wt_get_out_file_path "${nu}" "${mark}")
	start_file=$(wt_get_start_file_path "${nu}" "${mark}")
	stop_file=$(wt_get_stop_file_path "${nu}" "${mark}")
	socks5_port="${WT_PRESET_START_PORT}"
	[ -n "${socks5_port}" ] || socks5_port=$(wt_get_reserved_port)
	[ -n "${socks5_port}" ] || return 1
	WT_LAST_START_PORT="${socks5_port}"
	if [ -n "${WT_GEN_OUT_FILE}" ] && [ -n "${FSS_WEBTEST_CACHE_NODE_DIR}" ]; then
		pass_file="${FSS_WEBTEST_CACHE_NODE_DIR}/${nu}_anytls.pass"
		pid_file="${FSS_WEBTEST_CACHE_NODE_DIR}/${nu}_anytls.pid"
	else
		pass_file="${out_file%_outbounds.json}_anytls.pass"
		pid_file="${out_file%_outbounds.json}_anytls.pid"
	fi
	server_addr="$(wt_anytls_hostport "${anytls_server}" "${anytls_port}")"
	[ -n "${anytls_sni}" ] && sni_arg=" -sni $(wt_shell_quote "${anytls_sni}")"
	if [ "${anytls_ai}" = "1" ]; then
		verify_arg=" --insecure"
	else
		verify_arg=" --verify"
	fi

	cat >"${out_file}" <<-EOF
		{
			"tag": "proxy${nu}",
			"protocol": "socks",
			"settings": {
				"address": "127.0.0.1",
				"port": ${socks5_port}
			},
			"streamSettings": {
				"network": "tcp"
			}
		}
	EOF
	printf '%s' "${anytls_pass}" > "${pass_file}"
	cat >"${start_file}" <<-EOF
		#!/bin/sh
		if [ -s "${pid_file}" ]; then
			_pid=\$(cat "${pid_file}" 2>/dev/null)
			[ -n "\${_pid}" ] && kill "\${_pid}" >/dev/null 2>&1 || true
			rm -f "${pid_file}"
		fi
		"/koolshare/bin/anytls-zig" -server $(wt_shell_quote "${server_addr}") --password-file $(wt_shell_quote "${pass_file}") -l $(wt_shell_quote "127.0.0.1:${socks5_port}")${sni_arg}${verify_arg} >/dev/null 2>&1 &
		echo \$! > "${pid_file}"
	EOF
	cat >"${stop_file}" <<-EOF
		#!/bin/sh
		if [ -s "${pid_file}" ]; then
			_pid=\$(cat "${pid_file}" 2>/dev/null)
			[ -n "\${_pid}" ] && kill "\${_pid}" >/dev/null 2>&1 || true
			rm -f "${pid_file}"
		fi
	EOF
	chmod +x "${start_file}" "${stop_file}"
}

wt_gen_l3_outbound() {
	local nu="$1"
	local mark="$2"
	local out_file=""
	local l3_server="" l3_server_addr="" l3_port="" l3_proto="" l3_domain_strategy="" l3_remote_dns="" l3_finalmask_json=""
	local wg_secret_key="" wg_public_key="" wg_preshared_key="" wg_local_addr="" wg_reserved="" wg_mtu="" wg_keepalive="" wg_no_kernel_tun="" wg_fm_mode="" wg_fm_pass=""
	local masque_mode="" masque_alpn="" masque_sni="" masque_fingerprint="" masque_pcs="" masque_vcn="" masque_host="" masque_path="" masque_user="" masque_pass="" masque_warp_privkey="" masque_warp_pubkey="" masque_local_addr="" masque_ip_stack=""
	local has_dialer="0"
	local out_json=""

	l3_server=$(wt_node_get_plain server "${nu}")
	l3_port=$(wt_node_get_plain port "${nu}")
	l3_proto=$(wt_node_get_plain l3_proto "${nu}")
	l3_domain_strategy=$(wt_node_get_plain l3_domain_strategy "${nu}")
	l3_remote_dns=$(wt_node_get_plain l3_remote_dns "${nu}")
	l3_finalmask_json=$(wt_node_get_plain l3_finalmask_json "${nu}")
	wg_secret_key=$(wt_node_get_plain wg_secret_key "${nu}")
	wg_public_key=$(wt_node_get_plain wg_public_key "${nu}")
	wg_preshared_key=$(wt_node_get_plain wg_preshared_key "${nu}")
	wg_local_addr=$(wt_node_get_plain wg_local_addr "${nu}")
	wg_reserved=$(wt_node_get_plain wg_reserved "${nu}")
	wg_mtu=$(wt_node_get_plain wg_mtu "${nu}")
	wg_keepalive=$(wt_node_get_plain wg_keepalive "${nu}")
	wg_no_kernel_tun=$(wt_node_get_plain wg_no_kernel_tun "${nu}")
	wg_fm_mode=$(wt_node_get_plain wg_fm_mode "${nu}")
	wg_fm_pass=$(wt_node_get_plain wg_fm_pass "${nu}")
	masque_mode=$(wt_node_get_plain masque_mode "${nu}")
	masque_alpn=$(wt_node_get_plain masque_alpn "${nu}")
	masque_sni=$(wt_node_get_plain masque_sni "${nu}")
	masque_fingerprint=$(wt_node_get_plain masque_fingerprint "${nu}")
	masque_pcs=$(wt_node_get_plain masque_pcs "${nu}")
	masque_vcn=$(wt_node_get_plain masque_vcn "${nu}")
	masque_host=$(wt_node_get_plain masque_host "${nu}")
	masque_path=$(wt_node_get_plain masque_path "${nu}")
	masque_user=$(wt_node_get_plain masque_user "${nu}")
	masque_pass=$(wt_node_get_plain masque_pass "${nu}")
	masque_warp_privkey=$(wt_node_get_plain masque_warp_privkey "${nu}")
	masque_warp_pubkey=$(wt_node_get_plain masque_warp_pubkey "${nu}")
	masque_local_addr=$(wt_node_get_plain masque_local_addr "${nu}")
	masque_ip_stack=$(wt_node_get_plain masque_ip_stack "${nu}")

	[ -n "${l3_server}" ] || return 1
	l3_server_addr=$(wt_get_server_addr "${l3_server}")
	[ -n "${l3_server_addr}" ] || l3_server_addr="${l3_server}"

	if type fss_node_get_dialer_proxy_meta >/dev/null 2>&1 && fss_node_get_dialer_proxy_meta "${nu}" >/dev/null 2>&1; then
		[ -n "${FSS_NODE_DIALER_PROXY}" ] && has_dialer="1"
	fi

	out_json="$(
		L3_TAG="proxy${nu}" \
		L3_PROTO="${l3_proto:-wireguard}" \
		L3_SERVER="${l3_server_addr}" \
		L3_ORIG_SERVER="${l3_server}" \
		L3_PORT="${l3_port}" \
		L3_DOMAIN_STRATEGY="${l3_domain_strategy:-ForceIP}" \
		L3_REMOTE_DNS="${l3_remote_dns}" \
		L3_FINALMASK_JSON="${l3_finalmask_json}" \
		L3_FORCE_NO_KERNEL_TUN="1" \
		L3_HAS_DIALER="${has_dialer}" \
		WG_SECRET_KEY="${wg_secret_key}" \
		WG_PUBLIC_KEY="${wg_public_key}" \
		WG_PRESHARED_KEY="${wg_preshared_key}" \
		WG_LOCAL_ADDR="${wg_local_addr}" \
		WG_RESERVED="${wg_reserved}" \
		WG_MTU="${wg_mtu:-1280}" \
		WG_KEEPALIVE="${wg_keepalive:-25}" \
		WG_NO_KERNEL_TUN="${wg_no_kernel_tun:-1}" \
		WG_FM_MODE="${wg_fm_mode:-0}" \
		WG_FM_PASS="${wg_fm_pass}" \
		MASQUE_MODE="${masque_mode:-standard}" \
		MASQUE_ALPN="${masque_alpn:-h3}" \
		MASQUE_SNI="${masque_sni}" \
		MASQUE_FINGERPRINT="${masque_fingerprint:-chrome}" \
		MASQUE_PCS="${masque_pcs}" \
		MASQUE_VCN="${masque_vcn}" \
		MASQUE_HOST="${masque_host}" \
		MASQUE_PATH="${masque_path}" \
		MASQUE_USER="${masque_user}" \
		MASQUE_PASS="${masque_pass}" \
		MASQUE_WARP_PRIVKEY="${masque_warp_privkey}" \
		MASQUE_WARP_PUBKEY="${masque_warp_pubkey}" \
		MASQUE_LOCAL_ADDR="${masque_local_addr}" \
		MASQUE_IP_STACK="${masque_ip_stack:-dual}" \
		fss_build_l3_outbound_json
	)" || return 1

	out_file=$(wt_get_out_file_path "${nu}" "${mark}")
	printf '%s\n' "${out_json}" > "${out_file}" || return 1
	wt_apply_chain_dialer_to_outbound "${nu}" "${out_file}" || return 1
}

