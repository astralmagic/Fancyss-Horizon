/* Fancyss Horizon 4.0 Unified 9-Protocol Node Editor & Conditional Validator (Issue #96).
 * Pure ES5 UMD module: strict createElement/textContent/addEventListener DOM rendering,
 * zero raw HTML injection, zero inline event handlers, zero browser web storage,
 * zero legacy DBus writes, and full secret redaction.
 */
(function(root, factory) {
	if (typeof module === 'object' && module.exports) {
		var tryReq = function(p) {
			try { return require(p); } catch (e) { return null; }
		};
		module.exports = factory(
			tryReq('./fss4-refs.js'),
			tryReq('./fss4-roles.js'),
			tryReq('./fss4-drafts.js'),
			tryReq('./fss4-nodes.js')
		);
	} else {
		root.Fss4NodeEditor = factory(
			root.Fss4Refs || null,
			root.Fss4Roles || null,
			root.Fss4Drafts || null,
			root.Fss4Nodes || null
		);
	}
}(typeof globalThis !== 'undefined' ? globalThis : this, function(Refs, Roles, Drafts, Nodes) {
	'use strict';

	var FULL_TYPES = [0, 1, 3, 4, 5, 6, 7, 8, 9, 10];
	var LITE_TYPES = [0, 1, 3, 4, 5, 8, 10];
	var FULL_ONLY_TYPES = [6, 7, 9];
	var SINGLE_MODES = ['1', '2', '3', '5'];
	var MAX_CHAIN_HOPS = 8;

	var PROTOCOLS = {
		'0': {type: 0, flag: 'shadowsocks', name: 'Shadowsocks (SS)', shortName: 'SS', fullOnly: false},
		'1': {type: 1, flag: 'shadowsocksR', name: 'ShadowsocksR (SSR)', shortName: 'SSR', fullOnly: false},
		'3': {type: 3, flag: 'v2ray', name: 'VMess (V2Ray)', shortName: 'VMess', fullOnly: false},
		'4': {type: 4, flag: 'xray', name: 'VLESS (Xray)', shortName: 'VLESS', fullOnly: false},
		'5': {type: 5, flag: 'trojan', name: 'Trojan', shortName: 'Trojan', fullOnly: false},
		'6': {type: 6, flag: 'naive', name: 'NaïveProxy', shortName: 'Naïve', fullOnly: true},
		'7': {type: 7, flag: 'tuic', name: 'TUIC', shortName: 'TUIC', fullOnly: true},
		'8': {type: 8, flag: 'hysteria2', name: 'Hysteria2 (HY2)', shortName: 'HY2', fullOnly: false},
		'9': {type: 9, flag: 'anytls', name: 'AnyTLS', shortName: 'AnyTLS', fullOnly: true},
		'10': {type: 10, flag: 'l3', name: 'L3 隧道 (WG / MASQUE)', shortName: 'L3隧道', fullOnly: false}
	};

	var OPTIONS = {
		mode: [
			['1', 'gfw黑名单模式'],
			['2', '大陆白名单模式'],
			['3', '游戏模式'],
			['5', '全局代理模式']
		],
		method: [
			'none', 'rc4', 'rc4-md5', 'rc4-md5-6',
			'aes-128-gcm', 'aes-192-gcm', 'aes-256-gcm',
			'aes-128-cfb', 'aes-192-cfb', 'aes-256-cfb',
			'aes-128-ctr', 'aes-192-ctr', 'aes-256-ctr',
			'camellia-128-cfb', 'camellia-192-cfb', 'camellia-256-cfb',
			'bf-cfb', 'cast5-cfb', 'idea-cfb', 'rc2-cfb', 'seed-cfb',
			'salsa20', 'chacha20', 'chacha20-ietf',
			'chacha20-ietf-poly1305', 'xchacha20-ietf-poly1305',
			'plain', '2022-blake3-aes-128-gcm', '2022-blake3-aes-256-gcm',
			'2022-blake3-chacha20-poly1305'
		],
		ss_obfs: [['0', '关闭'], ['tls', 'tls'], ['http', 'http']],
		rss_protocol: [
			'origin', 'verify_simple', 'verify_sha1', 'auth_sha1', 'auth_sha1_v2', 'auth_sha1_v4',
			'auth_aes128_md5', 'auth_aes128_sha1',
			'auth_chain_a', 'auth_chain_b', 'auth_chain_c', 'auth_chain_d', 'auth_chain_e', 'auth_chain_f'
		],
		rss_obfs: ['plain', 'http_simple', 'http_post', 'tls1.2_ticket_auth'],
		v2ray_security: [
			['auto', '自动[auto]'], ['none', '不加密[none]'],
			['aes-128-cfb', 'aes-128-cfb'], ['aes-128-gcm', 'aes-128-gcm'],
			['chacha20-poly1305', 'chacha20-poly1305'], ['zero', 'zero']
		],
		v2ray_network: ['tcp', 'kcp', 'ws', 'h2', 'quic', 'grpc', 'httpupgrade'],
		xray_network: ['tcp', 'kcp', 'ws', 'h2', 'quic', 'grpc', 'httpupgrade', 'xhttp'],
		headtype_tcp: [['none', '不伪装'], ['http', '伪装http']],
		headtype_kcp: [
			['none', '不伪装'], ['srtp', '伪装视频通话(srtp)'], ['utp', '伪装BT下载(uTP)'],
			['wechat-video', '伪装微信视频通话'], ['dtls', 'dtls'], ['wireguard', 'wireguard']
		],
		headtype_quic: [
			['none', '不伪装'], ['srtp', '伪装视频通话(srtp)'], ['utp', '伪装BT下载(uTP)'],
			['wechat-video', '伪装微信视频通话'], ['dtls', 'dtls'], ['wireguard', 'wireguard']
		],
		grpc_mode: ['gun', 'multi'],
		xhttp_mode: ['auto', 'packet-up', 'stream-up', 'stream-one'],
		v2ray_security_layer: [['none', '关闭'], ['tls', 'tls']],
		xray_security_layer: [['none', '关闭'], ['tls', 'tls'], ['reality', 'reality']],
		xray_flow: [
			['', 'none'], ['xtls-rprx-vision', 'xtls-rprx-vision'],
			['xtls-rprx-origin', 'xtls-rprx-origin'], ['xtls-rprx-origin-udp443', 'xtls-rprx-origin-udp443'],
			['xtls-rprx-direct', 'xtls-rprx-direct'], ['xtls-rprx-direct-udp443', 'xtls-rprx-direct-udp443'],
			['xtls-rprx-splice', 'xtls-rprx-splice'], ['xtls-rprx-splice-udp443', 'xtls-rprx-splice-udp443']
		],
		xray_fingerprint: ['chrome', 'firefox', 'safari', 'ios', 'android', 'edge', '360', 'qq', 'random', 'randomized', ''],
		naive_prot: ['https', 'quic'],
		hy2_obfs: [['0', '停用'], ['1', 'salamander']],
		hy2_cg: ['reno', 'bbr', 'brutal', 'force-brutal'],
		l3_proto: [['wireguard', 'WireGuard (UDP + 可选 FinalMask)'], ['masque', 'MASQUE (RFC 9484 H3 / H2)']],
		l3_domain_strategy: [
			['ForceIP', 'ForceIP（推荐）'], ['ForceIPv4', 'ForceIPv4'], ['ForceIPv6', 'ForceIPv6'],
			['ForceIPv4v6', 'ForceIPv4v6'], ['ForceIPv6v4', 'ForceIPv6v4'],
			['UseIP', 'UseIP'], ['UseIPv4', 'UseIPv4'], ['UseIPv6', 'UseIPv6'],
			['UseIPv4v6', 'UseIPv4v6'], ['UseIPv6v4', 'UseIPv6v4'], ['AsIs', 'AsIs']
		],
		wg_no_kernel_tun: [['1', '开启（推荐：用户态 gVisor）'], ['0', '关闭（需内核 WireGuard）']],
		wg_fm_mode: [['0', '关闭（标准 WireGuard）'], ['salamander', 'Salamander 混淆'], ['noise', 'Noise 噪声填充'], ['custom', '自定义 FinalMask JSON']],
		masque_mode: [['standard', '标准 RFC 9484 服务端'], ['warp', 'Cloudflare WARP (ECDSA P-256)']],
		masque_alpn: [['h3', 'HTTP/3 (QUIC / UDP)'], ['h2', 'HTTP/2 (TCP + TLS · 可穿纯 TCP 前置)']],
		masque_ip_stack: [['dual', '双栈 (IPv4 + IPv6)'], ['v4only', '仅 IPv4 (D4 阻断 IPv6)'], ['v6only', '仅 IPv6']]
	};

	/* 118 Full (107 Lite) synonym field pairs between ss_node_table_* and ss_basic_* (90/79 baseline + 28 type=10 L3 fields) */
	function mkField(canonical, label, kind, defVal, opts) {
		opts = opts || {};
		var isFullOnly = opts.fullOnly === true;
		var isTableOnly = opts.tableOnly === true;
		return {
			canonical: canonical,
			storageKey: opts.storageKey || canonical,
			tableId: 'ss_node_table_' + canonical,
			basicId: isTableOnly ? null : ('ss_basic_' + canonical),
			label: label,
			kind: kind,
			defaultValue: defVal,
			fullOnly: isFullOnly,
			tableOnly: isTableOnly,
			sensitive: opts.sensitive === true,
			b64InSchema1: opts.b64InSchema1 === true,
			isJson: opts.isJson === true,
			isConnectionParam: opts.isConnectionParam !== false,
			optionsKey: opts.optionsKey || null,
			group: opts.group || 'common'
		};
	}

	var SYNONYM_FIELDS = [
		// Common (4)
		mkField('server', '服务器地址', 'text', '', {group: 'common'}),
		mkField('port', '服务器端口', 'text', '', {group: 'common'}),
		mkField('password', '密码', 'password', '', {group: 'common', sensitive: true, b64InSchema1: true}),
		mkField('method', '加密方式', 'select', 'aes-256-cfb', {group: 'common', optionsKey: 'method'}),
		// SS (2)
		mkField('ss_obfs', '混淆 (obfs)', 'select', '0', {group: 'ss', optionsKey: 'ss_obfs'}),
		mkField('ss_obfs_host', '混淆主机名 (obfs-host)', 'text', '', {group: 'ss'}),
		// SSR (4)
		mkField('rss_protocol', '协议 (protocol)', 'select', 'origin', {group: 'ssr', optionsKey: 'rss_protocol'}),
		mkField('rss_protocol_param', '协议参数 (protocol_param)', 'password', '', {group: 'ssr', sensitive: true}),
		mkField('rss_obfs', '混淆 (obfs)', 'select', 'plain', {group: 'ssr', optionsKey: 'rss_obfs'}),
		mkField('rss_obfs_param', '混淆参数 (obfs_param)', 'text', '', {group: 'ssr'}),
		// VMess / V2Ray (21)
		mkField('v2ray_use_json', '使用json配置', 'checkbox', '', {group: 'v2ray'}),
		mkField('v2ray_uuid', '用户id (id)', 'password', '', {group: 'v2ray', sensitive: true}),
		mkField('v2ray_alterid', '额外ID (AlterId)', 'text', '0', {group: 'v2ray'}),
		mkField('v2ray_security', '加密方式 (security)', 'select', 'auto', {group: 'v2ray', optionsKey: 'v2ray_security'}),
		mkField('v2ray_network', '传输协议 (network)', 'select', 'tcp', {group: 'v2ray', optionsKey: 'v2ray_network'}),
		mkField('v2ray_headtype_tcp', 'tcp伪装类型 (type)', 'select', 'none', {group: 'v2ray', optionsKey: 'headtype_tcp'}),
		mkField('v2ray_headtype_kcp', 'kcp伪装类型 (type)', 'select', 'none', {group: 'v2ray', optionsKey: 'headtype_kcp'}),
		mkField('v2ray_headtype_quic', 'quic伪装类型 (type)', 'select', 'none', {group: 'v2ray', optionsKey: 'headtype_quic'}),
		mkField('v2ray_grpc_mode', 'grpc模式', 'select', 'gun', {group: 'v2ray', optionsKey: 'grpc_mode'}),
		mkField('v2ray_grpc_authority', 'authority', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_network_host', '伪装域名 (host)', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_network_path', '路径 (path)', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_kcp_seed', 'kcp seed', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_network_security', '底层传输安全', 'select', 'none', {group: 'v2ray', optionsKey: 'v2ray_security_layer'}),
		mkField('v2ray_network_security_ai', '跳过证书验证 (AllowInsecure)', 'checkbox', '', {group: 'v2ray'}),
		mkField('v2ray_network_security_alpn_h2', 'ALPN · h2', 'checkbox', '', {group: 'v2ray'}),
		mkField('v2ray_network_security_alpn_http', 'ALPN · http/1.1', 'checkbox', '', {group: 'v2ray'}),
		mkField('v2ray_network_security_sni', 'SNI', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_mux_enable', '多路复用 (Mux)', 'checkbox', '', {group: 'v2ray'}),
		mkField('v2ray_mux_concurrency', 'Mux并发连接数', 'text', '', {group: 'v2ray'}),
		mkField('v2ray_json', 'v2ray json', 'textarea', '', {group: 'v2ray', sensitive: true, b64InSchema1: true, isJson: true}),
		// VLESS / Xray (28)
		mkField('xray_use_json', '使用json配置', 'checkbox', '', {group: 'xray'}),
		mkField('xray_uuid', '用户id (id)', 'password', '', {group: 'xray', sensitive: true}),
		mkField('xray_encryption', '加密 (encryption)', 'text', 'none', {group: 'xray'}),
		mkField('xray_flow', 'flow (流控模式)', 'select', '', {group: 'xray', optionsKey: 'xray_flow'}),
		mkField('xray_network', '传输协议 (network)', 'select', 'tcp', {group: 'xray', optionsKey: 'xray_network'}),
		mkField('xray_headtype_tcp', 'tcp伪装类型 (type)', 'select', 'none', {group: 'xray', optionsKey: 'headtype_tcp'}),
		mkField('xray_headtype_kcp', 'kcp伪装类型 (type)', 'select', 'none', {group: 'xray', optionsKey: 'headtype_kcp'}),
		mkField('xray_headtype_quic', 'quic伪装类型 (type)', 'select', 'none', {group: 'xray', optionsKey: 'headtype_quic'}),
		mkField('xray_grpc_mode', 'grpc模式', 'select', 'multi', {group: 'xray', optionsKey: 'grpc_mode'}),
		mkField('xray_grpc_authority', 'authority', 'text', '', {group: 'xray'}),
		mkField('xray_xhttp_mode', 'xhttp模式', 'select', 'auto', {group: 'xray', optionsKey: 'xhttp_mode'}),
		mkField('xray_network_host', '伪装域名 (host)', 'text', '', {group: 'xray'}),
		mkField('xray_network_path', '路径 (path)', 'text', '', {group: 'xray'}),
		mkField('xray_kcp_seed', 'kcp seed', 'text', '', {group: 'xray'}),
		mkField('xray_network_security', '底层传输安全', 'select', 'none', {group: 'xray', optionsKey: 'xray_security_layer'}),
		mkField('xray_network_security_ai', '跳过证书验证 (AllowInsecure)', 'checkbox', '', {group: 'xray'}),
		mkField('xray_pcs', 'pinnedPeerCertSha256', 'text', '', {group: 'xray'}),
		mkField('xray_vcn', 'verifyPeerCertByName', 'text', '', {group: 'xray'}),
		mkField('xray_network_security_alpn_h3', 'ALPN · h3 (XHTTP，单独勾选)', 'checkbox', '', {group: 'xray'}),
		mkField('xray_network_security_alpn_h2', 'ALPN · h2', 'checkbox', '', {group: 'xray'}),
		mkField('xray_network_security_alpn_http', 'ALPN · http/1.1', 'checkbox', '', {group: 'xray'}),
		mkField('xray_show', 'show', 'checkbox', '', {group: 'xray'}),
		mkField('xray_fingerprint', 'fingerprint', 'select', '', {group: 'xray', optionsKey: 'xray_fingerprint'}),
		mkField('xray_network_security_sni', 'SNI', 'text', '', {group: 'xray'}),
		mkField('xray_publickey', 'publicKey', 'password', '', {group: 'xray', sensitive: true}),
		mkField('xray_shortid', 'shortId', 'password', '', {group: 'xray', sensitive: true}),
		mkField('xray_spiderx', 'spiderX', 'text', '', {group: 'xray'}),
		mkField('xray_json', 'xray json', 'textarea', '', {group: 'xray', sensitive: true, b64InSchema1: true, isJson: true}),
		// Trojan (6)
		mkField('trojan_uuid', 'trojan 密码', 'password', '', {group: 'trojan', sensitive: true}),
		mkField('trojan_ai', '跳过证书验证 (AllowInsecure)', 'checkbox', '', {group: 'trojan'}),
		mkField('trojan_pcs', 'pinnedPeerCertSha256', 'text', '', {group: 'trojan'}),
		mkField('trojan_vcn', 'verifyPeerCertByName', 'text', '', {group: 'trojan'}),
		mkField('trojan_sni', 'SNI', 'text', '', {group: 'trojan'}),
		mkField('trojan_tfo', 'tcp fast open', 'checkbox', '', {group: 'trojan'}),
		// NaïveProxy (5, Full-only)
		mkField('naive_prot', 'NaïveProxy 协议', 'select', 'https', {group: 'naive', fullOnly: true, optionsKey: 'naive_prot'}),
		mkField('naive_server', 'NaïveProxy 服务器', 'text', '', {group: 'naive', fullOnly: true}),
		mkField('naive_port', 'NaïveProxy 端口', 'text', '443', {group: 'naive', fullOnly: true}),
		mkField('naive_user', 'NaïveProxy 账户', 'text', '', {group: 'naive', fullOnly: true}),
		mkField('naive_pass', 'NaïveProxy 密码', 'password', '', {group: 'naive', fullOnly: true, sensitive: true, b64InSchema1: true}),
		// TUIC (1, Full-only)
		mkField('tuic_json', 'tuic client json', 'textarea', '', {group: 'tuic', fullOnly: true, sensitive: true, b64InSchema1: true, isJson: true}),
		// AnyTLS (5, Full-only)
		mkField('anytls_server', '服务器', 'text', '', {group: 'anytls', fullOnly: true}),
		mkField('anytls_port', '端口', 'text', '443', {group: 'anytls', fullOnly: true}),
		mkField('anytls_pass', '认证密码', 'password', '', {group: 'anytls', fullOnly: true, sensitive: true}),
		mkField('anytls_sni', 'SNI（域名）', 'text', '', {group: 'anytls', fullOnly: true}),
		mkField('anytls_ai', '允许不安全', 'checkbox', '', {group: 'anytls', fullOnly: true}),
		// Hysteria2 (13)
		mkField('hy2_server', '服务器', 'text', '', {group: 'hy2'}),
		mkField('hy2_port', '端口', 'text', '443', {group: 'hy2'}),
		mkField('hy2_pass', '认证密码', 'password', '', {group: 'hy2', sensitive: true}),
		mkField('hy2_up', '最大上行（mbps）', 'text', '', {group: 'hy2'}),
		mkField('hy2_dl', '最大下行（mbps）', 'text', '', {group: 'hy2'}),
		mkField('hy2_tfo', 'tcp fast open', 'checkbox', '', {group: 'hy2'}),
		mkField('hy2_obfs', '混淆类型', 'select', '0', {group: 'hy2', optionsKey: 'hy2_obfs'}),
		mkField('hy2_obfs_pass', '混淆密码', 'password', '', {group: 'hy2', sensitive: true}),
		mkField('hy2_sni', 'SNI（域名）', 'text', '', {group: 'hy2'}),
		mkField('hy2_ai', '允许不安全', 'checkbox', '', {group: 'hy2'}),
		mkField('hy2_pcs', 'pinnedPeerCertSha256', 'text', '', {group: 'hy2'}),
		mkField('hy2_vcn', 'verifyPeerCertByName', 'text', '', {group: 'hy2'}),
		mkField('hy2_cg', 'congestion', 'select', 'brutal', {group: 'hy2', optionsKey: 'hy2_cg'}),
		// L3 Tunnel: WireGuard + FinalMask / MASQUE RFC 9484 (28, Full & Lite)
		mkField('l3_proto', 'L3 隧道载体', 'select', 'wireguard', {group: 'l3', optionsKey: 'l3_proto'}),
		mkField('wg_secret_key', '本地私钥 (secretKey)', 'password', '', {group: 'l3', sensitive: true, b64InSchema1: true}),
		mkField('wg_public_key', '对端公钥 (publicKey)', 'text', '', {group: 'l3'}),
		mkField('wg_preshared_key', '预共享密钥 (PSK)', 'password', '', {group: 'l3', sensitive: true, b64InSchema1: true}),
		mkField('wg_local_addr', '本地隧道地址 (address)', 'text', '', {group: 'l3'}),
		mkField('wg_reserved', 'Reserved (WARP 3B)', 'text', '', {group: 'l3'}),
		mkField('wg_mtu', 'MTU (1280-1500)', 'text', '1280', {group: 'l3'}),
		mkField('wg_keepalive', 'KeepAlive (秒)', 'text', '25', {group: 'l3'}),
		mkField('wg_no_kernel_tun', '用户态 TUN (noKernelTun)', 'select', '1', {group: 'l3', optionsKey: 'wg_no_kernel_tun'}),
		mkField('wg_fm_mode', '直连 UDP 伪装 (FinalMask)', 'select', '0', {group: 'l3', optionsKey: 'wg_fm_mode'}),
		mkField('wg_fm_pass', 'Salamander 混淆密码', 'password', '', {group: 'l3', sensitive: true, b64InSchema1: true}),
		mkField('masque_mode', 'MASQUE 模式', 'select', 'standard', {group: 'l3', optionsKey: 'masque_mode'}),
		mkField('masque_alpn', '传输 ALPN (H3 / H2)', 'select', 'h3', {group: 'l3', optionsKey: 'masque_alpn'}),
		mkField('masque_sni', 'TLS SNI (serverName)', 'text', '', {group: 'l3'}),
		mkField('masque_fingerprint', 'uTLS 指纹 (fingerprint)', 'select', 'chrome', {group: 'l3', optionsKey: 'xray_fingerprint'}),
		mkField('masque_pcs', 'pinnedPeerCertSha256', 'text', '', {group: 'l3'}),
		mkField('masque_vcn', 'verifyPeerCertByName', 'text', '', {group: 'l3'}),
		mkField('masque_host', 'HTTP Host', 'text', '', {group: 'l3'}),
		mkField('masque_path', 'HTTP Path', 'text', '', {group: 'l3'}),
		mkField('masque_user', 'Basic 用户名', 'text', '', {group: 'l3'}),
		mkField('masque_pass', 'Basic 密码', 'password', '', {group: 'l3', sensitive: true, b64InSchema1: true}),
		mkField('masque_ip_stack', '服务端隧道协议栈', 'select', 'dual', {group: 'l3', optionsKey: 'masque_ip_stack'}),
		mkField('masque_warp_privkey', 'WARP 私钥 (ECDSA P-256)', 'password', '', {group: 'l3', sensitive: true, b64InSchema1: true}),
		mkField('masque_warp_pubkey', 'WARP 公钥 (SPKI P-256)', 'text', '', {group: 'l3'}),
		mkField('masque_local_addr', 'WARP 本地地址', 'text', '', {group: 'l3'}),
		mkField('l3_domain_strategy', '域名解析策略 (domainStrategy)', 'select', 'ForceIP', {group: 'l3', optionsKey: 'l3_domain_strategy'}),
		mkField('l3_remote_dns', '远端隧道 DNS (纯 IP)', 'text', '', {group: 'l3'}),
		mkField('l3_finalmask_json', '自定义 FinalMask JSON', 'textarea', '', {group: 'l3', sensitive: true, b64InSchema1: true, isJson: true}),
		// Chain proxy (1)
		mkField('dialer_proxy', '前置代理（链式代理）', 'select', '', {group: 'chain', storageKey: '_dialer_proxy'})
	];

	var TABLE_ONLY_FIELDS = [
		mkField('mode', '单节点模式', 'select', '2', {group: 'context', tableOnly: true, isConnectionParam: false, optionsKey: 'mode'}),
		mkField('name', '节点别名', 'text', '', {group: 'context', tableOnly: true, isConnectionParam: false})
	];

	var SPECIAL_CONTROLS = [
		{id: 'continue_add_box', label: '连续添加', kind: 'special', addOnly: true},
		{id: 'tabclickhandler', label: '节点协议', kind: 'special', addOnly: false}
	];

	var LEGACY_ACTIONS = [
		{id: 'add_ss_node_conf', aliasIds: ['add_node', 'add_ss_node'], label: '新增节点', kind: 'action'},
		{id: 'edit_conf_table', aliasIds: [], label: '编辑节点', kind: 'action'},
		{id: 'edit_ss_node_conf', aliasIds: ['edit_node'], label: '保存节点', kind: 'action'},
		{id: 'cancel_add_node', aliasIds: ['cancel_Btn'], label: '取消新增', kind: 'action'}
	];

	var ALL_FIELDS = TABLE_ONLY_FIELDS.concat(SYNONYM_FIELDS);
	var FIELD_BY_CANONICAL = {};
	var CANONICAL_BY_LEGACY_ID = {};
	var SENSITIVE_FIELDS = {};
	var BOOL_FIELDS = {};
	var B64_SCHEMA1_FIELDS = {};
	var JSON_FIELDS = {};

	for (var fi = 0; fi < ALL_FIELDS.length; fi++) {
		var fd = ALL_FIELDS[fi];
		FIELD_BY_CANONICAL[fd.canonical] = fd;
		CANONICAL_BY_LEGACY_ID[fd.canonical] = fd.canonical;
		CANONICAL_BY_LEGACY_ID[fd.tableId] = fd.canonical;
		if (fd.basicId) CANONICAL_BY_LEGACY_ID[fd.basicId] = fd.canonical;
		if (fd.storageKey !== fd.canonical) CANONICAL_BY_LEGACY_ID[fd.storageKey] = fd.canonical;
		if (fd.sensitive) SENSITIVE_FIELDS[fd.canonical] = true;
		if (fd.kind === 'checkbox') BOOL_FIELDS[fd.canonical] = true;
		if (fd.b64InSchema1) B64_SCHEMA1_FIELDS[fd.canonical] = true;
		if (fd.isJson) JSON_FIELDS[fd.canonical] = true;
	}

	var CHECKLIST_98 = [];
	for (var ci0 = 0; ci0 < TABLE_ONLY_FIELDS.length; ci0++) {
		CHECKLIST_98.push({
			kind: 'table_only', canonical: TABLE_ONLY_FIELDS[ci0].canonical,
			tableId: TABLE_ONLY_FIELDS[ci0].tableId, basicId: null, fullOnly: false
		});
	}
	for (var ci1 = 0; ci1 < SYNONYM_FIELDS.length; ci1++) {
		if (SYNONYM_FIELDS[ci1].group === 'l3') continue;
		CHECKLIST_98.push({
			kind: 'synonym', canonical: SYNONYM_FIELDS[ci1].canonical,
			tableId: SYNONYM_FIELDS[ci1].tableId, basicId: SYNONYM_FIELDS[ci1].basicId,
			fullOnly: SYNONYM_FIELDS[ci1].fullOnly
		});
	}
	for (var ci2 = 0; ci2 < SPECIAL_CONTROLS.length; ci2++) {
		CHECKLIST_98.push({
			kind: 'special', canonical: SPECIAL_CONTROLS[ci2].id,
			tableId: SPECIAL_CONTROLS[ci2].id, basicId: null, fullOnly: false
		});
	}
	for (var ci3 = 0; ci3 < LEGACY_ACTIONS.length; ci3++) {
		CHECKLIST_98.push({
			kind: 'action', canonical: LEGACY_ACTIONS[ci3].id,
			tableId: LEGACY_ACTIONS[ci3].id, basicId: null, fullOnly: false
		});
	}

	var DISPLAY_MASKS = ['***', '******', '[REDACTED]', '[redacted]', '••••••••', '（敏感值已隐藏）', '已修改'];
	var SENSITIVE_KEY_RE = /(^fss_node_\d+$|^ss_subprof_|^ss_online_links$|^ss_base64_links$|^ss_basic_.*_json$|^ss_basic_.*_pass$|ss_subscribe_profile_payload|password|passwd|secret|token|cookie|authorization|uuid|publickey|privatekey|privkey|preshared|fmpass|finalmask|shortid|subscribe|sub[_-]?url|naive_pass|anytls_pass|hy2_pass|hy2_obfs_pass|wg_secret_key|wg_preshared_key|wg_fm_pass|masque_pass|masque_warp_privkey|l3_finalmask_json|rss_protocol_param|v2ray_json|xray_json|tuic_json|trojan_uuid|v2ray_uuid|xray_uuid|xray_publickey|xray_shortid|input[_-]?handle|grant[_-]?id|credential|share_?uri|qrdata|(?:api|private|public|auth|secret|access|client|server|session|wg|wireguard|masque|reality|tls|ss_basic_.*|ssconf_.*)[_-]?key|(^|[_.-])(pass|auth|private|rss|link|links|url|pbk|sid|psk|pwd|pw)($|[_.-]))/i;
	var SHARE_URI_RE = /\b(?:ss|ssr|vmess|vless|trojan|naive\+https|naive\+quic|tuic|hysteria2|hy2|anytls|wg|wireguard|masque):\/\/[^\s"'<>]+/gi;
	var HTTP_URL_RE = /\bhttps?:\/\/[^\s"'<>]+/gi;
	var INLINE_SECRET_RE = /(["']?(?:password|passwd|pass|secret|secretKey|secret_key|presharedKey|preshared_key|psk|fmpass|fm_pass|privkey|token|uuid|id|authorization|auth|cookie|grantId|grant_id|inputHandle|input_handle|subscription|subscribe|sub_url|publicKey|publickey|shortId|shortid|private_key|privateKey|api_key|pbk|sid|credential)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|(?:(?:Bearer|Basic|Token|Digest|ApiKey)\s+)?[^,;\s}"']+)/gi;
	var AUTH_SCHEME_RE = /\b((?:Bearer|Basic|Token)\s+)[^\s,;"'<>}]+/gi;

	var hasOwn = Object.prototype.hasOwnProperty;
	var mountSeq = 0;

	function own(o, k) { return o !== null && o !== undefined && hasOwn.call(o, k); }
	function isObj(v) { return v !== null && typeof v === 'object' && !Array.isArray(v); }
	function nstr(v) { return (v === null || v === undefined) ? '' : String(v); }
	function trimStr(v) { return nstr(v).replace(/^\s+|\s+$/g, ''); }
	function nes(v) { var s = trimStr(v); return s.length > 0 ? s : null; }
	function includes(arr, v) { return Array.isArray(arr) && arr.indexOf(v) !== -1; }

	function extendObj(target) {
		var out = isObj(target) ? target : {};
		for (var i = 1; i < arguments.length; i++) {
			var src = arguments[i];
			if (!isObj(src)) continue;
			var ks = Object.keys(src);
			for (var j = 0; j < ks.length; j++) out[ks[j]] = src[ks[j]];
		}
		return out;
	}

	function deepClone(v) {
		if (Array.isArray(v)) {
			var outA = [];
			for (var i = 0; i < v.length; i++) outA.push(deepClone(v[i]));
			return outA;
		}
		if (isObj(v)) {
			var outO = {};
			var ks = Object.keys(v);
			for (var j = 0; j < ks.length; j++) outO[ks[j]] = deepClone(v[ks[j]]);
			return outO;
		}
		return v;
	}

	function uniq(arr) {
		var out = [];
		for (var i = 0; i < (arr || []).length; i++) {
			if (out.indexOf(arr[i]) === -1) out.push(arr[i]);
		}
		return out;
	}

	function posLoc(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 1 && v <= 999999999) return v;
		if (typeof v === 'string' && /^[0-9]{1,9}$/.test(v)) {
			var n = parseInt(v, 10);
			if (n >= 1 && n <= 999999999) return n;
		}
		return null;
	}

	function normType(v) {
		if (typeof v === 'number' && isFinite(v) && Math.floor(v) === v && v >= 0 && v <= 999) return v;
		if (typeof v === 'string' && /^[0-9]{1,3}$/.test(v)) return parseInt(v, 10);
		return null;
	}

	function b64DecodeUtf8(raw) {
		var s = nstr(raw).replace(/\s+/g, '');
		if (!s) return '';
		try {
			if (typeof Buffer !== 'undefined') return Buffer.from(s, 'base64').toString('utf8');
			if (typeof atob === 'function') {
				var bin = atob(s);
				var bytes = new Uint8Array(bin.length);
				for (var i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
				if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(bytes);
				var pct = '';
				for (var j = 0; j < bytes.length; j++) {
					var hx = bytes[j].toString(16);
					pct += '%' + (hx.length < 2 ? '0' + hx : hx);
				}
				return decodeURIComponent(pct);
			}
		} catch (e) { return null; }
		return null;
	}

	function b64StrictDecodeUtf8(raw) {
		var s = nstr(raw).replace(/\s+/g, '');
		if (!s || !/^[A-Za-z0-9+/]+={0,2}$/.test(s) || (s.length % 4) === 1) return null;
		while (s.length % 4 !== 0) s += '=';
		return b64DecodeUtf8(s);
	}

	function b64EncodeUtf8(str) {
		var s = nstr(str);
		if (typeof Buffer !== 'undefined') return Buffer.from(s, 'utf8').toString('base64');
		if (typeof TextEncoder !== 'undefined' && typeof btoa === 'function') {
			var bytes = new TextEncoder().encode(s);
			var bin = '';
			for (var i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
			return btoa(bin);
		}
		if (typeof btoa === 'function') {
			var enc = encodeURIComponent(s).replace(/%([0-9A-F]{2})/g, function(_, p1) {
				return String.fromCharCode(parseInt(p1, 16));
			});
			return btoa(enc);
		}
		return '';
	}

	function isDisplayMask(val) {
		if (val === null || val === undefined) return false;
		var s = trimStr(val);
		if (!s) return false;
		if (includes(DISPLAY_MASKS, s)) return true;
		if (/^\*{3,}$/.test(s)) return true;
		if (/^•{3,}$/.test(s)) return true;
		if (s.indexOf('[REDACTED]') !== -1 || s.indexOf('[redacted]') !== -1) return true;
		return false;
	}

	function escapeRegex(s) {
		return String(s).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
	}

	function sanitizeForLog(v, extraSecrets) {
		var secrets = Array.isArray(extraSecrets) ? extraSecrets : [];
		function scrubStr(str) {
			var out = String(str)
				.replace(SHARE_URI_RE, '[REDACTED]')
				.replace(HTTP_URL_RE, '[REDACTED]')
				.replace(INLINE_SECRET_RE, '$1[REDACTED]')
				.replace(AUTH_SCHEME_RE, '$1[REDACTED]');
			for (var si = 0; si < secrets.length; si++) {
				var sec = nstr(secrets[si]);
				if (sec && sec.length >= 3) {
					out = out.replace(new RegExp(escapeRegex(sec), 'g'), '[REDACTED]');
				}
			}
			return out;
		}
		function walk(val) {
			if (val === null || val === undefined) return val;
			if (typeof val === 'string') return scrubStr(val);
			if (Array.isArray(val)) {
				var a = [];
				for (var i = 0; i < val.length; i++) a.push(walk(val[i]));
				return a;
			}
			if (isObj(val)) {
				var out = {};
				var ks = Object.keys(val);
				for (var j = 0; j < ks.length; j++) {
					var k = ks[j];
					if (SENSITIVE_KEY_RE.test(k) || SENSITIVE_FIELDS[k] === true) {
						out[k] = '[REDACTED]';
					} else {
						out[k] = walk(val[k]);
					}
				}
				return out;
			}
			return val;
		}
		return walk(v);
	}

	function getSynonymFieldMap(edition) {
		var ed = edition === 'lite' ? 'lite' : 'full';
		var out = [];
		for (var i = 0; i < SYNONYM_FIELDS.length; i++) {
			var f = SYNONYM_FIELDS[i];
			if (ed === 'lite' && f.fullOnly) continue;
			out.push(deepClone(f));
		}
		return out;
	}

	function resolveCanonicalField(nameOrLegacyId) {
		var key = trimStr(nameOrLegacyId);
		return own(CANONICAL_BY_LEGACY_ID, key) ? CANONICAL_BY_LEGACY_ID[key] : null;
	}

	/* Single-decode guarantee by storage format:
	 * - Plain JSON (starts with '{') -> decodeCount: 0, never Base64-decoded.
	 * - Schema 2 with _b64_mode === 'raw' -> decodeCount: 0 (raw string preserved verbatim).
	 * - Schema 1 or legacy Base64 -> decoded AT MOST ONCE (never recursively decoded!).
	 */
	function decodeStoredJsonOnce(raw, opts) {
		opts = opts || {};
		var schema = opts.schema === 1 ? 1 : (opts.schema === 2 ? 2 : null);
		var encoding = opts.encoding || (opts.b64Mode === 'raw' ? 'plain' : (schema === 1 ? 'base64' : 'auto'));
		if (raw === null || raw === undefined) return {text: '', decodeCount: 0, encoding: 'empty', valid: false};
		if (isObj(raw)) {
			try {
				return {text: JSON.stringify(raw), decodeCount: 0, encoding: 'object', valid: true};
			} catch (eObj) {
				return {text: '', decodeCount: 0, encoding: 'object', valid: false};
			}
		}
		var s = nstr(raw);
		var trimmed = trimStr(s);
		if (!trimmed) return {text: '', decodeCount: 0, encoding: 'empty', valid: false};
		if (trimmed.charAt(0) === '{' || trimmed.charAt(0) === '[' || encoding === 'plain') {
			return {text: s, decodeCount: 0, encoding: 'plain', valid: true};
		}
		if (encoding === 'base64' || (encoding === 'auto' && schema !== 2)) {
			var dec1 = b64StrictDecodeUtf8(trimmed);
			if (dec1 !== null) {
				return {text: dec1, decodeCount: 1, encoding: 'base64', valid: true};
			}
			return {text: s, decodeCount: 0, encoding: 'plain_fallback', valid: false};
		}
		// Schema 2 legacy migrated base64 JSON field: decode AT MOST ONCE only if not already plain JSON
		var decAuto = b64StrictDecodeUtf8(trimmed);
		if (decAuto !== null && trimStr(decAuto).charAt(0) === '{') {
			return {text: decAuto, decodeCount: 1, encoding: 'legacy_base64', valid: true};
		}
		return {text: s, decodeCount: 0, encoding: 'plain', valid: true};
	}

	function decodeStoredSecretOnce(raw, opts) {
		opts = opts || {};
		var s = nstr(raw);
		if (!s) return {text: '', decodeCount: 0};
		var schema = opts.schema === 1 ? 1 : 2;
		var b64Mode = nstr(opts.b64Mode);
		if (b64Mode === 'raw' || opts.rawSecret === true) {
			return {text: s, decodeCount: 0};
		}
		if (schema === 1 || opts.forceBase64 === true) {
			var dec = b64StrictDecodeUtf8(s);
			if (dec !== null && !/[\x00-\x08\x0e-\x1f]/.test(dec)) {
				return {text: dec, decodeCount: 1};
			}
			return {text: s, decodeCount: 0};
		}
		return {text: s, decodeCount: 0};
	}

	/* 6-dimensional protocol capability via #106 Fss4Refs.capForType */
	function getProtocolCapability(typeVal, edition, opts) {
		opts = isObj(opts) ? opts : {};
		var ed = edition === 'lite' ? 'lite' : 'full';
		var tn = normType(typeVal);
		var obfs = nstr(opts.ss_obfs !== undefined ? opts.ss_obfs : (opts.ssObfs !== undefined ? opts.ssObfs : '0'));
		// AnyTLS UDP strictly checks actual package capability flag, NEVER version name!
		var anytlsUdpFlag = (opts.anytlsUdp === true || String(opts.anytlsUdp || '') === '1' || String(opts.ss_basic_anytls_udp || '') === '1') ? '1' : '0';
		var useJson = (tn === 3 && (String(opts.v2ray_use_json || '') === '1' || opts.useJson === true)) ||
			(tn === 4 && (String(opts.xray_use_json || '') === '1' || opts.useJson === true));
		var proto = (tn !== null && own(PROTOCOLS, String(tn))) ? PROTOCOLS[String(tn)] : null;
		var baseCap;
		if (Refs && typeof Refs.capForType === 'function') {
			baseCap = Refs.capForType(tn, obfs, ed, anytlsUdpFlag, useJson);
		} else {
			var inFull = tn !== null && includes(FULL_TYPES, tn);
			var inLite = tn !== null && includes(LITE_TYPES, tn);
			var inPkg = ed === 'lite' ? inLite : inFull;
			var ssOk = (obfs === '' || obfs === '0' || obfs === 'http');
			baseCap = inPkg ? {
				save: true,
				run: true,
				shunt: (tn === 0 && ssOk) || includes([3, 4, 5, 8, 10], tn),
				front: (tn === 0 && ssOk) || includes([3, 4, 5, 8], tn),
				udp: tn === 6 ? false : (tn === 9 ? anytlsUdpFlag === '1' : true),
				share: !useJson
			} : {save: false, run: false, shunt: false, front: false, udp: false, share: false};
			if (inPkg && useJson) baseCap.shareReason = 'UNSUPPORTED_SHARE';
		}
		var customL3 = trimStr(opts.customL3Proto || '').toLowerCase();
		var isCustomL3 = (customL3 === 'wireguard' || customL3 === 'masque');
		var isL3Node = (tn === 10 || isCustomL3);
		var fullOnly = Boolean(proto && proto.fullOnly);
		var unsupportedInLite = fullOnly && ed === 'lite';
		var ssTlsObfs = tn === 0 && obfs === 'tls';
		var ssHttpObfs = tn === 0 && obfs === 'http';
		var ssObfsUnknown = tn === 0 && !(obfs === '' || obfs === '0' || obfs === 'http' || obfs === 'tls');
		return {
			type: tn,
			typeStr: tn === null ? '' : String(tn),
			protocolName: proto ? proto.name : ('未知协议(' + nstr(typeVal) + ')'),
			shortName: proto ? proto.shortName : ('T' + nstr(typeVal)),
			edition: ed,
			fullOnly: fullOnly,
			unsupportedInLite: unsupportedInLite,
			save: Boolean(baseCap.save),
			run: Boolean(baseCap.run),
			landing: Boolean(baseCap.shunt),
			shunt: Boolean(baseCap.shunt),
			front: isL3Node ? false : Boolean(baseCap.front),
			udp: Boolean(baseCap.udp),
			l3Tunnel: isL3Node,
			localUdpDnsRelay: tn === 6 ? false : (tn === 9 ? false : Boolean(baseCap.udp)),
			anytlsUdpFlag: anytlsUdpFlag === '1',
			share: Boolean(baseCap.share),
			shareReason: baseCap.shareReason || (unsupportedInLite ? 'UNSUPPORTED_IN_LITE' : (!baseCap.run ? 'UNSUPPORTED_PROTOCOL' : null)),
			singleNodeOnly: Boolean(baseCap.run && !baseCap.shunt),
			ssTlsObfs: ssTlsObfs,
			ssHttpObfs: ssHttpObfs,
			ssObfsUnknown: ssObfsUnknown,
			limitation: unsupportedInLite
				? (proto.name + ' 为 Full 专属协议；Lite 仅保留休眠资料，不支持编辑、运行或分享，且不会阻止 Lite 的无关修改。')
				: (ssTlsObfs
					? 'SS TLS 混淆可单节点编辑/运行，但不能分配为分流出口或前置代理。'
					: (tn === 9 && anytlsUdpFlag !== '1'
						? 'AnyTLS 仅支持单节点运行；普通 UDP 需以实际包能力标记（ss_basic_anytls_udp=1）为准，不按版本名称直接放开。'
						: (isL3Node
							? 'L3 隧道（WireGuard / MASQUE）仅支持作为单节点或分流最终落地出站（可绑定前置代理），按安全规则 D2 禁止被其他节点选为链式前置跳。'
							: '')))
		};
	}

	function buildCapabilityMatrix(edition, opts) {
		opts = opts || {};
		var ed = edition === 'lite' ? 'lite' : 'full';
		var byType = {};
		for (var i = 0; i < FULL_TYPES.length; i++) {
			var t = FULL_TYPES[i];
			byType[String(t)] = getProtocolCapability(t, ed, opts);
		}
		return {
			edition: ed,
			supportedTypes: ed === 'lite' ? LITE_TYPES.slice() : FULL_TYPES.slice(),
			fullCount: FULL_TYPES.length,
			liteCount: LITE_TYPES.length,
			byType: byType,
			ssVariants: {
				off: getProtocolCapability(0, ed, extendObj({}, opts, {ss_obfs: '0'})),
				http: getProtocolCapability(0, ed, extendObj({}, opts, {ss_obfs: 'http'})),
				tls: getProtocolCapability(0, ed, extendObj({}, opts, {ss_obfs: 'tls'}))
			}
		};
	}

	/* Exact parity with Module_shadowsocks.asp::should_show_xray_flow */
	function shouldShowXrayFlow(network, security, protocol, encryption) {
		var net = trimStr(network || 'tcp').toLowerCase();
		var sec = trimStr(security || 'none').toLowerCase();
		var prot = trimStr(protocol || 'vless').toLowerCase();
		var enc = trimStr(encryption || '').toLowerCase();
		if (prot === 'vless' && enc !== '' && enc !== 'none') return true;
		return net === 'tcp' && (sec === 'tls' || sec === 'reality');
	}

	/* Exact parity with Module_shadowsocks.asp::normalize_hy2_port_spec & ss_node_common.sh */
	function normalizeHy2PortSpec(raw) {
		var text = trimStr(raw);
		if (!text) {
			return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: 'Hysteria2 端口不能为空'};
		}
		var items = text.split(/[,/]/);
		var out = [];
		var firstPort = null;
		var isHopping = false;
		for (var i = 0; i < items.length; i++) {
			var item = trimStr(items[i]);
			if (!item) {
				return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口分组包含空项（请勿留空分组或尾部分隔符）'};
			}
			var bounds = item.split(/[-:]/);
			if (bounds.length < 1 || bounds.length > 2) {
				return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口区间格式无效：' + item};
			}
			var nums = [];
			for (var j = 0; j < bounds.length; j++) {
				var b = trimStr(bounds[j]);
				if (!/^[0-9]+$/.test(b)) {
					return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口必须为 1-65535 整数：' + item};
				}
				var p = parseInt(b, 10);
				if (isNaN(p) || p < 1 || p > 65535) {
					return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '端口超出合法范围 1-65535：' + String(p)};
				}
				nums.push(p);
			}
			if (nums.length === 2 && nums[1] < nums[0]) {
				return {ok: false, normalized: '', firstPort: null, isHopping: false, code: 'INVALID_HY2_PORT', reason: '反向端口范围无效（起始端口不得大于结束端口）：' + item};
			}
			if (firstPort === null) firstPort = nums[0];
			if (nums.length === 2 || items.length > 1) isHopping = true;
			out.push(nums.length === 2 ? (String(nums[0]) + '-' + String(nums[1])) : String(nums[0]));
		}
		return {ok: true, normalized: out.join(','), firstPort: firstPort, isHopping: isHopping, code: null, reason: null};
	}

	function validateSinglePort(raw) {
		var s = trimStr(raw);
		if (!s || !/^[0-9]+$/.test(s)) return {ok: false, port: null, reason: '端口必须为 1-65535 的正整数'};
		var n = parseInt(s, 10);
		if (isNaN(n) || n < 1 || n > 65535) return {ok: false, port: null, reason: '端口超出合法范围 1-65535'};
		return {ok: true, port: n, reason: null};
	}

	function validatePositiveNumberOrEmpty(raw, label) {
		var s = trimStr(raw);
		if (!s) return {ok: true, reason: null};
		if (!/^[0-9]+(?:\.[0-9]+)?$/.test(s) || parseFloat(s) <= 0) {
			return {ok: false, reason: label + ' 必须为正数或留空'};
		}
		return {ok: true, reason: null};
	}

	function getTuicRelayServer(value) {
		var obj = value;
		if (!obj) return '';
		if (typeof obj === 'string') {
			try { obj = JSON.parse(obj); } catch (e) { return ''; }
		}
		if (!isObj(obj) || !isObj(obj.relay) || !nes(obj.relay.server)) return '';
		return trimStr(obj.relay.server);
	}

	/* Normalize Xray ALPN (exact parity with normalize_xray_alpn_selection & fss_xray_alpn_json):
	 * - h3 is ONLY valid when xray_network === 'xhttp' AND xray_network_security === 'tls'.
	 * - h3 is mutually exclusive with h2 and http/1.1.
	 */
	function normalizeXrayAlpn(draft) {
		var net = trimStr(draft.xray_network || 'tcp').toLowerCase();
		var sec = trimStr(draft.xray_network_security || 'none').toLowerCase();
		var h3Raw = String(draft.xray_network_security_alpn_h3 || '') === '1';
		var h2Raw = String(draft.xray_network_security_alpn_h2 || '') === '1';
		var httpRaw = String(draft.xray_network_security_alpn_http || '') === '1';
		var h3 = h3Raw && net === 'xhttp' && sec === 'tls';
		var h2 = !h3 && h2Raw && sec === 'tls';
		var http = !h3 && httpRaw && sec === 'tls';
		var list = [];
		if (h3) list.push('h3');
		else {
			if (h2) list.push('h2');
			if (http) list.push('http/1.1');
		}
		return {
			h3: h3 ? '1' : '',
			h2: h2 ? '1' : '',
			http: http ? '1' : '',
			list: list,
			conflict: h3Raw && net === 'xhttp' && sec === 'tls' && (h2Raw || httpRaw)
		};
	}

	function inspectSingleStreamChannel(streamObj, channelName, fallbackHost) {
		var s = isObj(streamObj) ? streamObj : {};
		var net = trimStr(s.network || '').toLowerCase();
		var sec = trimStr(s.security || 'none').toLowerCase();
		var tlsSet = isObj(s.tlsSettings) ? s.tlsSettings : {};
		var realSet = isObj(s.realitySettings) ? s.realitySettings : {};
		var tlsEnabled = sec === 'tls';
		var realityEnabled = sec === 'reality';
		var sni = tlsEnabled ? trimStr(tlsSet.serverName || fallbackHost || '') : (realityEnabled ? trimStr(realSet.serverName || '') : '');
		var allowInsecure = tlsEnabled && (tlsSet.allowInsecure === true || String(tlsSet.allowInsecure || '') === 'true' || String(tlsSet.allowInsecure || '') === '1');
		var pcs = tlsEnabled ? trimStr(tlsSet.pinnedPeerCertSha256 || tlsSet.pinnedPeerCertificateChainSha256 || '') : '';
		var vcn = tlsEnabled ? trimStr(tlsSet.verifyPeerCertByName || '') : '';
		var alpnRaw = tlsEnabled && Array.isArray(tlsSet.alpn) ? tlsSet.alpn.map(function(x) { return trimStr(x).toLowerCase(); }).filter(function(x) { return !!x; }) : [];
		var hasH3 = includes(alpnRaw, 'h3');
		var hasH2OrHttp = includes(alpnRaw, 'h2') || includes(alpnRaw, 'http/1.1');
		var errors = [];
		var warnings = [];
		if (hasH3 && hasH2OrHttp) {
			errors.push({
				code: 'XHTTP_ALPN_H3_CONFLICT',
				channel: channelName,
				message: channelName + ' 的 ALPN 中 h3 与 h2/http/1.1 互斥，不能同时启用'
			});
		}
		if (hasH3 && net && net !== 'xhttp') {
			errors.push({
				code: 'XHTTP_ALPN_H3_NON_XHTTP',
				channel: channelName,
				message: channelName + ' 非 XHTTP 传输不允许配置 h3 ALPN'
			});
		}
		if (allowInsecure && !pcs) {
			warnings.push({
				code: 'ALLOW_INSECURE_NO_PCS',
				channel: channelName,
				message: channelName + ' 开启了 allowInsecure 且未配置 pinnedPeerCertSha256，Xray v26.6+ 已移除 allowInsecure。'
			});
		}
		if (realityEnabled && !trimStr(realSet.publicKey || realSet.password || '')) {
			errors.push({
				code: 'REALITY_PUBLICKEY_REQUIRED',
				channel: channelName,
				message: channelName + ' 启用 Reality 时必须提供 publicKey'
			});
		}
		var verifyCert = tlsEnabled ? !allowInsecure : (realityEnabled ? true : false);
		var verifyCertStatus = tlsEnabled ? (allowInsecure ? 'skipped' : 'enabled') : (realityEnabled ? 'reality' : 'not_applicable');
		return {
			present: true,
			channel: channelName,
			network: net || 'xhttp',
			security: sec,
			tlsEnabled: tlsEnabled,
			realityEnabled: realityEnabled,
			sni: sni,
			allowInsecure: allowInsecure,
			verifyCert: verifyCert,
			verifyCertStatus: verifyCertStatus,
			pcs: pcs,
			vcn: vcn,
			alpn: alpnRaw,
			errors: errors,
			warnings: warnings
		};
	}

	/* Inspect XHTTP main channel and independent downlink (downloadSettings) separately */
	function inspectXhttpChannels(draftOrDoc, rawJsonText) {
		var d = isObj(draftOrDoc) ? draftOrDoc : {};
		var t = normType(d.type);
		var useJson = (t === 4 && String(d.xray_use_json || '') === '1') || (t === 3 && String(d.v2ray_use_json || '') === '1');
		if (useJson) {
			var jtxt = rawJsonText !== undefined ? nstr(rawJsonText) : nstr(t === 4 ? d.xray_json : d.v2ray_json);
			var parsed = null;
			try { parsed = JSON.parse(jtxt); } catch (e) { parsed = null; }
			if (!isObj(parsed)) {
				return {isXhttp: false, main: null, downlink: null, hasIndependentDownlink: false, errors: [], warnings: []};
			}
			var ob = Array.isArray(parsed.outbounds) ? parsed.outbounds[0] : (isObj(parsed.outbound) ? parsed.outbound : null);
			var st = ob && isObj(ob.streamSettings) ? ob.streamSettings : null;
			if (!st) return {isXhttp: false, main: null, downlink: null, hasIndependentDownlink: false, errors: [], warnings: []};
			var xset = isObj(st.xhttpSettings) ? st.xhttpSettings : (isObj(st.splithttpSettings) ? st.splithttpSettings : null);
			var isXhttp = trimStr(st.network || '').toLowerCase() === 'xhttp' || xset !== null;
			if (!isXhttp) return {isXhttp: false, main: null, downlink: null, hasIndependentDownlink: false, errors: [], warnings: []};
			var fallbackAddr = '';
			if (ob && isObj(ob.settings)) {
				if (typeof ob.settings.address === 'string' && ob.settings.address) fallbackAddr = nstr(ob.settings.address);
				else if (Array.isArray(ob.settings.vnext) && ob.settings.vnext[0]) fallbackAddr = nstr(ob.settings.vnext[0].address);
				else if (Array.isArray(ob.settings.servers) && ob.settings.servers[0]) fallbackAddr = nstr(ob.settings.servers[0].address);
			}
			var mainInfo = inspectSingleStreamChannel(st, 'main', fallbackAddr);
			var dlRaw = null;
			if (xset && isObj(xset.extra) && isObj(xset.extra.downloadSettings)) dlRaw = xset.extra.downloadSettings;
			else if (xset && isObj(xset.downloadSettings)) dlRaw = xset.downloadSettings;
			var dlInfo = dlRaw ? inspectSingleStreamChannel(dlRaw, 'downlink', trimStr(dlRaw.address || fallbackAddr)) : null;
			var allErrors = mainInfo.errors.concat(dlInfo ? dlInfo.errors : []);
			var allWarnings = mainInfo.warnings.concat(dlInfo ? dlInfo.warnings : []);
			return {
				isXhttp: true,
				main: mainInfo,
				downlink: dlInfo,
				hasIndependentDownlink: dlInfo !== null,
				errors: allErrors,
				warnings: allWarnings
			};
		}
		if (t !== 4 || trimStr(d.xray_network || '').toLowerCase() !== 'xhttp') {
			return {isXhttp: false, main: null, downlink: null, hasIndependentDownlink: false, errors: [], warnings: []};
		}
		var sec = trimStr(d.xray_network_security || 'none').toLowerCase();
		var alpn = normalizeXrayAlpn(d);
		var tlsEnabled = sec === 'tls';
		var realityEnabled = sec === 'reality';
		var allowInsecure = tlsEnabled && String(d.xray_network_security_ai || '') === '1';
		var pcs = tlsEnabled ? trimStr(d.xray_pcs || '') : '';
		var vcn = tlsEnabled ? trimStr(d.xray_vcn || '') : '';
		var sni = (tlsEnabled || realityEnabled) ? trimStr(d.xray_network_security_sni || d.server || '') : '';
		var verifyCertForm = tlsEnabled ? !allowInsecure : (realityEnabled ? true : false);
		var verifyCertStatusForm = tlsEnabled ? (allowInsecure ? 'skipped' : 'enabled') : (realityEnabled ? 'reality' : 'not_applicable');
		var mainForm = {
			present: true,
			channel: 'main',
			network: 'xhttp',
			mode: trimStr(d.xray_xhttp_mode || 'auto'),
			security: sec,
			tlsEnabled: tlsEnabled,
			realityEnabled: realityEnabled,
			sni: sni,
			allowInsecure: allowInsecure,
			verifyCert: verifyCertForm,
			verifyCertStatus: verifyCertStatusForm,
			pcs: pcs,
			vcn: vcn,
			alpn: alpn.list,
			errors: alpn.conflict ? [{code: 'XHTTP_ALPN_H3_CONFLICT', channel: 'main', message: 'XHTTP 的 ALPN h3 与 h2、http/1.1 互斥'}] : [],
			warnings: (allowInsecure && !pcs) ? [{code: 'ALLOW_INSECURE_NO_PCS', channel: 'main', message: '开启跳过证书验证且未填 pinnedPeerCertSha256，Xray v26.6+ 已移除 allowInsecure。'}] : []
		};
		// Optional independent downlink in extra metadata (e.g. imported xhttp extra JSON)
		var dlInfoForm = null;
		if (d.xray_xhttp_extra) {
			var extraObj = null;
			if (isObj(d.xray_xhttp_extra)) extraObj = d.xray_xhttp_extra;
			else {
				try { extraObj = JSON.parse(nstr(d.xray_xhttp_extra)); } catch (eEx) { extraObj = null; }
			}
			if (isObj(extraObj) && isObj(extraObj.downloadSettings)) {
				dlInfoForm = inspectSingleStreamChannel(extraObj.downloadSettings, 'downlink', trimStr(extraObj.downloadSettings.address || d.server || ''));
			}
		}
		return {
			isXhttp: true,
			main: mainForm,
			downlink: dlInfoForm,
			hasIndependentDownlink: dlInfoForm !== null,
			errors: mainForm.errors.concat(dlInfoForm ? dlInfoForm.errors : []),
			warnings: mainForm.warnings.concat(dlInfoForm ? dlInfoForm.warnings : [])
		};
	}

	function validateCustomJson(typeVal, rawText) {
		var tn = normType(typeVal);
		var s = trimStr(rawText);
		if (!s) return {ok: false, code: 'JSON_EMPTY', reason: 'JSON 配置不能为空', parsed: null};
		var parsed = null;
		try { parsed = JSON.parse(s); } catch (e) {
			return {ok: false, code: 'INVALID_JSON', reason: 'JSON 语法无效，请检查 JSON 格式', parsed: null};
		}
		if (!isObj(parsed)) {
			return {ok: false, code: 'INVALID_JSON', reason: 'JSON 根节点必须为对象', parsed: null};
		}
		if (tn === 3 || tn === 4) {
			var hasOut = isObj(parsed.outbound) || (Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0 && isObj(parsed.outbounds[0]));
			if (!hasOut) {
				return {ok: false, code: 'JSON_MISSING_OUTBOUND', reason: 'V2Ray/Xray JSON 必须包含有效的 outbound 或非空 outbounds 数组', parsed: null};
			}
			var xhttpCheck = inspectXhttpChannels({type: tn, xray_use_json: tn === 4 ? '1' : '', v2ray_use_json: tn === 3 ? '1' : ''}, s);
			if (xhttpCheck.errors.length > 0) {
				return {ok: false, code: xhttpCheck.errors[0].code, reason: xhttpCheck.errors[0].message, parsed: parsed, xhttpChannels: xhttpCheck};
			}
			return {ok: true, code: null, reason: null, parsed: parsed, xhttpChannels: xhttpCheck};
		}
		if (tn === 7) {
			if (!getTuicRelayServer(parsed)) {
				return {ok: false, code: 'TUIC_MISSING_RELAY', reason: 'TUIC JSON 必须包含有效的 relay.server', parsed: null};
			}
			return {ok: true, code: null, reason: null, parsed: parsed};
		}
		return {ok: true, code: null, reason: null, parsed: parsed};
	}

	/* Pure ES5 L3 Tunnel (type=10: WireGuard + FinalMask / MASQUE RFC 9484) helpers */
	function l3IsValidIpv4(raw, allowCidr) {
		var s = trimStr(raw);
		if (!s) return false;
		var host = s;
		var sl = s.indexOf('/');
		if (sl !== -1) {
			if (!allowCidr) return false;
			var pfx = s.slice(sl + 1);
			if (!/^[0-9]{1,2}$/.test(pfx)) return false;
			var pn = parseInt(pfx, 10);
			if (isNaN(pn) || pn < 0 || pn > 32) return false;
			host = s.slice(0, sl);
		}
		var parts = host.split('.');
		if (parts.length !== 4) return false;
		for (var i = 0; i < 4; i++) {
			if (!/^[0-9]{1,3}$/.test(parts[i])) return false;
			var oct = parseInt(parts[i], 10);
			if (isNaN(oct) || oct < 0 || oct > 255) return false;
		}
		return true;
	}

	function l3IsValidIpv6(raw, allowCidr) {
		var s = trimStr(raw);
		if (!s || s.indexOf(':') === -1) return false;
		var host = s;
		var sl = s.indexOf('/');
		if (sl !== -1) {
			if (!allowCidr) return false;
			var pfx = s.slice(sl + 1);
			if (!/^[0-9]{1,3}$/.test(pfx)) return false;
			var pn = parseInt(pfx, 10);
			if (isNaN(pn) || pn < 0 || pn > 128) return false;
			host = s.slice(0, sl);
		}
		if (!host || !/^[0-9A-Fa-f:.]+$/.test(host) || host.indexOf(':::') !== -1) return false;
		var halves = host.split('::');
		if (halves.length > 2) return false;
		var groups = 0;
		for (var h = 0; h < halves.length; h++) {
			if (!halves[h]) continue;
			var segs = halves[h].split(':');
			for (var i = 0; i < segs.length; i++) {
				var seg = segs[i];
				if (!seg) return false;
				if (seg.indexOf('.') !== -1) {
					if (h !== halves.length - 1 || i !== segs.length - 1 || !l3IsValidIpv4(seg, false)) return false;
					groups += 2;
				} else {
					if (!/^[0-9A-Fa-f]{1,4}$/.test(seg)) return false;
					groups += 1;
				}
			}
		}
		return halves.length === 2 ? (groups < 8) : (groups === 8);
	}

	function l3AddrListHasV4(raw) {
		var items = nstr(raw).split(/[,;\s]+/);
		for (var i = 0; i < items.length; i++) {
			if (items[i] && l3IsValidIpv4(items[i], true)) return true;
		}
		return false;
	}

	function l3AddrListHasV6(raw) {
		var items = nstr(raw).split(/[,;\s]+/);
		for (var i = 0; i < items.length; i++) {
			if (items[i] && l3IsValidIpv6(items[i], true)) return true;
		}
		return false;
	}

	function l3B64ToBytes(stdB64) {
		var alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
		var s = nstr(stdB64).replace(/[^A-Za-z0-9+/=]/g, '');
		if (!s || (s.length % 4) !== 0) return null;
		var out = [];
		for (var i = 0; i < s.length; i += 4) {
			var c0 = alphabet.indexOf(s.charAt(i));
			var c1 = alphabet.indexOf(s.charAt(i + 1));
			var c2 = s.charAt(i + 2) === '=' ? -1 : alphabet.indexOf(s.charAt(i + 2));
			var c3 = s.charAt(i + 3) === '=' ? -1 : alphabet.indexOf(s.charAt(i + 3));
			if (c0 < 0 || c1 < 0 || (s.charAt(i + 2) !== '=' && c2 < 0) || (s.charAt(i + 3) !== '=' && c3 < 0)) return null;
			out.push((c0 << 2) | (c1 >> 4));
			if (c2 >= 0) out.push(((c1 & 15) << 4) | (c2 >> 2));
			if (c3 >= 0) out.push(((c2 & 3) << 6) | c3);
		}
		return out;
	}

	function l3NormalizeP256Key(raw) {
		var s = trimStr(raw);
		if (!s) return '';
		s = s.replace(/-----BEGIN [^-]+-----/g, '').replace(/-----END [^-]+-----/g, '').replace(/\s+/g, '');
		if (!/^[A-Za-z0-9+/=_-]+$/.test(s) || s.length < 40) return '';
		var std = s.replace(/-/g, '+').replace(/_/g, '/');
		while ((std.length % 4) !== 0) std += '=';
		var bytes = l3B64ToBytes(std);
		if (!bytes || bytes.length < 32) return '';
		var hex = '';
		for (var i = 0; i < bytes.length; i++) {
			var h = (bytes[i] & 255).toString(16);
			hex += (h.length < 2 ? '0' + h : h);
		}
		return hex.indexOf('06082a8648ce3d030107') !== -1 ? std : '';
	}

	function l3ValidateP256Key(raw) {
		return Boolean(l3NormalizeP256Key(raw));
	}

	function l3ValidateWgReserved(raw) {
		var s = trimStr(raw);
		if (!s) return true;
		var cleaned = s.replace(/^\[|\]$/g, '');
		var parts = cleaned.split(/[\s,]+/).filter(Boolean);
		if (parts.length === 3) {
			for (var i = 0; i < 3; i++) {
				if (!/^[0-9]{1,3}$/.test(parts[i])) return false;
				var n = parseInt(parts[i], 10);
				if (isNaN(n) || n < 0 || n > 255) return false;
			}
			return true;
		}
		var hex = cleaned.replace(/^0x/i, '');
		if (/^[0-9A-Fa-f]{6}$/.test(hex)) return true;
		if (/^[A-Za-z0-9+/_-]{4}$/.test(cleaned)) {
			var std = cleaned.replace(/-/g, '+').replace(/_/g, '/');
			var bytes = l3B64ToBytes(std);
			if (bytes && bytes.length === 3) return true;
		}
		return false;
	}

	function l3UriDecodeOnce(s) {
		try {
			return decodeURIComponent(nstr(s));
		} catch (e) {
			return nstr(s);
		}
	}

	function detectCustomL3MetaFromDoc(doc, rawJsonOverride) {
		if (!isObj(doc)) return null;
		var tn = normType(doc.type);
		var rawJson = '';
		if (tn === 3 && String(doc.v2ray_use_json || '') === '1') rawJson = rawJsonOverride || nstr(doc.v2ray_json);
		else if (tn === 4 && String(doc.xray_use_json || '') === '1') rawJson = rawJsonOverride || nstr(doc.xray_json);
		else return null;
		var txt = trimStr(rawJson);
		if (!txt) return null;
		if (txt.charAt(0) !== '{') txt = trimStr(b64DecodeUtf8(txt));
		if (!txt || txt.charAt(0) !== '{') return null;
		try {
			var parsed = JSON.parse(txt);
			var ob = (parsed && isObj(parsed.outbound)) ? parsed.outbound
				: (parsed && Array.isArray(parsed.outbounds) && parsed.outbounds.length > 0 ? parsed.outbounds[0] : null);
			var p = (ob && ob.protocol) ? trimStr(ob.protocol).toLowerCase() : '';
			if (p === 'wireguard') {
				var wAddrs = (ob.settings && Array.isArray(ob.settings.address)) ? ob.settings.address.map(String).join(',') : '';
				return {customL3Proto: 'wireguard', l3V6Ready: wAddrs.indexOf(':') !== -1};
			}
			if (p === 'masque') {
				var alpnArr = ob.streamSettings && ob.streamSettings.tlsSettings && ob.streamSettings.tlsSettings.alpn;
				var alpn = (Array.isArray(alpnArr) && alpnArr.length > 0 && trimStr(alpnArr[0]).toLowerCase() === 'h2') ? 'h2' : 'h3';
				var warp = ob.streamSettings && ob.streamSettings.masqueSettings && ob.streamSettings.masqueSettings.warp;
				var isWarp = isObj(warp);
				var v6 = true;
				if (isWarp) {
					var mAddrs = Array.isArray(warp.address) ? warp.address.map(String).join(',') : '';
					v6 = mAddrs.indexOf(':') !== -1;
				}
				return {customL3Proto: 'masque', masqueMode: isWarp ? 'warp' : 'standard', masqueAlpn: alpn, l3V6Ready: v6};
			}
		} catch (e) {}
		return null;
	}

	function detectCustomL3ProtoFromDoc(doc, rawJsonOverride) {
		var meta = detectCustomL3MetaFromDoc(doc, rawJsonOverride);
		return meta ? meta.customL3Proto : '';
	}

	function validateL3DraftFields(draftFields, secretVaultDraft) {
		var errs = [];
		var server = trimStr(draftFields.server);
		var port = trimStr(draftFields.port);
		var proto = (trimStr(draftFields.l3_proto) || 'wireguard').toLowerCase();
		if (!server) errs.push({field: 'server', code: 'REQUIRED', message: 'L3 隧道对端服务器地址不能为空'});
		var portChk = validateSinglePort(port);
		if (!portChk.ok) errs.push({field: 'port', code: 'INVALID_PORT', message: 'L3 隧道' + portChk.reason});

		var rdns = trimStr(draftFields.l3_remote_dns);
		if (rdns) {
			var dnsParts = rdns.split(/[,;\s]+/);
			for (var d = 0; d < dnsParts.length; d++) {
				if (!dnsParts[d]) continue;
				if (!l3IsValidIpv4(dnsParts[d], false) && !l3IsValidIpv6(dnsParts[d], false)) {
					errs.push({field: 'l3_remote_dns', code: 'INVALID_L3_DNS', message: '远端隧道 DNS 仅支持纯 IPv4/IPv6 地址（不可含 /CIDR），非法项：' + dnsParts[d]});
					break;
				}
			}
		}

		var fmModeAll = (trimStr(draftFields.wg_fm_mode) || '0').toLowerCase();
		var fmActive = (proto === 'masque') || (fmModeAll === 'custom');
		var fmRaw = trimStr(secretVaultDraft.l3_finalmask_json);
		if (proto !== 'masque' && fmModeAll === 'custom' && !fmRaw) {
			errs.push({field: 'l3_finalmask_json', code: 'REQUIRED', message: '自定义 FinalMask 模式下必须填写 FinalMask JSON'});
		} else if (fmActive && fmRaw) {
			try {
				var fmObj = JSON.parse(fmRaw);
				if (!isObj(fmObj)) {
					errs.push({field: 'l3_finalmask_json', code: 'INVALID_JSON', message: 'FinalMask 配置必须是标准 JSON 对象'});
				} else if (Array.isArray(fmObj.udp)) {
					for (var u = 0; u < fmObj.udp.length; u++) {
						if (fmObj.udp[u] && fmObj.udp[u].type === 'udphop' && u !== fmObj.udp.length - 1) {
							errs.push({field: 'l3_finalmask_json', code: 'FINALMASK_UDPHOP_ORDER', message: 'FinalMask 校验失败：udphop 必须位于 finalmask.udp 数组最后一项'});
							break;
						}
					}
				}
			} catch (e) {
				errs.push({field: 'l3_finalmask_json', code: 'INVALID_JSON', message: '自定义 FinalMask JSON 语法无效'});
			}
		}

		if (proto === 'masque') {
			var mMode = (trimStr(draftFields.masque_mode) || 'standard').toLowerCase();
			var mAlpn = (trimStr(draftFields.masque_alpn) || 'h3').toLowerCase();
			if (mAlpn !== 'h3' && mAlpn !== 'h2') {
				errs.push({field: 'masque_alpn', code: 'INVALID_ENUM', message: 'MASQUE ALPN 仅支持 h3 或 h2'});
			}
			var mPath = trimStr(draftFields.masque_path);
			if (mPath && mPath.charAt(0) !== '/') {
				errs.push({field: 'masque_path', code: 'INVALID_PATH', message: 'MASQUE HTTP Path 必须以 / 开头'});
			}
			if (mMode === 'warp') {
				var wPriv = trimStr(secretVaultDraft.masque_warp_privkey);
				var wPub = trimStr(draftFields.masque_warp_pubkey);
				if (!l3ValidateP256Key(wPriv)) {
					errs.push({field: 'masque_warp_privkey', code: 'INVALID_P256_KEY', message: 'WARP 私钥必须是合法 ECDSA P-256 (PKCS#8 或 SEC1) PEM/Base64'});
				}
				if (!l3ValidateP256Key(wPub)) {
					errs.push({field: 'masque_warp_pubkey', code: 'INVALID_P256_KEY', message: 'WARP 公钥必须是合法 SPKI ECDSA P-256 PEM/Base64'});
				}
				var mAddrs = trimStr(draftFields.masque_local_addr).split(/[,;\s]+/).filter(Boolean);
				var v4c = 0, v6c = 0, badAddr = '';
				for (var ma = 0; ma < mAddrs.length; ma++) {
					if (l3IsValidIpv4(mAddrs[ma], true)) v4c += 1;
					else if (l3IsValidIpv6(mAddrs[ma], true)) v6c += 1;
					else badAddr = mAddrs[ma];
				}
				if (badAddr || (v4c + v6c) < 1 || v4c > 1 || v6c > 1) {
					errs.push({field: 'masque_local_addr', code: 'INVALID_L3_ADDR', message: 'WARP 本地地址必填且最多 1 个 IPv4 + 1 个 IPv6'});
				}
			} else {
				var mUser = trimStr(draftFields.masque_user);
				if (mUser.indexOf(':') !== -1) {
					errs.push({field: 'masque_user', code: 'INVALID_USER', message: 'MASQUE Basic 用户名不可包含冒号 (:)'});
				}
				var mStackVal = (trimStr(draftFields.masque_ip_stack) || 'dual').toLowerCase();
				if (mStackVal !== 'dual' && mStackVal !== 'v4only' && mStackVal !== 'v6only') {
					errs.push({field: 'masque_ip_stack', code: 'INVALID_ENUM', message: 'MASQUE 服务端协议栈仅支持 dual、v4only 或 v6only'});
				}
			}
		} else {
			var wgKeyRe = /^([0-9A-Fa-f]{64}|[A-Za-z0-9+/_-]{43}=?)$/;
			var sec = trimStr(secretVaultDraft.wg_secret_key);
			var pub = trimStr(draftFields.wg_public_key);
			var psk = trimStr(secretVaultDraft.wg_preshared_key);
			if (!wgKeyRe.test(sec)) errs.push({field: 'wg_secret_key', code: 'INVALID_WG_KEY', message: 'WireGuard 本地私钥需为 44 位 Base64 或 64 位 Hex'});
			if (!wgKeyRe.test(pub)) errs.push({field: 'wg_public_key', code: 'INVALID_WG_KEY', message: 'WireGuard 对端公钥需为 44 位 Base64 或 64 位 Hex'});
			if (psk && !wgKeyRe.test(psk)) errs.push({field: 'wg_preshared_key', code: 'INVALID_WG_KEY', message: 'WireGuard PSK 格式无效'});
			var wAddrs = trimStr(draftFields.wg_local_addr).split(/[,;\s]+/).filter(Boolean);
			if (wAddrs.length < 1 || wAddrs.length > 4) {
				errs.push({field: 'wg_local_addr', code: 'INVALID_L3_ADDR', message: 'WireGuard 本地隧道地址必填 1-4 个合法 IPv4/IPv6 CIDR'});
			} else {
				for (var wa = 0; wa < wAddrs.length; wa++) {
					if (!l3IsValidIpv4(wAddrs[wa], true) && !l3IsValidIpv6(wAddrs[wa], true)) {
						errs.push({field: 'wg_local_addr', code: 'INVALID_L3_ADDR', message: 'WireGuard 本地隧道地址包含非法项：' + wAddrs[wa]});
						break;
					}
				}
			}
			var resvStr = trimStr(draftFields.wg_reserved);
			if (resvStr && !l3ValidateWgReserved(resvStr)) {
				errs.push({field: 'wg_reserved', code: 'INVALID_RESERVED', message: 'WireGuard Reserved 需为 3 个 0-255 整数、6 位 Hex 或 3 字节 Base64'});
			}
			var mtuStr = trimStr(draftFields.wg_mtu || '1280');
			var mtuVal = /^[0-9]+$/.test(mtuStr) ? parseInt(mtuStr, 10) : -1;
			if (mtuVal < 1280 || mtuVal > 1500) {
				errs.push({field: 'wg_mtu', code: 'INVALID_MTU', message: 'WireGuard MTU 必须是 1280-1500 整数'});
			}
			var kaStr = trimStr(draftFields.wg_keepalive || '25');
			var kaVal = /^[0-9]+$/.test(kaStr) ? parseInt(kaStr, 10) : -1;
			if (kaVal < 0 || kaVal > 65535) {
				errs.push({field: 'wg_keepalive', code: 'INVALID_KEEPALIVE', message: 'WireGuard KeepAlive 必须是 0-65535 整数'});
			}
			if (fmModeAll === 'salamander' && !trimStr(secretVaultDraft.wg_fm_pass)) {
				errs.push({field: 'wg_fm_pass', code: 'REQUIRED', message: '启用 Salamander 混淆时必须填写混淆密码'});
			}
		}
		return errs;
	}

	function parseL3QuickImport(rawText) {
		var text = trimStr(rawText);
		if (!text) return {ok: false, reason: '请先粘贴 WireGuard .conf、wg://、masque:// 或 WARP JSON 文本', fields: {}, secrets: {}};
		var fields = {};
		var secrets = {};

		// 1. wg://, wireguard://, masque://
		if (/^(wg|wireguard|masque):\/\//i.test(text)) {
			var m = text.match(/^(wg|wireguard|masque):\/\/(.*)$/i);
			var scheme = m[1].toLowerCase();
			var body = m[2];
			var remark = '';
			var hashIdx = body.indexOf('#');
			if (hashIdx !== -1) {
				remark = l3UriDecodeOnce(body.substring(hashIdx + 1));
				body = body.substring(0, hashIdx);
			}
			var queryStr = '';
			var qIdx = body.indexOf('?');
			if (qIdx !== -1) {
				queryStr = body.substring(qIdx + 1);
				body = body.substring(0, qIdx);
			}
			var auth = '';
			var hostport = body.replace(/\/+$/, '');
			var atIdx = hostport.lastIndexOf('@');
			if (atIdx !== -1) {
				auth = hostport.substring(0, atIdx);
				hostport = hostport.substring(atIdx + 1);
			}
			var hp = parseAuthorityHostPort(hostport);
			var qRaw = parseUriQuery(queryStr);
			var q = {};
			var qKeys = Object.keys(qRaw);
			for (var qi = 0; qi < qKeys.length; qi++) {
				q[qKeys[qi].toLowerCase()] = qRaw[qKeys[qi]];
			}
			if (remark) fields.name = remark;
			fields.server = hp.host;
			if (scheme === 'masque') {
				fields.l3_proto = 'masque';
				fields.port = hp.port || '443';
				var isWarp = (q.mode === 'warp' || auth.toLowerCase() === 'warp' || Boolean(q.privkey) || Boolean(q.privatekey));
				fields.masque_mode = isWarp ? 'warp' : 'standard';
				fields.masque_alpn = (q.alpn === 'h2') ? 'h2' : 'h3';
				if (q.sni) fields.masque_sni = q.sni;
				if (q.fp || q.fingerprint) fields.masque_fingerprint = q.fp || q.fingerprint;
				if (q.pcs) fields.masque_pcs = q.pcs;
				if (q.vcn) fields.masque_vcn = q.vcn;
				if (q.host) fields.masque_host = q.host;
				if (q.path) fields.masque_path = q.path;
				if (q.ds) fields.l3_domain_strategy = q.ds;
				if (q.dns) fields.l3_remote_dns = q.dns;
				if (isWarp) {
					var rawWPriv = q.privkey || q.privatekey || '';
					var rawWPub = q.pubkey || q.publickey || '';
					secrets.masque_warp_privkey = l3NormalizeP256Key(rawWPriv) || rawWPriv;
					fields.masque_warp_pubkey = l3NormalizeP256Key(rawWPub) || rawWPub;
					fields.masque_local_addr = q.address || '';
				} else {
					if (auth) {
						var cIdx = auth.indexOf(':');
						if (cIdx !== -1) {
							fields.masque_user = l3UriDecodeOnce(auth.substring(0, cIdx));
							secrets.masque_pass = l3UriDecodeOnce(auth.substring(cIdx + 1));
						} else {
							fields.masque_user = l3UriDecodeOnce(auth);
						}
					}
					if (q.user) fields.masque_user = q.user;
					if (q.pass) secrets.masque_pass = q.pass;
					var rawStack = trimStr(q.stack || q.ip_stack || q.ipstack || '').toLowerCase();
					if (rawStack === 'v4only' || rawStack === 'v6only' || rawStack === 'dual') {
						fields.masque_ip_stack = rawStack;
					}
				}
			} else {
				fields.l3_proto = 'wireguard';
				fields.port = hp.port || '51820';
				secrets.wg_secret_key = l3UriDecodeOnce(auth) || q.secretkey || q.privatekey || '';
				fields.wg_public_key = q.publickey || '';
				if (q.psk || q.presharedkey) secrets.wg_preshared_key = q.psk || q.presharedkey;
				fields.wg_local_addr = q.address || q.localaddress || '';
				if (q.reserved) fields.wg_reserved = q.reserved;
				if (q.mtu) fields.wg_mtu = q.mtu;
				if (q.keepalive) fields.wg_keepalive = q.keepalive;
				if (q.ds || q.domainstrategy) fields.l3_domain_strategy = q.ds || q.domainstrategy;
				if (q.dns || q.remotedns) fields.l3_remote_dns = q.dns || q.remotedns;
				if (q.fm || q.fm_mode || q.fmmode) fields.wg_fm_mode = q.fm || q.fm_mode || q.fmmode;
				if (q.fmpass || q.fm_pass) secrets.wg_fm_pass = q.fmpass || q.fm_pass;
			}
			return {ok: true, proto: fields.l3_proto, fields: fields, secrets: secrets, reason: ''};
		}

		// 2. Cloudflare WARP JSON
		if (text.charAt(0) === '{') {
			try {
				var j = JSON.parse(text);
				var priv = j.private_key || j.privateKey || (j.warp && j.warp.privateKey) || '';
				var pub = j.public_key || j.publicKey || j.endpoint_pub_key || j.endpoint_public_key || j.endpointPublicKey || (j.peer && j.peer.public_key) || (j.warp && j.warp.publicKey) || '';
				var addrList = [];
				if (Array.isArray(j.address)) addrList = j.address;
				else if (j.ipv4 || j.ipv6) { if (j.ipv4) addrList.push(j.ipv4); if (j.ipv6) addrList.push(j.ipv6); }
				else if (j.warp && Array.isArray(j.warp.address)) addrList = j.warp.address;
				else if (j.interface && j.interface.addresses) {
					if (j.interface.addresses.v4) addrList.push(j.interface.addresses.v4);
					if (j.interface.addresses.v6) addrList.push(j.interface.addresses.v6);
				}
				var normPriv = l3NormalizeP256Key(priv);
				var normPub = l3NormalizeP256Key(pub);
				if (normPriv && pub) {
					fields.l3_proto = 'masque';
					fields.masque_mode = 'warp';
					fields.masque_alpn = 'h3';
					var ep = nstr(j.endpoint_v4 || j.endpoint || j.endpoint_v6 || '162.159.198.1');
					var epHp = parseAuthorityHostPort(ep);
					fields.server = epHp.host || ep;
					fields.port = epHp.port || nstr(j.port || '443');
					fields.masque_sni = nstr(j.sni || 'consumer-masque.cloudflareclient.com');
					secrets.masque_warp_privkey = normPriv;
					fields.masque_warp_pubkey = normPub || trimStr(pub);
					fields.masque_local_addr = addrList.join(',');
					return {ok: true, proto: 'masque', fields: fields, secrets: secrets, reason: ''};
				}
			} catch (e) {}
			return {ok: false, reason: 'JSON 未包含有效的 ECDSA P-256 WARP 凭据', fields: {}, secrets: {}};
		}

		// 3. WireGuard .conf INI
		if (/\[Interface\]/i.test(text) || /PrivateKey\s*=/i.test(text)) {
			fields.l3_proto = 'wireguard';
			var lines = text.split(/\r?\n/);
			for (var li = 0; li < lines.length; li++) {
				var ln = lines[li].replace(/[#;].*$/, '').replace(/^\s+|\s+$/g, '');
				var eqIdx = ln.indexOf('=');
				if (eqIdx <= 0) continue;
				var key = ln.substring(0, eqIdx).replace(/^\s+|\s+$/g, '').toLowerCase();
				var val = ln.substring(eqIdx + 1).replace(/^\s+|\s+$/g, '');
				if (key === 'privatekey') secrets.wg_secret_key = val;
				else if (key === 'publickey') fields.wg_public_key = val;
				else if (key === 'presharedkey') secrets.wg_preshared_key = val;
				else if (key === 'address') {
					var cleanAddr = val.replace(/\s+/g, '');
					if (cleanAddr) fields.wg_local_addr = fields.wg_local_addr ? (fields.wg_local_addr + ',' + cleanAddr) : cleanAddr;
				}
				else if (key === 'mtu') fields.wg_mtu = val;
				else if (key === 'persistentkeepalive') fields.wg_keepalive = val;
				else if (key === 'dns') {
					var cleanDns = val.replace(/\s+/g, '');
					if (cleanDns) fields.l3_remote_dns = fields.l3_remote_dns ? (fields.l3_remote_dns + ',' + cleanDns) : cleanDns;
				}
				else if (key === 'reserved') fields.wg_reserved = val;
				else if (key === 'endpoint') {
					var ehp = parseAuthorityHostPort(val);
					fields.server = ehp.host;
					if (ehp.port) fields.port = ehp.port;
				}
			}
			if (!fields.port) fields.port = '51820';
			if (!secrets.wg_secret_key || !fields.wg_public_key) {
				return {ok: false, reason: 'WireGuard .conf 缺少 PrivateKey 或 PublicKey', fields: {}, secrets: {}};
			}
			return {ok: true, proto: 'wireguard', fields: fields, secrets: secrets, reason: ''};
		}

		return {ok: false, reason: '未能识别格式（支持 WireGuard .conf、wg://、masque:// 或 WARP JSON）', fields: {}, secrets: {}};
	}

	function computeL3Summary(draftFields, secretVaultDraft, frontLabel) {
		var proto = (trimStr(draftFields.l3_proto) || 'wireguard').toLowerCase();
		var mMode = (trimStr(draftFields.masque_mode) || 'standard').toLowerCase();
		var mAlpn = (trimStr(draftFields.masque_alpn) || 'h3').toLowerCase();
		var mStack = (trimStr(draftFields.masque_ip_stack) || 'dual').toLowerCase();
		var fmMode = (trimStr(draftFields.wg_fm_mode) || '0').toLowerCase();
		var hasFm = (proto === 'wireguard' && fmMode !== '' && fmMode !== '0') || Boolean(trimStr(secretVaultDraft && secretVaultDraft.l3_finalmask_json));
		var badge = proto === 'masque'
			? (mMode === 'warp' ? ('MQ·' + mAlpn.toUpperCase() + '·W') : ('MQ·' + mAlpn.toUpperCase()))
			: (hasFm ? 'WG·FM' : 'WG·L3');
		var stack = 'dual';
		var v6Ready = true;
		if (proto === 'masque') {
			if (mMode === 'warp') {
				var m4 = l3AddrListHasV4(draftFields.masque_local_addr);
				var m6 = l3AddrListHasV6(draftFields.masque_local_addr);
				stack = (m4 && m6) ? 'dual' : (m4 ? 'v4only' : (m6 ? 'v6only' : 'invalid'));
				v6Ready = m6;
			} else {
				stack = (mStack === 'v4only' || mStack === 'v6only') ? mStack : 'dual';
				v6Ready = mStack !== 'v4only';
			}
		} else {
			var w4 = l3AddrListHasV4(draftFields.wg_local_addr);
			var w6 = l3AddrListHasV6(draftFields.wg_local_addr);
			stack = (w4 && w6) ? 'dual' : (w4 ? 'v4only' : (w6 ? 'v6only' : 'invalid'));
			v6Ready = w6;
		}
		var chained = Boolean(trimStr(draftFields.dialer_proxy));
		var mtuVal = parseInt(trimStr(draftFields.wg_mtu || '1280'), 10);
		var canFixMtu = (proto === 'wireguard' && chained && !isNaN(mtuVal) && mtuVal > 1280);
		var carrierText = proto === 'masque'
			? ('MASQUE ' + mAlpn.toUpperCase() + (mMode === 'warp' ? ' (WARP)' : ''))
			: ('WireGuard L3' + (hasFm && !chained ? ' + FinalMask' : ''));
		var topo = chained
			? ('LAN → 前置[' + (frontLabel || ('#' + trimStr(draftFields.dialer_proxy))) + '] → ' + carrierText + ' → 目标（消除 RTT 剪刀差）')
			: ('LAN → ' + carrierText + ' 直连 → 目标（消除 RTT 剪刀差）');
		return {
			proto: proto,
			badge: badge,
			stack: stack,
			stackLabel: stack === 'dual' ? 'IPv4+IPv6 双栈' : (stack === 'v4only' ? '仅 IPv4 (D4 阻断 IPv6)' : (stack === 'v6only' ? '仅 IPv6' : '未填写有效隧道地址')),
			v6Ready: v6Ready,
			requiresUdpFront: proto === 'wireguard' || mAlpn !== 'h2',
			chained: chained,
			canFixMtu: canFixMtu,
			topology: topo
		};
	}

	/* Compute exact field visibility matrix matching Module_shadowsocks.asp getNodeCtx + applyNodeVisibility */
	function computeFieldVisibility(draft, edition, mode) {
		var ed = edition === 'lite' ? 'lite' : 'full';
		var d = isObj(draft) ? draft : {};
		var tn = normType(d.type);
		var isLite = ed === 'lite';
		var proto = tn !== null && own(PROTOCOLS, String(tn)) ? PROTOCOLS[String(tn)] : null;
		var isFullOnlyLocked = Boolean(isLite && proto && proto.fullOnly);

		var ss_on = tn === 0;
		var ssr_on = tn === 1;
		var v2ray_on = tn === 3;
		var xray_on = tn === 4;
		var trojan_on = tn === 5;
		var naive_on = tn === 6 && !isLite;
		var tuic_on = tn === 7 && !isLite;
		var hy2_on = tn === 8;
		var anytls_on = tn === 9 && !isLite;
		var l3_on = tn === 10;

		var l3_proto_val = trimStr(d.l3_proto || 'wireguard').toLowerCase();
		var l3_wg_on = l3_on && l3_proto_val !== 'masque';
		var l3_mq_on = l3_on && l3_proto_val === 'masque';
		var l3_mq_mode = trimStr(d.masque_mode || 'standard').toLowerCase();
		var l3_mq_std_on = l3_mq_on && l3_mq_mode !== 'warp';
		var l3_mq_warp_on = l3_mq_on && l3_mq_mode === 'warp';
		var l3_wg_fm_val = trimStr(d.wg_fm_mode || '0').toLowerCase();
		var l3_wg_fm_pass_on = l3_wg_on && l3_wg_fm_val === 'salamander';
		var l3_wg_fm_custom_on = l3_wg_on && l3_wg_fm_val === 'custom';

		var v_json_on = v2ray_on && String(d.v2ray_use_json || '') === '1';
		var v_json_off = v2ray_on && !v_json_on;
		var v_net = trimStr(d.v2ray_network || 'tcp');
		var v_head_tcp = trimStr(d.v2ray_headtype_tcp || 'none');
		var v_net_tcp = v_net === 'tcp';
		var v_net_kcp = v_net === 'kcp';
		var v_net_quic = v_net === 'quic';
		var v_net_grpc = v_net === 'grpc';
		var v_host_on = v_net === 'ws' || v_net === 'h2' || v_net === 'quic' || v_net === 'httpupgrade' || (v_net === 'tcp' && v_head_tcp === 'http');
		var v_path_on = v_net === 'ws' || v_net === 'h2' || v_net === 'quic' || v_net === 'grpc' || v_net === 'httpupgrade' || (v_net === 'tcp' && v_head_tcp === 'http');
		var v_tls_on = trimStr(d.v2ray_network_security || 'none') === 'tls';
		var v_mux_on = String(d.v2ray_mux_enable || '') === '1';

		var x_json_on = xray_on && String(d.xray_use_json || '') === '1';
		var x_json_off = xray_on && !x_json_on;
		var x_net = trimStr(d.xray_network || 'tcp');
		var x_head_tcp = trimStr(d.xray_headtype_tcp || 'none');
		var x_net_tcp = x_net === 'tcp';
		var x_net_kcp = x_net === 'kcp';
		var x_net_quic = x_net === 'quic';
		var x_net_grpc = x_net === 'grpc';
		var x_xhttp_on = x_net === 'xhttp';
		var x_host_on = x_net === 'ws' || x_net === 'h2' || x_net === 'quic' || x_net === 'httpupgrade' || x_net === 'xhttp' || (x_net === 'tcp' && x_head_tcp === 'http');
		var x_path_on = x_net === 'ws' || x_net === 'h2' || x_net === 'quic' || x_net === 'grpc' || x_net === 'httpupgrade' || x_net === 'xhttp' || (x_net === 'tcp' && x_head_tcp === 'http');
		var x_sec = trimStr(d.xray_network_security || 'none');
		var x_tls_on = x_sec === 'tls';
		var x_real_on = x_sec === 'reality';
		var x_flow_on = shouldShowXrayFlow(x_net, x_sec, d.xray_prot || 'vless', d.xray_encryption || 'none');

		var ss_obfs_val = trimStr(d.ss_obfs || '0');
		var ss_obfs_allowed = ss_on && trimStr(d.mode || '2') !== '3';
		var ss_obfs_host_on = ss_obfs_allowed && ss_obfs_val !== '' && ss_obfs_val !== '0';

		var hy2_obfs_val = trimStr(d.hy2_obfs || '0');
		var hy2_obfs_on = hy2_on && hy2_obfs_val !== '' && hy2_obfs_val !== '0';

		var basic_server_on = ss_on || ssr_on || v_json_off || x_json_off || trojan_on || l3_on;
		var basic_pass_on = ss_on || ssr_on;
		var chain_proxy_on = (!isFullOnlyLocked) && (
			(ss_on && ss_obfs_val !== 'tls') ||
			v2ray_on || xray_on || trojan_on || hy2_on || l3_on ||
			trimStr(d.dialer_proxy || '') !== ''
		);

		var visible = {
			mode: !isFullOnlyLocked,
			name: !isFullOnlyLocked,
			server: basic_server_on,
			port: basic_server_on,
			password: basic_pass_on,
			method: basic_pass_on,
			ss_obfs: ss_obfs_allowed,
			ss_obfs_host: ss_obfs_host_on,
			rss_protocol: ssr_on,
			rss_protocol_param: ssr_on,
			rss_obfs: ssr_on,
			rss_obfs_param: ssr_on,
			v2ray_use_json: v2ray_on,
			v2ray_uuid: v_json_off,
			v2ray_alterid: v_json_off,
			v2ray_security: v_json_off,
			v2ray_network: v_json_off,
			v2ray_headtype_tcp: v_json_off && v_net_tcp,
			v2ray_headtype_kcp: v_json_off && v_net_kcp,
			v2ray_headtype_quic: v_json_off && v_net_quic,
			v2ray_grpc_mode: v_json_off && v_net_grpc,
			v2ray_grpc_authority: v_json_off && v_net_grpc,
			v2ray_network_host: v_json_off && v_host_on,
			v2ray_network_path: v_json_off && v_path_on,
			v2ray_kcp_seed: v_json_off && v_net_kcp,
			v2ray_network_security: v_json_off,
			v2ray_network_security_ai: v_json_off && v_tls_on,
			v2ray_network_security_alpn_h2: v_json_off && v_tls_on,
			v2ray_network_security_alpn_http: v_json_off && v_tls_on,
			v2ray_network_security_sni: v_json_off && v_tls_on,
			v2ray_mux_enable: v_json_off,
			v2ray_mux_concurrency: v_json_off && v_mux_on,
			v2ray_json: v_json_on,
			xray_use_json: xray_on,
			xray_uuid: x_json_off,
			xray_encryption: x_json_off,
			xray_flow: x_json_off && x_flow_on,
			xray_network: x_json_off,
			xray_headtype_tcp: x_json_off && x_net_tcp,
			xray_headtype_kcp: x_json_off && x_net_kcp,
			xray_headtype_quic: x_json_off && x_net_quic,
			xray_grpc_mode: x_json_off && x_net_grpc,
			xray_grpc_authority: x_json_off && x_net_grpc,
			xray_xhttp_mode: x_json_off && x_xhttp_on,
			xray_network_host: x_json_off && x_host_on,
			xray_network_path: x_json_off && x_path_on,
			xray_kcp_seed: x_json_off && x_net_kcp,
			xray_network_security: x_json_off,
			xray_network_security_ai: x_json_off && x_tls_on,
			xray_pcs: x_json_off && x_tls_on,
			xray_vcn: x_json_off && x_tls_on,
			xray_network_security_alpn_h3: x_json_off && x_tls_on && x_xhttp_on,
			xray_network_security_alpn_h2: x_json_off && x_tls_on,
			xray_network_security_alpn_http: x_json_off && x_tls_on,
			xray_show: x_json_off && x_real_on,
			xray_fingerprint: x_json_off && (x_tls_on || x_real_on),
			xray_network_security_sni: x_json_off && (x_tls_on || x_real_on),
			xray_publickey: x_json_off && x_real_on,
			xray_shortid: x_json_off && x_real_on,
			xray_spiderx: x_json_off && x_real_on,
			xray_json: x_json_on,
			trojan_uuid: trojan_on,
			trojan_ai: trojan_on,
			trojan_pcs: trojan_on,
			trojan_vcn: trojan_on,
			trojan_sni: trojan_on,
			trojan_tfo: trojan_on,
			naive_prot: naive_on,
			naive_server: naive_on,
			naive_port: naive_on,
			naive_user: naive_on,
			naive_pass: naive_on,
			tuic_json: tuic_on,
			anytls_server: anytls_on,
			anytls_port: anytls_on,
			anytls_pass: anytls_on,
			anytls_sni: anytls_on,
			anytls_ai: anytls_on,
			hy2_server: hy2_on,
			hy2_port: hy2_on,
			hy2_pass: hy2_on,
			hy2_up: hy2_on,
			hy2_dl: hy2_on,
			hy2_tfo: hy2_on,
			hy2_obfs: hy2_on,
			hy2_obfs_pass: hy2_obfs_on,
			hy2_sni: hy2_on,
			hy2_ai: hy2_on,
			hy2_pcs: hy2_on,
			hy2_vcn: hy2_on,
			hy2_cg: hy2_on,
			l3_proto: l3_on,
			wg_secret_key: l3_wg_on,
			wg_public_key: l3_wg_on,
			wg_preshared_key: l3_wg_on,
			wg_local_addr: l3_wg_on,
			wg_reserved: l3_wg_on,
			wg_mtu: l3_wg_on,
			wg_keepalive: l3_wg_on,
			wg_no_kernel_tun: l3_wg_on,
			wg_fm_mode: l3_wg_on,
			wg_fm_pass: l3_wg_fm_pass_on,
			masque_mode: l3_mq_on,
			masque_alpn: l3_mq_on,
			masque_sni: l3_mq_on,
			masque_fingerprint: l3_mq_on,
			masque_pcs: l3_mq_on,
			masque_vcn: l3_mq_on,
			masque_host: l3_mq_on,
			masque_path: l3_mq_on,
			masque_user: l3_mq_std_on,
			masque_pass: l3_mq_std_on,
			masque_ip_stack: l3_mq_std_on,
			masque_warp_privkey: l3_mq_warp_on,
			masque_warp_pubkey: l3_mq_warp_on,
			masque_local_addr: l3_mq_warp_on,
			l3_domain_strategy: l3_on,
			l3_remote_dns: l3_on,
			l3_finalmask_json: l3_wg_fm_custom_on || l3_mq_on,
			dialer_proxy: chain_proxy_on
		};

		var effectiveList = [];
		for (var i = 0; i < ALL_FIELDS.length; i++) {
			var cn = ALL_FIELDS[i].canonical;
			if (visible[cn]) effectiveList.push(cn);
		}
		var labels = {
			v2ray_network_path: v_net_grpc ? 'serviceName' : '路径 (path)',
			xray_network_path: x_net_grpc ? 'serviceName' : '路径 (path)'
		};
		return {
			edition: ed,
			type: tn,
			isFullOnlyLocked: isFullOnlyLocked,
			continueAddVisible: mode === 'add' && !isFullOnlyLocked,
			visible: visible,
			effectiveFields: effectiveList,
			dynamicLabels: labels
		};
	}

	/* Default values for a brand-new node (AllowInsecure strictly OFF!) */
	function createBlankNodeDraft(typeVal) {
		var tn = normType(typeVal);
		if (tn === null || !own(PROTOCOLS, String(tn))) tn = 4;
		var out = {type: String(tn)};
		for (var i = 0; i < ALL_FIELDS.length; i++) {
			out[ALL_FIELDS[i].canonical] = ALL_FIELDS[i].defaultValue;
		}
		out.xray_prot = 'vless';
		out.hy2_hop_interval = '';
		return out;
	}

	/* Storage schema detection: explicit fss_data_schema === '1' takes precedence over stray Schema 2 keys! */
	function detectStorageSchema(kv) {
		kv = isObj(kv) ? kv : {};
		var raw = trimStr(kv.fss_data_schema);
		if (raw === '1') return 1;
		if (raw === '2') return 2;
		if (own(kv, 'fss_node_order')) return 2;
		var ks = Object.keys(kv);
		for (var i = 0; i < ks.length; i++) {
			if (/^fss_node_[0-9]{1,9}$/.test(ks[i])) return 2;
		}
		return 1;
	}

	function parseShuntRules(kv) {
		var raw = nstr(kv && kv.ss_basic_shunt_rules);
		if (!raw) return [];
		var arr = null;
		try {
			var dec = b64DecodeUtf8(raw);
			if (dec) arr = JSON.parse(dec);
		} catch (e1) { arr = null; }
		if (!Array.isArray(arr)) {
			try { arr = JSON.parse(raw); } catch (e2) { arr = null; }
		}
		return Array.isArray(arr) ? arr : [];
	}

	function parseNodeBlob(raw) {
		if (raw === null || raw === undefined) return {ok: false, status: 'missing', doc: null};
		if (isObj(raw)) return {ok: true, status: 'ok', doc: deepClone(raw)};
		var s = nstr(raw);
		if (!s) return {ok: false, status: 'empty', doc: null};
		if (s.charAt(0) === '{') {
			try {
				var p1 = JSON.parse(s);
				if (isObj(p1)) return {ok: true, status: 'ok', doc: p1};
			} catch (e1) { return {ok: false, status: 'bad_json', doc: null}; }
		}
		var dec = b64StrictDecodeUtf8(s);
		if (dec === null) return {ok: false, status: 'bad_base64', doc: null};
		try {
			var p2 = JSON.parse(dec);
			if (isObj(p2)) return {ok: true, status: 'ok', doc: p2};
		} catch (e2) {}
		return {ok: false, status: 'bad_json', doc: null};
	}

	function sourceOfDoc(doc, schema) {
		if (!isObj(doc)) return 'local';
		var pid = nes(doc._profile_id);
		if (pid) return pid;
		var scope = nes(doc._source_scope);
		if (scope && scope !== 'local') return scope;
		var src = nes(doc._source);
		if (src && src !== 'manual' && src !== 'local') return src;
		var grp = nes(doc.group);
		if (grp && src === 'subscribe') return grp;
		return schema === 2 ? 'local' : (grp ? ('group:' + grp) : 'local');
	}

	function isSubscriptionSourced(nodeRecord) {
		if (!isObj(nodeRecord)) return false;
		if (nodeRecord.source && nodeRecord.source !== 'local') return true;
		var d = nodeRecord._doc || {};
		return d._source === 'subscribe' || Boolean(nes(d._profile_id)) || Boolean(nes(d._source_scope) && nes(d._source_scope) !== 'local');
	}

	function parseUidMap(metaRaw) {
		var um = isObj(metaRaw) ? metaRaw.uidMap : null;
		var byLoc = {};
		if (isObj(um)) {
			Object.keys(um).forEach(function(k) {
				var l = posLoc(k);
				if (l === null) return;
				var v = um[k];
				if (typeof v === 'string' && v) byLoc[String(l)] = {locator: l, uid: v, source: null, identity: null};
				else if (isObj(v) && nes(v.uid)) byLoc[String(l)] = {locator: l, uid: nes(v.uid), source: nes(v.source), identity: nes(v.identity)};
			});
		} else if (Array.isArray(um)) {
			for (var i = 0; i < um.length; i++) {
				var o = um[i];
				if (!isObj(o)) continue;
				var l2 = posLoc(o.locator !== undefined ? o.locator : (o._id !== undefined ? o._id : o.id));
				var u2 = nes(o.uid);
				if (l2 !== null && u2) byLoc[String(l2)] = {locator: l2, uid: u2, source: nes(o.source), identity: nes(o.identity)};
			}
		}
		return byLoc;
	}

	function parseStoredNodes(kv, opts) {
		kv = isObj(kv) ? kv : {};
		opts = opts || {};
		var schema = opts.schema === 1 || opts.schema === 2 ? opts.schema : detectStorageSchema(kv);
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var anytlsUdp = (opts.anytlsUdp === true || String(opts.anytlsUdp || kv.ss_basic_anytls_udp || '') === '1') ? '1' : '0';
		var uByLoc = parseUidMap(opts.metaRaw);
		var rawItems = [];

		if (schema === 2) {
			var orderRaw = nstr(kv.fss_node_order);
			var toks = orderRaw ? orderRaw.split(',') : [];
			var seen = {};
			for (var ti = 0; ti < toks.length; ti++) {
				var loc = posLoc(trimStr(toks[ti]));
				if (loc === null) continue;
				var ls = String(loc);
				seen[ls] = true;
				var k2 = 'fss_node_' + ls;
				var pb = parseNodeBlob(own(kv, k2) ? kv[k2] : null);
				rawItems.push({locator: loc, status: pb.status, doc: pb.doc, orphan: false});
			}
			var orphans = [];
			Object.keys(kv).forEach(function(k) {
				if (/^fss_node_[0-9]{1,9}$/.test(k)) {
					var ol = posLoc(k.slice('fss_node_'.length));
					if (ol !== null && !seen[String(ol)]) orphans.push(ol);
				}
			});
			orphans.sort(function(a, b) { return a - b; });
			for (var oi = 0; oi < orphans.length; oi++) {
				var pbo = parseNodeBlob(kv['fss_node_' + String(orphans[oi])]);
				rawItems.push({locator: orphans[oi], status: pbo.status, doc: pbo.doc, orphan: true});
			}
		} else {
			var byId = {};
			Object.keys(kv).sort().forEach(function(k) {
				if (!/^ssconf_basic_.+_[0-9]{1,9}$/.test(k)) return;
				var rest = k.slice('ssconf_basic_'.length);
				var ui = rest.lastIndexOf('_');
				if (ui <= 0) return;
				var field = rest.slice(0, ui);
				var idStr = rest.slice(ui + 1);
				var loc1 = posLoc(idStr);
				if (loc1 === null) return;
				if (!byId[idStr]) byId[idStr] = {locator: loc1, doc: {}};
				byId[idStr].doc[field] = nstr(kv[k]);
			});
			var groups = Object.keys(byId).map(function(k) { return byId[k]; });
			groups.sort(function(a, b) { return a.locator - b.locator; });
			for (var gi = 0; gi < groups.length; gi++) {
				var gdoc = groups[gi].doc;
				// Legacy SS node without explicit ssconf_basic_type_N defaults to type '0' if SS fields present
				if (!own(gdoc, 'type') || trimStr(gdoc.type) === '') {
					if (own(gdoc, 'server') || own(gdoc, 'method') || own(gdoc, 'name') || own(gdoc, 'password')) {
						gdoc.type = '0';
					}
				}
				rawItems.push({locator: groups[gi].locator, status: 'ok', doc: gdoc, orphan: false});
			}
		}

		var nodes = [];
		var byUid = {};
		var byLoc = {};
		for (var i = 0; i < rawItems.length; i++) {
			var it = rawItems[i];
			var doc = isObj(it.doc) ? it.doc : {};
			var ok = it.status === 'ok';
			var tnum = ok ? normType(doc.type) : null;
			var identity = ok ? nes(doc._identity || doc.identity) : null;
			var source = ok ? sourceOfDoc(doc, schema) : 'local';
			var uMeta = uByLoc[String(it.locator)] || null;
			var uid = null;
			if (uMeta && (uMeta.identity === null || uMeta.identity === identity) && (uMeta.source === null || uMeta.source === source)) {
				uid = uMeta.uid;
			}
			if (!uid && ok) uid = nes(doc._uid || doc.uid);
			if (!uid && identity) uid = identity.indexOf(':') !== -1 ? identity : (source + ':' + identity);
			if (!uid) uid = 'loc:' + String(it.locator);
			if (own(byUid, uid)) uid = uid + '#dup' + String(i);

			var cap = getProtocolCapability(tnum, edition, extendObj({}, doc, {anytlsUdp: anytlsUdp}));
			var state = 'ready';
			if (!ok) state = 'invalid';
			else if (tnum === null) state = 'invalid';
			else if (cap.unsupportedInLite) state = 'quarantined_lite';

			var rec = {
				uid: uid,
				locator: it.locator,
				source: source,
				identity: identity,
				type: tnum,
				typeStr: tnum === null ? '' : String(tnum),
				name: nes(doc.name) || ('节点 #' + String(it.locator)),
				state: state,
				status: it.status,
				orphan: it.orphan,
				capabilities: cap,
				subscriptionSourced: false,
				dialerRaw: trimStr(doc._dialer_proxy || doc.dialer_proxy || ''),
				dialerIdentity: trimStr(doc._dialer_proxy_identity || ''),
				dialerUnresolved: Boolean(String(doc._dialer_proxy_unresolved || '') === '1' || nes(doc._clash_dialer_proxy_raw)),
				dialerName: trimStr(doc._dialer_proxy_name || ''),
				_doc: doc
			};
			rec.subscriptionSourced = isSubscriptionSourced(rec);
			nodes.push(rec);
			byUid[uid] = rec;
			byLoc[String(it.locator)] = rec;
		}
		return {schema: schema, edition: edition, anytlsUdp: anytlsUdp, nodes: nodes, byUid: byUid, byLoc: byLoc};
	}

	/* Extract normalized editor field values + private real secrets from a stored node record */
	function hydrateNodeFields(nodeRecord, schema) {
		var d = isObj(nodeRecord && nodeRecord._doc) ? nodeRecord._doc : {};
		var tn = normType(d.type);
		var blank = createBlankNodeDraft(tn !== null ? tn : 4);
		var fields = deepClone(blank);
		var secrets = {};
		var decodeAudit = {};
		fields.type = tn !== null ? String(tn) : '4';

		for (var i = 0; i < ALL_FIELDS.length; i++) {
			var fd = ALL_FIELDS[i];
			var sk = fd.storageKey;
			var hasVal = own(d, sk) && d[sk] !== null && d[sk] !== undefined;
			var rawVal = hasVal ? nstr(d[sk]) : null;

			if (fd.canonical === 'mode') {
				fields.mode = (rawVal && includes(SINGLE_MODES, trimStr(rawVal))) ? trimStr(rawVal) : (hasVal ? trimStr(rawVal) : '2');
				continue;
			}
			if (fd.kind === 'checkbox') {
				fields[fd.canonical] = (rawVal === '1' || rawVal === 'true') ? '1' : '';
				continue;
			}
			if (fd.isJson) {
				if (hasVal && rawVal !== '') {
					var decJ = decodeStoredJsonOnce(rawVal, {schema: schema, b64Mode: d._b64_mode});
					secrets[fd.canonical] = decJ.text;
					decodeAudit[fd.canonical] = decJ.decodeCount;
					fields[fd.canonical] = ''; // public draft never carries raw secret JSON; stored in secrets vault
				} else {
					secrets[fd.canonical] = '';
					decodeAudit[fd.canonical] = 0;
					fields[fd.canonical] = '';
				}
				continue;
			}
			if (fd.sensitive) {
				if (hasVal && rawVal !== '') {
					if (fd.b64InSchema1) {
						var decS = decodeStoredSecretOnce(rawVal, {schema: schema, b64Mode: d._b64_mode, rawSecret: d._raw_secret === true});
						secrets[fd.canonical] = decS.text;
						decodeAudit[fd.canonical] = decS.decodeCount;
					} else {
						secrets[fd.canonical] = rawVal;
						decodeAudit[fd.canonical] = 0;
					}
				} else {
					secrets[fd.canonical] = '';
					decodeAudit[fd.canonical] = 0;
				}
				fields[fd.canonical] = ''; // never expose plaintext secret in public fields map
				continue;
			}
			if (hasVal) {
				if (fd.canonical === 'hy2_obfs' && rawVal === 'salamander') fields[fd.canonical] = '1';
				else fields[fd.canonical] = rawVal;
			}
		}

		// Preserve hidden compatibility fields verbatim (never clobbered by unrelated edits!)
		var preservedHidden = {};
		var hiddenKeys = ['xray_prot', 'hy2_hop_interval', 'xray_xhttp_extra', '_identity', '_source', '_profile_id', '_source_scope', '_airport_identity', '_b64_mode', '_dialer_proxy_identity', '_dialer_proxy_name', '_dialer_proxy_unresolved', 'group'];
		for (var hi = 0; hi < hiddenKeys.length; hi++) {
			var hk = hiddenKeys[hi];
			if (own(d, hk)) preservedHidden[hk] = d[hk];
		}
		// Preserve any unknown extension keys from the original doc
		Object.keys(d).forEach(function(k) {
			if (!own(CANONICAL_BY_LEGACY_ID, k) && !own(preservedHidden, k) && k !== 'type' && k !== '_id' && k !== '_schema') {
				preservedHidden[k] = d[k];
			}
		});
		if (own(preservedHidden, 'xray_prot') && preservedHidden.xray_prot) fields.xray_prot = nstr(preservedHidden.xray_prot);
		if (own(preservedHidden, 'hy2_hop_interval')) fields.hy2_hop_interval = nstr(preservedHidden.hy2_hop_interval);
		if (own(preservedHidden, 'xray_xhttp_extra')) fields.xray_xhttp_extra = preservedHidden.xray_xhttp_extra;

		return {
			fields: fields,
			secrets: secrets,
			preservedHidden: preservedHidden,
			decodeAudit: decodeAudit
		};
	}

	/* Build refs list from KV (exact alignment with Fss4Refs.computeRefsPlanModel contract) */
	function buildRefsViewFromKv(kv, parsed, opts) {
		kv = isObj(kv) ? kv : {};
		opts = opts || {};
		var schema = parsed.schema;
		var byLoc = parsed.byLoc;
		var refs = [];
		var fronts = {};
		var extras = {};
		var nodesOut = [];

		for (var i = 0; i < parsed.nodes.length; i++) {
			var n = parsed.nodes[i];
			nodesOut.push({
				uid: n.uid,
				source: n.source,
				identity: n.identity,
				locator: n.locator,
				type: n.type,
				state: n.status === 'ok' && n.type !== null ? 'ready' : 'invalid',
				connectionDigest: null
			});
			var exObj = {
				ssObfs: nstr(n._doc && n._doc.ss_obfs),
				dialerRaw: n.dialerRaw,
				dialerIdent: n.dialerIdentity
			};
			if (Refs && typeof Refs.l3MetaForNode === 'function') {
				var l3In = extendObj({}, n._doc || {}, {type: n.type, locator: n.locator});
				var cL3Meta = detectCustomL3MetaFromDoc(n._doc);
				if (cL3Meta) extendObj(l3In, cL3Meta);
				var lm = Refs.l3MetaForNode(l3In, {});
				if (lm && lm.isL3) {
					exObj.l3Proto = lm.proto;
					if (lm.masqueMode) exObj.masqueMode = lm.masqueMode;
					if (lm.masqueAlpn) exObj.masqueAlpn = lm.masqueAlpn;
					exObj.l3V6Ready = lm.v6Ready;
					if (lm.mtu !== null && lm.mtu !== undefined) exObj.wgMtu = lm.mtu;
					if (lm.hasFinalMask) exObj.l3HasFm = true;
					if (cL3Meta && cL3Meta.customL3Proto) exObj.customL3Proto = cL3Meta.customL3Proto;
				}
			}
			extras[String(n.locator)] = exObj;
		}

		function resolveNodeUid(loc, expectedIdent) {
			if (loc === null || loc === undefined) return null;
			var found = byLoc[String(loc)];
			if (expectedIdent) {
				var matched = Boolean(found && (found.identity === expectedIdent || found.uid === expectedIdent));
				if (!matched) {
					return 'mismatch:' + String(expectedIdent).replace(/[^A-Za-z0-9._:-]/g, '_').slice(0, 110);
				}
				return found.uid;
			}
			return found ? found.uid : null;
		}

		function parseTokenRef(owner, role, family, rawTok, rawIdent, active, defaultEmptyBinding, frontTok, frontIdent) {
			var tok = trimStr(rawTok);
			var ident = nes(rawIdent);
			var up = tok.toUpperCase();
			var binding = defaultEmptyBinding || 'none';
			var loc = null;
			var uid = null;
			if (tok === '') binding = defaultEmptyBinding || 'none';
			else if (up === 'FOLLOW') binding = 'follow';
			else if (up === 'DIRECT') binding = 'direct';
			else if (up === 'REJECT') binding = 'reject';
			else if (up === 'NONE') binding = 'none';
			else if (up === 'INHERIT') binding = 'inherit';
			else {
				loc = posLoc(tok);
				if (loc !== null) {
					binding = 'fixed';
					uid = resolveNodeUid(loc, ident);
				}
			}
			var fTok = trimStr(frontTok);
			var fUp = fTok.toUpperCase();
			var front = 'inherit';
			var frontUid = null;
			if (fUp === 'NONE' || fUp === 'DIRECT') front = 'none';
			else if (fTok !== '') {
				var fl = posLoc(fTok);
				if (fl !== null) {
					front = 'fixed';
					frontUid = resolveNodeUid(fl, nes(frontIdent));
					fronts[owner + '|' + role + '|' + family] = {loc: fl, ident: nes(frontIdent)};
				}
			}
			return {
				owner: owner, role: role, family: family, active: Boolean(active),
				binding: binding, uid: uid, locator: loc, front: front, frontUid: frontUid
			};
		}

		var sysRaw = schema === 2 ? kv.fss_node_current : kv.ssconf_basic_node;
		var sysIdent = schema === 2 ? (kv.fss_node_current_identity || kv.fss_current_node_identity) : (kv.fss_current_node_identity || kv.fss_node_current_identity);
		var sysLoc = posLoc(trimStr(sysRaw));
		if (sysLoc !== null) {
			refs.push(parseTokenRef('sys', 'system', 'both', sysRaw, sysIdent, true, 'none', '', ''));
		}

		var defRaw = kv.ss_basic_shunt_default_node;
		var defIdent = kv.ss_basic_shunt_default_node_identity;
		var defFront = kv.ss_basic_shunt_default_dialer_node;
		var defFrontIdent = kv.ss_basic_shunt_default_dialer_node_identity;
		var mode7 = trimStr(kv.ss_basic_mode) === '7';
		if (trimStr(defRaw) !== '') {
			refs.push(parseTokenRef('def', 'fallback', 'both', defRaw, defIdent, mode7, 'follow', defFront, defFrontIdent));
		} else if (mode7 && sysLoc !== null) {
			refs.push(parseTokenRef('def', 'fallback', 'both', 'FOLLOW', '', true, 'follow', defFront, defFrontIdent));
		}

		var bkRaw = schema === 2 ? kv.fss_node_failover_backup : kv.ss_failover_s4_3;
		var bkIdent = schema === 2 ? (kv.fss_node_failover_identity || kv.fss_failover_node_identity) : (kv.fss_failover_node_identity || kv.fss_node_failover_identity);
		if (trimStr(bkRaw) !== '') {
			refs.push(parseTokenRef('bk', 'backup', 'both', bkRaw, bkIdent, true, 'none', '', ''));
		}

		var rules = parseShuntRules(kv);
		for (var ri = 0; ri < rules.length; ri++) {
			var r = rules[ri];
			if (!isObj(r)) continue;
			var rId = nes(r.id) || ('rule_' + String(ri + 1));
			var rActive = mode7 && String(r.enabled === undefined ? '1' : r.enabled) !== '0';
			refs.push(parseTokenRef(rId, 'service', '4', r.target_node_id, r.target_node_identity, rActive, 'none', r.dialer_node_id, r.dialer_node_identity));
			var v6Mode = trimStr(r.ipv6_mode || 'inherit').toLowerCase();
			if (v6Mode === 'node') {
				refs.push(parseTokenRef(rId, 'service', '6', r.ipv6_node_id, r.ipv6_node_identity, rActive, 'inherit', r.ipv6_dialer_node_id, r.ipv6_dialer_node_identity));
			} else if (v6Mode === 'reject') {
				refs.push(parseTokenRef(rId, 'service', '6', 'REJECT', '', rActive, 'inherit', '', ''));
			} else if (v6Mode === 'direct') {
				refs.push(parseTokenRef(rId, 'service', '6', 'DIRECT', '', rActive, 'inherit', '', ''));
			} else {
				refs.push(parseTokenRef(rId, 'service', '6', 'INHERIT', '', rActive, 'inherit', r.ipv6_dialer_node_id, r.ipv6_dialer_node_identity));
			}
		}

		var ipv6Enabled = trimStr(kv.ss_basic_proxy_ipv6) === '1';
		var ipv6Outbound = trimStr(kv.ss_basic_proxy_ipv6_outbound || '').toLowerCase();
		var ipv6NodeRaw = trimStr(kv.ss_basic_proxy_ipv6_node);
		var ipv6NodeActive = ipv6Enabled && (ipv6Outbound === 'node' || (ipv6Outbound === '' && ipv6NodeRaw !== ''));
		if (ipv6NodeRaw !== '') {
			refs.push(parseTokenRef('sys', 'ipv6', '6', ipv6NodeRaw, kv.ss_basic_proxy_ipv6_node_identity, ipv6NodeActive, 'inherit', '', ''));
		}

		if (trimStr(kv.ss_basic_block_webrtc) === '1' && trimStr(kv.ss_basic_block_webrtc_action).toLowerCase() === 'proxy') {
			var rtcRaw = trimStr(kv.ss_basic_block_webrtc_node);
			refs.push(parseTokenRef('rtc', 'webrtc', '4', rtcRaw || 'FOLLOW', kv.ss_basic_block_webrtc_node_identity, true, 'follow', '', ''));
			if (ipv6Enabled && trimStr(kv.ss_basic_block_webrtc_ipv6) === '1') {
				refs.push(parseTokenRef('rtc', 'webrtc', '6', rtcRaw || 'FOLLOW', kv.ss_basic_block_webrtc_node_identity, true, 'follow', '', ''));
			}
		}

		return {
			state: 'ready',
			nodes: nodesOut,
			refs: refs,
			extras: extras,
			fronts: fronts,
			kvFlags: {
				mode: trimStr(kv.ss_basic_mode || '2'),
				legacySysLoc: sysLoc
			},
			issues: []
		};
	}

	/* Collect all role usages & services referencing a specific node (direct, follow, or front chain) */
	function collectNodeUsages(view, targetUid, targetLoc, edition, anytlsUdp) {
		var roles = [];
		var services = [];
		if (!view || (!targetUid && targetLoc === null)) return {roles: roles, services: services};
		var g = (Refs && typeof Refs.makeGraph === 'function')
			? Refs.makeGraph(view, {}, anytlsUdp || '0', edition || 'full', false)
			: null;
		var refsList = view.refs || [];
		for (var i = 0; i < refsList.length; i++) {
			var r = refsList[i];
			var hit = false;
			var path = [];
			if (g && typeof Refs.expandRefChain === 'function') {
				var cr = Refs.expandRefChain(g, r);
				path = cr.path || [];
				if (targetLoc !== null && cr.seq && cr.seq.indexOf(targetLoc) !== -1) hit = true;
				if (!hit && targetUid && path.indexOf(targetUid) !== -1) hit = true;
			} else {
				if (targetUid && (r.uid === targetUid || r.frontUid === targetUid)) hit = true;
				else if (targetLoc !== null && r.locator === targetLoc) hit = true;
			}
			if (!hit) continue;
			var entry = {
				owner: r.owner,
				role: r.role,
				family: r.family,
				active: r.active,
				binding: r.binding,
				path: path,
				branch: r.owner + ':' + r.role + ':' + r.family
			};
			roles.push(entry);
			if (r.role === 'service') {
				services.push(r.owner + ' (IPv' + r.family + ')');
			} else if (r.role === 'system') {
				services.push('系统代理 (sys)');
			} else if (r.role === 'fallback') {
				services.push('未命中兜底 (def)');
			} else if (r.role === 'backup') {
				services.push('故障转移备用 (bk)');
			} else if (r.role === 'ipv6') {
				services.push('全局 IPv6 出口');
			} else if (r.role === 'webrtc') {
				services.push('WebRTC 转发');
			}
		}
		return {roles: roles, services: uniq(services)};
	}

	/* Chain Proxy validation from landing:
	 * - Excludes self, checks protocol compatibility (front cap),
	 * - Counts hops from landing: 8 hops VALID, 9th hop BLOCKED (CHAIN_DEPTH),
	 * - Detects self-cycle, 2-hop cycle, and indirect cycles (CHAIN_CYCLE),
	 * - Validates BOTH the edited node's own chain AND every shunt branch (inherited + explicit front)
	 *   that lands on or traverses the edited node, reporting exact node AND branch!
	 */
	function validateFrontProxyChain(parsed, candidate, view, opts) {
		opts = opts || {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var anytlsUdp = opts.anytlsUdp === '1' || opts.anytlsUdp === true ? '1' : '0';
		var maxHops = opts.maxHops || MAX_CHAIN_HOPS;
		var candLoc = candidate.locator !== undefined && candidate.locator !== null ? candidate.locator : -1;
		var candUid = candidate.uid || ('draft:' + String(candLoc));
		var candType = normType(candidate.type);
		var candObfs = trimStr(candidate.ss_obfs || '0');
		var candDialerRaw = trimStr(candidate.dialer_proxy || '');

		// Build virtual node map overlaying candidate edits
		var nodeMap = {};
		var uidToLoc = {};
		for (var i = 0; i < (parsed.nodes || []).length; i++) {
			var n = parsed.nodes[i];
			var ndoc = n._doc || {};
			var nCustMeta = detectCustomL3MetaFromDoc(ndoc);
			var nCustL3 = nCustMeta ? nCustMeta.customL3Proto : '';
			var nL3Proto = n.type === 10 ? (trimStr(ndoc.l3_proto || 'wireguard').toLowerCase()) : nCustL3;
			var nMqAlpn = n.type === 10
				? (trimStr(ndoc.masque_alpn || 'h3').toLowerCase())
				: ((nCustMeta && nCustMeta.masqueAlpn) ? nCustMeta.masqueAlpn : '');
			var nWgMtu = parseInt(trimStr(ndoc.wg_mtu || '1280'), 10);
			if (isNaN(nWgMtu)) nWgMtu = 1280;
			var nHasFm = Boolean((n.type === 10 && nL3Proto !== 'masque' && trimStr(ndoc.wg_fm_mode || '0') !== '' && trimStr(ndoc.wg_fm_mode || '0') !== '0') || trimStr(ndoc.l3_finalmask_json || ''));
			nodeMap[String(n.locator)] = {
				locator: n.locator,
				uid: n.uid,
				name: n.name,
				type: n.type,
				ssObfs: trimStr(ndoc.ss_obfs || '0'),
				dialerRaw: n.dialerRaw,
				dialerUnresolved: Boolean(n.dialerUnresolved),
				dialerName: n.dialerName || '',
				customL3Proto: nCustL3,
				l3Proto: nL3Proto,
				masqueAlpn: nMqAlpn,
				wgMtu: nWgMtu,
				hasFinalmask: nHasFm,
				v2rayMux: n.type === 3 && String(ndoc.v2ray_use_json || '') !== '1' && String(ndoc.v2ray_mux_enable || '') === '1',
				state: n.state
			};
			uidToLoc[n.uid] = n.locator;
		}
		var candCustL3 = trimStr(candidate.customL3Proto || '').toLowerCase();
		var candL3Proto = candType === 10 ? (trimStr(candidate.l3_proto || 'wireguard').toLowerCase()) : candCustL3;
		var candMqAlpn = candType === 10
			? (trimStr(candidate.masque_alpn || 'h3').toLowerCase())
			: (candCustL3 === 'masque' ? (trimStr(candidate.masque_alpn || 'h3').toLowerCase()) : '');
		var candWgMtu = parseInt(trimStr(candidate.wg_mtu || '1280'), 10);
		if (isNaN(candWgMtu)) candWgMtu = 1280;
		nodeMap[String(candLoc)] = {
			locator: candLoc,
			uid: candUid,
			name: nes(candidate.name) || ('当前节点#' + String(candLoc)),
			type: candType,
			ssObfs: candObfs,
			dialerRaw: candDialerRaw,
			dialerUnresolved: Boolean(candidate.dialerUnresolved),
			dialerName: trimStr(candidate.dialerName || ''),
			customL3Proto: candCustL3,
			l3Proto: candL3Proto,
			masqueAlpn: candMqAlpn,
			wgMtu: candWgMtu,
			hasFinalmask: Boolean(candidate.hasFinalmask),
			v2rayMux: candType === 3 && String(candidate.v2ray_use_json || '') !== '1' && String(candidate.v2ray_mux_enable || '') === '1',
			state: 'ready'
		};
		uidToLoc[candUid] = candLoc;

		function resolveDialerLoc(raw) {
			var s = trimStr(raw);
			var low = s.toLowerCase();
			if (!s || low === 'none' || low === '0' || low === 'inherit' || low === 'direct') return {stop: true, loc: null, invalid: false};
			if (own(uidToLoc, s)) return {stop: false, loc: uidToLoc[s], invalid: false};
			var pl = posLoc(s);
			if (pl !== null) return {stop: false, loc: pl, invalid: false};
			return {stop: false, loc: null, invalid: true};
		}

		function nodeLabel(loc) {
			var nd = nodeMap[String(loc)];
			return nd ? (nd.uid + ' (' + nd.name + ')') : ('#' + String(loc));
		}

		function walkFromLanding(landingLoc, explicitFirstRaw, branchId) {
			var ln = nodeMap[String(landingLoc)];
			if (!ln) {
				return {ok: false, code: 'REFERENCE_DANGLING', branch: branchId, offendingNode: '#' + String(landingLoc), path: [], cycle: [], hopCount: 0, warnings: [], reason: '分支 ' + branchId + ' 落地节点不存在'};
			}
			var seq = [landingLoc];
			var warnings = [];
			var firstRaw;
			var explicitUp = trimStr(explicitFirstRaw).toUpperCase();
			if (explicitUp === 'NONE' || explicitUp === 'DIRECT') {
				return {ok: true, code: null, branch: branchId, offendingNode: null, path: [ln.uid], cycle: [], hopCount: 1, warnings: [], reason: null};
			}
			if (trimStr(explicitFirstRaw) !== '') {
				firstRaw = explicitFirstRaw;
			} else {
				if (ln.dialerUnresolved) {
					return {
						ok: false, code: 'FRONT_UNRESOLVED', branch: branchId, offendingNode: ln.uid,
						offendingLocator: landingLoc, path: [ln.uid], cycle: [], hopCount: 1, warnings: [],
						reason: '节点 ' + nodeLabel(landingLoc) + ' 的前置代理' + (ln.dialerName ? ('「' + ln.dialerName + '」') : '') + '已失效或无法解析（分支：' + branchId + '）'
					};
				}
				firstRaw = ln.dialerRaw;
			}
			var dp = resolveDialerLoc(firstRaw);
			if (dp.invalid) {
				return {ok: false, code: 'INVALID_FRONT_TARGET', branch: branchId, offendingNode: ln.uid, path: [ln.uid], cycle: [], hopCount: 1, warnings: [], reason: '分支 ' + branchId + ' 前置代理参数无效：' + nstr(firstRaw)};
			}
			if (dp.stop) {
				return {ok: true, code: null, branch: branchId, offendingNode: null, path: [ln.uid], cycle: [], hopCount: 1, warnings: [], reason: null};
			}
			// Landing must support shunt/chain landing when using a front proxy (allows type=10 L3 tunnel as landing!)
			var landCap = getProtocolCapability(ln.type, edition, {ss_obfs: ln.ssObfs, anytlsUdp: anytlsUdp, customL3Proto: ln.customL3Proto});
			if (!landCap.landing) {
				return {
					ok: false, code: 'INCOMPATIBLE_PROTOCOL', branch: branchId, offendingNode: ln.uid,
					path: [ln.uid], cycle: [], hopCount: 1, warnings: [],
					reason: '节点 ' + nodeLabel(landingLoc) + ' 当前协议不支持配置前置链式代理（分支：' + branchId + '）'
				};
			}
			var isLandingL3 = (ln.type === 10 || Boolean(ln.customL3Proto));
			var requiresUdpFront = ln.type === 10
				? (ln.l3Proto !== 'masque' || ln.masqueAlpn !== 'h2')
				: (ln.customL3Proto === 'wireguard' || (ln.customL3Proto === 'masque' && ln.masqueAlpn !== 'h2'));

			var cur = dp.loc;
			while (cur !== null && cur !== undefined) {
				var cycIdx = seq.indexOf(cur);
				if (cycIdx !== -1) {
					var cycPath = seq.slice(cycIdx).concat([cur]).map(function(l) { return nodeMap[String(l)] ? nodeMap[String(l)].uid : ('#' + l); });
					var isSelf = seq.length === 1 && cur === landingLoc;
					return {
						ok: false,
						code: 'CHAIN_CYCLE',
						branch: branchId,
						offendingNode: nodeMap[String(cur)] ? nodeMap[String(cur)].uid : ('#' + cur),
						offendingLocator: cur,
						path: seq.map(function(l) { return nodeMap[String(l)] ? nodeMap[String(l)].uid : ('#' + l); }),
						cycle: cycPath,
						hopCount: seq.length,
						warnings: [],
						reason: (isSelf ? '检测到前置自环：' : '检测到前置链式环路：') + cycPath.join(' -> ') + '（节点：' + nodeLabel(cur) + '，分支：' + branchId + '）'
					};
				}
				var cn = nodeMap[String(cur)];
				if (!cn || cn.state === 'invalid') {
					return {
						ok: false, code: 'FRONT_DANGLING', branch: branchId, offendingNode: '#' + String(cur),
						offendingLocator: cur,
						path: seq.map(function(l) { return nodeMap[String(l)].uid; }), cycle: [], hopCount: seq.length, warnings: [],
						reason: '前置代理节点 #' + String(cur) + ' 不存在或损坏（分支：' + branchId + '）'
					};
				}
				// D2: L3 tunnel (type=10 or custom WG/MASQUE JSON) is STRICTLY forbidden as any front hop!
				if (cn.type === 10 || Boolean(cn.customL3Proto)) {
					return {
						ok: false, code: 'L3_FRONT_DISALLOWED', branch: branchId, offendingNode: cn.uid,
						offendingLocator: cur,
						path: seq.map(function(l) { return nodeMap[String(l)].uid; }), cycle: [], hopCount: seq.length, warnings: [],
						reason: '规则 D2：L3 隧道节点 ' + nodeLabel(cur) + ' 禁止作为链式前置跳（分支：' + branchId + '）'
					};
				}
				var cCap = getProtocolCapability(cn.type, edition, {ss_obfs: cn.ssObfs, anytlsUdp: anytlsUdp, customL3Proto: cn.customL3Proto});
				if (!cCap.front) {
					return {
						ok: false, code: 'INCOMPATIBLE_FRONT', branch: branchId, offendingNode: cn.uid,
						offendingLocator: cur,
						path: seq.map(function(l) { return nodeMap[String(l)].uid; }), cycle: [], hopCount: seq.length, warnings: [],
						reason: '前置代理节点 ' + nodeLabel(cur) + ' 协议不支持作为前置（分支：' + branchId + '）'
					};
				}
				if (requiresUdpFront) {
					if (!cCap.udp) {
						return {
							ok: false, code: 'FRONT_NO_UDP', branch: branchId, offendingNode: cn.uid,
							offendingLocator: cur,
							path: seq.map(function(l) { return nodeMap[String(l)].uid; }), cycle: [], hopCount: seq.length, warnings: [],
							reason: '当前 L3 载体（' + (ln.l3Proto === 'masque' ? 'MASQUE/H3' : 'WireGuard') + '）需要前置支持 UDP，但节点 ' + nodeLabel(cur) + ' 不支持 UDP（分支：' + branchId + '）'
						};
					}
					if (cn.type === 0) {
						warnings.push({
							field: 'dialer_proxy',
							code: 'FRONT_SS_NATIVE_UDP',
							branch: branchId,
							nodeUid: cn.uid,
							message: '规则 D3 提示：前置节点 ' + nodeLabel(cur) + ' 为 Shadowsocks，请确认对端已开启 UDP 转发，否则 ' + (ln.l3Proto === 'masque' ? 'MASQUE/H3' : 'WireGuard') + ' 握手将超时。'
						});
					}
				}
				if (isLandingL3 && cn.v2rayMux) {
					warnings.push({
						field: 'dialer_proxy',
						code: 'FRONT_MUX_HOL',
						branch: branchId,
						nodeUid: cn.uid,
						message: '前置节点 ' + nodeLabel(cur) + ' 开启了 VMess Mux，承载 L3 隧道可能导致队头阻塞（HOL），建议关闭 Mux。'
					});
				}
				seq.push(cur);
				if (seq.length > maxHops) {
					var depthPath = seq.map(function(l) { return nodeMap[String(l)].uid; });
					return {
						ok: false,
						code: 'CHAIN_DEPTH',
						branch: branchId,
						offendingNode: cn.uid,
						offendingLocator: cur,
						path: depthPath,
						cycle: [],
						hopCount: seq.length,
						maxHops: maxHops,
						warnings: [],
						reason: '前置链路跳数超限（第 ' + String(seq.length) + ' 跳 > 上限 ' + String(maxHops) + ' 跳）：节点 ' + nodeLabel(cur) + '，分支 ' + branchId
					};
				}
				if (cn.dialerUnresolved) {
					return {
						ok: false, code: 'FRONT_UNRESOLVED', branch: branchId, offendingNode: cn.uid,
						offendingLocator: cur, path: seq.map(function(l) { return nodeMap[String(l)].uid; }),
						cycle: [], hopCount: seq.length, warnings: [],
						reason: '前置节点 ' + nodeLabel(cur) + ' 的下游前置代理' + (cn.dialerName ? ('「' + cn.dialerName + '」') : '') + '已失效或无法解析（分支：' + branchId + '）'
					};
				}
				var nextDp = resolveDialerLoc(cn.dialerRaw);
				if (nextDp.invalid) {
					return {
						ok: false, code: 'INVALID_FRONT_TARGET', branch: branchId, offendingNode: cn.uid,
						offendingLocator: cur, path: seq.map(function(l) { return nodeMap[String(l)].uid; }),
						cycle: [], hopCount: seq.length, warnings: [], reason: '前置节点 ' + nodeLabel(cur) + ' 的下游前置参数无效'
					};
				}
				if (nextDp.stop) break;
				cur = nextDp.loc;
			}
			if (isLandingL3 && seq.length > 1) {
				if (ln.type === 10 && ln.l3Proto !== 'masque' && ln.wgMtu > 1280) {
					warnings.push({
						field: 'wg_mtu',
						code: 'WG_CHAIN_MTU',
						branch: branchId,
						message: '链式 WireGuard 建议将 MTU 设为 1280（当前 ' + String(ln.wgMtu) + '），以避免外层封装分片降速。'
					});
				}
				if (ln.type === 10 && ln.hasFinalmask) {
					warnings.push({
						field: 'wg_fm_mode',
						code: 'L3_CHAIN_FM_SKIPPED',
						branch: branchId,
						message: '链式模式下 FinalMask UDP 伪装将自动跳过，仅在直连时生效。'
					});
				}
			}
			return {
				ok: true, code: null, branch: branchId, offendingNode: null,
				path: seq.slice().reverse().map(function(l) { return nodeMap[String(l)].uid; }),
				hopsFromLanding: seq.map(function(l) { return nodeMap[String(l)].uid; }),
				cycle: [], hopCount: seq.length, warnings: warnings, reason: null
			};
		}

		// 1. Validate candidate's own node chain from landing
		var selfBranch = 'node:' + candUid;
		var ownCheck = walkFromLanding(candLoc, '', selfBranch);
		if (!ownCheck.ok) return ownCheck;

		// 2. Validate every other node whose dialer chain reaches candidate (inherited chain depth / indirect cycle!)
		var locKeys = Object.keys(nodeMap);
		for (var li = 0; li < locKeys.length; li++) {
			var ol = parseInt(locKeys[li], 10);
			if (ol === candLoc) continue;
			var nChk = walkFromLanding(ol, '', 'node:' + nodeMap[locKeys[li]].uid);
			if (!nChk.ok && (nChk.path.indexOf(candUid) !== -1 || nChk.cycle.indexOf(candUid) !== -1 || nChk.offendingNode === candUid)) {
				return nChk;
			}
		}

		// 3. Validate EVERY shunt branch (fixed, follow, AND inherit!) with inherited + explicit front from landing!
		var refsList = (view && Array.isArray(view.refs)) ? view.refs : [];
		var frontsMap = (view && isObj(view.fronts)) ? view.fronts : {};
		var refByKey = {};
		var sysRef = null;
		for (var rki = 0; rki < refsList.length; rki++) {
			var rkRef = refsList[rki];
			refByKey[rkRef.owner + '|' + rkRef.role + '|' + rkRef.family] = rkRef;
			if (rkRef.role === 'system' && rkRef.owner === 'sys') sysRef = rkRef;
		}
		function resolveBranchLandingLoc(refObj, depth) {
			if (!refObj || depth > 6) return null;
			if (refObj.binding === 'fixed') return refObj.locator;
			if (refObj.binding === 'follow') {
				if (sysRef && sysRef !== refObj) return resolveBranchLandingLoc(sysRef, depth + 1);
				return null;
			}
			if (refObj.binding === 'inherit') {
				if (refObj.family === '6') {
					var r4 = refByKey[refObj.owner + '|' + refObj.role + '|4'];
					if (r4 && r4 !== refObj) return resolveBranchLandingLoc(r4, depth + 1);
				}
				if (sysRef && sysRef !== refObj) return resolveBranchLandingLoc(sysRef, depth + 1);
			}
			return null;
		}
		function resolveExplicitFrontForRef(refObj) {
			if (!refObj) return '';
			if (refObj.front === 'none') return 'NONE';
			if (refObj.front === 'fixed') {
				if (refObj.frontUid && own(uidToLoc, refObj.frontUid)) return String(uidToLoc[refObj.frontUid]);
				var fm = frontsMap[refObj.owner + '|' + refObj.role + '|' + refObj.family];
				if (fm && fm.loc !== null && fm.loc !== undefined) return String(fm.loc);
			}
			if (refObj.front === 'inherit' && refObj.role === 'service' && refObj.family === '6' && refObj.binding === 'inherit') {
				var r4f = refByKey[refObj.owner + '|' + refObj.role + '|4'];
				if (r4f && (r4f.front === 'fixed' || r4f.front === 'none')) return resolveExplicitFrontForRef(r4f);
			}
			return '';
		}
		for (var ri = 0; ri < refsList.length; ri++) {
			var r = refsList[ri];
			var targetLoc = resolveBranchLandingLoc(r, 0);
			if (targetLoc === null || targetLoc === undefined || !own(nodeMap, String(targetLoc))) continue;
			var branchKey = r.owner + ':' + r.role + ':' + r.family;
			var expFirst = resolveExplicitFrontForRef(r);
			var bChk = walkFromLanding(targetLoc, expFirst, branchKey);
			if (!bChk.ok) {
				var touchesCand = targetLoc === candLoc ||
					(bChk.path && bChk.path.indexOf(candUid) !== -1) ||
					(bChk.cycle && bChk.cycle.indexOf(candUid) !== -1) ||
					bChk.offendingNode === candUid;
				if (touchesCand) return bChk;
			}
		}

		return ownCheck;
	}

	/* List eligible front proxy options for dropdown (always excludes self, incompatible protocols, & D2 L3 tunnels!) */
	function listEligibleFrontOptions(parsed, excludeLoc, excludeUid, edition, anytlsUdp) {
		var opts = [{value: '', label: '不使用（直连）', uid: null, locator: null}];
		for (var i = 0; i < (parsed.nodes || []).length; i++) {
			var n = parsed.nodes[i];
			if (excludeLoc !== null && excludeLoc !== undefined && n.locator === excludeLoc) continue;
			if (excludeUid && n.uid === excludeUid) continue;
			if (n.state !== 'ready') continue;
			var cap = getProtocolCapability(n.type, edition, {ss_obfs: n._doc && n._doc.ss_obfs, anytlsUdp: anytlsUdp});
			if (!cap.front) continue;
			if (detectCustomL3ProtoFromDoc(n._doc)) continue;
			opts.push({
				value: String(n.locator),
				label: '#' + String(n.locator) + ' ' + n.name + ' [' + cap.shortName + ' · ' + n.uid + ']',
				uid: n.uid,
				locator: n.locator
			});
		}
		return opts;
	}

	/* Real #89 / #106 impact precheck using Fss4Refs.computeRefsPlanModel (NEVER fabricates verified loadedEvidence!) */
	function runRefsImpactPrecheck(ctx, opts) {
		opts = opts || {};
		var savedView = ctx.savedView;
		var loadedView = ctx.loadedView || null;
		var loadedEvidence = ctx.loadedEvidence || null;
		var loadedKvDigest = ctx.loadedKvDigest || null;
		var epoch = isObj(ctx.epoch) ? deepClone(ctx.epoch) : {
			bootId: 'B1', wanEpoch: 1, runEpoch: 1,
			savedRevision: 1, loadedRevision: loadedEvidence && loadedEvidence.verified === true ? 1 : null,
			resourceDigest: 'rules0', capabilityDigest: 'cap0'
		};
		var op = opts.op || 'subscription.refresh';
		var subjects = Array.isArray(opts.subjects) ? opts.subjects.slice() : [];
		var nextEdition = opts.nextEdition !== undefined ? opts.nextEdition : null;
		var nodeOverrides = isObj(opts.nodeOverrides) ? opts.nodeOverrides : {};
		var sim = isObj(opts.sim) ? deepClone(opts.sim) : {};
		if (Object.keys(nodeOverrides).length > 0) {
			sim.nodeOverrides = extendObj({}, sim.nodeOverrides || {}, nodeOverrides);
		}
		if (op === 'subscription.refresh' && !isObj(sim.refreshResult)) {
			// Use status:'unchanged' so refreshPlan adds zero spurious AMBIGUOUS issues on local/manual nodes
			// while sim.nodeOverrides still triggers draft capability evaluation in Fss4Refs.computeRefsPlanModel.
			sim.refreshResult = {
				status: 'unchanged',
				profile: subjects[0] || 'local'
			};
		}

		// STRICT: never fabricate verified loadedEvidence!
		var loadedBlock = {
			kvProvided: Boolean(loadedView !== null),
			view: loadedView,
			evidence: loadedEvidence,
			kvDigest: loadedKvDigest
		};

		var modelIn = {
			req: {
				snapshotId: ctx.snapshotId || 'S0',
				epoch: epoch,
				op: op,
				subjects: subjects,
				candidateId: opts.candidateId !== undefined ? opts.candidateId : null,
				nextEdition: nextEdition,
				draftRefs: Array.isArray(opts.draftRefs) ? opts.draftRefs : []
			},
			saved: savedView,
			loaded: loadedBlock,
			roleBindings: isObj(ctx.roleBindings) ? ctx.roleBindings : {},
			metaUidMap: Array.isArray(ctx.metaUidMap) ? ctx.metaUidMap : [],
			edition: ctx.edition || 'full',
			anytlsUdp: ctx.anytlsUdp || '0',
			hasKvPatch: false,
			sim: sim
		};

		var plan = (Refs && typeof Refs.computeRefsPlanModel === 'function')
			? Refs.computeRefsPlanModel(modelIn)
			: {allowed: false, impacts: [], losses: [], issues: [{code: 'REFS_MODULE_UNAVAILABLE', path: 'refs', retry: 'preview', writes: 0, requestId: null, expected: null, observed: null}], requiresConfirm: false};

		var loadedUnknown = false;
		var hasCapLoss = false;
		var hasActiveUnsupported = false;
		var quarantined = [];
		var affectedPaths = [];
		var impacts = Array.isArray(plan.impacts) ? plan.impacts : [];
		var losses = Array.isArray(plan.losses) ? plan.losses : [];
		var issues = Array.isArray(plan.issues) ? plan.issues : [];

		for (var i = 0; i < impacts.length; i++) {
			var im = impacts[i];
			if (im.view === 'loaded' && im.status === 'unknown') loadedUnknown = true;
			if (im.reason === 'CAPABILITY_LOSS') hasCapLoss = true;
			if (im.reason === 'ACTIVE_UNSUPPORTED') hasActiveUnsupported = true;
			if (im.reason === 'QUARANTINE_FULL_ONLY') quarantined.push(im);
			if (im.role !== 'node' && im.owner !== 'loaded') {
				affectedPaths.push({
					view: im.view, owner: im.owner, role: im.role, family: im.family,
					path: im.path, status: im.status, reason: im.reason
				});
			}
		}
		for (var j = 0; j < issues.length; j++) {
			if (issues[j].code === 'CAPABILITY_LOSS') hasCapLoss = true;
			if (issues[j].code === 'ACTIVE_UNSUPPORTED') hasActiveUnsupported = true;
			if (issues[j].path === 'loaded') loadedUnknown = true;
		}

		return {
			op: op,
			allowed: Boolean(plan.allowed),
			requiresConfirm: Boolean(plan.requiresConfirm),
			impacts: impacts,
			losses: losses,
			issues: issues,
			affectedPaths: affectedPaths,
			quarantined: quarantined,
			loadedUnknown: loadedUnknown,
			hasCapabilityLoss: hasCapLoss,
			hasActiveUnsupported: hasActiveUnsupported,
			repairRequired: hasCapLoss || hasActiveUnsupported,
			useFirstNodeFallback: false
		};
	}

	function parseUriQuery(qs) {
		var out = {};
		if (!qs) return out;
		var parts = String(qs).split('&');
		for (var i = 0; i < parts.length; i++) {
			if (!parts[i]) continue;
			var eq = parts[i].indexOf('=');
			var k = eq === -1 ? parts[i] : parts[i].slice(0, eq);
			var v = eq === -1 ? '' : parts[i].slice(eq + 1);
			try { k = decodeURIComponent(k); } catch (e1) {}
			try { v = decodeURIComponent(v); } catch (e2) {}
			if (k) out[k] = v;
		}
		return out;
	}

	function parseAuthorityHostPort(authority) {
		var s = nstr(authority);
		if (s.charAt(0) === '[') {
			var rb = s.indexOf(']');
			if (rb !== -1) {
				var rest = s.slice(rb + 1);
				return {host: s.slice(1, rb), port: rest.charAt(0) === ':' ? rest.slice(1) : ''};
			}
		}
		var firstColon = s.indexOf(':');
		var lastColon = s.lastIndexOf(':');
		if (firstColon !== -1 && firstColon === lastColon) return {host: s.slice(0, lastColon), port: s.slice(lastColon + 1)};
		return {host: s, port: ''};
	}

	function parseHy2ShareUri(uri) {
		var s = trimStr(uri);
		var m = /^(?:hysteria2|hy2):\/\/([^@#?\/]+)@([^\/?#]+)(?:\/[^?#]*)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(s);
		if (!m) return null;
		var hp = parseAuthorityHostPort(m[2]);
		var q = parseUriQuery(m[3] || '');
		var portSpecRaw = q.mport || hp.port || '443';
		var normPort = normalizeHy2PortSpec(portSpecRaw);
		if (!normPort.ok) return null;
		var obfsLow = trimStr(q.obfs || '').toLowerCase();
		var obfsFlag = (obfsLow === 'salamander' || obfsLow === '1') ? '1' : '0';
		return {
			hy2_server: hp.host,
			hy2_port: normPort.normalized,
			hy2_obfs: obfsFlag,
			hy2_obfs_pass_present: obfsFlag === '1' && Boolean(q['obfs-password']),
			hy2_sni: trimStr(q.sni || ''),
			hy2_ai: (q.insecure === '1' || q.insecure === 'true') ? '1' : '',
			hy2_pcs: trimStr(q.pinSHA256 || '')
		};
	}

	function parseSsShareUri(uri) {
		var s = trimStr(uri);
		var m = /^ss:\/\/([^@#?\/]+)@([^\/?#]+)(?:\/)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(s);
		if (!m) return null;
		var hp = parseAuthorityHostPort(m[2]);
		var q = parseUriQuery(m[3] || '');
		var plugin = nstr(q.plugin || '');
		var ssObfs = '0';
		var ssObfsHost = '';
		if (plugin) {
			var pm = /obfs=([a-z0-9_-]+)/i.exec(plugin);
			if (pm) ssObfs = pm[1].toLowerCase();
			var hm = /obfs-host=([^;]+)/i.exec(plugin);
			if (hm) ssObfsHost = hm[1];
		}
		return {server: hp.host, port: hp.port, ss_obfs: ssObfs, ss_obfs_host: ssObfsHost};
	}

	function parseVlessShareUri(uri) {
		var s = trimStr(uri);
		var m = /^vless:\/\/([^@#?\/]+)@([^\/?#]+)(?:\/)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(s);
		if (!m) return null;
		var hp = parseAuthorityHostPort(m[2]);
		var q = parseUriQuery(m[3] || '');
		var alpnList = q.alpn ? q.alpn.split(',').map(function(x) { return trimStr(x).toLowerCase(); }).filter(function(x) { return !!x; }) : [];
		return {
			server: hp.host,
			port: hp.port,
			xray_network: trimStr(q.type || 'tcp').toLowerCase(),
			xray_xhttp_mode: trimStr(q.mode || ''),
			xray_network_security: trimStr(q.security || 'none').toLowerCase(),
			xray_network_security_sni: trimStr(q.sni || ''),
			xray_network_security_ai: (q.allowInsecure === '1' || q.allowInsecure === 'true') ? '1' : '',
			alpn: alpnList
		};
	}

	function parseAnytlsShareUri(uri) {
		var s = trimStr(uri);
		var m = /^anytls:\/\/([^@#?\/]+)@([^\/?#]+)(?:\/)?(?:\?([^#]*))?(?:#(.*))?$/i.exec(s);
		if (!m) return null;
		var hp = parseAuthorityHostPort(m[2]);
		var q = parseUriQuery(m[3] || '');
		return {
			anytls_server: hp.host,
			anytls_port: hp.port || '443',
			anytls_sni: trimStr(q.sni || ''),
			anytls_ai: (q.insecure === '1' || q.insecure === 'true') ? '1' : ''
		};
	}

	/* Consistent 5-path / 3-config projection helper for SS HTTP, SS TLS, XHTTP downlink, Hy2 port+obfs, AnyTLS */
	function projectNodeConfigs(doc, opts) {
		opts = opts || {};
		var d = deepClone(isObj(doc) ? doc : {});
		var tn = normType(d.type);
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var anytlsUdp = (opts.anytlsUdp === true || String(opts.anytlsUdp || '') === '1') ? '1' : '0';
		var cap = getProtocolCapability(tn, edition, extendObj({}, d, {anytlsUdp: anytlsUdp}));
		var readback = deepClone(d);
		var webtest = {protocol: cap.shortName, runnable: cap.run, shuntEligible: cap.shunt, udp: cap.udp, mode: trimStr(d.mode || '2'), warnings: []};
		var runtime = {protocol: cap.shortName, runnable: cap.run, shuntEligible: cap.shunt, udp: cap.udp, localUdpDnsRelay: cap.localUdpDnsRelay, mode: trimStr(d.mode || '2'), warnings: []};
		var shareUri = null;
		var importParsed = null;

		if (tn === 0) {
			var obfs = trimStr(d.ss_obfs || '0');
			var obfsHost = obfs !== '0' ? trimStr(d.ss_obfs_host || '') : '';
			readback.ss_obfs = obfs;
			readback.ss_obfs_host = obfsHost;
			webtest.ssObfs = obfs;
			webtest.ssObfsHost = obfsHost;
			webtest.engine = obfs === 'tls' ? 'ss-local+obfs-local' : 'xray';
			webtest.shuntEligible = obfs !== 'tls';
			runtime.ssObfs = obfs;
			runtime.ssObfsHost = obfsHost;
			runtime.engine = webtest.engine;
			runtime.shuntEligible = obfs !== 'tls';
			if (d.server && d.port && d.method && d.password) {
				var ssHost = nstr(d.server).indexOf(':') !== -1 && nstr(d.server).indexOf('[') === -1 ? ('[' + d.server + ']') : nstr(d.server);
				var ssCred = b64EncodeUtf8(nstr(d.method) + ':' + nstr(d.password));
				var ssPlugin = (obfs === 'http' || obfs === 'tls') ? ('?plugin=' + encodeURIComponent('obfs-local;obfs=' + obfs + (obfsHost ? (';obfs-host=' + obfsHost) : ''))) : '';
				shareUri = 'ss://' + ssCred + '@' + ssHost + ':' + nstr(d.port) + '/' + ssPlugin + (d.name ? ('#' + encodeURIComponent(d.name)) : '');
				importParsed = parseSsShareUri(shareUri);
			}
		} else if (tn === 4) {
			var alpn = normalizeXrayAlpn(d);
			var xhttp = inspectXhttpChannels(d, d.xray_json);
			readback.xray_network_security_alpn_h3 = alpn.h3;
			readback.xray_network_security_alpn_h2 = alpn.h2;
			readback.xray_network_security_alpn_http = alpn.http;
			readback.xhttp = xhttp;
			webtest.alpn = alpn.list;
			webtest.xhttp = xhttp;
			runtime.alpn = alpn.list;
			runtime.xhttp = xhttp;
			if (String(d.xray_use_json || '') !== '1' && d.server && d.port && d.xray_uuid) {
				var xq = ['encryption=' + encodeURIComponent(d.xray_encryption || 'none'), 'type=' + encodeURIComponent(d.xray_network || 'tcp'), 'security=' + encodeURIComponent(d.xray_network_security || 'none')];
				if (d.xray_xhttp_mode && trimStr(d.xray_network).toLowerCase() === 'xhttp') xq.push('mode=' + encodeURIComponent(d.xray_xhttp_mode));
				if (d.xray_network_security_sni) xq.push('sni=' + encodeURIComponent(d.xray_network_security_sni));
				if (String(d.xray_network_security_ai || '') === '1') xq.push('allowInsecure=1');
				if (alpn.list.length) xq.push('alpn=' + encodeURIComponent(alpn.list.join(',')));
				var vHost = nstr(d.server).indexOf(':') !== -1 && nstr(d.server).indexOf('[') === -1 ? ('[' + d.server + ']') : nstr(d.server);
				shareUri = 'vless://' + encodeURIComponent(d.xray_uuid) + '@' + vHost + ':' + nstr(d.port) + '?' + xq.join('&') + (d.name ? ('#' + encodeURIComponent(d.name)) : '');
				importParsed = parseVlessShareUri(shareUri);
			}
		} else if (tn === 8) {
			var hp = normalizeHy2PortSpec(d.hy2_port);
			if (!hp.ok) {
				return {ok: false, code: hp.code, reason: hp.reason, readback: null, webtest: null, runtime: null, shareUriRedacted: null, shareUriValid: false, importParsed: null};
			}
			var obfsVal = trimStr(d.hy2_obfs || '0');
			var obfsEnabled = obfsVal === '1' || obfsVal === 'salamander';
			readback.hy2_port = hp.normalized;
			readback.hy2_obfs = obfsEnabled ? '1' : '0';
			webtest.port = hp.firstPort;
			webtest.portHopping = hp.isHopping ? hp.normalized : '';
			webtest.obfs = obfsEnabled ? 'salamander' : '';
			webtest.obfsPassPresent = obfsEnabled && Boolean(d.hy2_obfs_pass);
			webtest.congestion = trimStr(d.hy2_cg || 'brutal');
			webtest.allowInsecure = String(d.hy2_ai || '') === '1';
			runtime.port = hp.firstPort;
			runtime.portHopping = webtest.portHopping;
			runtime.obfs = webtest.obfs;
			runtime.obfsPassPresent = webtest.obfsPassPresent;
			runtime.congestion = webtest.congestion;
			runtime.allowInsecure = webtest.allowInsecure;
			if (d.hy2_server && d.hy2_pass) {
				var q = [];
				if (hp.isHopping) q.push('mport=' + encodeURIComponent(hp.normalized));
				if (obfsEnabled) {
					q.push('obfs=salamander');
					if (d.hy2_obfs_pass) q.push('obfs-password=' + encodeURIComponent(d.hy2_obfs_pass));
				}
				if (d.hy2_sni) q.push('sni=' + encodeURIComponent(d.hy2_sni));
				if (String(d.hy2_ai || '') === '1') q.push('insecure=1');
				if (d.hy2_pcs) q.push('pinSHA256=' + encodeURIComponent(d.hy2_pcs));
				var hostF = nstr(d.hy2_server).indexOf(':') !== -1 && nstr(d.hy2_server).indexOf('[') === -1 ? ('[' + d.hy2_server + ']') : nstr(d.hy2_server);
				shareUri = 'hysteria2://' + encodeURIComponent(d.hy2_pass) + '@' + hostF + (hp.firstPort !== 443 ? (':' + String(hp.firstPort)) : '') + '/' + (q.length ? ('?' + q.join('&')) : '') + (d.name ? ('#' + encodeURIComponent(d.name)) : '');
				// Real export -> import parse of the generated shareUri string!
				importParsed = parseHy2ShareUri(shareUri);
			}
		} else if (tn === 9) {
			var atAi = String(d.anytls_ai || '') === '1';
			readback.anytls_udp_effective = cap.udp;
			readback.anytls_ai = atAi ? '1' : '';
			webtest.anytlsUdpEffective = cap.udp;
			webtest.anytlsVersionIgnored = true;
			webtest.sni = trimStr(d.anytls_sni || '');
			webtest.allowInsecure = atAi;
			runtime.anytlsUdpEffective = cap.udp;
			runtime.localUdpDnsRelay = false;
			runtime.anytlsVersionIgnored = true;
			runtime.sni = webtest.sni;
			runtime.allowInsecure = atAi;
			if (d.anytls_server && d.anytls_pass) {
				var aq = [];
				if (d.anytls_sni) aq.push('sni=' + encodeURIComponent(d.anytls_sni));
				if (atAi) aq.push('insecure=1');
				var aHost = nstr(d.anytls_server).indexOf(':') !== -1 && nstr(d.anytls_server).indexOf('[') === -1 ? ('[' + d.anytls_server + ']') : nstr(d.anytls_server);
				shareUri = 'anytls://' + encodeURIComponent(d.anytls_pass) + '@' + aHost + ':' + nstr(d.anytls_port || '443') + '/' + (aq.length ? ('?' + aq.join('&')) : '') + (d.name ? ('#' + encodeURIComponent(d.name)) : '');
				importParsed = parseAnytlsShareUri(shareUri);
			}
		}

		var secretsLocal = [];
		for (var si = 0; si < ALL_FIELDS.length; si++) {
			var sf = ALL_FIELDS[si];
			if (sf.sensitive && d[sf.canonical]) secretsLocal.push(nstr(d[sf.canonical]));
		}
		return {
			ok: true,
			code: null,
			reason: null,
			capabilities: cap,
			readback: sanitizeForLog(readback, secretsLocal),
			webtest: sanitizeForLog(webtest, secretsLocal),
			runtime: sanitizeForLog(runtime, secretsLocal),
			shareUriRedacted: shareUri ? '[REDACTED]' : null,
			shareUriValid: Boolean(shareUri),
			importParsed: sanitizeForLog(importParsed, secretsLocal)
		};
	}

	/* Create stateful Unified Node Editor Store */
	function createNodeEditorStore(opts) {
		opts = isObj(opts) ? opts : {};
		var edition = opts.edition === 'lite' ? 'lite' : 'full';
		var baseKv = deepClone(isObj(opts.kv) ? opts.kv : {});
		var anytlsUdp = (opts.anytlsUdp === true || String(opts.anytlsUdp || baseKv.ss_basic_anytls_udp || '') === '1') ? '1' : '0';
		var parsed = parseStoredNodes(baseKv, {
			edition: edition,
			schema: opts.schema,
			anytlsUdp: anytlsUdp,
			metaRaw: opts.metaRaw
		});
		var savedView = buildRefsViewFromKv(baseKv, parsed);
		var loadedKv = isObj(opts.loadedKv) ? deepClone(opts.loadedKv) : null;
		var loadedParsed = loadedKv ? parseStoredNodes(loadedKv, {edition: edition, schema: opts.schema, anytlsUdp: anytlsUdp, metaRaw: opts.metaRaw}) : null;
		var loadedView = loadedParsed ? buildRefsViewFromKv(loadedKv, loadedParsed) : null;
		var loadedEvidence = isObj(opts.loadedEvidence) ? deepClone(opts.loadedEvidence) : null;
		var loadedKvDigest = opts.loadedKvDigest || (loadedKv && Roles && typeof Roles.storageDigestOf === 'function' ? Roles.storageDigestOf(loadedKv) : null);
		var epoch = isObj(opts.epoch) ? deepClone(opts.epoch) : {
			bootId: 'B1', wanEpoch: 1, runEpoch: 1,
			savedRevision: 1, loadedRevision: loadedEvidence && loadedEvidence.verified === true ? 1 : null,
			resourceDigest: 'rules0', capabilityDigest: 'cap0'
		};
		var roleBindings = isObj(opts.roleBindings) ? deepClone(opts.roleBindings) : {};
		var metaUidMap = Array.isArray(opts.metaUidMap) ? deepClone(opts.metaUidMap) : [];
		var draftSession = opts.draftSession || null;
		var onNavigate = typeof opts.onNavigate === 'function' ? opts.onNavigate : null;
		var extraSecrets = Array.isArray(opts.secrets) ? opts.secrets.slice() : [];

		// Editor session state (STRICTLY NO nodes[0] auto-selection!)
		var mode = 'empty'; // 'empty' | 'add' | 'edit' | 'not_found'
		var currentUid = null;
		var currentLocator = null;
		var currentNodeRecord = null;
		var notFoundTarget = null;
		var continueAdd = false;
		var saveAsCopyChoice = false;
		var migrateRolesOnCopy = false; // Default FALSE per #96!

		// Local snapshot + uncommitted draft + private secret vault (NEVER leaked in VM/diffs/logs!)
		var localSnapshot = null; // {fields, preservedHidden, secretFingerprints}
		var currentBaselineDoc = null; // tracks latest committed baseline doc for edit merges
		var draftFields = createBlankNodeDraft(4);
		var preservedHidden = {};
		var secretVaultBaseline = {}; // real stored secrets from DBus
		var secretVaultDraft = {}; // current real secrets in editor
		var secretModified = {}; // canonical -> boolean
		var decodeAudit = {};

		var stagedNodes = Array.isArray(opts.initialStagedNodes) ? deepClone(opts.initialStagedNodes) : [];
		var lastValidation = null;
		var lastNotice = null;
		var nextTempId = stagedNodes.length + 1;
		var stagedSeq = stagedNodes.length;
		/* This private cache never enters getStagedNodes(), the VM or #82.
		 * Keep the original baseline separate from the latest cancel point. */
		var stagedEdits = opts.stagedEdits || Object.create(null);
		stagedNodes.forEach(function(entry) {
			var seq = /^node_draft_(\d+)$/.exec(entry.stagedId);
			if (seq) stagedSeq = Math.max(stagedSeq, Number(seq[1]));
		});
		nextTempId = stagedSeq + 1;
		function stagedIndex(uid, locator) {
			for (var i = 0; i < stagedNodes.length; i++) {
				var e = stagedNodes[i];
				if (e.op === 'edit' && e.uid === uid && e.locator === locator) return i;
			}
			return -1;
		}

		function collectActiveSecrets() {
			var list = extraSecrets.slice();
			var k;
			for (k in secretVaultBaseline) {
				if (own(secretVaultBaseline, k) && secretVaultBaseline[k] && list.indexOf(secretVaultBaseline[k]) === -1) {
					list.push(secretVaultBaseline[k]);
				}
			}
			for (k in secretVaultDraft) {
				if (own(secretVaultDraft, k) && secretVaultDraft[k] && list.indexOf(secretVaultDraft[k]) === -1) {
					list.push(secretVaultDraft[k]);
				}
			}
			return list;
		}

		function computeNextLocator() {
			var maxL = 0;
			for (var i = 0; i < parsed.nodes.length; i++) {
				if (parsed.nodes[i].locator > maxL) maxL = parsed.nodes[i].locator;
			}
			for (var j = 0; j < stagedNodes.length; j++) {
				if (stagedNodes[j].locator > maxL) maxL = stagedNodes[j].locator;
			}
			var fromKv = posLoc(baseKv.fss_node_next_id);
			if (fromKv !== null && fromKv > maxL) return fromKv;
			return maxL + 1;
		}

		function resetDraftState(protoType) {
			var t = normType(protoType);
			if (t === null || !own(PROTOCOLS, String(t))) t = 4;
			if (edition === 'lite' && includes(FULL_ONLY_TYPES, t)) t = 4;
			draftFields = createBlankNodeDraft(t);
			preservedHidden = {};
			secretVaultBaseline = {};
			secretVaultDraft = {};
			secretModified = {};
			decodeAudit = {};
			for (var i = 0; i < ALL_FIELDS.length; i++) {
				if (ALL_FIELDS[i].sensitive) {
					secretVaultBaseline[ALL_FIELDS[i].canonical] = '';
					secretVaultDraft[ALL_FIELDS[i].canonical] = '';
					secretModified[ALL_FIELDS[i].canonical] = false;
				}
			}
			localSnapshot = {
				mode: 'add',
				fields: deepClone(draftFields),
				preservedHidden: {},
				secrets: deepClone(secretVaultBaseline)
			};
			saveAsCopyChoice = false;
			migrateRolesOnCopy = false;
			lastValidation = null;
		}

		function openAdd(protoType) {
			var t = normType(protoType);
			if (t === null) t = 4;
			if (edition === 'lite' && includes(FULL_ONLY_TYPES, t)) {
				lastNotice = {level: 'warn', text: PROTOCOLS[String(t)].name + ' 为 Full 专属协议，Lite 不可新增该协议节点。'};
				return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: lastNotice.text};
			}
			mode = 'add';
			currentUid = null;
			currentLocator = null;
			currentNodeRecord = null;
			currentBaselineDoc = null;
			notFoundTarget = null;
			resetDraftState(t);
			lastNotice = null;
			return {ok: true, mode: 'add', type: String(t)};
		}

		function findNodeRecord(target) {
			if (!target) return null;
			if (isObj(target)) {
				var tl = posLoc(target.locator);
				/* A recycled locator cannot stand in for a missing or different UID.
				 * Keep locator-only links for the legacy editor. */
				if (target.uid !== undefined && target.uid !== null) {
					if (typeof target.uid !== 'string' || !target.uid || !own(parsed.byUid, target.uid)) return null;
					var matched = parsed.byUid[target.uid];
					if (target.locator !== undefined && target.locator !== null && matched.locator !== tl) return null;
					return matched;
				}
				if (tl !== null && own(parsed.byLoc, String(tl))) return parsed.byLoc[String(tl)];
				return null;
			}
			var s = trimStr(target);
			if (own(parsed.byUid, s)) return parsed.byUid[s];
			var pl = posLoc(s);
			if (pl !== null && own(parsed.byLoc, String(pl))) return parsed.byLoc[String(pl)];
			return null;
		}

		function openEdit(target) {
			var rec = findNodeRecord(target);
			if (!rec) {
				mode = 'not_found';
				currentUid = null;
				currentLocator = null;
				currentNodeRecord = null;
				currentBaselineDoc = null;
				resetDraftState(4);
				localSnapshot = null;
				notFoundTarget = isObj(target) ? (target.uid || ('#' + nstr(target.locator))) : nstr(target);
				lastValidation = null;
				lastNotice = {level: 'warn', text: '未找到指定节点（' + notFoundTarget + '），未自动回退到首节点。'};
				return {ok: false, code: 'NODE_NOT_FOUND', target: notFoundTarget, fallbackToFirst: false};
			}
			// Clear previous node transient state completely -> ZERO cross-writing between nodes!
			var idx = stagedIndex(rec.uid, rec.locator);
			var edit = idx < 0 ? null : stagedEdits[stagedNodes[idx].stagedId];
			var hyd = hydrateNodeFields(rec, parsed.schema);
			if (edit && edit.uid === rec.uid && edit.locator === rec.locator) {
				hyd.fields = edit.snapshot.fields;
				hyd.preservedHidden = edit.snapshot.preservedHidden;
				hyd.secrets = edit.snapshot.secrets;
			} else edit = null;
			mode = 'edit';
			currentUid = rec.uid;
			currentLocator = rec.locator;
			currentNodeRecord = rec;
			currentBaselineDoc = deepClone(edit ? edit.doc : (isObj(rec._doc) ? rec._doc : {}));
			notFoundTarget = null;
			continueAdd = false; // Never active in edit mode!
			saveAsCopyChoice = false;
			migrateRolesOnCopy = false;
			draftFields = deepClone(hyd.fields);
			preservedHidden = deepClone(hyd.preservedHidden);
			secretVaultBaseline = deepClone(hyd.secrets);
			secretVaultDraft = deepClone(hyd.secrets);
			secretModified = {};
			Object.keys(secretVaultBaseline).forEach(function(k) { secretModified[k] = false; });
			decodeAudit = deepClone(hyd.decodeAudit);
			localSnapshot = {
				mode: 'edit',
				uid: rec.uid,
				locator: rec.locator,
				fields: deepClone(hyd.fields),
				preservedHidden: deepClone(hyd.preservedHidden),
				secrets: deepClone(hyd.secrets)
			};
			lastValidation = null;
			lastNotice = rec.capabilities.unsupportedInLite
				? {level: 'warn', text: rec.capabilities.limitation}
				: null;
			return {ok: true, mode: 'edit', uid: rec.uid, locator: rec.locator, decodeAudit: deepClone(decodeAudit)};
		}

		function switchNode(target) {
			return openEdit(target);
		}

		function setProtocol(protoType) {
			if (mode === 'empty' || mode === 'not_found') return openAdd(protoType);
			var tn = normType(protoType);
			if (tn === null || !own(PROTOCOLS, String(tn))) {
				return {ok: false, code: 'INVALID_PROTOCOL', reason: '未知协议类型'};
			}
			if (edition === 'lite' && includes(FULL_ONLY_TYPES, tn)) {
				return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: PROTOCOLS[String(tn)].name + ' 为 Full 专属协议，当前 Lite 不支持切换到该协议'};
			}
			if (mode === 'edit' && currentNodeRecord && currentNodeRecord.capabilities.unsupportedInLite) {
				return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: 'Lite 仅保留 Full 专属节点的休眠资料，不支持就地修改协议'};
			}
			// Switching protocol preserves uncommitted values in draftFields / secretVaultDraft!
			draftFields.type = String(tn);
			lastValidation = null;
			return {ok: true, type: String(tn)};
		}

		function setField(nameOrLegacyId, value) {
			if (mode === 'empty' || mode === 'not_found') {
				return {ok: false, code: 'NO_ACTIVE_NODE', reason: '请先选择节点或点击新增节点'};
			}
			if (mode === 'edit' && currentNodeRecord && currentNodeRecord.capabilities.unsupportedInLite) {
				return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: 'Lite 不允许编辑 Full 专属休眠节点'};
			}
			if (nameOrLegacyId === 'type') return setProtocol(value);
			var canonical = resolveCanonicalField(nameOrLegacyId);
			if (!canonical) {
				return {ok: false, code: 'UNKNOWN_FIELD', reason: '未知字段：' + nstr(nameOrLegacyId)};
			}
			var fd = FIELD_BY_CANONICAL[canonical];
			if (edition === 'lite' && fd.fullOnly) {
				return {ok: false, code: 'UNSUPPORTED_IN_LITE', reason: '字段 ' + canonical + ' 仅 Full 支持'};
			}

			if (canonical === 'mode') {
				var mv = trimStr(value);
				if (mv === '7') {
					return {ok: false, code: 'INVALID_NODE_MODE', reason: '单节点模式不能设为分流模式 7'};
				}
				if (!includes(SINGLE_MODES, mv)) {
					return {ok: false, code: 'INVALID_NODE_MODE', reason: '单节点模式仅支持 1/2/3/5'};
				}
				draftFields.mode = mv;
				lastValidation = null;
				return {ok: true, canonical: canonical, value: mv};
			}

			if (fd.kind === 'checkbox') {
				var on = (value === true || value === 1 || String(value) === '1' || String(value) === 'true');
				draftFields[canonical] = on ? '1' : '';
				// Enforce XHTTP ALPN h3 mutual exclusion immediately when toggled!
				if (canonical === 'xray_network_security_alpn_h3' && on) {
					draftFields.xray_network_security_alpn_h2 = '';
					draftFields.xray_network_security_alpn_http = '';
				} else if ((canonical === 'xray_network_security_alpn_h2' || canonical === 'xray_network_security_alpn_http') && on) {
					draftFields.xray_network_security_alpn_h3 = '';
				}
				lastValidation = null;
				return {ok: true, canonical: canonical, value: draftFields[canonical]};
			}

			if (fd.sensitive) {
				var sv = nstr(value);
				// CRITICAL INVARIANT: Display masks MUST NEVER overwrite real stored secrets!
				if (isDisplayMask(sv)) {
					return {ok: true, canonical: canonical, maskIgnored: true, secretModified: Boolean(secretModified[canonical])};
				}
				// In edit mode, empty string when user has not explicitly cleared keeps existing secret if unchanged
				if (mode === 'edit' && sv === '' && secretVaultBaseline[canonical] && !secretModified[canonical]) {
					return {ok: true, canonical: canonical, unchanged: true, secretModified: false};
				}
				secretVaultDraft[canonical] = sv;
				secretModified[canonical] = sv !== nstr(secretVaultBaseline[canonical]);
				lastValidation = null;
				return {ok: true, canonical: canonical, secretModified: secretModified[canonical]};
			}

			var strVal = nstr(value);
			if (canonical === 'hy2_obfs' && trimStr(strVal) === 'salamander') strVal = '1';
			draftFields[canonical] = strVal;
			// Preserve uncommitted alpn_h3 across network/security switches; normalizeXrayAlpn applies h3 exclusion on effective/submit!
			lastValidation = null;
			return {ok: true, canonical: canonical, value: draftFields[canonical]};
		}

		function setContinueAdd(flag) {
			if (mode !== 'add') {
				continueAdd = false;
				return {ok: false, code: 'ADD_MODE_ONLY', continueAdd: false};
			}
			continueAdd = Boolean(flag);
			return {ok: true, continueAdd: continueAdd};
		}

		function setSaveAsCopyOptions(optsCopy) {
			optsCopy = isObj(optsCopy) ? optsCopy : {};
			if (own(optsCopy, 'saveAsCopy')) saveAsCopyChoice = Boolean(optsCopy.saveAsCopy);
			if (own(optsCopy, 'migrateRoles')) migrateRolesOnCopy = Boolean(optsCopy.migrateRoles);
			return {saveAsCopy: saveAsCopyChoice, migrateRoles: migrateRolesOnCopy};
		}

		/* Compute field-level diff between localSnapshot and current draft (NEVER exposes raw secrets!) */
		function computeLocalDiff(baseline) {
			baseline = baseline || localSnapshot;
			if (!baseline || mode === 'empty' || mode === 'not_found') {
				return {dirty: false, aliasOnly: false, connectionChanged: false, changedFields: [], entries: [], untouched: []};
			}
			var vis = computeFieldVisibility(draftFields, edition, mode);
			var entries = [];
			var changedFields = [];
			var connectionChanged = false;
			var origType = baseline.fields.type;
			var curType = draftFields.type;

			if (mode === 'edit' && curType !== origType) {
				changedFields.push('type');
				connectionChanged = true;
				entries.push({
					field: 'type', label: '协议类型', sensitive: false,
					before: origType, after: curType
				});
			}

			var activeSec = collectActiveSecrets();
			for (var i = 0; i < ALL_FIELDS.length; i++) {
				var fd = ALL_FIELDS[i];
				var k = fd.canonical;
				if (!vis.visible[k] && mode === 'add') continue;
				if (fd.sensitive) {
					var bSec = nstr(baseline.secrets[k]);
					var aSec = nstr(secretVaultDraft[k]);
					if (aSec !== bSec) {
						changedFields.push(k);
						if (fd.isConnectionParam) connectionChanged = true;
						entries.push({
							field: k, label: fd.label, sensitive: true,
							before: bSec ? '[REDACTED]' : '', after: aSec ? '[REDACTED]' : ''
						});
					}
				} else {
					var bVal = nstr(baseline.fields[k]);
					var aVal = nstr(draftFields[k]);
					if (k === 'hy2_port' && vis.visible.hy2_port) {
						var nh = normalizeHy2PortSpec(aVal);
						if (nh.ok) aVal = nh.normalized;
					}
					if (aVal !== bVal) {
						changedFields.push(k);
						if (fd.isConnectionParam) connectionChanged = true;
						entries.push({
							field: k, label: fd.label, sensitive: false,
							before: sanitizeForLog(bVal, activeSec), after: sanitizeForLog(aVal, activeSec)
						});
					}
				}
			}

			var aliasOnly = changedFields.length === 1 && changedFields[0] === 'name';
			var untouched = ['system', 'fallback', 'backup', 'acl', 'ipv6', 'webrtc'];
			if (!changedFields.some(function(f) { return SENSITIVE_FIELDS[f] === true; })) untouched.push('credentials');
			if (changedFields.indexOf('mode') === -1) untouched.push('mode');
			if (!changedFields.some(function(f) { return /_ai$/.test(f); })) untouched.push('allowInsecure');

			return {
				dirty: changedFields.length > 0 || (mode === 'add' && trimStr(draftFields.name) !== ''),
				aliasOnly: aliasOnly,
				connectionChanged: connectionChanged,
				changedFields: changedFields,
				entries: entries,
				untouched: untouched
			};
		}

		function validate(optsVal) {
			optsVal = isObj(optsVal) ? optsVal : {};
			var errors = [];
			var warnings = [];
			if (mode === 'empty' || mode === 'not_found') {
				return {ok: false, errors: [{field: 'context', code: 'NO_ACTIVE_NODE', message: '未选择节点'}], warnings: [], xhttpChannels: null, chainCheck: null, impactPrecheck: null};
			}

			var tn = normType(draftFields.type);
			var cap = getProtocolCapability(tn, edition, {
				ss_obfs: draftFields.ss_obfs,
				v2ray_use_json: draftFields.v2ray_use_json,
				xray_use_json: draftFields.xray_use_json,
				anytlsUdp: anytlsUdp
			});
			var vis = computeFieldVisibility(draftFields, edition, mode);

			if (cap.unsupportedInLite) {
				errors.push({field: 'type', code: 'UNSUPPORTED_IN_LITE', message: cap.limitation});
				lastValidation = {ok: false, errors: errors, warnings: warnings, xhttpChannels: null, chainCheck: null, impactPrecheck: null};
				return lastValidation;
			}
			if (!cap.save) {
				errors.push({field: 'type', code: 'UNSUPPORTED_PROTOCOL', message: '不支持的协议类型：' + nstr(draftFields.type)});
			}

			// 1. Common context checks
			if (!trimStr(draftFields.name)) {
				errors.push({field: 'name', code: 'REQUIRED', message: '节点别名不能为空'});
			}
			if (!includes(SINGLE_MODES, trimStr(draftFields.mode))) {
				errors.push({field: 'mode', code: 'INVALID_NODE_MODE', message: '单节点模式仅支持 1/2/3/5（禁止模式 7）'});
			}

			// 2. Protocol-specific field checks
			if (vis.visible.server && !trimStr(draftFields.server)) {
				errors.push({field: 'server', code: 'REQUIRED', message: '服务器地址不能为空'});
			}
			if (vis.visible.port) {
				var pc = validateSinglePort(draftFields.port);
				if (!pc.ok) errors.push({field: 'port', code: 'INVALID_PORT', message: pc.reason});
			}

			if (tn === 0) {
				var obfs = trimStr(draftFields.ss_obfs || '0');
				if (obfs !== '0' && obfs !== '' && obfs !== 'http' && obfs !== 'tls') {
					errors.push({field: 'ss_obfs', code: 'INVALID_SS_OBFS', message: 'SS 混淆仅支持关闭(0)、http 或 tls'});
				}
				if (!secretVaultDraft.password) {
					errors.push({field: 'password', code: 'REQUIRED', message: 'SS 密码不能为空'});
				}
			} else if (tn === 1) {
				if (!secretVaultDraft.password) {
					errors.push({field: 'password', code: 'REQUIRED', message: 'SSR 密码不能为空'});
				}
			} else if (tn === 3) {
				if (String(draftFields.v2ray_use_json || '') === '1') {
					var vj = validateCustomJson(3, secretVaultDraft.v2ray_json);
					if (!vj.ok) errors.push({field: 'v2ray_json', code: vj.code, message: vj.reason});
				} else {
					if (!secretVaultDraft.v2ray_uuid) {
						errors.push({field: 'v2ray_uuid', code: 'REQUIRED', message: 'VMess 用户 ID (UUID) 不能为空'});
					}
					if (trimStr(draftFields.v2ray_alterid) !== '' && !/^[0-9]+$/.test(trimStr(draftFields.v2ray_alterid))) {
						errors.push({field: 'v2ray_alterid', code: 'INVALID_INT', message: 'AlterId 必须为非负整数'});
					}
					if (String(draftFields.v2ray_mux_enable || '') === '1' && trimStr(draftFields.v2ray_mux_concurrency) !== '') {
						if (!/^-?[0-9]+$/.test(trimStr(draftFields.v2ray_mux_concurrency))) {
							errors.push({field: 'v2ray_mux_concurrency', code: 'INVALID_INT', message: 'Mux 并发连接数必须为整数'});
						}
					}
				}
			} else if (tn === 4) {
				if (String(draftFields.xray_use_json || '') === '1') {
					var xj = validateCustomJson(4, secretVaultDraft.xray_json);
					if (!xj.ok) errors.push({field: 'xray_json', code: xj.code, message: xj.reason});
				} else {
					if (!secretVaultDraft.xray_uuid) {
						errors.push({field: 'xray_uuid', code: 'REQUIRED', message: 'VLESS 用户 ID (UUID) 不能为空'});
					}
					var alpnChk = normalizeXrayAlpn(draftFields);
					if (alpnChk.conflict) {
						errors.push({field: 'xray_network_security_alpn_h3', code: 'XHTTP_ALPN_H3_CONFLICT', message: 'XHTTP 的 ALPN h3 与 h2、http/1.1 互斥'});
					}
					if (trimStr(draftFields.xray_network_security) === 'reality' && !secretVaultDraft.xray_publickey) {
						errors.push({field: 'xray_publickey', code: 'REQUIRED', message: 'VLESS Reality 模式必须填写 publicKey'});
					}
				}
			} else if (tn === 5) {
				if (!secretVaultDraft.trojan_uuid) {
					errors.push({field: 'trojan_uuid', code: 'REQUIRED', message: 'Trojan 密码不能为空'});
				}
			} else if (tn === 6) {
				if (!trimStr(draftFields.naive_server)) errors.push({field: 'naive_server', code: 'REQUIRED', message: 'NaïveProxy 服务器不能为空'});
				var np = validateSinglePort(draftFields.naive_port);
				if (!np.ok) errors.push({field: 'naive_port', code: 'INVALID_PORT', message: 'NaïveProxy ' + np.reason});
				if (!trimStr(draftFields.naive_user)) errors.push({field: 'naive_user', code: 'REQUIRED', message: 'NaïveProxy 账户不能为空'});
				if (!secretVaultDraft.naive_pass) errors.push({field: 'naive_pass', code: 'REQUIRED', message: 'NaïveProxy 密码不能为空'});
			} else if (tn === 7) {
				var tj = validateCustomJson(7, secretVaultDraft.tuic_json);
				if (!tj.ok) errors.push({field: 'tuic_json', code: tj.code, message: tj.reason});
			} else if (tn === 8) {
				if (!trimStr(draftFields.hy2_server)) errors.push({field: 'hy2_server', code: 'REQUIRED', message: 'Hysteria2 服务器不能为空'});
				var hp = normalizeHy2PortSpec(draftFields.hy2_port);
				if (!hp.ok) errors.push({field: 'hy2_port', code: hp.code, message: hp.reason});
				if (!secretVaultDraft.hy2_pass) errors.push({field: 'hy2_pass', code: 'REQUIRED', message: 'Hysteria2 认证密码不能为空'});
				var upChk = validatePositiveNumberOrEmpty(draftFields.hy2_up, '最大上行（mbps）');
				if (!upChk.ok) errors.push({field: 'hy2_up', code: 'INVALID_NUMBER', message: upChk.reason});
				var dlChk = validatePositiveNumberOrEmpty(draftFields.hy2_dl, '最大下行（mbps）');
				if (!dlChk.ok) errors.push({field: 'hy2_dl', code: 'INVALID_NUMBER', message: dlChk.reason});
				var hy2Obfs = trimStr(draftFields.hy2_obfs || '0');
				if ((hy2Obfs === '1' || hy2Obfs === 'salamander') && !secretVaultDraft.hy2_obfs_pass) {
					errors.push({field: 'hy2_obfs_pass', code: 'REQUIRED', message: '启用 salamander 混淆时必须填写混淆密码'});
				}
			} else if (tn === 9) {
				if (!trimStr(draftFields.anytls_server)) errors.push({field: 'anytls_server', code: 'REQUIRED', message: 'AnyTLS 服务器不能为空'});
				var ap = validateSinglePort(draftFields.anytls_port);
				if (!ap.ok) errors.push({field: 'anytls_port', code: 'INVALID_PORT', message: 'AnyTLS ' + ap.reason});
				if (!secretVaultDraft.anytls_pass) errors.push({field: 'anytls_pass', code: 'REQUIRED', message: 'AnyTLS 认证密码不能为空'});
			} else if (tn === 10) {
				var l3Errs = validateL3DraftFields(draftFields, secretVaultDraft);
				for (var l3i = 0; l3i < l3Errs.length; l3i++) {
					var le = l3Errs[l3i];
					if (!errors.some(function(e0) { return e0.field === le.field && e0.code === le.code; })) {
						errors.push(le);
					}
				}
			}

			// 3. XHTTP main + independent downlink check
			var xhttpChannels = inspectXhttpChannels(draftFields, tn === 4 ? secretVaultDraft.xray_json : secretVaultDraft.v2ray_json);
			for (var xi = 0; xi < xhttpChannels.errors.length; xi++) {
				var xe = xhttpChannels.errors[xi];
				if (!errors.some(function(e0) { return e0.code === xe.code && e0.message === xe.message; })) {
					errors.push({field: String(draftFields.xray_use_json || '') === '1' ? 'xray_json' : 'xray_network_security_alpn_h3', code: xe.code, message: xe.message, channel: xe.channel});
				}
			}
			for (var xw = 0; xw < xhttpChannels.warnings.length; xw++) {
				warnings.push(xhttpChannels.warnings[xw]);
			}

			// 4. Chain Proxy (dialer_proxy) check — self/2-hop/indirect cycle, D2/D3 L3 rules & 8/9 hop depth across node + branches!
			var candLoc = mode === 'edit' ? currentLocator : computeNextLocator();
			var candUid = mode === 'edit' ? currentUid : ('draft:new_' + String(nextTempId));
			var candDialerChanged = mode === 'edit' && localSnapshot && nstr(draftFields.dialer_proxy) !== nstr(localSnapshot.fields.dialer_proxy);
			var candCustomMeta = detectCustomL3MetaFromDoc(draftFields, tn === 4 ? secretVaultDraft.xray_json : secretVaultDraft.v2ray_json);
			var candCustomL3 = candCustomMeta ? candCustomMeta.customL3Proto : '';
			var candL3Proto = (trimStr(draftFields.l3_proto || 'wireguard')).toLowerCase();
			var candHasFm = (tn === 10 && candL3Proto !== 'masque' && trimStr(draftFields.wg_fm_mode || '0') !== '' && trimStr(draftFields.wg_fm_mode || '0') !== '0') ||
				Boolean(trimStr(secretVaultDraft.l3_finalmask_json));
			var chainCheck = validateFrontProxyChain(parsed, {
				locator: candLoc,
				uid: candUid,
				name: draftFields.name,
				type: draftFields.type,
				ss_obfs: draftFields.ss_obfs,
				dialer_proxy: draftFields.dialer_proxy,
				dialerUnresolved: (!candDialerChanged && currentNodeRecord) ? Boolean(currentNodeRecord.dialerUnresolved) : false,
				dialerName: (!candDialerChanged && currentNodeRecord) ? nstr(currentNodeRecord.dialerName) : '',
				l3_proto: draftFields.l3_proto,
				masque_alpn: tn === 10 ? draftFields.masque_alpn : ((candCustomMeta && candCustomMeta.masqueAlpn) || ''),
				wg_mtu: draftFields.wg_mtu,
				wg_fm_mode: draftFields.wg_fm_mode,
				hasFinalmask: candHasFm,
				customL3Proto: candCustomL3,
				v2ray_use_json: draftFields.v2ray_use_json,
				v2ray_mux_enable: draftFields.v2ray_mux_enable
			}, savedView, {edition: edition, anytlsUdp: anytlsUdp});
			if (!chainCheck.ok) {
				errors.push({
					field: 'dialer_proxy',
					code: chainCheck.code,
					message: chainCheck.reason,
					branch: chainCheck.branch,
					nodeUid: chainCheck.offendingNode,
					cycle: chainCheck.cycle,
					hopCount: chainCheck.hopCount
				});
			} else if (Array.isArray(chainCheck.warnings)) {
				for (var cw = 0; cw < chainCheck.warnings.length; cw++) {
					warnings.push(chainCheck.warnings[cw]);
				}
			}

			// 5. #89 / #106 Protocol / capability change impact precheck via REAL Fss4Refs.computeRefsPlanModel
			var impactPrecheck = null;
			if (mode === 'edit' && currentNodeRecord) {
				var origType = nstr(localSnapshot.fields.type);
				var origObfs = trimStr(localSnapshot.fields.ss_obfs || '0');
				var typeOrObfsChanged = (nstr(draftFields.type) !== origType) || (tn === 0 && trimStr(draftFields.ss_obfs || '0') !== origObfs);
				if (typeOrObfsChanged || optsVal.forcePrecheck === true) {
					var ov = {};
					ov[String(currentLocator)] = {type: tn, ssObfs: tn === 0 ? trimStr(draftFields.ss_obfs || '0') : ''};
					impactPrecheck = runRefsImpactPrecheck({
						savedView: savedView, loadedView: loadedView, loadedEvidence: loadedEvidence,
						loadedKvDigest: loadedKvDigest, epoch: epoch, roleBindings: roleBindings,
						metaUidMap: metaUidMap, edition: edition, anytlsUdp: anytlsUdp, snapshotId: opts.snapshotId || 'S0'
					}, {
						op: 'subscription.refresh',
						subjects: [currentNodeRecord.source],
						nodeOverrides: ov
					});
					if (impactPrecheck.hasCapabilityLoss || impactPrecheck.hasActiveUnsupported) {
						errors.push({
							field: 'type',
							code: impactPrecheck.hasActiveUnsupported ? 'ACTIVE_UNSUPPORTED' : 'CAPABILITY_LOSS',
							message: '协议或混淆变更会导致已分配的活动角色失去所需能力，请先在 #89 替换/修复引用或取消修改。',
							affectedPaths: impactPrecheck.affectedPaths
						});
					}
				}
			}

			var activeSecretsVal = collectActiveSecrets();
			lastValidation = {
				ok: errors.length === 0,
				errors: sanitizeForLog(errors, activeSecretsVal),
				warnings: sanitizeForLog(warnings, activeSecretsVal),
				xhttpChannels: sanitizeForLog(xhttpChannels, activeSecretsVal),
				chainCheck: sanitizeForLog(chainCheck, activeSecretsVal),
				impactPrecheck: sanitizeForLog(impactPrecheck, activeSecretsVal)
			};
			return lastValidation;
		}

		/* Build Schema 1 & Schema 2 commit records (internal real payload + strictly redacted public preview!) */
		function buildNodeStoragePayloads(targetLocator, isCopy) {
			var vis = computeFieldVisibility(draftFields, edition, mode);
			/* Schema 1 carries deltas, so the second edit must also include fields
			 * staged by the first, even though the local cancel point has advanced. */
			var idx = mode === 'edit' && !isCopy ? stagedIndex(currentUid, currentLocator) : -1;
			var edit = idx >= 0 ? stagedEdits[stagedNodes[idx].stagedId] : null;
			var diff = computeLocalDiff(edit && edit.original);
			var tn = normType(draftFields.type);
			var activeSec = collectActiveSecrets();
			var baseDoc = (mode === 'edit' && isObj(currentBaselineDoc)) ? deepClone(currentBaselineDoc) : {};
			var docObj = extendObj({}, baseDoc, preservedHidden);
			docObj._schema = 2;
			docObj._id = String(targetLocator);
			docObj.type = String(tn);
			docObj.name = trimStr(draftFields.name);
			docObj.mode = trimStr(draftFields.mode || '2');

			if (isCopy || mode === 'add') {
				docObj._source = 'manual';
				delete docObj._profile_id;
				delete docObj._source_scope;
				delete docObj._identity;
				delete docObj._airport_identity;
				delete docObj.group;
				docObj._b64_mode = 'raw';
			}

			// In edit mode with alias-only change, keep ALL non-edited fields intact on top of latest baseline doc!
			var schema1Full = {};
			var schema1Diff = {};
			var p = 'ssconf_basic_';
			var suf = '_' + String(targetLocator);

			if (mode === 'edit' && !isCopy && diff.aliasOnly) {
				docObj = extendObj({}, baseDoc, {name: trimStr(draftFields.name)});
				schema1Diff[p + 'name' + suf] = trimStr(draftFields.name);
				schema1Full[p + 'name' + suf] = trimStr(draftFields.name);
			} else {
				var alpnNorm = normalizeXrayAlpn(draftFields);
				var isVlessForm = (tn === 4 && String(draftFields.xray_use_json || '') !== '1');
				var flowAllowed = isVlessForm && shouldShowXrayFlow(draftFields.xray_network, draftFields.xray_network_security, draftFields.xray_prot || 'vless', draftFields.xray_encryption);
				for (var i = 0; i < ALL_FIELDS.length; i++) {
					var fd = ALL_FIELDS[i];
					var k = fd.canonical;
					var sk = fd.storageKey;
					if (!vis.visible[k] && mode === 'add') continue;
					if (k === 'name' || k === 'mode') {
						schema1Full[p + sk + suf] = docObj[sk];
						if (mode === 'add' || isCopy || diff.changedFields.indexOf(k) !== -1) schema1Diff[p + sk + suf] = docObj[sk];
						continue;
					}
					var isVlessManagedClear = isVlessForm && (
						k === 'xray_network_security_alpn_h3' ||
						k === 'xray_network_security_alpn_h2' ||
						k === 'xray_network_security_alpn_http' ||
						k === 'xray_flow'
					);
					if (!vis.visible[k] && !isVlessManagedClear) {
						// Preserve untouched hidden compatibility fields on edit & saveAsCopy (e.g. ss_obfs in game mode, hidden *_ai)!
						if (own(baseDoc, sk)) {
							docObj[sk] = baseDoc[sk];
							schema1Full[p + sk + suf] = (fd.b64InSchema1 && docObj[sk] && parsed.schema === 2) ? b64EncodeUtf8(nstr(docObj[sk])) : nstr(docObj[sk]);
						}
						continue;
					}
					var val;
					if (fd.sensitive) {
						val = nstr(secretVaultDraft[k]);
						if (tn === 10 && k === 'masque_warp_privkey' && val) {
							val = l3NormalizeP256Key(val) || val;
						}
					} else if (k === 'masque_warp_pubkey' && tn === 10) {
						var rawPubSave = nstr(draftFields[k]);
						val = rawPubSave ? (l3NormalizeP256Key(rawPubSave) || rawPubSave) : '';
					} else if (k === 'hy2_port') {
						var nh = normalizeHy2PortSpec(draftFields.hy2_port);
						val = nh.ok ? nh.normalized : trimStr(draftFields.hy2_port);
					} else if (k === 'xray_network_security_alpn_h3') {
						val = alpnNorm.h3;
					} else if (k === 'xray_network_security_alpn_h2') {
						val = alpnNorm.h2;
					} else if (k === 'xray_network_security_alpn_http') {
						val = alpnNorm.http;
					} else if (k === 'xray_flow') {
						val = flowAllowed ? nstr(draftFields.xray_flow) : '';
					} else {
						val = nstr(draftFields[k]);
					}
					docObj[sk] = val;
					var s1Val = fd.b64InSchema1 && val ? b64EncodeUtf8(val) : val;
					schema1Full[p + sk + suf] = s1Val;
					var baseValStr = own(baseDoc, sk) ? nstr(baseDoc[sk]) : '';
					if (mode === 'add' || isCopy || diff.changedFields.indexOf(k) !== -1 || (isVlessManagedClear && val !== baseValStr)) {
						schema1Diff[p + sk + suf] = s1Val;
					}
				}
				if (tn === 4 && String(draftFields.xray_use_json || '') !== '1') {
					docObj.xray_prot = draftFields.xray_prot || 'vless';
					schema1Full[p + 'xray_prot' + suf] = docObj.xray_prot;
				}
				schema1Full[p + 'type' + suf] = String(tn);
				if (mode === 'add' || isCopy || diff.changedFields.indexOf('type') !== -1) {
					schema1Diff[p + 'type' + suf] = String(tn);
				}
				// Dialer identity metadata
				if (vis.visible.dialer_proxy && trimStr(draftFields.dialer_proxy)) {
					var dlLoc = posLoc(draftFields.dialer_proxy);
					var dlRec = dlLoc !== null ? parsed.byLoc[String(dlLoc)] : null;
					if (dlRec && dlRec.identity) {
						docObj._dialer_proxy_identity = dlRec.identity;
						schema1Full[p + '_dialer_proxy_identity' + suf] = dlRec.identity;
					}
					delete docObj._dialer_proxy_unresolved;
				} else if (vis.visible.dialer_proxy && !trimStr(draftFields.dialer_proxy)) {
					docObj._dialer_proxy = '';
					docObj._dialer_proxy_identity = '';
					delete docObj._dialer_proxy_unresolved;
				}
			}

			var redactedDoc = sanitizeForLog(docObj, activeSec);
			var redactedS1Diff = sanitizeForLog(schema1Diff, activeSec);
			var redactedS1Full = sanitizeForLog(schema1Full, activeSec);
			var schema2Redacted = {};
			schema2Redacted['fss_node_' + String(targetLocator)] = redactedDoc;
			return {
				locator: targetLocator,
				_nextBaselineDoc: docObj,
				schema1DiffRedacted: redactedS1Diff,
				schema1FullRedacted: redactedS1Full,
				schema2Redacted: schema2Redacted,
				changedKeysSchema1: Object.keys(schema1Diff).sort()
			};
		}

		function computePreviewInternal(optsPrev) {
			optsPrev = isObj(optsPrev) ? optsPrev : {};
			var activeSec = collectActiveSecrets();
			var val = validate({forcePrecheck: true});
			var diff = computeLocalDiff();
			var usages = (mode === 'edit' && currentNodeRecord)
				? collectNodeUsages(savedView, currentUid, currentLocator, edition, anytlsUdp)
				: {roles: [], services: []};
			var subSourced = Boolean(mode === 'edit' && currentNodeRecord && currentNodeRecord.subscriptionSourced);
			var requiresLocalCopy = subSourced && diff.connectionChanged;
			var useCopy = Boolean(optsPrev.saveAsCopy !== undefined ? optsPrev.saveAsCopy : saveAsCopyChoice);
			var migrateRoles = Boolean(optsPrev.migrateRoles !== undefined ? optsPrev.migrateRoles : migrateRolesOnCopy);
			var targetLoc = (mode === 'add' || (requiresLocalCopy && useCopy)) ? computeNextLocator() : currentLocator;
			var payloadsRaw = (mode === 'add' || mode === 'edit') ? buildNodeStoragePayloads(targetLoc, requiresLocalCopy && useCopy) : null;
			var payloadsPublic = payloadsRaw ? {
				locator: payloadsRaw.locator,
				schema1DiffRedacted: payloadsRaw.schema1DiffRedacted,
				schema1FullRedacted: payloadsRaw.schema1FullRedacted,
				schema2Redacted: payloadsRaw.schema2Redacted,
				changedKeysSchema1: payloadsRaw.changedKeysSchema1
			} : null;

			return {
				preview: {
					ok: val.ok,
					mode: mode,
					uid: currentUid,
					locator: currentLocator,
					targetLocator: targetLoc,
					source: currentNodeRecord ? currentNodeRecord.source : 'local',
					subscriptionSourced: subSourced,
					requiresLocalCopy: requiresLocalCopy,
					saveAsCopy: useCopy,
					migrateRoles: migrateRoles,
					migratedRoles: (requiresLocalCopy && useCopy && migrateRoles) ? usages.roles.slice() : [],
					diff: diff,
					untouched: diff.untouched,
					affectedRoles: usages.roles,
					affectedServices: sanitizeForLog(usages.services, activeSec),
					validation: val,
					impactPrecheck: val.impactPrecheck,
					payloadsRedacted: payloadsPublic
				},
				nextBaseDoc: payloadsRaw ? payloadsRaw._nextBaselineDoc : null
			};
		}

		function previewCommit(optsPrev) {
			return computePreviewInternal(optsPrev).preview;
		}

		function stageToDraft(optsStage) {
			optsStage = isObj(optsStage) ? optsStage : {};
			var activeSec = collectActiveSecrets();
			var pvBundle = computePreviewInternal(optsStage);
			var pv = pvBundle.preview;
			var nextBaseDoc = pvBundle.nextBaseDoc;
			if (!pv.ok) {
				lastNotice = {level: 'error', text: sanitizeForLog(pv.validation.errors[0] ? pv.validation.errors[0].message : '校验未通过', activeSec)};
				return {ok: false, code: pv.validation.errors[0] ? pv.validation.errors[0].code : 'VALIDATION_FAILED', errors: pv.validation.errors, preview: pv};
			}
			if (pv.requiresLocalCopy && !pv.saveAsCopy) {
				lastNotice = {level: 'warn', text: '该节点来自订阅档案，修改连接参数需选择“另存为本地副本”（默认不迁移已有用途）。'};
				return {ok: false, code: 'SUBSCRIPTION_COPY_REQUIRED', requiresLocalCopy: true, defaultMigrateRoles: false, preview: pv};
			}

			var isCopy = pv.requiresLocalCopy && pv.saveAsCopy;
			var assignedLoc = pv.targetLocator;
			var assignedUid = mode === 'add'
				? ('local:draft_' + String(nextTempId++))
				: (isCopy ? ('local:copy_' + String(nextTempId++)) : currentUid);

			// Normalize Hy2 port, VLESS ALPN, and VLESS flow in staged record
			var normDraft = deepClone(draftFields);
			if (normType(normDraft.type) === 8) {
				var nhp = normalizeHy2PortSpec(normDraft.hy2_port);
				if (nhp.ok) normDraft.hy2_port = nhp.normalized;
			}
			if (normType(normDraft.type) === 4 && String(normDraft.xray_use_json || '') !== '1') {
				var alpnFinal = normalizeXrayAlpn(normDraft);
				normDraft.xray_network_security_alpn_h3 = alpnFinal.h3;
				normDraft.xray_network_security_alpn_h2 = alpnFinal.h2;
				normDraft.xray_network_security_alpn_http = alpnFinal.http;
				if (!shouldShowXrayFlow(normDraft.xray_network, normDraft.xray_network_security, normDraft.xray_prot || 'vless', normDraft.xray_encryption)) {
					normDraft.xray_flow = '';
				}
			}

			var editing = mode === 'edit' && !isCopy;
			var idx = editing ? stagedIndex(assignedUid, assignedLoc) : -1;
			var previous = idx >= 0 ? stagedNodes[idx] : null;
			var stagedId = previous ? previous.stagedId : 'node_draft_' + String(++stagedSeq);
			var original = previous && stagedEdits[stagedId] ? stagedEdits[stagedId].original : localSnapshot;
			var totalDiff = previous ? computeLocalDiff(original) : pv.diff;
			var safeName = sanitizeForLog(trimStr(normDraft.name), activeSec);
			var safeBeforeName = sanitizeForLog(editing ? nstr(original.fields.name) : '', activeSec);

			var entry = {
				stagedId: stagedId,
				op: mode === 'add' ? 'add' : (isCopy ? 'save_as_copy' : 'edit'),
				uid: assignedUid,
				originalUid: isCopy ? currentUid : null,
				locator: assignedLoc,
				source: (mode === 'add' || isCopy) ? 'local' : (currentNodeRecord ? currentNodeRecord.source : 'local'),
				type: normDraft.type,
				name: safeName,
				mode: normDraft.mode,
				activated: false, // NEVER activates node on staging!
				migrateRoles: isCopy ? pv.migrateRoles : false,
				migratedRoles: isCopy && pv.migrateRoles ? pv.affectedRoles.slice() : [],
				diff: pv.diff,
				affectedServices: pv.affectedServices.slice(),
				payloadsRedacted: pv.payloadsRedacted
			};
			/* Return this edit's delta to the caller, but present one net change in the review list. */
			var pending = extendObj({}, entry, {diff: totalDiff});
			var reverted = previous && !totalDiff.dirty;
			if (reverted) {
				stagedNodes.splice(idx, 1);
				delete stagedEdits[stagedId];
			} else if (previous) {
				stagedNodes[idx] = pending;
			} else stagedNodes.push(pending);

			// Push strictly redacted draft intent into #82 cross-page draftSession without touching unrelated intents (e.g. DNS)
			if (draftSession && typeof draftSession.setIntent === 'function') {
				try {
					draftSession.setIntent({
						id: 'node:' + entry.stagedId,
						field: 'fss4_node_draft_' + String(assignedLoc),
						label: sanitizeForLog((entry.op === 'add' ? '新增节点：' : (isCopy ? '另存本地副本：' : '编辑节点：')) + safeName, activeSec),
						page: '#config',
						object: sanitizeForLog('节点 ' + safeName + ' (' + assignedUid + ')', activeSec),
						role: 'node_config',
						family: 'both',
						scope: 'node.config',
						sensitive: false,
						before: safeBeforeName,
						after: reverted ? safeBeforeName : sanitizeForLog(safeName + ' [type=' + entry.type + ', changed=' + totalDiff.changedFields.join(',') + ']', activeSec),
						affected: pv.affectedServices.length ? pv.affectedServices.slice() : ['node.' + assignedUid],
						unchanged: totalDiff.untouched.slice()
					});
				} catch (eD) {}
			}

			if (mode === 'add' && continueAdd) {
				// Continuous add: keep protocol & continueAdd=true, reset form to empty defaults for next node!
				var keepProto = draftFields.type;
				resetDraftState(keepProto);
				lastNotice = {level: 'info', text: '已将节点「' + safeName + '」加入草稿（未激活），表单已清空可继续添加下一条。'};
			} else if (mode === 'add') {
				resetDraftState(draftFields.type);
				lastNotice = {level: 'info', text: '已将新增节点「' + safeName + '」加入草稿（未激活）。'};
			} else {
				// Refresh baseline snapshot, draftFields & currentBaselineDoc to latest staged state in edit mode if not copy
				if (!isCopy) {
					if (isObj(nextBaseDoc)) currentBaselineDoc = deepClone(nextBaseDoc);
					draftFields = deepClone(normDraft);
					localSnapshot = {
						mode: 'edit',
						uid: currentUid,
						locator: currentLocator,
						fields: deepClone(normDraft),
						preservedHidden: deepClone(preservedHidden),
						secrets: deepClone(secretVaultDraft)
					};
					if (!reverted) stagedEdits[stagedId] = {
						uid: assignedUid, locator: assignedLoc, original: original,
						snapshot: localSnapshot, doc: currentBaselineDoc
					};
					secretVaultBaseline = deepClone(secretVaultDraft);
					Object.keys(secretModified).forEach(function(k) { secretModified[k] = false; });
				}
				var copyMsg = pv.migrateRoles
					? ('已将本地副本「' + safeName + '」加入草稿（已勾选迁移已有用途，待统一提交确认）。')
					: ('已将本地副本「' + safeName + '」加入草稿（原有用途未迁移）。');
				lastNotice = {level: 'info', text: isCopy ? copyMsg : ('已将节点「' + safeName + '」的修改加入草稿（未激活）。')};
			}

			if (reverted) lastNotice = {level: 'info', text: '节点已恢复原值，已移除该节点的草稿。'};
			return {
				ok: true,
				entry: deepClone(entry),
				stagedCount: stagedNodes.length,
				activated: false,
				continueAddReset: mode === 'add' && continueAdd
			};
		}

		/* Cancel / Escape:
		 * - Edit mode: restores exact localSnapshot, zeroes node editor diff.
		 * - Add mode (incl. continuous add A, B then cancel C): clears current form ONLY,
		 *   leaving previously staged A, B in stagedNodes!
		 * - NEVER removes or modifies unrelated #82 cross-page drafts (such as DNS)!
		 */
		function cancel() {
			if (mode === 'add') {
				var keepT = draftFields.type;
				resetDraftState(keepT);
				lastNotice = {level: 'info', text: '已撤销当前未加入草稿的新增表单（已加入草稿的节点及其他页面草稿均保留）。'};
				return {ok: true, mode: 'add', diffZeroed: true, stagedCount: stagedNodes.length};
			}
			if (mode === 'edit' && localSnapshot) {
				draftFields = deepClone(localSnapshot.fields);
				preservedHidden = deepClone(localSnapshot.preservedHidden);
				secretVaultDraft = deepClone(localSnapshot.secrets);
				secretVaultBaseline = deepClone(localSnapshot.secrets);
				Object.keys(secretModified).forEach(function(k) { secretModified[k] = false; });
				saveAsCopyChoice = false;
				migrateRolesOnCopy = false;
				lastValidation = null;
				lastNotice = {level: 'info', text: '已取消编辑并恢复节点局部快照，其他页面草稿保持不变。'};
				return {ok: true, mode: 'edit', uid: currentUid, diffZeroed: true, stagedCount: stagedNodes.length};
			}
			lastValidation = null;
			return {ok: true, mode: mode, diffZeroed: true, stagedCount: stagedNodes.length};
		}

		function evaluateEditionChange(nextEdition) {
			return runRefsImpactPrecheck({
				savedView: savedView, loadedView: loadedView, loadedEvidence: loadedEvidence,
				loadedKvDigest: loadedKvDigest, epoch: epoch, roleBindings: roleBindings,
				metaUidMap: metaUidMap, edition: edition, anytlsUdp: anytlsUdp, snapshotId: opts.snapshotId || 'S0'
			}, {
				op: 'edition.change',
				subjects: [],
				nextEdition: nextEdition === 'lite' ? 'lite' : 'full'
			});
		}

		function applyL3QuickImport(rawText) {
			if (mode !== 'add' && mode !== 'edit') {
				return {ok: false, code: 'NO_ACTIVE_NODE', reason: '未选择节点'};
			}
			var res = parseL3QuickImport(rawText);
			if (!res.ok) {
				lastNotice = {level: 'warn', text: res.reason};
				return {ok: false, code: 'PARSE_FAILED', reason: res.reason};
			}
			if (normType(draftFields.type) !== 10) {
				setProtocol(10);
			}
			var fKeys = Object.keys(res.fields || {});
			for (var fi = 0; fi < fKeys.length; fi++) {
				var fk = fKeys[fi];
				if (own(FIELD_BY_CANONICAL, fk)) {
					draftFields[fk] = nstr(res.fields[fk]);
				}
			}
			var sKeys = Object.keys(res.secrets || {});
			for (var si = 0; si < sKeys.length; si++) {
				var sk = sKeys[si];
				if (own(FIELD_BY_CANONICAL, sk) && FIELD_BY_CANONICAL[sk].sensitive) {
					var sv = nstr(res.secrets[sk]);
					secretVaultDraft[sk] = sv;
					secretModified[sk] = sv !== nstr(secretVaultBaseline[sk]);
				}
			}
			lastValidation = null;
			lastNotice = {level: 'info', text: '已解析并填充 L3 隧道配置（' + (res.proto === 'masque' ? 'MASQUE' : 'WireGuard') + '），所有私钥/口令已直接进入隔离密钥库。'};
			return {
				ok: true,
				proto: res.proto,
				importedFields: fKeys.slice().sort(),
				importedSecrets: sKeys.slice().sort()
			};
		}

		function fixL3ChainMtu() {
			if (normType(draftFields.type) !== 10) {
				return {ok: false, code: 'NOT_L3_NODE'};
			}
			draftFields.wg_mtu = '1280';
			lastValidation = null;
			lastNotice = {level: 'info', text: '已一键将 WireGuard MTU 修复为 1280（链式推荐值）。'};
			return {ok: true, wg_mtu: '1280'};
		}

		function getViewModel() {
			var vis = computeFieldVisibility(draftFields, edition, mode);
			var tn = normType(draftFields.type);
			var cap = getProtocolCapability(tn, edition, {
				ss_obfs: draftFields.ss_obfs,
				v2ray_use_json: draftFields.v2ray_use_json,
				xray_use_json: draftFields.xray_use_json,
				anytlsUdp: anytlsUdp
			});
			var diff = computeLocalDiff();
			var usages = (mode === 'edit' && currentNodeRecord)
				? collectNodeUsages(savedView, currentUid, currentLocator, edition, anytlsUdp)
				: {roles: [], services: []};
			var frontOptions = listEligibleFrontOptions(parsed, currentLocator, currentUid, edition, anytlsUdp);
			var xhttpChannels = (mode === 'add' || mode === 'edit')
				? inspectXhttpChannels(draftFields, tn === 4 ? secretVaultDraft.xray_json : secretVaultDraft.v2ray_json)
				: null;

			// Sanitized field view (secrets & URLs/tokens NEVER leaked in ViewModel!)
			var activeSecVm = collectActiveSecrets();
			var l3Summary = null;
			if ((mode === 'add' || mode === 'edit') && tn === 10) {
				var frontLbl = '';
				var dlLocVm = posLoc(draftFields.dialer_proxy);
				if (dlLocVm !== null && parsed.byLoc[String(dlLocVm)]) {
					frontLbl = sanitizeForLog(parsed.byLoc[String(dlLocVm)].name, activeSecVm);
				}
				l3Summary = computeL3Summary(draftFields, secretVaultDraft, frontLbl);
			}
			var fieldValues = {};
			var secretStatus = {};
			for (var i = 0; i < ALL_FIELDS.length; i++) {
				var fd = ALL_FIELDS[i];
				var k = fd.canonical;
				if (fd.sensitive) {
					fieldValues[k] = '';
					secretStatus[k] = {
						present: Boolean(secretVaultDraft[k]),
						baselinePresent: Boolean(secretVaultBaseline[k]),
						modified: Boolean(secretModified[k]),
						displayPlaceholder: secretVaultDraft[k] ? '已保存（留空保持原值）' : '请输入'
					};
				} else {
					fieldValues[k] = sanitizeForLog(nstr(draftFields[k]), activeSecVm);
				}
			}

			var nodeList = parsed.nodes.map(function(n) {
				return {
					uid: n.uid,
					locator: n.locator,
					name: sanitizeForLog(n.name, activeSecVm),
					source: n.source,
					type: n.type,
					typeStr: n.typeStr,
					shortProtocol: n.capabilities.shortName,
					state: n.state,
					unsupportedInLite: n.capabilities.unsupportedInLite,
					subscriptionSourced: n.subscriptionSourced
				};
			});

			var fullOnlyDormantCount = parsed.nodes.filter(function(n) { return n.capabilities.unsupportedInLite; }).length;
			var subSourced = Boolean(mode === 'edit' && currentNodeRecord && currentNodeRecord.subscriptionSourced);

			return {
				edition: edition,
				schema: parsed.schema,
				anytlsUdp: anytlsUdp === '1',
				mode: mode,
				uid: currentUid,
				locator: currentLocator,
				notFoundTarget: notFoundTarget !== null ? sanitizeForLog(notFoundTarget, activeSecVm) : null,
				source: currentNodeRecord ? currentNodeRecord.source : 'local',
				subscriptionSourced: subSourced,
				requiresLocalCopy: subSourced && diff.connectionChanged,
				saveAsCopyChoice: saveAsCopyChoice,
				migrateRolesOnCopy: migrateRolesOnCopy,
				type: tn,
				typeStr: tn !== null ? String(tn) : '',
				protocolName: cap.protocolName,
				supportedProtocols: (edition === 'lite' ? LITE_TYPES : FULL_TYPES).map(function(t) {
					return {type: t, typeStr: String(t), name: PROTOCOLS[String(t)].name, shortName: PROTOCOLS[String(t)].shortName};
				}),
				capabilities: cap,
				visibility: vis,
				fields: fieldValues,
				secretStatus: secretStatus,
				continueAdd: continueAdd,
				continueAddVisible: vis.continueAddVisible,
				diff: diff,
				dirty: diff.dirty,
				roles: usages.roles,
				affectedServices: sanitizeForLog(usages.services, activeSecVm),
				frontOptions: sanitizeForLog(frontOptions, activeSecVm),
				xhttpChannels: xhttpChannels ? sanitizeForLog(xhttpChannels, activeSecVm) : null,
				l3Summary: l3Summary ? sanitizeForLog(l3Summary, activeSecVm) : null,
				validation: lastValidation ? sanitizeForLog(lastValidation, activeSecVm) : null,
				notice: lastNotice ? sanitizeForLog(lastNotice, activeSecVm) : null,
				nodes: nodeList,
				fullOnlyDormantCount: fullOnlyDormantCount,
				stagedNodes: sanitizeForLog(deepClone(stagedNodes), activeSecVm),
				synonymPairCount: edition === 'lite' ? 107 : 118,
				decodeAudit: deepClone(decodeAudit)
			};
		}

		function navigateTo(hash, params) {
			if (!onNavigate) return false;
			var full = String(hash || '#nodes');
			if (isObj(params)) {
				var ks = Object.keys(params).sort();
				var qs = [];
				for (var i = 0; i < ks.length; i++) {
					var v = params[ks[i]];
					if (v !== null && v !== undefined && v !== '') {
						qs.push(encodeURIComponent(ks[i]) + '=' + encodeURIComponent(String(v)));
					}
				}
				if (qs.length) full += (full.indexOf('?') === -1 ? '?' : '&') + qs.join('&');
			}
			onNavigate(full);
			return true;
		}

		return {
			openAdd: openAdd,
			openEdit: openEdit,
			switchNode: switchNode,
			setProtocol: setProtocol,
			setField: setField,
			setSynonymField: setField,
			setContinueAdd: setContinueAdd,
			setSaveAsCopyOptions: setSaveAsCopyOptions,
			applyL3QuickImport: applyL3QuickImport,
			fixL3ChainMtu: fixL3ChainMtu,
			validate: validate,
			previewCommit: previewCommit,
			stageToDraft: stageToDraft,
			cancel: cancel,
			computeLocalDiff: computeLocalDiff,
			evaluateEditionChange: evaluateEditionChange,
			getViewModel: getViewModel,
			getStagedNodes: function() { return deepClone(stagedNodes); },
			isDirty: function() { return computeLocalDiff().dirty; },
			getSecretPresenceForTest: function(k) { return Boolean(secretVaultDraft[k]); },
			navigateTo: navigateTo
		};
	}

	/* Strict DOM helpers (createElement / textContent / addEventListener ONLY — ZERO innerHTML!) */
	function mkEl(doc, tag, cls, text) {
		var el = doc.createElement(tag);
		if (cls) el.className = cls;
		if (text !== undefined && text !== null) el.textContent = String(text);
		return el;
	}

	function clearChildren(el) {
		while (el && el.firstChild) el.removeChild(el.firstChild);
	}

	function findDescendant(rootEl, pred) {
		if (!rootEl) return null;
		if (pred(rootEl)) return rootEl;
		var ch = rootEl.childNodes || [];
		for (var i = 0; i < ch.length; i++) {
			var found = findDescendant(ch[i], pred);
			if (found) return found;
		}
		return null;
	}

	function mountNodeEditor(container, opts) {
		opts = isObj(opts) ? opts : {};
		var doc = opts.document || (container && container.ownerDocument) || (typeof document !== 'undefined' ? document : null);
		if (!doc || !container) throw new Error('mountNodeEditor requires container and document');
		var store = opts.store || createNodeEditorStore(opts.storeOptions || {});
		var mid = 'ne' + String(++mountSeq);
		var visible = false;
		var pendingFocus = null;
		var isComposing = false;
		var composingChanged = false;
		var deferredRender = false;
		var lastPreview = null;
		var lastContextKey = null;
		var ephemeralSecretInputs = {};

		function clearEphemeralSecrets() { ephemeralSecretInputs = {}; }

		function mkId(suffix) { return 'fss4-' + mid + '-' + suffix; }

		function restoreFocus() {
			if (!pendingFocus) return;
			var target = pendingFocus;
			pendingFocus = null;
			var el = findDescendant(container, function(n) {
				return n && typeof n.getAttribute === 'function' && n.getAttribute('data-fss4-editor-field') === target.field;
			});
			if (el && typeof el.focus === 'function') {
				try {
					el.focus();
					if (typeof el.setSelectionRange === 'function' && typeof target.selStart === 'number') {
						el.setSelectionRange(target.selStart, typeof target.selEnd === 'number' ? target.selEnd : target.selStart);
					}
				} catch (e) {}
			}
		}

		function scheduleRender(fromInputField, el) {
			if (fromInputField && el) {
				pendingFocus = {
					field: fromInputField,
					selStart: typeof el.selectionStart === 'number' ? el.selectionStart : null,
					selEnd: typeof el.selectionEnd === 'number' ? el.selectionEnd : null
				};
			}
			if (isComposing) {
				deferredRender = true;
				return;
			}
			render();
		}

		function renderFieldControl(fd, vm, errorByField) {
			var k = fd.canonical;
			var row = mkEl(doc, 'div', 'fss4-ne-field-row');
			row.setAttribute('data-fss4-editor-row', k);
			row.setAttribute('data-fss4-table-id', fd.tableId);
			if (fd.basicId) row.setAttribute('data-fss4-basic-id', fd.basicId);

			var labelText = (vm.visibility.dynamicLabels && vm.visibility.dynamicLabels[k]) ? vm.visibility.dynamicLabels[k] : fd.label;
			var ctlId = mkId(k);
			var lbl = mkEl(doc, 'label', 'fss4-ne-label', labelText + '：');
			lbl.setAttribute('for', ctlId);
			row.appendChild(lbl);

			var ctl;
			if (fd.kind === 'checkbox') {
				ctl = mkEl(doc, 'input', 'fss4-ne-check');
				ctl.type = 'checkbox';
				ctl.id = ctlId;
				ctl.checked = vm.fields[k] === '1';
				ctl.setAttribute('data-fss4-editor-field', k);
				ctl.addEventListener('change', function() {
					store.setField(k, ctl.checked ? '1' : '');
					lastPreview = null;
					render();
				});
			} else if (fd.kind === 'select') {
				ctl = mkEl(doc, 'select', 'fss4-ne-select');
				ctl.id = ctlId;
				ctl.setAttribute('data-fss4-editor-field', k);
				var optList;
				if (k === 'dialer_proxy') {
					optList = vm.frontOptions.map(function(o) { return [o.value, o.label]; });
				} else {
					var rawOpts = OPTIONS[fd.optionsKey] || [];
					optList = rawOpts.map(function(it) {
						return Array.isArray(it) ? it : [String(it), String(it) === '' ? '留空' : String(it)];
					});
				}
				var curVal = nstr(vm.fields[k]);
				for (var oi = 0; oi < optList.length; oi++) {
					var oEl = mkEl(doc, 'option', '', optList[oi][1]);
					oEl.value = optList[oi][0];
					if (optList[oi][0] === curVal) oEl.selected = true;
					ctl.appendChild(oEl);
				}
				ctl.value = curVal;
				ctl.addEventListener('change', function() {
					store.setField(k, ctl.value);
					lastPreview = null;
					render();
				});
			} else if (fd.kind === 'textarea') {
				ctl = mkEl(doc, 'textarea', 'fss4-ne-textarea');
				ctl.id = ctlId;
				ctl.value = fd.sensitive ? nstr(ephemeralSecretInputs[k] || '') : nstr(vm.fields[k]);
				ctl.setAttribute('data-fss4-editor-field', k);
				if (fd.sensitive && vm.secretStatus[k]) {
					ctl.setAttribute('placeholder', vm.secretStatus[k].displayPlaceholder);
				}
				ctl.addEventListener('compositionstart', function() { isComposing = true; composingChanged = false; });
				ctl.addEventListener('compositionend', function() {
					isComposing = false;
					if (fd.sensitive) ephemeralSecretInputs[k] = ctl.value;
					store.setField(k, ctl.value);
					lastPreview = null;
					var needRe = deferredRender;
					deferredRender = false;
					composingChanged = false;
					if (needRe) scheduleRender(k, ctl);
				});
				ctl.addEventListener('input', function() {
					if (isComposing) { composingChanged = true; return; }
					if (fd.sensitive) ephemeralSecretInputs[k] = ctl.value;
					store.setField(k, ctl.value);
					lastPreview = null;
				});
			} else {
				ctl = mkEl(doc, 'input', 'fss4-ne-input');
				ctl.type = fd.sensitive ? 'password' : 'text';
				ctl.id = ctlId;
				ctl.value = fd.sensitive ? '' : nstr(vm.fields[k]);
				ctl.setAttribute('data-fss4-editor-field', k);
				if (fd.sensitive && vm.secretStatus[k]) {
					ctl.setAttribute('placeholder', vm.secretStatus[k].displayPlaceholder);
				}
				ctl.addEventListener('compositionstart', function() { isComposing = true; composingChanged = false; });
				ctl.addEventListener('compositionend', function() {
					isComposing = false;
					store.setField(k, ctl.value);
					lastPreview = null;
					var needRe = deferredRender || (composingChanged && k === 'xray_encryption');
					deferredRender = false;
					composingChanged = false;
					if (needRe) scheduleRender(k, ctl);
				});
				ctl.addEventListener('input', function() {
					if (isComposing) {
						composingChanged = true;
						if (k === 'xray_encryption') deferredRender = true;
						return;
					}
					store.setField(k, ctl.value);
					lastPreview = null;
					if (k === 'xray_encryption') scheduleRender(k, ctl);
				});
			}
			row.appendChild(ctl);

			if (fd.sensitive && vm.secretStatus[k] && vm.secretStatus[k].present) {
				var badge = mkEl(doc, 'span', 'fss4-ne-secret-badge', vm.secretStatus[k].modified ? ' [已修改 · 脱敏]' : ' [已保存 · 脱敏]');
				row.appendChild(badge);
			}
			if (errorByField[k]) {
				var errEl = mkEl(doc, 'div', 'fss4-ne-field-error', errorByField[k].message);
				errEl.setAttribute('data-fss4-editor-error-for', k);
				errEl.setAttribute('data-fss4-editor-error-code', errorByField[k].code);
				row.appendChild(errEl);
			}
			return row;
		}

		function render() {
			var vm = store.getViewModel();
			var ctxKey = nstr(vm.mode) + '|' + nstr(vm.uid) + '|' + nstr(vm.locator);
			if (lastContextKey !== null && lastContextKey !== ctxKey) {
				clearEphemeralSecrets();
				lastPreview = null;
			}
			lastContextKey = ctxKey;
			var ephKeys = Object.keys(ephemeralSecretInputs);
			for (var ek = 0; ek < ephKeys.length; ek++) {
				var esk = ephKeys[ek];
				if (!vm.secretStatus || !vm.secretStatus[esk] || !vm.secretStatus[esk].modified) {
					delete ephemeralSecretInputs[esk];
				}
			}
			clearChildren(container);
			var root = mkEl(doc, 'div', 'fss4-ne-view');
			root.setAttribute('data-fss4-editor-view', 'config');
			root.setAttribute('data-fss4-editor-mode', vm.mode);
			root.setAttribute('data-fss4-editor-edition', vm.edition);
			if (vm.uid) root.setAttribute('data-fss4-editor-uid', vm.uid);

			// Root Escape handler restores local snapshot without touching unrelated drafts!
			root.addEventListener('keydown', function(ev) {
				if (ev && ev.key === 'Escape') {
					if (typeof ev.preventDefault === 'function') ev.preventDefault();
					store.cancel();
					clearEphemeralSecrets();
					lastPreview = null;
					render();
				}
			});

			// 1. Header / Context card
			var headCard = mkEl(doc, 'div', 'fss4-ne-card');
			headCard.setAttribute('data-fss4-editor-section', 'header');
			var titleText = vm.mode === 'add'
				? '统一节点配置（#96） · 新增节点'
				: (vm.mode === 'edit' ? ('统一节点配置（#96） · 编辑节点 ' + nstr(vm.fields.name || vm.uid)) : '统一节点配置（#96） · 请选择节点或新增');
			headCard.appendChild(mkEl(doc, 'div', 'fss4-ne-subhead', titleText));

			var ctxActions = mkEl(doc, 'div', 'fss4-ne-row-actions');
			var nodeSel = mkEl(doc, 'select', 'fss4-ne-select');
			nodeSel.id = mkId('node_picker');
			nodeSel.setAttribute('data-fss4-editor-control', 'node-picker');
			var defOpt = mkEl(doc, 'option', '', vm.nodes.length ? '— 选择已有节点（不自动选首节点）—' : '— 当前无节点 —');
			defOpt.value = '';
			if (vm.mode !== 'edit') defOpt.selected = true;
			nodeSel.appendChild(defOpt);
			for (var ni = 0; ni < vm.nodes.length; ni++) {
				var nd = vm.nodes[ni];
				var nOpt = mkEl(doc, 'option', '', '#' + String(nd.locator) + ' ' + nd.name + ' [' + nd.shortProtocol + ' · ' + nd.uid + ']' + (nd.unsupportedInLite ? ' (Lite休眠)' : ''));
				nOpt.value = nd.uid;
				if (vm.mode === 'edit' && vm.uid === nd.uid) nOpt.selected = true;
				nodeSel.appendChild(nOpt);
			}
			nodeSel.addEventListener('change', function() {
				if (nodeSel.value) {
					store.switchNode(nodeSel.value);
					clearEphemeralSecrets();
					lastPreview = null;
					render();
				}
			});
			ctxActions.appendChild(nodeSel);

			var addBtn = mkEl(doc, 'button', 'fss4-ne-btn', '新增节点');
			addBtn.type = 'button';
			addBtn.setAttribute('data-fss4-editor-action', 'open-add');
			addBtn.addEventListener('click', function() {
				store.openAdd(4);
				clearEphemeralSecrets();
				lastPreview = null;
				render();
			});
			ctxActions.appendChild(addBtn);

			var backLibBtn = mkEl(doc, 'button', 'fss4-ne-btn', '返回节点库 (#nodes)');
			backLibBtn.type = 'button';
			backLibBtn.setAttribute('data-fss4-editor-action', 'goto-nodes');
			backLibBtn.addEventListener('click', function() {
				store.navigateTo('#nodes', vm.uid ? {uid: vm.uid, source: 'config'} : {source: 'config'});
			});
			ctxActions.appendChild(backLibBtn);
			headCard.appendChild(ctxActions);

			headCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
				'模式：' + vm.mode +
				' · 稳定身份：' + (vm.uid || '新建待分配') +
				' · 来源：' + vm.source +
				' · 安装包：' + (vm.edition === 'lite' ? 'Lite（7 协议 / 107 对同义字段）' : 'Full（10 协议 / 118 对同义字段）') +
				' · 存储格式：Schema ' + String(vm.schema)));

			if (vm.mode === 'add' || vm.mode === 'edit') {
				var c = vm.capabilities;
				headCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
					'协议能力（6 维）：保存=' + (c.save ? '是' : '否') +
					' · 单节点运行=' + (c.run ? '是' : '否') +
					' · 分流落地=' + (c.landing ? '是' : '否') +
					' · 前置=' + (c.front ? '是' : '否') +
					' · UDP=' + (c.udp ? '是' : '否') +
					' · 分享=' + (c.share ? '是' : '否')));
				headCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
					'当前用途与受影响服务：' + (vm.affectedServices.length ? vm.affectedServices.join('、') : '未被引用')));
				if (c.limitation) {
					var limEl = mkEl(doc, 'div', 'fss4-ne-warn', c.limitation);
					limEl.setAttribute('data-fss4-editor-limitation', '1');
					headCard.appendChild(limEl);
				}
			}
			if (vm.edition === 'lite' && vm.fullOnlyDormantCount > 0) {
				headCard.appendChild(mkEl(doc, 'div', 'fss4-ne-note',
					'Lite 兼容提示：检测到 ' + String(vm.fullOnlyDormantCount) + ' 条 Full 专属休眠节点，原始资料已保留且不阻止 Lite 无关修改。'));
			}
			if (vm.notice) {
				var nEl = mkEl(doc, 'div', vm.notice.level === 'error' || vm.notice.level === 'warn' ? 'fss4-ne-warn' : 'fss4-ne-notice', vm.notice.text);
				nEl.setAttribute('data-fss4-editor-notice', vm.notice.level);
				headCard.appendChild(nEl);
			}
			root.appendChild(headCard);

			// 2. Protocol Selector & Form (when in add or edit mode)
			var errByField = {};
			var unattachedErrors = [];
			if (vm.validation && Array.isArray(vm.validation.errors)) {
				for (var ei = 0; ei < vm.validation.errors.length; ei++) {
					var er = vm.validation.errors[ei];
					if (!errByField[er.field]) errByField[er.field] = er;
				}
			}

			if (vm.mode === 'add' || vm.mode === 'edit') {
				var protoCard = mkEl(doc, 'div', 'fss4-ne-card');
				protoCard.setAttribute('data-fss4-editor-section', 'protocol');
				protoCard.appendChild(mkEl(doc, 'div', 'fss4-ne-subhead', '协议选择（切换保留未提交输入）'));
				var pTabs = mkEl(doc, 'div', 'fss4-ne-row-actions');
				for (var pi = 0; pi < vm.supportedProtocols.length; pi++) {
					(function(pr) {
						var b = mkEl(doc, 'button', 'fss4-ne-btn' + (vm.type === pr.type ? ' is-active' : ''), pr.shortName);
						b.type = 'button';
						b.disabled = Boolean(vm.capabilities.unsupportedInLite);
						b.setAttribute('data-fss4-editor-proto', pr.typeStr);
						b.addEventListener('click', function() {
							store.setProtocol(pr.type);
							lastPreview = null;
							render();
						});
						pTabs.appendChild(b);
					}(vm.supportedProtocols[pi]));
				}
				protoCard.appendChild(pTabs);
				if (errByField.type) {
					var tErr = mkEl(doc, 'div', 'fss4-ne-field-error', errByField.type.message);
					tErr.setAttribute('data-fss4-editor-error-for', 'type');
					tErr.setAttribute('data-fss4-editor-error-code', errByField.type.code);
					protoCard.appendChild(tErr);
				}
				root.appendChild(protoCard);

				if (!vm.capabilities.unsupportedInLite) {
					var formCard = mkEl(doc, 'div', 'fss4-ne-card');
					formCard.setAttribute('data-fss4-editor-section', 'fields');
					formCard.appendChild(mkEl(doc, 'div', 'fss4-ne-subhead', '节点参数（有效字段 ' + String(vm.visibility.effectiveFields.length) + ' 项）'));

					// L3 Tunnel Quick-Import & Stack/Topology bar (strictly DOM API, zero innerHTML, secrets cleared after parse!)
					if (vm.type === 10) {
						var l3ImpBox = mkEl(doc, 'div', 'fss4-ne-card');
						l3ImpBox.setAttribute('data-fss4-editor-l3-import', '1');
						l3ImpBox.appendChild(mkEl(doc, 'div', 'fss4-ne-line', 'L3 隧道快捷解析（支持 WireGuard .conf、wg://、masque:// 或 Cloudflare WARP JSON，私钥直接进隔离库）：'));
						var l3ImpTa = mkEl(doc, 'textarea', 'fss4-ne-textarea');
						l3ImpTa.id = mkId('l3_quick_import');
						l3ImpTa.rows = 3;
						l3ImpTa.setAttribute('data-fss4-editor-control', 'l3-quick-import');
						l3ImpBox.appendChild(l3ImpTa);
						var l3ImpActions = mkEl(doc, 'div', 'fss4-ne-row-actions');
						var l3ImpBtn = mkEl(doc, 'button', 'fss4-ne-btn', '一键解析并填充');
						l3ImpBtn.type = 'button';
						l3ImpBtn.setAttribute('data-fss4-editor-action', 'l3-quick-import');
						l3ImpBtn.addEventListener('click', function() {
							var rawImp = nstr(l3ImpTa.value);
							l3ImpTa.value = '';
							store.applyL3QuickImport(rawImp);
							lastPreview = null;
							render();
						});
						l3ImpActions.appendChild(l3ImpBtn);
						l3ImpBox.appendChild(l3ImpActions);
						formCard.appendChild(l3ImpBox);

						if (vm.l3Summary) {
							var l3SumBox = mkEl(doc, 'div', 'fss4-ne-note');
							l3SumBox.setAttribute('data-fss4-editor-l3-summary', '1');
							l3SumBox.setAttribute('data-fss4-editor-l3-stack', vm.l3Summary.stack);
							l3SumBox.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
								'[' + vm.l3Summary.badge + '] 协议栈：' + vm.l3Summary.stackLabel +
								' · 前置 UDP 要求：' + (vm.l3Summary.requiresUdpFront ? '需要 UDP' : 'TCP/TLS (无需 UDP)')));
							l3SumBox.appendChild(mkEl(doc, 'div', 'fss4-ne-line', '出站拓扑：' + vm.l3Summary.topology));
							if (vm.l3Summary.canFixMtu) {
								var mtuBtn = mkEl(doc, 'button', 'fss4-ne-btn', '一键修复 MTU=1280');
								mtuBtn.type = 'button';
								mtuBtn.setAttribute('data-fss4-editor-action', 'fix-l3-mtu');
								mtuBtn.addEventListener('click', function() {
									store.fixL3ChainMtu();
									lastPreview = null;
									render();
								});
								l3SumBox.appendChild(mtuBtn);
							}
							formCard.appendChild(l3SumBox);
						}
					}

					var renderedErrFields = {type: true};
					for (var fi2 = 0; fi2 < ALL_FIELDS.length; fi2++) {
						var fd2 = ALL_FIELDS[fi2];
						if (!vm.visibility.visible[fd2.canonical]) continue;
						renderedErrFields[fd2.canonical] = true;
						formCard.appendChild(renderFieldControl(fd2, vm, errByField));
					}
					if (vm.validation && Array.isArray(vm.validation.errors)) {
						for (var uei = 0; uei < vm.validation.errors.length; uei++) {
							var uer = vm.validation.errors[uei];
							if (!renderedErrFields[uer.field]) unattachedErrors.push(uer);
						}
					}
					if (unattachedErrors.length > 0) {
						var ueBox = mkEl(doc, 'div', 'fss4-ne-card');
						ueBox.setAttribute('data-fss4-editor-unattached-errors', String(unattachedErrors.length));
						for (var uej = 0; uej < unattachedErrors.length; uej++) {
							var ueItem = mkEl(doc, 'div', 'fss4-ne-field-error', unattachedErrors[uej].message);
							ueItem.setAttribute('data-fss4-editor-error-for', unattachedErrors[uej].field);
							ueItem.setAttribute('data-fss4-editor-error-code', unattachedErrors[uej].code);
							ueBox.appendChild(ueItem);
						}
						formCard.appendChild(ueBox);
					}
					if (vm.validation && Array.isArray(vm.validation.warnings) && vm.validation.warnings.length > 0) {
						var warnBox = mkEl(doc, 'div', 'fss4-ne-card');
						warnBox.setAttribute('data-fss4-editor-warnings', String(vm.validation.warnings.length));
						for (var wi = 0; wi < vm.validation.warnings.length; wi++) {
							var wItem = vm.validation.warnings[wi];
							var wEl = mkEl(doc, 'div', 'fss4-ne-warn', wItem.message);
							if (wItem.code) wEl.setAttribute('data-fss4-editor-warn-code', wItem.code);
							warnBox.appendChild(wEl);
						}
						formCard.appendChild(warnBox);
					}

					// XHTTP main + independent downlink summary
					if (vm.xhttpChannels && vm.xhttpChannels.isXhttp && vm.xhttpChannels.main) {
						var xBox = mkEl(doc, 'div', 'fss4-ne-note');
						xBox.setAttribute('data-fss4-editor-xhttp-summary', '1');
						var xm = vm.xhttpChannels.main;
						var xmCertTxt = xm.verifyCertStatus === 'not_applicable' ? '不适用(无TLS)' : (xm.verifyCert ? '开启' : '跳过');
						var txt = 'XHTTP 主通道：TLS=' + (xm.tlsEnabled ? '开' : (xm.realityEnabled ? 'Reality' : '关')) +
							' · SNI=' + (xm.sni || '未设') + ' · 证书校验=' + xmCertTxt +
							' · ALPN=' + (xm.alpn.length ? xm.alpn.join(',') : '默认');
						if (vm.xhttpChannels.downlink) {
							var xd = vm.xhttpChannels.downlink;
							var xdCertTxt = xd.verifyCertStatus === 'not_applicable' ? '不适用(无TLS)' : (xd.verifyCert ? '开启' : '跳过');
							txt += ' | 独立下行：TLS=' + (xd.tlsEnabled ? '开' : (xd.realityEnabled ? 'Reality' : '关')) +
								' · SNI=' + (xd.sni || '未设') + ' · 证书校验=' + xdCertTxt;
						}
						xBox.textContent = txt;
						formCard.appendChild(xBox);
					}

					// Subscription-sourced connection parameter "save as copy" notice
					if (vm.requiresLocalCopy) {
						var copyBox = mkEl(doc, 'div', 'fss4-ne-card');
						copyBox.setAttribute('data-fss4-editor-copy-box', '1');
						copyBox.appendChild(mkEl(doc, 'div', 'fss4-ne-warn', '订阅来源节点的连接参数变更须另存为本地副本（默认不迁移已有用途）：'));
						var cpRow = mkEl(doc, 'div', 'fss4-ne-row-actions');
						var cpChk = mkEl(doc, 'input', 'fss4-ne-check');
						cpChk.type = 'checkbox';
						cpChk.id = mkId('save_as_copy');
						cpChk.checked = vm.saveAsCopyChoice;
						cpChk.setAttribute('data-fss4-editor-control', 'save-as-copy');
						cpChk.addEventListener('change', function() {
							store.setSaveAsCopyOptions({saveAsCopy: cpChk.checked});
							render();
						});
						var cpLbl = mkEl(doc, 'label', 'fss4-ne-label', '另存为本地副本');
						cpLbl.setAttribute('for', cpChk.id);
						cpRow.appendChild(cpChk);
						cpRow.appendChild(cpLbl);

						var migChk = mkEl(doc, 'input', 'fss4-ne-check');
						migChk.type = 'checkbox';
						migChk.id = mkId('migrate_roles');
						migChk.checked = vm.migrateRolesOnCopy;
						migChk.setAttribute('data-fss4-editor-control', 'migrate-roles');
						migChk.addEventListener('change', function() {
							store.setSaveAsCopyOptions({migrateRoles: migChk.checked});
							render();
						});
						var migLbl = mkEl(doc, 'label', 'fss4-ne-label', '同时迁移已有用途（默认关闭）');
						migLbl.setAttribute('for', migChk.id);
						cpRow.appendChild(migChk);
						cpRow.appendChild(migLbl);
						copyBox.appendChild(cpRow);
						formCard.appendChild(copyBox);
					}

					// Footer actions: Cancel (Escape), Preview, Stage to Draft, Continue Add (add mode ONLY)
					var foot = mkEl(doc, 'div', 'fss4-ne-row-actions');
					foot.setAttribute('data-fss4-editor-section', 'footer');

					var cnlBtn = mkEl(doc, 'button', 'fss4-ne-btn', '取消（Escape）');
					cnlBtn.type = 'button';
					cnlBtn.setAttribute('data-fss4-editor-action', 'cancel');
					cnlBtn.addEventListener('click', function() {
						store.cancel();
						clearEphemeralSecrets();
						lastPreview = null;
						render();
					});
					foot.appendChild(cnlBtn);

					var pvBtn = mkEl(doc, 'button', 'fss4-ne-btn', '预检差异');
					pvBtn.type = 'button';
					pvBtn.setAttribute('data-fss4-editor-action', 'preview');
					pvBtn.addEventListener('click', function() {
						lastPreview = store.previewCommit();
						render();
					});
					foot.appendChild(pvBtn);

					var stgBtn = mkEl(doc, 'button', 'fss4-ne-btn', '加入草稿（不激活）');
					stgBtn.type = 'button';
					stgBtn.setAttribute('data-fss4-editor-action', 'stage');
					stgBtn.addEventListener('click', function() {
						var stRes = store.stageToDraft();
						if (stRes && stRes.ok) {
							clearEphemeralSecrets();
							lastPreview = null;
						} else if (stRes && stRes.preview) {
							lastPreview = stRes.preview;
						}
						render();
					});
					foot.appendChild(stgBtn);

					if (vm.continueAddVisible) {
						var caChk = mkEl(doc, 'input', 'fss4-ne-check');
						caChk.type = 'checkbox';
						caChk.id = mkId('continue_add');
						caChk.checked = vm.continueAdd;
						caChk.setAttribute('data-fss4-editor-control', 'continue-add');
						caChk.addEventListener('change', function() {
							store.setContinueAdd(caChk.checked);
							render();
						});
						var caLbl = mkEl(doc, 'label', 'fss4-ne-label', '连续添加');
						caLbl.setAttribute('for', caChk.id);
						foot.appendChild(caChk);
						foot.appendChild(caLbl);
					}

					formCard.appendChild(foot);
					root.appendChild(formCard);
				}
			}

			// 3. Preview / #89 Impact / Staged Drafts summary
			var activeImpact = (lastPreview && lastPreview.impactPrecheck) ? lastPreview.impactPrecheck : (vm.validation && vm.validation.impactPrecheck ? vm.validation.impactPrecheck : null);
			if (lastPreview || (activeImpact && activeImpact.repairRequired)) {
				var pvCard = mkEl(doc, 'div', 'fss4-ne-card');
				pvCard.setAttribute('data-fss4-editor-preview', '1');
				pvCard.appendChild(mkEl(doc, 'div', 'fss4-ne-subhead', '变更预检摘要（凭据已脱敏 · 未写入）'));
				if (lastPreview) {
					pvCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
						'变更字段：' + (lastPreview.diff.changedFields.length ? lastPreview.diff.changedFields.join(', ') : '无') +
						' · 保持不变：' + lastPreview.untouched.join(', ')));
					pvCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
						'受影响服务：' + (lastPreview.affectedServices.length ? lastPreview.affectedServices.join('、') : '无')));
				}
				if (activeImpact && activeImpact.repairRequired) {
					pvCard.appendChild(mkEl(doc, 'div', 'fss4-ne-warn', '#89 引用预检阻断：节点变更导致活动角色能力不足，需先修复或取消。'));
					var apList = activeImpact.affectedPaths || [];
					for (var api = 0; api < apList.length; api++) {
						var ap = apList[api];
						var apEl = mkEl(doc, 'div', 'fss4-ne-line',
							'[' + nstr(ap.view) + '] ' + nstr(ap.owner) + '/' + nstr(ap.role) + '/IPv' + nstr(ap.family) +
							' · 状态=' + nstr(ap.status) + ' · 原因=' + nstr(ap.reason) +
							(Array.isArray(ap.path) && ap.path.length ? (' · 链路=' + ap.path.join(' -> ')) : ''));
						apEl.setAttribute('data-fss4-editor-impact-path', nstr(ap.owner) + ':' + nstr(ap.role) + ':' + nstr(ap.family));
						pvCard.appendChild(apEl);
					}
					var repActions = mkEl(doc, 'div', 'fss4-ne-row-actions');
					var repBtn = mkEl(doc, 'button', 'fss4-ne-btn', '前往 #89 修复引用');
					repBtn.type = 'button';
					repBtn.setAttribute('data-fss4-editor-action', 'goto-repair');
					repBtn.addEventListener('click', function() {
						store.navigateTo('#nodes', vm.uid ? {uid: vm.uid, source: 'config'} : {source: 'config'});
					});
					repActions.appendChild(repBtn);
					var repCnlBtn = mkEl(doc, 'button', 'fss4-ne-btn', '取消协议变更');
					repCnlBtn.type = 'button';
					repCnlBtn.setAttribute('data-fss4-editor-action', 'cancel-from-impact');
					repCnlBtn.addEventListener('click', function() {
						store.cancel();
						clearEphemeralSecrets();
						lastPreview = null;
						render();
					});
					repActions.appendChild(repCnlBtn);
					pvCard.appendChild(repActions);
				}
				root.appendChild(pvCard);
			}

			if (vm.stagedNodes.length > 0) {
				var stCard = mkEl(doc, 'div', 'fss4-ne-card');
				stCard.setAttribute('data-fss4-editor-staged-list', String(vm.stagedNodes.length));
				stCard.appendChild(mkEl(doc, 'div', 'fss4-ne-subhead', '已加入草稿的节点变更（' + String(vm.stagedNodes.length) + ' 条 · 均未激活）'));
				for (var si = 0; si < vm.stagedNodes.length; si++) {
					var sn = vm.stagedNodes[si];
					stCard.appendChild(mkEl(doc, 'div', 'fss4-ne-line',
						String(si + 1) + '. [' + sn.op + '] ' + sn.name + ' (' + sn.uid + ', type=' + sn.type + ')'));
				}
				root.appendChild(stCard);
			}

			container.appendChild(root);
			restoreFocus();
			return true;
		}

		function show() {
			visible = true;
			if (container.style) container.style.display = 'block';
			render();
			return handle;
		}

		function hide() {
			visible = false;
			if (container.style) container.style.display = 'none';
			return handle;
		}

		function unmount() {
			visible = false;
			clearEphemeralSecrets();
			lastPreview = null;
			lastContextKey = null;
			clearChildren(container);
			if (container.style) container.style.display = 'none';
			return true;
		}

		var handle = {
			route: 'config',
			store: store,
			render: render,
			show: show,
			hide: hide,
			unmount: unmount,
			isVisible: function() { return visible; }
		};
		render();
		return handle;
	}

	return {
		FULL_TYPES: FULL_TYPES.slice(),
		LITE_TYPES: LITE_TYPES.slice(),
		FULL_ONLY_TYPES: FULL_ONLY_TYPES.slice(),
		SINGLE_MODES: SINGLE_MODES.slice(),
		MAX_CHAIN_HOPS: MAX_CHAIN_HOPS,
		PROTOCOLS: deepClone(PROTOCOLS),
		OPTIONS: deepClone(OPTIONS),
		SYNONYM_FIELDS: deepClone(SYNONYM_FIELDS),
		TABLE_ONLY_FIELDS: deepClone(TABLE_ONLY_FIELDS),
		SPECIAL_CONTROLS: deepClone(SPECIAL_CONTROLS),
		LEGACY_ACTIONS: deepClone(LEGACY_ACTIONS),
		CHECKLIST_98: deepClone(CHECKLIST_98),
		getSynonymFieldMap: getSynonymFieldMap,
		resolveCanonicalField: resolveCanonicalField,
		getProtocolCapability: getProtocolCapability,
		buildCapabilityMatrix: buildCapabilityMatrix,
		shouldShowXrayFlow: shouldShowXrayFlow,
		normalizeHy2PortSpec: normalizeHy2PortSpec,
		validateSinglePort: validateSinglePort,
		normalizeXrayAlpn: normalizeXrayAlpn,
		decodeStoredJsonOnce: decodeStoredJsonOnce,
		decodeStoredSecretOnce: decodeStoredSecretOnce,
		validateCustomJson: validateCustomJson,
		inspectXhttpChannels: inspectXhttpChannels,
		l3NormalizeP256Key: l3NormalizeP256Key,
		l3ValidateP256Key: l3ValidateP256Key,
		detectCustomL3MetaFromDoc: detectCustomL3MetaFromDoc,
		detectCustomL3ProtoFromDoc: detectCustomL3ProtoFromDoc,
		validateL3DraftFields: validateL3DraftFields,
		parseL3QuickImport: parseL3QuickImport,
		computeL3Summary: computeL3Summary,
		computeFieldVisibility: computeFieldVisibility,
		createBlankNodeDraft: createBlankNodeDraft,
		detectStorageSchema: detectStorageSchema,
		parseStoredNodes: parseStoredNodes,
		buildRefsViewFromKv: buildRefsViewFromKv,
		validateFrontProxyChain: validateFrontProxyChain,
		listEligibleFrontOptions: listEligibleFrontOptions,
		runRefsImpactPrecheck: runRefsImpactPrecheck,
		projectNodeConfigs: projectNodeConfigs,
		isDisplayMask: isDisplayMask,
		sanitizeForLog: sanitizeForLog,
		createNodeEditorStore: createNodeEditorStore,
		mountNodeEditor: mountNodeEditor
	};
}));
