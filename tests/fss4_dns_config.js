#!/usr/bin/env node
/* Comprehensive unit + real dns_servers.json.js + real #108 Fss4Routes + real shell
 * ss_fss4_routes.sh / ss_fss4_dns.sh parity (default, BusyBox, BusyBox applets) +
 * #107 save vs apply + #125 5-layer runtime evidence + redaction tests for Issue #102. */
'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const vm = require('node:vm');
const {spawnSync} = require('node:child_process');

const ROOT = path.resolve(__dirname, '..');
const MOD_PATH = path.join(ROOT, 'fancyss', 'res', 'fss4-dns-config.js');
const DNS_SERVERS_PATH = path.join(ROOT, 'fancyss', 'res', 'dns_servers.json.js');
const ROUTES_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_routes.sh');
const DNS_SH = path.join(ROOT, 'fancyss', 'scripts', 'ss_fss4_dns.sh');
const MOD_SRC = fs.readFileSync(MOD_PATH, 'utf8');

const DC = require(MOD_PATH);
const Routes = require(path.join(ROOT, 'fancyss', 'res', 'fss4-routes.js'));
const Drafts = require(path.join(ROOT, 'fancyss', 'res', 'fss4-drafts.js'));

/* Load real /res/dns_servers.json.js via VM so tests use the exact shipping catalog! */
function loadRealDnsServers() {
	const ctx = {};
	vm.createContext(ctx);
	vm.runInContext(
		fs.readFileSync(DNS_SERVERS_PATH, 'utf8') + '\nthis.__out = {china: china_dnsData, trust: trust_dnsData};',
		ctx,
		{filename: 'dns_servers.json.js'}
	);
	return ctx.__out;
}
const REAL_DNS = loadRealDnsServers();

function b64(s) { return Buffer.from(String(s), 'utf8').toString('base64'); }
function stripStringsAndComments(code) {
	return code
		.replace(/\/\*[\s\S]*?\*\//g, '')
		.replace(/\/\/[^\n]*/g, '')
		.replace(/'(?:\\.|[^'\\])*'/g, "''")
		.replace(/"(?:\\.|[^"\\])*"/g, '""');
}

/* =========================================================================
 * 1. Strict ES5 & Security Static Hygiene on fancyss/res/fss4-dns-config.js
 * ========================================================================= */
{
	assert.ok(!MOD_SRC.includes('\r\n'), 'fss4-dns-config.js must use LF line endings');
	assert.ok(!MOD_SRC.includes('.innerHTML'), 'must NEVER use .innerHTML');
	assert.ok(!MOD_SRC.includes('outerHTML'), 'must NEVER use outerHTML');
	assert.ok(!MOD_SRC.includes('insertAdjacentHTML'), 'must NEVER use insertAdjacentHTML');
	assert.ok(!MOD_SRC.includes('document.write'), 'must NEVER use document.write');
	assert.ok(!/\bon(click|change|input)\s*=/.test(MOD_SRC), 'must NEVER use inline event handlers');
	assert.ok(!/\b(localStorage|sessionStorage)\b/.test(MOD_SRC), 'must NEVER touch web storage');
	assert.ok(!/\bdummy_script\b/.test(MOD_SRC), 'must NEVER call dummy_script.sh');
	assert.ok(!/\b(push_data|push_data_ws|update_ss|restart_dnsmaq|dns_test)\s*\(/.test(MOD_SRC), 'must NEVER call legacy DBus write/action functions');
	assert.ok(!/\bObject\.assign\b/.test(MOD_SRC), 'must be pure ES5 (no Object.assign)');
	assert.ok(!/\bArray\.from\b/.test(MOD_SRC), 'must be pure ES5 (no Array.from)');
	assert.ok(!/\.(startsWith|endsWith|includes|find|findIndex)\s*\(/.test(MOD_SRC), 'must be pure ES5 (no ES6 string/array helpers)');
	const stripped = stripStringsAndComments(MOD_SRC);
	assert.ok(!/\b(let|const|class)\b/.test(stripped), 'must contain zero ES6 let/const/class');
	assert.ok(!/=>/.test(stripped), 'must contain zero ES6 arrow functions');
	assert.ok(!/`/.test(stripped), 'must contain zero ES6 template literals');
	new vm.Script(MOD_SRC, {filename: 'fss4-dns-config.js'});
	assert.equal(DC.FIELD_INVENTORY.length, 61, 'exact 61-field 3.6.10 DNS inventory required');
	assert.equal(DC.FIELD_INVENTORY.filter(f => f.route === 'dns').length, 7);
	assert.equal(DC.FIELD_INVENTORY.filter(f => f.route === 'china').length, 51);
	assert.equal(DC.FIELD_INVENTORY.filter(f => f.route === 'smart').length, 3);
}

/* =========================================================================
 * 2. Strict Base64 Validation, ss_dnsmasq Preservation Under dns_serverx,
 *    Inactive Plan Preservation Across chinadns-ng <-> smartdns Round-Trip,
 *    Full vs Lite Capability Gating
 * ========================================================================= */
{
	/* Strict Base64 validation */
	assert.equal(DC.base64DecodeUtf8Strict(b64('address=/weibo.com/2.2.2.2\n# 普通中文注释')).text, 'address=/weibo.com/2.2.2.2\n# 普通中文注释');
	assert.equal(DC.base64DecodeUtf8Strict('not*valid!base64').ok, false);
	assert.equal(DC.base64DecodeUtf8Strict('abcde').ok, false, 'len % 4 === 1 rejected');
	assert.equal(DC.base64DecodeUtf8Strict('AB==').ok, false, 'non-zero trailing pad bits rejected');

	const sampleDnsmasq = '# 填入自定义 dnsmasq 注释\naddress=/weibo.com/2.2.2.2\nbogus-nxdomain=220.250.64.18';
	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ispDns1: '202.96.128.86',
		ispDns2: '202.96.128.166',
		kv: {
			ss_basic_dns_plan: '1',
			ss_basic_chng: '2',
			ss_basic_chng_china_net_1_typ: 'dot',
			ss_basic_chng_china_dot_1_opt: '99',
			ss_basic_chng_china_dot_1_usr: 'dot.pub@1.12.12.21',
			ss_basic_smrt: '2',
			ss_basic_dns_serverx: '0',
			ss_dnsmasq: b64(sampleDnsmasq)
		}
	});

	/* Viewing #smart does NOT switch active plan (stays chinadns-ng '1') and shows "设置保留" banner! */
	const vmSmartInactive = store.getViewModel('smart');
	assert.equal(store.getActivePlan(), '1');
	assert.equal(vmSmartInactive.inactivePlanBanner.visible, true);
	assert.equal(vmSmartInactive.inactivePlanBanner.label, '设置保留');
	assert.equal(vmSmartInactive.inactivePlanBanner.activateActionLabel, '选用此方案');

	/* Switch ChinaDNS-NG -> SmartDNS -> ChinaDNS-NG: ALL ChinaDNS-NG & SmartDNS params preserved! */
	store.setDnsPlan('2');
	assert.equal(store.getActivePlan(), '2');
	const vmChinaInactive = store.getViewModel('china');
	assert.equal(vmChinaInactive.inactivePlanBanner.visible, true);
	assert.equal(vmChinaInactive.inactivePlanBanner.label, '设置保留');
	store.setSmartStrategy('1');
	store.setDnsPlan('1');
	assert.equal(store.getActivePlan(), '1');
	assert.equal(store.getViewModel('china').china.strategy, '2');
	assert.equal(store.getViewModel('china').china.slots.china[0].protocol, 'dot');
	assert.equal(store.getViewModel('china').china.slots.china[0].customValue, 'dot.pub@1.12.12.21');
	assert.equal(store.getViewModel('smart').smart.strategy, '1', 'SmartDNS strategy preserved when switching back');

	/* Enable & disable ss_basic_dns_serverx: ss_dnsmasq verbatim text preserved and marked inactive when enabled! */
	assert.equal(store.getViewModel('dns').planFields.ss_dnsmasq, sampleDnsmasq);
	assert.equal(store.getViewModel('dns').planFields.dnsmasqInactive, false);
	store.setPlanField('ss_basic_dns_serverx', true);
	assert.equal(store.getViewModel('dns').planFields.dnsmasqInactive, true);
	assert.ok(store.getViewModel('dns').planFields.dnsmasqInactiveNotice.includes('不生效'));
	assert.equal(store.getViewModel('dns').planFields.ss_dnsmasq, sampleDnsmasq, 'text preserved verbatim while dns_serverx enabled');
	store.setPlanField('ss_basic_dns_serverx', false);
	assert.equal(store.getViewModel('dns').planFields.dnsmasqInactive, false);
	assert.equal(store.getViewModel('dns').planFields.ss_dnsmasq, sampleDnsmasq, 'text preserved verbatim after toggling dns_serverx back off');

	/* Corrupt Base64 ss_dnsmasq fails closed on preview/apply! */
	const corruptStore = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {ss_dnsmasq: '!!!corrupt_base64!!!'}
	});
	const corruptPv = corruptStore.previewApply();
	assert.equal(corruptPv.ok, false);
	assert.equal(corruptPv.errors[0].code, 'INVALID_BASE64');

	/* Full vs Lite capability gating: hide Full-only fields in Lite while preserving saved DBus value! */
	const liteStore = DC.createDnsConfigStore({
		edition: 'lite',
		fullOnlyFields: ['ss_basic_dns_serverx'],
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {ss_basic_dns_plan: '1', ss_basic_dns_serverx: '1', ss_basic_block_resov: '0'}
	});
	assert.equal(liteStore.getViewModel('dns').visiblePlanFields.ss_basic_dns_serverx, false);
	assert.equal(liteStore.setPlanField('ss_basic_dns_serverx', false).code, 'FULL_ONLY_IN_LITE');
	assert.equal(liteStore.exportDraftKv().ss_basic_dns_serverx, '1', 'Lite must preserve saved hidden Full-only DBus value');
}

/* =========================================================================
 * 3. ChinaDNS-NG 6-Slot Protocol Isolation, Filtered Candidates, IPv6 Hiding,
 *    Precision Validation {group, slot, protocol, field, code}, Last-Upstream Protection
 * ========================================================================= */
{
	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ispDns1: '202.96.128.86',
		ispDns2: '202.96.128.166',
		ipv6Available: true
	});

	/* All 6 slots switch across UDP / TCP / DoT, presets & custom WITHOUT overwriting each other! */
	for (const group of ['china', 'trust']) {
		for (const slot of [1, 2, 3]) {
			const udpUsr = group === 'china' ? `114.114.114.${110 + slot}` : `8.8.8.${slot}:53`;
			const tcpUsr = group === 'china' ? `223.5.5.${slot}:53` : `1.1.1.${slot}:53`;
			const dotUsr = group === 'china' ? `dot.pub@1.12.12.${20 + slot}` : `one.one.one.one@1.1.1.${slot}:853`;
			store.setChinaSlotProtocol(group, slot, 'udp');
			assert.ok(store.getViewModel('china').china.slots[group][slot - 1].candidates.every(c => c.protocol === 'udp'));
			store.setChinaSlotPreset(group, slot, 'udp', '99');
			assert.equal(store.setChinaSlotCustom(group, slot, 'udp', udpUsr).ok, true);

			store.setChinaSlotProtocol(group, slot, 'tcp');
			assert.ok(store.getViewModel('china').china.slots[group][slot - 1].candidates.every(c => c.protocol === 'tcp'));
			store.setChinaSlotPreset(group, slot, 'tcp', '99');
			assert.equal(store.setChinaSlotCustom(group, slot, 'tcp', tcpUsr).ok, true);

			store.setChinaSlotProtocol(group, slot, 'dot');
			assert.ok(store.getViewModel('china').china.slots[group][slot - 1].candidates.every(c => c.protocol === 'dot'));
			store.setChinaSlotPreset(group, slot, 'dot', '99');
			assert.equal(store.setChinaSlotCustom(group, slot, 'dot', dotUsr).ok, true);

			/* Verify round-trip: UDP and TCP custom/opt values were NEVER overwritten by DoT! */
			const st = store.getViewModel('china').china.slots[group][slot - 1];
			assert.equal(st.protocols.udp.usr, udpUsr);
			assert.equal(st.protocols.tcp.usr, tcpUsr);
			assert.equal(st.protocols.dot.usr, dotUsr);
		}
	}

	/* Invalid address & empty custom pinpoint exact {group, slot, protocol, field, code}! */
	store.setChinaSlotProtocol('china', 2, 'udp');
	store.setChinaSlotPreset('china', 2, 'udp', '99');
	store.setChinaSlotCustom('china', 2, 'udp', '');
	const errEmpty = store.validate().chinaErrors.find(e => e.group === 'china' && e.slot === 2 && e.protocol === 'udp');
	assert.ok(errEmpty);
	assert.equal(errEmpty.field, 'ss_basic_chng_china_udp_2_usr');
	assert.equal(errEmpty.code, 'EMPTY_CUSTOM_UPSTREAM');

	/* Injection & bad port/DoT rejection matching ssconfig.sh::fss_dns_sanitize_token */
	store.setChinaSlotCustom('china', 2, 'udp', '8.8.8.8;conf-file /tmp/evil');
	assert.equal(store.validate().chinaErrors.find(e => e.slot === 2).code, 'INVALID_DNS_TOKEN');
	store.setChinaSlotCustom('china', 2, 'udp', '8.8.8.8:70000');
	assert.equal(store.validate().chinaErrors.find(e => e.slot === 2).code, 'INVALID_UPSTREAM_ADDRESS');
	store.setChinaSlotProtocol('trust', 3, 'dot');
	store.setChinaSlotPreset('trust', 3, 'dot', '99');
	store.setChinaSlotCustom('trust', 3, 'dot', 'not-a-valid-dot');
	const errDot = store.validate().chinaErrors.find(e => e.group === 'trust' && e.slot === 3 && e.protocol === 'dot');
	assert.ok(errDot);
	assert.equal(errDot.field, 'ss_basic_chng_trust_dot_3_usr');
	assert.equal(errDot.code, 'INVALID_DOT_ADDRESS');

	/* Disabling an invalid slot retains its config AND removes it from active validation! */
	assert.equal(store.setChinaSlotEnabled('china', 2, false).ok, true);
	assert.equal(store.setChinaSlotEnabled('trust', 3, false).ok, true);
	assert.equal(store.getViewModel('china').china.slots.china[1].protocols.udp.usr, '8.8.8.8:70000', 'disabled slot retains config');
	assert.equal(store.validate().chinaErrors.length, 0, 'disabled rows must not count toward active validation');

	/* Last-upstream protection: disable slot 3 -> allowed (slot 1 left); disable slot 1 -> BLOCKED! */
	assert.equal(store.setChinaSlotEnabled('china', 3, false).ok, true);
	const blkLastChina = store.setChinaSlotEnabled('china', 1, false);
	assert.equal(blkLastChina.ok, false);
	assert.equal(blkLastChina.code, 'LAST_UPSTREAM_PROTECTED');
	assert.equal(store.getViewModel('china').china.slots.china[0].enabled, true);

	assert.equal(store.setChinaSlotEnabled('trust', 2, false).ok, true);
	const blkLastTrust = store.setChinaSlotEnabled('trust', 1, false);
	assert.equal(blkLastTrust.ok, false);
	assert.equal(blkLastTrust.code, 'LAST_UPSTREAM_PROTECTED');

	/* Firmware without IPv6 service: hide IPv6 candidates while preserving old saved IPv6 value with notice! */
	const noV6Store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ipv6Available: false,
		kv: {
			ss_basic_chng_china_net_1_typ: 'udp',
			ss_basic_chng_china_udp_1_opt: '2400:3200::1'
		}
	});
	const slot1NoV6 = noV6Store.getViewModel('china').china.slots.china[0];
	assert.equal(slot1NoV6.candidates.some(c => c.net === 'ipv6'), false, 'IPv6 candidates hidden when ipv6Available=false');
	assert.equal(slot1NoV6.selectedOpt, '2400:3200::1', 'old saved IPv6 value preserved verbatim');
	assert.equal(slot1NoV6.preservedIpv6, true);
	assert.ok(slot1NoV6.ipv6HiddenNotice.includes('IPv6'));
}

/* =========================================================================
 * 4. AAAA Filtering Lock & Restore User Original Preference (#88 Linkage)
 * ========================================================================= */
{
	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ipv6ProxyEnabled: false,
		kv: {
			ss_basic_chng_ipv6_drop_direc: '0',
			ss_basic_chng_ipv6_drop_proxy: '1'
		}
	});
	/* Independent direct vs proxy when unlocked */
	store.setAaaaDropDirect(true);
	store.setAaaaDropProxy(false); /* User explicitly prefers proxy drop = OFF (0) */
	assert.equal(store.getViewModel('china').china.aaaa.dropDirect, true);
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, false);
	assert.equal(store.getViewModel('china').china.aaaa.proxyLocked, false);

	/* Enable IPv6 proxy with reject_fw policy -> locks drop_proxy ON ('1'), direct stays independent! */
	store.setIpv6Context({enabled: true, outbound: 'reject', mode: '2'});
	assert.equal(store.getViewModel('china').china.aaaa.proxyLocked, true);
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, true);
	assert.equal(store.setAaaaDropProxy(false).code, 'AAAA_PROXY_LOCKED');
	assert.equal(store.setAaaaDropDirect(false).ok, true, 'direct AAAA toggle stays independent');

	/* Switch to IPv6 proxy follow -> locks drop_proxy OFF ('0') */
	store.setIpv6Context({enabled: true, outbound: 'follow', mode: '7'});
	assert.equal(store.getViewModel('china').china.aaaa.proxyLocked, true);
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, false);

	/* Turn off IPv6 proxy -> unlocks & restores user's ORIGINAL preference (false / '0')! */
	const restored0 = store.setIpv6Context({enabled: false});
	assert.equal(restored0.aaaaProxyLock.locked, false);
	assert.equal(restored0.restoredUserPreference, '0');
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, false);

	/* Now test restoring user preference = ON ('1') after IPv6 follow lock turns off! */
	store.setAaaaDropProxy(true);
	store.setIpv6Context({enabled: true, outbound: 'follow', mode: '7'});
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, false);
	const restored1 = store.setIpv6Context({enabled: false});
	assert.equal(restored1.restoredUserPreference, '1');
	assert.equal(store.getViewModel('china').china.aaaa.dropProxy, true);

	/* Cluster 2: Mode 7 + outbound='reject' locks drop_proxy='0' (tproxy_v6) for BOTH override & fallback priorities! */
	for (const prio of ['override', 'fallback']) {
		const m7Rej = DC.computeIpv6DropProxyLock({enabled: true, outbound: 'reject', mode: '7', priority: prio});
		assert.equal(m7Rej.locked, true);
		assert.equal(m7Rej.runtimeMode, 'tproxy_v6', 'Mode 7 reject (' + prio + ') must run tproxy_v6');
		assert.equal(m7Rej.forcedValue, '0', 'Mode 7 reject (' + prio + ') must lock drop_proxy=0');
		assert.equal(m7Rej.allowsProxyAaaa, true);
	}
	const singleRej = DC.computeIpv6DropProxyLock({enabled: true, outbound: 'reject', mode: '2', priority: 'override'});
	assert.equal(singleRej.runtimeMode, 'reject_fw');
	assert.equal(singleRej.forcedValue, '1');
	assert.equal(singleRej.allowsProxyAaaa, false);

	/* Cluster 2: deriveRejectFwFallback for non-Xray outbound='node' (types 1/6/7/9) and missing/invalid ss_basic_proxy_ipv6_node */
	for (const nonXrayType of [1, 6, 7, 9]) {
		const nxStore = DC.createDnsConfigStore({
			chinaDnsData: REAL_DNS.china,
			trustDnsData: REAL_DNS.trust,
			kv: {
				ss_basic_mode: '2',
				ss_basic_type: String(nonXrayType),
				ss_basic_proxy_ipv6: '1',
				ss_basic_proxy_ipv6_outbound: 'node',
				ss_basic_proxy_ipv6_node: '2',
				ss_basic_chng_ipv6_drop_proxy: '0'
			},
			nodes: [{locator: 2, uid: 'u2', type: 4, server: 'n2.invalid'}]
		});
		const vmNx = nxStore.getViewModel('china').china.aaaa;
		assert.equal(vmNx.ipv6Context.rejectFwFallback, true, 'non-Xray type ' + nonXrayType + ' outbound=node must fallback to reject_fw');
		assert.equal(vmNx.proxyLocked, true);
		assert.equal(vmNx.dropProxy, true);
		assert.equal(nxStore.isDirty(), false, 'read-only open with rejectFwFallback lock must NOT be dirty');
	}
	const missingNodeStore = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '2',
			ss_basic_type: '4',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: '999'
		},
		nodes: [{locator: 2, uid: 'u2', type: 4, server: 'n2.invalid'}]
	});
	assert.equal(missingNodeStore.getViewModel('china').china.aaaa.ipv6Context.rejectFwFallback, true);
	assert.equal(missingNodeStore.getViewModel('china').china.aaaa.dropProxy, true);

	const validNodeStore = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '2',
			ss_basic_type: '4',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: '2'
		},
		nodes: [{locator: 2, uid: 'u2', type: 4, server: 'n2.invalid'}]
	});
	assert.equal(validNodeStore.getViewModel('china').china.aaaa.ipv6Context.rejectFwFallback, false);
	assert.equal(validNodeStore.getViewModel('china').china.aaaa.dropProxy, false);

	/* Round 2 Spec #1: hasRuleIpv6Policy gated on mode==='7' and m6==='node'||'reject' (exclude 'direct' and non-mode-7!) */
	const mode2WithShuntRules = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '2',
			ss_basic_type: '4',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: ''
		},
		rules: [{id: 'r1', enabled: 1, ipv6_mode: 'node', domains: ['v6.invalid']}]
	});
	assert.equal(mode2WithShuntRules.getViewModel('china').china.aaaa.ipv6Context.rejectFwFallback, true, 'mode=2 must NOT treat preserved Mode-7 shunt rules as active IPv6 rule policy');
	assert.equal(mode2WithShuntRules.getViewModel('china').china.aaaa.dropProxy, true);

	const mode7DirectOnlyRule = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '7',
			ss_basic_type: '4',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: ''
		},
		rules: [{id: 'r_dir', enabled: 1, ipv6_mode: 'direct', domains: ['dir.invalid']}]
	});
	assert.equal(mode7DirectOnlyRule.getViewModel('china').china.aaaa.ipv6Context.rejectFwFallback, true, 'Mode-7 direct-only rule must NOT count as hasRuleIpv6Policy');
	assert.equal(mode7DirectOnlyRule.getViewModel('china').china.aaaa.dropProxy, true);

	const mode7NodeRule = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '7',
			ss_basic_type: '4',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'node',
			ss_basic_proxy_ipv6_node: ''
		},
		rules: [{id: 'r_node', enabled: 1, ipv6_mode: 'node', domains: ['node6.invalid']}]
	});
	assert.equal(mode7NodeRule.getViewModel('china').china.aaaa.ipv6Context.rejectFwFallback, false, 'Mode-7 active node/reject rule policy avoids rejectFwFallback');
	assert.equal(mode7NodeRule.getViewModel('china').china.aaaa.dropProxy, false);

	/* Cluster 3: Read-only open with ss_basic_proxy_ipv6='1' + saved drop_proxy='1' must NOT be falsely dirty or clobber persisted pref! */
	const roLocked = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {
			ss_basic_mode: '7',
			ss_basic_proxy_ipv6: '1',
			ss_basic_proxy_ipv6_outbound: 'follow',
			ss_basic_chng_ipv6_drop_proxy: '1'
		}
	});
	assert.equal(roLocked.isDirty(), false, 'read-only open under IPv6 lock must NEVER be falsely dirty');
	assert.equal(roLocked.getChangedFields().length, 0);
	assert.equal(roLocked.exportDraftKv().ss_basic_chng_ipv6_drop_proxy, '1', 'persisted user preference preserved in exportDraftKv');
	assert.equal(roLocked.getViewModel('china').china.aaaa.dropProxy, false, 'effective locked display reflects forced 0');
	assert.equal(roLocked.getViewModel('china').china.aaaa.persistedDropProxy, true);
	roLocked.setChinaStrategy('2');
	assert.deepEqual(roLocked.getChangedFields().map(c => c.field), ['ss_basic_chng'], 'unrelated DNS edit must NOT clobber persisted drop_proxy');
	assert.equal(roLocked.exportDraftKv().ss_basic_chng_ipv6_drop_proxy, '1');
}

/* =========================================================================
 * 5. SmartDNS chn/gfw Groups: 0/1/16/17, Dedup, Disable/Restore,
 *    Last-Server Protection, Non-Truncating Load, IPv6 Disabled Round-Trip
 * ========================================================================= */
{
	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ipv6Available: true,
		kv: {ss_basic_dns_plan: '2', ss_basic_smrt: '6'} /* legacy 6 -> 3 */
	});
	assert.equal(store.getViewModel('smart').smart.strategy, '3');

	/* Selector is transient and separate from saved group! */
	const chnBefore = store.exportDraftKv().ss_basic_smrt_chn_dns;
	store.setSmartSelector('chn', 'tcp_223.6.6.6_53');
	assert.equal(store.exportDraftKv().ss_basic_smrt_chn_dns, chnBefore, 'transient selector must NOT mutate saved group');

	for (const group of ['chn', 'gfw']) {
		const candList = store.getCatalog().smartdns[group];
		assert.ok(candList.length >= 17, group + ' catalog must have >= 17 servers for 0/1/16/17 boundary tests');

		/* 0 servers blocked (preserves existing group!) */
		const r0 = store.setSmartdnsGroup(group, []);
		assert.equal(r0.ok, false);
		assert.equal(r0.code, 'GROUP_MIN_UPSTREAMS');

		/* 1 server valid; removing or disabling last server BLOCKED! */
		const r1 = store.setSmartdnsGroup(group, [candList[0]]);
		assert.equal(r1.ok, true);
		assert.equal(r1.count, 1);
		assert.equal(store.removeSmartdnsServer(group, candList[0].id).code, 'LAST_UPSTREAM_PROTECTED');
		assert.equal(store.toggleSmartdnsServer(group, candList[0].id, false).code, 'LAST_UPSTREAM_PROTECTED');

		/* Duplicate add does NOT increase count! */
		const rDup = store.addSmartdnsServer(group, candList[0].id);
		assert.equal(rDup.ok, false);
		assert.equal(rDup.duplicate, true);
		assert.equal(rDup.count, 1);

		/* Add 2nd server -> disable 2nd -> restore 2nd -> remove 2nd */
		assert.equal(store.addSmartdnsServer(group, candList[1].id).ok, true);
		assert.equal(store.toggleSmartdnsServer(group, candList[1].id, false).ok, true);
		assert.equal(store.toggleSmartdnsServer(group, candList[0].id, false).code, 'LAST_UPSTREAM_PROTECTED');
		assert.equal(store.toggleSmartdnsServer(group, candList[1].id, true).ok, true);

		/* 16 unique servers + 2 duplicates -> deduplicates to 16 (VALID!) */
		const sixteenPlusDup = candList.slice(0, 16).concat([candList[0], candList[1]]);
		const r16 = store.setSmartdnsGroup(group, sixteenPlusDup);
		assert.equal(r16.ok, true);
		assert.equal(r16.count, 16);
		assert.equal(r16.duplicatesRemoved, 2);

		/* 17th unique server rejected, preserving user input AND never truncating existing 16! */
		const r17Add = store.addSmartdnsServer(group, candList[16]);
		assert.equal(r17Add.ok, false);
		assert.equal(r17Add.code, 'SMARTDNS_GROUP_LIMIT_EXCEEDED');
		assert.equal(r17Add.count, 16);
		assert.equal(r17Add.attemptedCount, 17);
		assert.equal(r17Add.preservedInput.id, candList[16].id);
		assert.equal(store.getViewModel('smart').smart[group].count, 16);

		const r17Batch = store.setSmartdnsGroup(group, candList.slice(0, 17));
		assert.equal(r17Batch.ok, false);
		assert.equal(r17Batch.code, 'SMARTDNS_GROUP_LIMIT_EXCEEDED');
		assert.equal(r17Batch.preservedInput.length, 17);
		assert.equal(store.getViewModel('smart').smart[group].count, 16);
	}

	/* Existing saved group with 17 items MUST NOT be truncated on load! */
	const raw17 = DC.encodeSmartdnsGroup(store.getCatalog().smartdns.gfw.slice(0, 17));
	const loaded17 = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: {ss_basic_dns_plan: '2', ss_basic_smrt_gfw_dns: raw17}
	});
	assert.equal(loaded17.getViewModel('smart').smart.gfw.count, 17, 'existing >16 group must NEVER be silently truncated');
	assert.equal(loaded17.previewApply().ok, false);
	assert.equal(loaded17.previewApply().errors[0].code, 'SMARTDNS_GROUP_LIMIT_EXCEEDED');

	/* Existing IPv6 SmartDNS entries preserved with clear notice when ipv6Available=false on round-trip readback! */
	const v6ChnItem = {id: 'udp_2400:3200::1_53', proto: 'udp', provider: '阿里公共DNS', kind: 'preset', addr: '2400:3200::1', port: 53, net: 'ipv6'};
	const v4ChnItem = {id: 'udp_223.5.5.5_53', proto: 'udp', provider: '阿里公共DNS', kind: 'preset', addr: '223.5.5.5', port: 53, net: 'ipv4'};
	const encodedV6Chn = DC.encodeSmartdnsGroup([v6ChnItem, v4ChnItem]);
	const noV6Sm = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		ipv6Available: false,
		kv: {ss_basic_dns_plan: '2', ss_basic_smrt_chn_dns: encodedV6Chn}
	});
	const chnVm = noV6Sm.getViewModel('smart').smart.chn;
	assert.equal(chnVm.count, 2, 'IPv6 entry preserved when ipv6Available=false');
	assert.equal(chnVm.preservedIpv6Count, 1);
	assert.equal(chnVm.candidates.some(c => c.net === 'ipv6'), false, 'IPv6 candidates hidden from picker');
	const roundTripped = DC.parseSmartdnsGroup(noV6Sm.exportDraftKv().ss_basic_smrt_chn_dns, 'chn', noV6Sm.getCatalog(), {ipv6Available: false});
	assert.equal(roundTripped.items.some(it => it.addr === '2400:3200::1'), true, 'IPv6 entry survives round-trip readback');
}

/* =========================================================================
 * 6. Cross-Source Conflicts (Reactive Appear/Disappear, Identical Dedup,
 *    Zero Subscription URL / Credential Leakage) & Node IPv4-Only Pure-AAAA
 * ========================================================================= */
{
	const SUB_SECRET = 'https://user:pass@sub.airport.invalid/feed?token=SECRET_SUB_999';
	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		secrets: ['SECRET_SUB_999'],
		nodes: [
			{locator: 1, uid: 'airA:u1', type: 4, server: 'shared.node.invalid', source: 'airA', a: ['203.0.113.1'], aaaa: ['2001:db8::1']},
			{locator: 2, uid: 'airB:u2', type: 4, server: 'purev6.node.invalid', source: 'airB', a: [], aaaa: ['2001:db8::2']}
		],
		dedicatedSources: [
			{source: SUB_SECRET, sourceId: 'airA', domain: 'shared.node.invalid', kind: 'node', policy: {group: 'airport_airA', upstream: 'doh_airA', aaaa: 'keep'}},
			{source: 'airC', sourceId: 'airC', domain: 'samepol.node.invalid', kind: 'node', policy: {group: 'node', upstream: 'chn', aaaa: 'keep'}},
			{source: 'airD', sourceId: 'airD', domain: 'samepol.node.invalid', kind: 'node', policy: {group: 'node', upstream: 'chn', aaaa: 'keep'}}
		],
		choiceOrder: ['airport_airA', 'node']
	});

	const c1 = store.analyzeConflicts();
	assert.equal(c1.conflicts.length, 1, 'differing policy across sources surfaces conflict');
	assert.equal(c1.conflicts[0].domain, 'shared.node.invalid');
	assert.equal(c1.conflicts[0].activeChoice.group, 'airport_airA');
	assert.equal(c1.conflicts[0].chosenBy, 'choice_order');
	assert.equal(c1.deduplicated.length, 1, 'identical policy across sources deduplicates cleanly');
	assert.equal(c1.deduplicated[0].domain, 'samepol.node.invalid');
	assert.ok(!JSON.stringify(c1).includes(SUB_SECRET) && !JSON.stringify(c1).includes('SECRET_SUB_999'), 'subscription URL & token NEVER leaked');

	/* Eliminate conflict reactively by aligning policy -> conflict disappears! */
	store.setDedicatedSources([
		{source: 'airA', sourceId: 'airA', domain: 'shared.node.invalid', kind: 'node', policy: {group: 'node', upstream: 'chn', aaaa: 'keep'}}
	]);
	const c2 = store.analyzeConflicts();
	assert.equal(c2.conflicts.length, 0, 'conflict disappears reactively when policies align');
	assert.equal(c2.deduplicated.length, 1);

	/* Enable ss_basic_node_ipv4_only -> pure-AAAA node returns NO_NODE_A and previews as full_restart! */
	store.setPlanField('ss_basic_node_ipv4_only', true);
	const pvV4 = store.previewApply();
	assert.equal(pvV4.restartScope, 'full_restart', 'ss_basic_node_ipv4_only MUST preview as full_restart');
	assert.equal(pvV4.ok, false);
	assert.ok(pvV4.errors.some(e => e.code === 'NO_NODE_A' && e.domain === 'purev6.node.invalid'));
	const nlPure = DC.evaluateNodeLookup({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'reject']});
	assert.equal(nlPure.code, 'NO_NODE_A');
	assert.equal(nlPure.businessIPv6Changed, false);
	assert.deepEqual(nlPure.businessAAAA, ['keep', 'filter']);

	/* Cluster 4: NO_NODE_A checks ALL node server fields (hy2_server/naive_server/anytls_server + host:port) & frontDomains;
	 * Lite analyzeDomainConflicts excludes Full-only (type 6/7/9) front hops! */
	const protoV4Store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		edition: 'full',
		kv: {ss_basic_node_ipv4_only: '1'},
		nodes: [
			{locator: 1, uid: 'u_hy2', type: 6, hy2_server: 'hy2.v6only.invalid:443', a: [], aaaa: ['2001:db8::6']},
			{locator: 2, uid: 'u_naive', type: 7, naive_server: 'naive.v6only.invalid:8443', a: [], aaaa: ['2001:db8::7']},
			{locator: 3, uid: 'u_anytls', type: 9, anytls_server: 'anytls.v6only.invalid', a: [], aaaa: ['2001:db8::9']},
			{locator: 4, uid: 'u_lit', type: 4, server: '[2001:db8::4]:443', a: [], aaaa: ['2001:db8::4']}
		],
		frontDomains: [
			{domain: 'front.v6only.invalid:443', uid: 'front_a', a: [], aaaa: ['2001:db8::10']}
		]
	});
	const noADomains = protoV4Store.validate().nodeLookupErrors.map(e => e.domain).sort();
	assert.deepEqual(noADomains, ['anytls.v6only.invalid', 'front.v6only.invalid', 'hy2.v6only.invalid', 'naive.v6only.invalid'],
		'HY2/Naive/AnyTLS host:port & frontDomains must all trigger NO_NODE_A while literal IP is skipped');

	const liteFrontConf = DC.analyzeDomainConflicts({
		edition: 'lite',
		nodes: [
			{locator: 1, uid: 'u_vless', type: 4, server: 'ok.vless.invalid', dialer_proxy: '6'},
			{locator: 6, uid: 'u_hy2_front', type: 6, hy2_server: 'fullonly.front.invalid'}
		]
	});
	assert.deepEqual(liteFrontConf.domains.map(d => d.domain), ['ok.vless.invalid'], 'Lite must NOT leak Full-only front hops into conflicts');
}

/* =========================================================================
 * 7. Real #108 Fss4Routes Dual-Plan (ChinaDNS-NG + SmartDNS) A/AAAA & Routing
 *    Evidence (S108-05, 06, 07, 08, 09, 20): Overlapping AB/BA, 4 Classes,
 *    IP-Only vs Domain Rules, Cached AAAA, No-IPv6 Environment
 * ========================================================================= */
{
	const EPOCH = Routes.makeEpoch();
	function ref(owner, role, family, binding, active, uid, locator) {
		return {owner, role, family, active: active !== false, binding, uid: uid || null, locator: locator || null, front: 'inherit', frontUid: null};
	}
	function buildOverlapSnap(order, policy, b6, extra) {
		extra = extra || {};
		const nodes = [1, 2, 4, 5].map(i => ({
			locator: i, uid: 'N:' + i, identity: 'n' + i, source: 'N', type: 4, state: 'ready',
			server: 'n' + i + '.node.invalid', a: ['203.0.113.' + i], aaaa: ['2001:db8::' + i]
		}));
		const rulesBy = {
			A: {id: 'A', enabled: 1, target_node_id: '1', ipv6_mode: 'inherit', domains: ['overlap.invalid']},
			B: {id: 'B', enabled: 1, target_node_id: '2', ipv6_mode: b6 === 'reject' ? 'reject' : 'node', ipv6_node_id: b6 === 'reject' ? null : String(b6), domains: ['overlap.invalid']},
			DIR: {id: 'DIR', enabled: 1, target_node_id: 'DIRECT', ipv6_mode: 'direct', domains: ['cn.direct.invalid']},
			IPONLY: {id: 'IPONLY', enabled: 1, target_node_id: '1', ipv6_mode: 'reject', ips: ['2001:db8:cafe::/48']}
		};
		const refs = [
			ref('sys', 'system', 'both', 'fixed', true, 'N:1', 1),
			ref('def', 'fallback', 'both', 'fixed', true, 'N:1', 1),
			ref('sys', 'ipv6', '6', extra.globalReject ? 'reject' : 'fixed', true, extra.globalReject ? null : 'N:5', extra.globalReject ? null : 5),
			ref('DIR', 'service', '4', 'direct'),
			ref('DIR', 'service', '6', 'direct'),
			ref('IPONLY', 'service', '4', 'fixed', true, 'N:1', 1),
			ref('IPONLY', 'service', '6', 'reject')
		];
		for (const rid of ['A', 'B']) {
			refs.push(ref(rid, 'service', '4', 'fixed', true, rid === 'A' ? 'N:1' : 'N:2', rid === 'A' ? 1 : 2));
			refs.push(b6 === 'reject' && rid === 'B'
				? ref(rid, 'service', '6', 'reject')
				: (rid === 'A' ? ref(rid, 'service', '6', 'inherit') : ref(rid, 'service', '6', 'fixed', true, 'N:' + b6, b6)));
		}
		return {
			snapshotId: 'OVL102', epoch: Object.assign({}, EPOCH), schema: 2, nodes, refs,
			rules: [rulesBy[order[0]], rulesBy[order[1]], rulesBy.DIR, rulesBy.IPONLY],
			global6: extra.globalReject ? {mode: 'reject', id: 'global'} : {mode: 'node', targetUid: 'N:5', id: 'global'},
			kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: extra.entry6 === false ? '0' : '1', ss_basic_proxy_ipv6_priority: policy, ss_basic_node_ipv4_only: extra.nodeV4Only ? '1' : '0'},
			acl: {rows: [{index: 1, id: 'tv', match: 'mac', ip: null, mac: '02:00:00:00:00:26', name: 'TV', mode: '7', port: 'all', udp: null, quic: null}], mainMode: 7, dnsHijack: true},
			cache: extra.cache || {},
			capabilities: {udp: true, ext: true, mangle: true}
		};
	}

	const rtStore = DC.createDnsConfigStore({chinaDnsData: REAL_DNS.china, trustDnsData: REAL_DNS.trust, epoch: EPOCH});
	const samples = [
		{label: 'direct_v4', family: '4', domain: 'cn.direct.invalid'},
		{label: 'direct_v6', family: '6', domain: 'cn.direct.invalid'},
		{label: 'overlap_v4', family: '4', domain: 'overlap.invalid'},
		{label: 'overlap_v6', family: '6', domain: 'overlap.invalid'},
		{label: 'ip_only_v6', family: '6', domain: null, address: '2001:db8:cafe::7'}
	];

	/* AB vs BA + rule reject across BOTH ChinaDNS-NG & SmartDNS */
	const abRej = rtStore.evaluateDnsRouting({
		snapshot: buildOverlapSnap('AB', 'override', 'reject'),
		policy6: 'override', entry6: true, samples
	});
	const baNode = rtStore.evaluateDnsRouting({
		snapshot: buildOverlapSnap('BA', 'override', 4),
		policy6: 'override', entry6: true, samples
	});
	assert.equal(abRej.ok, true);
	assert.notEqual(abRej.byResolver.china.tableId, abRej.byResolver.smart.tableId, 'china and smart compile distinct tableIds');
	for (const rName of ['china', 'smart']) {
		const cR = abRej.byResolver[rName];
		const dir6 = cR.traces.find(t => t.label === 'direct_v6').trace;
		const ov4 = cR.traces.find(t => t.label === 'overlap_v4').trace;
		const ov6 = cR.traces.find(t => t.label === 'overlap_v6').trace;
		const ip6 = cR.traces.find(t => t.label === 'ip_only_v6').trace;
		assert.deepEqual([dir6.action, dir6.dnsA, dir6.dnsAAAA], ['direct', 'keep', 'keep']);
		assert.deepEqual([ov4.action, ov4.ruleId, ov4.dnsA], ['proxy', 'A', 'keep']);
		/* Rule explicit reject affects ONLY matched domain AAAA while keeping A! */
		assert.deepEqual([ov6.action, ov6.ruleId, ov6.dnsA, ov6.dnsAAAA], ['reject', 'B', 'keep', 'filter']);
		/* IP-only rule has not_applicable DNS A/AAAA */
		assert.deepEqual([ip6.action, ip6.ruleId, ip6.dnsA, ip6.dnsAAAA], ['reject', 'IPONLY', 'not_applicable', 'not_applicable']);
		/* Reverse order BA changes v4 winner to B (N:2) and v6 to N:4 */
		const baOv4 = baNode.byResolver[rName].traces.find(t => t.label === 'overlap_v4').trace;
		const baOv6 = baNode.byResolver[rName].traces.find(t => t.label === 'overlap_v6').trace;
		assert.equal(baOv4.ruleId, 'B');
		assert.deepEqual(baOv6.path, ['N:4']);
	}

	/* S108-09: ALL 4 overlap vectors [['AB','override',4], ['AB','fallback',4], ['BA','override',4], ['AB','override','reject']]
	 * verified across BOTH ChinaDNS-NG & SmartDNS! */
	const s10809Vectors = [['AB', 'override', 4], ['AB', 'fallback', 4], ['BA', 'override', 4], ['AB', 'override', 'reject']];
	for (const rName of ['china', 'smart']) {
		const v4Out = [], v6Out = [], filterOut = [];
		for (const [order, pol, b6] of s10809Vectors) {
			const ev = rtStore.evaluateDnsRouting({
				snapshot: buildOverlapSnap(order, pol, b6),
				resolvers: [rName], policy6: pol, entry6: true,
				samples: [
					{label: 'ov4', family: '4', domain: 'overlap.invalid'},
					{label: 'ov6', family: '6', domain: 'overlap.invalid'}
				]
			});
			const t4 = ev.byResolver[rName].traces[0];
			const t6 = ev.byResolver[rName].traces[1];
			v4Out.push(t4.detail.landingLocator);
			v6Out.push(t6.trace.action === 'reject' ? 'reject' : t6.detail.landingLocator);
			filterOut.push(t6.trace.dnsAAAA === 'filter');
			assert.equal(t6.trace.dnsA, 'keep');
		}
		assert.deepEqual(v4Out, [1, 1, 2, 1], rName + ' S108-09 v4 arm mismatch');
		assert.deepEqual(v6Out, [4, 1, 4, 'reject'], rName + ' S108-09 v6 arm mismatch');
		assert.deepEqual(filterOut, [false, false, false, true], rName + ' S108-09 filterAAAA arm mismatch');
	}

	/* S108-06 multi-hop dialer cache verification (pure + real Fss4Routes across BOTH china & smart) */
	const nlS10806Ok = DC.evaluateNodeLookup({nodeV4Only: true, nodeA: 1, landingA: 1, dialerCache: 'AAAA', dialerA: 1});
	assert.deepEqual([nlS10806Ok.reuseAAAA, nlS10806Ok.query, nlS10806Ok.path, nlS10806Ok.dialer.cacheDropped], [false, 'A', 'ok', true]);
	const nlS10806NoDialer = DC.evaluateNodeLookup({nodeV4Only: true, nodeA: 1, landingA: 1, dialerCache: 'AAAA', dialerA: 0});
	assert.equal(nlS10806NoDialer.path, 'NO_NODE_A');
	assert.equal(nlS10806NoDialer.silentDirect, false);

	const hopSnap = buildOverlapSnap('AB', 'override', 'reject', {
		nodeV4Only: true, entry6: false,
		cache: {AAAA: {'n1.node.invalid': ['2001:db8::1'], 'n4.node.invalid': ['2001:db8::4']}}
	});
	/* Make rule A use N:4 as explicit multi-hop front/dialer */
	for (const rf of hopSnap.refs) {
		if (rf.owner === 'A' && rf.family === '4') { rf.front = 'fixed'; rf.frontUid = 'N:4'; }
	}
	const cachedEval = rtStore.evaluateDnsRouting({
		snapshot: hopSnap,
		policy6: 'override', entry6: false, nodeV4Only: true, samples
	});
	for (const rName of ['china', 'smart']) {
		assert.equal(cachedEval.byResolver[rName].meta.nodeLookups.find(x => x.uid === 'N:1').cacheDropped, true);
		assert.equal(cachedEval.byResolver[rName].meta.nodeLookups.find(x => x.uid === 'N:4').cacheDropped, true, rName + ' multi-hop dialer stale AAAA cache dropped');
		assert.equal(cachedEval.byResolver[rName].traces.find(t => t.label === 'overlap_v4').trace.nodeLookup, 'A');
		assert.equal(cachedEval.byResolver[rName].traces.find(t => t.label === 'overlap_v6').trace.dnsAAAA, 'filter');
	}
	assert.equal(cachedEval.byResolver.china.directives.noIpv6Line.includes('tag:node'), true);
	assert.equal(cachedEval.byResolver.smart.directives.ipv6Rules.includes('address /domain-set:node_direct/#6'), true);

	/* S108-07: nodeV4Only=false allows AAAA-only node when wan6=true without altering business6 */
	const nlS10807 = DC.evaluateNodeLookup({nodeV4Only: false, nodeA: 0, nodeAAAA: 1, wan6: true, business6: ['node', 'inherit', 'reject']});
	assert.equal(nlS10807.code, null);
	assert.equal(nlS10807.server, 'AAAA');
	assert.equal(nlS10807.reuseAAAA, true);
	assert.deepEqual(nlS10807.businessAAAA, ['keep', 'keep', 'filter']);
	assert.equal(nlS10807.businessIPv6Changed, false);

	/* S108-08: WAN6 delayed + stale callback (wanEpoch: 5, callbackEpoch: 4 -> discard, runtime6: pending, change4: false) */
	assert.deepEqual(
		DC.evaluateWan6Scenario({wanEpoch: 5, callbackEpoch: 4, rule6: 'node'}),
		{discard: true, config6: 'node', runtime6: 'pending', change4: false}
	);
	const wanPendingSnap = buildOverlapSnap('AB', 'override', 4);
	wanPendingSnap.wan6 = {pending: true, wanEpoch: 5};
	const wanPendingEval = rtStore.evaluateDnsRouting({
		snapshot: wanPendingSnap, policy6: 'override', entry6: true,
		samples: [{label: 'ov4', family: '4', domain: 'overlap.invalid'}]
	});
	for (const rName of ['china', 'smart']) {
		assert.equal(wanPendingEval.byResolver[rName].canApply, true, rName + ' WAN6 pending must NOT break IPv4 compile');
		assert.equal(wanPendingEval.byResolver[rName].traces[0].trace.action, 'proxy');
	}

	/* S108-20: cold vs partial reload (sameCount: true, digestChanged: true -> invalidate, 0 diff) across BOTH china & smart */
	const snapR1 = buildOverlapSnap('AB', 'override', 4);
	const snapR2 = buildOverlapSnap('AB', 'override', 4);
	snapR2.epoch = Object.assign({}, EPOCH, {resourceDigest: 'rules2'});
	const evR1 = rtStore.evaluateDnsRouting({snapshot: snapR1, policy6: 'override', entry6: true});
	const evR2 = rtStore.evaluateDnsRouting({snapshot: snapR2, policy6: 'override', entry6: true});
	for (const rName of ['china', 'smart']) {
		const r1 = evR1.byResolver[rName];
		const r2 = evR2.byResolver[rName];
		assert.notEqual(r1.tableId, r2.tableId, rName + ' S108-20 digest change must invalidate tableId');
		assert.deepEqual(r1.order4, r2.order4);
		assert.deepEqual(r1.dns4, r2.dns4);
		const reloadCheck = DC.evaluateResourceReload({
			prevCount: snapR1.rules.length, nextCount: snapR2.rules.length,
			prevDigest: 'rules1', nextDigest: 'rules2',
			prevTableId: r1.tableId, nextTableId: r2.tableId, resolver: rName
		});
		assert.deepEqual(reloadCheck, {sameCount: true, digestChanged: true, invalidate: true, diffCount: 0, resolver: rName});
	}

	/* Global IPv6 reject class */
	const globRej = rtStore.evaluateDnsRouting({
		snapshot: buildOverlapSnap('AB', 'override', 4, {globalReject: true}),
		policy6: 'override', entry6: true,
		samples: [{label: 'other_v6', family: '6', domain: 'other.proxy.invalid'}]
	});
	assert.equal(globRej.byResolver.china.traces[0].trace.action, 'reject');
	assert.equal(globRej.byResolver.smart.traces[0].trace.action, 'reject');
}

/* =========================================================================
 * 8. #107 Save vs Apply Separation, Cancel Never Restarts, Unrelated #82 Draft
 *    Preservation, & #125 Honest 5-Layer Runtime Evidence (S107-07, 09, 11)
 * ========================================================================= */
{
	const baseKv = {ss_basic_dns_plan: '1', ss_basic_node_ipv4_only: '0', ss_basic_mode: '7'};
	const draftSess = Drafts.createDraftSession({
		schema: 2, kv: baseKv, loadedKv: baseKv,
		epoch: Routes.makeEpoch(), savedRevision: 12, loadedRevision: 12, baseRevision: 12
	});
	draftSess.setIntent({field: 'ss_basic_proxy_ipv6', after: '1', page: '#dual'});

	const store = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		kv: baseKv,
		loadedKv: baseKv,
		draftSession: draftSess,
		unrelatedDrafts: {ss_basic_proxy_ipv6: {before: '0', after: '1'}}
	});

	store.setDnsPlan('2');
	const pvSave = store.previewSave();
	assert.equal(pvSave.ok, true);
	assert.equal(pvSave.op, 'save');
	assert.equal(pvSave.action, 'save_only');
	assert.equal(pvSave.reload, false);
	assert.equal(pvSave.restartScope, 'none');

	const pvApplyDns = store.previewApply();
	assert.equal(pvApplyDns.ok, true);
	assert.equal(pvApplyDns.op, 'apply');
	assert.equal(pvApplyDns.restartScope, 'dns_reload');
	assert.equal(pvApplyDns.firewallCheckRequired, true);
	assert.equal(pvApplyDns.proxyScopeExpanded, false);

	/* Stage to #82 draft session without clobbering unrelated #dual draft */
	const stRes = store.stageToDraft({op: 'save'});
	assert.equal(stRes.ok, true);
	assert.ok(draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan'));
	assert.ok(draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_proxy_ipv6'));

	/* Toggle ss_basic_node_ipv4_only -> previewApply MUST escalate to full_restart with reason;
	 * S107-11: mutating draft after DNS-only preview invalidates old plan -> REPLAN with reusePlan: false (both plans)! */
	assert.equal(store.isPreviewCurrent(pvApplyDns), true);
	store.setPlanField('ss_basic_node_ipv4_only', true);
	assert.equal(store.isPreviewCurrent(pvApplyDns), false, 'S107-11: toggling ss_basic_node_ipv4_only invalidates prior DNS-only preview');
	const replanCheck = store.validatePlanForConfirm(pvApplyDns);
	assert.equal(replanCheck.ok, false);
	assert.equal(replanCheck.code, 'REPLAN');
	assert.equal(replanCheck.reusePlan, false);
	assert.equal(replanCheck.writes, 0);
	assert.equal(replanCheck.restartScope, 'full_restart');

	const pvFull = store.previewApply();
	assert.equal(pvFull.restartScope, 'full_restart');
	assert.ok(pvFull.restartReasons.some(r => r.includes('节点域名仅解析 IPv4')));
	assert.equal(store.validatePlanForConfirm(pvFull).ok, true);

	/* Cluster 3: cancelDraft() resets userDropProxyPref AND reverts staged DNS intents in #82 draftSession
	 * while preserving unrelated #dual draft! */
	store.setAaaaDropProxy(false);
	assert.equal(store.getViewModel('china').china.aaaa.userDropProxyPref, false);
	const cancelRes = store.cancelDraft();
	assert.equal(cancelRes.restarted, false);
	assert.equal(cancelRes.reloaded, false);
	assert.equal(store.isDirty(), false);
	assert.equal(store.getViewModel('china').china.aaaa.userDropProxyPref, true, 'cancelDraft resets userDropProxyPref back to baseline');
	assert.ok(!draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_dns_plan'), 'cancelDraft reverts staged DNS intents from #82 draftSession');
	assert.ok(draftSess.getDiffModel().items.some(i => i.field === 'ss_basic_proxy_ipv6'), 'cancelDraft preserves unrelated #dual draft in #82 draftSession');
	assert.deepEqual(store.getUnrelatedDrafts(), {ss_basic_proxy_ipv6: {before: '0', after: '1'}});

	/* Cluster 6: #125 honest runtime evidence: NEVER fabricate 'verified' when generation/process/firewall are omitted! */
	const evOmittedComps = store.applyRuntimeReadback({
		state: 'loaded', savedRevision: 13, loadedRevision: 13,
		verify: {udpReady: true, tcpReady: true, queryReady: true, dnsOnly: true}
	});
	assert.equal(evOmittedComps.generation.status, 'unknown', 'omitted generation must remain unknown');
	assert.equal(evOmittedComps.process.status, 'unknown', 'omitted process must remain unknown');
	assert.equal(evOmittedComps.firewall.status, 'unknown', 'omitted firewall must remain unknown');
	assert.equal(evOmittedComps.loadedVerified, false, 'must NEVER infer loadedVerified when generation/process/firewall readback is omitted');

	const evSavedOnly = store.applyRuntimeReadback({state: 'saved_only', savedRevision: 13, loadedRevision: 12, udpReady: true, tcpReady: true, queryReady: true});
	assert.equal(evSavedOnly.loadedVerified, false);

	/* S107-07 (unverified rollback arm): udp: true, tcp: false, oldDns: 'unverified' -> protected, loadedRevision: null, releaseGuard: false! */
	const evS10707Prot = store.applyRuntimeReadback({
		state: 'loaded', savedRevision: 13, loadedRevision: 13,
		listeners: {udp: true, tcp: false},
		oldDns: 'unverified',
		verify: {queryReady: false, dnsOnly: true}
	});
	assert.equal(evS10707Prot.state, 'protected');
	assert.equal(evS10707Prot.loadedRevision, null);
	assert.equal(evS10707Prot.loadedVerified, false);
	assert.equal(evS10707Prot.guardState, 'active');
	assert.equal(evS10707Prot.releaseGuard, false);
	assert.equal(evS10707Prot.listeners.udpReady, true);
	assert.equal(evS10707Prot.listeners.tcpReady, false);

	const evUdpOnly = store.applyRuntimeReadback({
		state: 'old_running', savedRevision: 13, loadedRevision: 12, oldLoadedRevision: 12,
		rollback: 'restored', components: {config: 'verified', dns: 'restored', firewall: 'verified'},
		verify: {udpReady: true, tcpReady: false, queryReady: false, aReady: true, aaaaReady: false, firewallReady: 'verified', dnsOnly: true},
		failure: {code: 'PROTOCOL_UNREADY', path: 'tcp', reason: 'TCP 监听未就绪，已恢复旧版'}
	});
	assert.equal(evUdpOnly.loadedVerified, false);
	assert.equal(evUdpOnly.listeners.udpReady, true);
	assert.equal(evUdpOnly.listeners.tcpReady, false);
	assert.equal(evUdpOnly.listeners.dualProtocolReady, false);
	assert.equal(evUdpOnly.oldLoadedRevision, 12);
	assert.equal(evUdpOnly.firewall.ready, true);
	assert.equal(evUdpOnly.globalReady, false, 'DNS-only apply must NEVER claim globalReady');

	const evLoadedOk = store.applyRuntimeReadback({
		state: 'loaded', savedRevision: 13, loadedRevision: 13,
		components: {config: 'verified', dns: 'verified', firewall: 'verified'},
		verify: {udpReady: true, tcpReady: true, queryReady: true, aReady: true, aaaaReady: true, udpQueriesOk: true, tcpQueriesOk: true, owner: 'smartdns', firewallReady: 'verified', dnsOnly: true}
	});
	assert.equal(evLoadedOk.loadedVerified, true);
	assert.equal(evLoadedOk.listeners.dualProtocolReady, true);
	assert.equal(evLoadedOk.globalReady, false, 'DNS-only change must still report dnsOnlyScope=true and NOT falsely claim globalReady');
	assert.equal(evLoadedOk.proxyScopeExpanded, false);

	/* Full-scope ready=true with verify.dnsOnly=false accurately reflects globalReady */
	const evGlobalOk = store.applyRuntimeReadback({
		state: 'loaded', savedRevision: 14, loadedRevision: 14, ready: true,
		components: {config: 'verified', dns: 'verified', firewall: 'verified'},
		listeners: {udp: true, tcp: true},
		verify: {queryReady: true, aReady: true, aaaaReady: true, dnsOnly: false}
	});
	assert.equal(evGlobalOk.loadedVerified, true);
	assert.equal(evGlobalOk.dnsOnlyScope, false);
	assert.equal(evGlobalOk.globalReady, true);

	/* Loaded-version actions explicitly target loaded version, ignoring pending draft */
	store.setDnsPlan('2');
	const digAct = store.buildLoadedActionIntent('dns_test', {target: 'gfwlist'});
	const dmAct = store.buildLoadedActionIntent('restart_dnsmasq', {});
	assert.equal(digAct.targetVersion, 'loaded');
	assert.equal(digAct.draftIncluded, false);
	assert.equal(digAct.pendingDraftIgnored, true);
	assert.ok(digAct.explanation.includes('已加载版本'));
	assert.equal(dmAct.targetVersion, 'loaded');
	assert.equal(dmAct.draftIncluded, false);
	assert.ok(dmAct.explanation.includes('已加载版本'));

	/* Cluster 5: Adversarial Redaction across headers, quotes, JSON, Base64 w/o keyword, SmartDNS j1:<b64>, #82 drafts & ALL direct returns! */
	const BEARER_SEC = 'eyJhbGciOiJIUzI1NiJ9.SECRET_JWT_PAYLOAD_999';
	const COOKIE_SEC = 'sid=SECRET_COOKIE_VAL_888; csrf=XYZ';
	const QUOTED_PASS = 'QUOTED_SECRET_PASS_777';
	const JSON_PK = 'PRIVATE_KEY_SECRET_666';
	const PLAIN_B64_SEC = 'PLAIN_B64_NOPREFIX_555';
	const SM_SECRET = 'SMART_PROV_TOK_444';
	const redTxtCheck = DC.redactText(
		'Authorization: Bearer ' + BEARER_SEC + '\n' +
		'Cookie: ' + COOKIE_SEC + '\n' +
		'password="' + QUOTED_PASS + '"\n' +
		'{"password":"' + QUOTED_PASS + '","private_key":"' + JSON_PK + '","rss_protocol_param":"RSS_PARAM_333"}\n' +
		'Token STANDALONE_TOK_222\n' +
		'# 普通 dnsmasq 注释\naddress=/weibo.com/2.2.2.2'
	);
	for (const leak of [BEARER_SEC, 'SECRET_COOKIE_VAL_888', QUOTED_PASS, JSON_PK, 'RSS_PARAM_333', 'STANDALONE_TOK_222']) {
		assert.ok(!redTxtCheck.includes(leak), 'redactText leaked: ' + leak);
	}
	assert.ok(redTxtCheck.includes('# 普通 dnsmasq 注释') && redTxtCheck.includes('address=/weibo.com/2.2.2.2'), 'ordinary dnsmasq comment/directive preserved');

	const secDraftSess = Drafts.createDraftSession({
		schema: 2, kv: {ss_basic_dns_plan: '2'}, loadedKv: {ss_basic_dns_plan: '2'},
		epoch: Routes.makeEpoch(), savedRevision: 1, loadedRevision: 1, baseRevision: 1
	});
	const secStore = DC.createDnsConfigStore({
		chinaDnsData: REAL_DNS.china,
		trustDnsData: REAL_DNS.trust,
		draftSession: secDraftSess,
		secrets: ['MY_DNS_SECRET_777', PLAIN_B64_SEC, SM_SECRET],
		unrelatedDrafts: {
			ss_basic_password: {before: 'OLD_PASS_111', after: 'NEW_PASS_222'},
			ss_basic_note: {before: 'ok', after: 'Authorization: Bearer ' + BEARER_SEC}
		},
		kv: {
			ss_basic_dns_plan: '2',
			ss_basic_password: 'MY_DNS_SECRET_777',
			rss_protocol_param: 'RSS_SECRET_PARAM',
			private_key: 'PK_SECRET_VAL',
			public_key: 'PUB_SECRET_VAL',
			ss_online_links: 'https://user:pass@sub.invalid/feed?token=MY_DNS_SECRET_777',
			fss_node_1: b64(JSON.stringify({name: 'n1', password: 'MY_DNS_SECRET_777'})),
			ss_custom_plain_b64: b64('hello ' + PLAIN_B64_SEC + ' world'),
			ss_custom_json_prim_b64: b64(JSON.stringify('Authorization: Bearer ' + BEARER_SEC)),
			ss_dnsmasq: b64('# 普通 dnsmasq 注释\naddress=/weibo.com/2.2.2.2\n# Authorization: Bearer ' + BEARER_SEC)
		}
	});
	const skv = secStore.getSanitizedKv();
	assert.equal(skv.ss_basic_password, '[REDACTED]');
	assert.equal(skv.rss_protocol_param, '[REDACTED]');
	assert.equal(skv.private_key, '[REDACTED]');
	assert.equal(skv.public_key, '[REDACTED]');
	assert.equal(skv.ss_online_links, '[REDACTED]');
	assert.equal(skv.fss_node_1, '[REDACTED]');
	assert.ok(!DC.base64DecodeUtf8Strict(skv.ss_custom_plain_b64).text.includes(PLAIN_B64_SEC), 'Base64 w/o keyword prefix must still be redacted');
	const decPrimB64 = DC.base64DecodeUtf8Strict(skv.ss_custom_json_prim_b64).text;
	assert.ok(!decPrimB64.includes(BEARER_SEC), 'Base64-encoded JSON string primitive secret must be redacted');
	assert.equal(JSON.parse(decPrimB64), 'Authorization: [REDACTED]');
	const decodedDm = DC.base64DecodeUtf8Strict(skv.ss_dnsmasq).text;
	assert.ok(decodedDm.includes('# 普通 dnsmasq 注释') && decodedDm.includes('address=/weibo.com/2.2.2.2'), 'non-secret dnsmasq comment/directive preserved');
	assert.ok(!decodedDm.includes(BEARER_SEC), 'Bearer secret in Base64 ss_dnsmasq must be redacted');

	/* Round 2 Standards #2: getUnrelatedDrafts() MUST redact sensitive keys and values! */
	const redUnrel = secStore.getUnrelatedDrafts();
	assert.equal(redUnrel.ss_basic_password, '[REDACTED]');
	assert.ok(!JSON.stringify(redUnrel).includes('OLD_PASS_111') && !JSON.stringify(redUnrel).includes('NEW_PASS_222'));
	assert.ok(!JSON.stringify(redUnrel).includes(BEARER_SEC));

	/* Direct returns, hashed fingerprints & SmartDNS j1:<b64> staged to #82 draftSession MUST NEVER leak secrets! */
	const presetRet = secStore.setChinaSlotPreset('china', 1, 'udp', '223.5.5.5?token=' + SM_SECRET);
	assert.ok(!JSON.stringify(presetRet).includes(SM_SECRET), 'setChinaSlotPreset direct return must redact');
	const addSmRet = secStore.addSmartdnsServer('chn', {
		id: 'udp_203.0.113.88_53', proto: 'udp', provider: 'Provider ' + SM_SECRET, kind: 'preset', addr: '203.0.113.88', port: 53, net: 'ipv4'
	});
	assert.equal(addSmRet.ok, true);
	assert.ok(!JSON.stringify(addSmRet).includes(SM_SECRET), 'addSmartdnsServer direct return must redact');
	const overItems = [];
	for (let oi = 1; oi <= 17; oi++) {
		overItems.push({id: 'udp_203.0.113.' + oi + '_53', proto: 'udp', provider: 'Prov ' + SM_SECRET, kind: 'preset', addr: '203.0.113.' + oi, port: 53, net: 'ipv4'});
	}
	const setSmOverRet = secStore.setSmartdnsGroup('chn', overItems);
	assert.equal(setSmOverRet.code, 'SMARTDNS_GROUP_LIMIT_EXCEEDED');
	assert.ok(!JSON.stringify(setSmOverRet).includes(SM_SECRET), 'setSmartdnsGroup direct return must redact preservedInput');
	assert.ok(!JSON.stringify(secStore.getViewModel('smart')).includes(SM_SECRET), 'buildSmartGroupVm must redact');

	/* Round 2 Standards #1: fingerprint is a SHA-256 hex digest (zero raw KV/Base64/secret leak) AND
	 * isPreviewCurrent(previewApply()) === true even when secret strings exist in slot/dnsmasq inputs! */
	const pvSecSave = secStore.previewSave();
	assert.match(pvSecSave.fingerprint, /^sha256:[0-9a-f]{64}$/);
	assert.ok(!JSON.stringify(pvSecSave).includes(SM_SECRET) && !JSON.stringify(pvSecSave).includes(BEARER_SEC) && !JSON.stringify(pvSecSave).includes(b64(BEARER_SEC)));
	assert.equal(secStore.isPreviewCurrent(pvSecSave), true, 'isPreviewCurrent(previewSave()) must hold with secrets present');

	const pvSec = secStore.previewApply();
	assert.match(pvSec.fingerprint, /^sha256:[0-9a-f]{64}$/);
	assert.ok(!JSON.stringify(pvSec).includes(SM_SECRET) && !JSON.stringify(pvSec).includes(BEARER_SEC), 'previewApply direct return & fingerprint must redact');
	assert.equal(secStore.isPreviewCurrent(pvSec), true, 'isPreviewCurrent(previewApply()) must hold with secrets present');
	assert.equal(secStore.validatePlanForConfirm(pvSec).ok, true);
	assert.match(secStore.getViewModel('smart').lastPreview.fingerprint, /^sha256:[0-9a-f]{64}$/);
	const stagedSec = secStore.stageToDraft({op: 'save'});
	assert.equal(stagedSec.ok, true);
	assert.match(stagedSec.preview.fingerprint, /^sha256:[0-9a-f]{64}$/);
	assert.ok(!JSON.stringify(stagedSec).includes(SM_SECRET) && !JSON.stringify(stagedSec).includes(BEARER_SEC));
	const chnDiff = secDraftSess.getDiffModel().items.find(i => i.field === 'ss_basic_smrt_chn_dns');
	assert.ok(chnDiff && chnDiff.modifiedValue.startsWith('j1:'));
	const decodedDraftSm = DC.base64DecodeUtf8Strict(chnDiff.modifiedValue.slice(3)).text;
	assert.ok(!decodedDraftSm.includes(SM_SECRET), 'SmartDNS j1:<b64> staged to #82 draftSession must redact secrets');
	assert.ok(!JSON.stringify(secDraftSess.getDiffModel()).includes(SM_SECRET), '#82 draftSession diff model must not leak secrets');
}

/* =========================================================================
 * 9. Real Linux Shell Parity against ss_fss4_routes.sh & ss_fss4_dns.sh
 *    (Default sh, BusyBox ash, and BusyBox Applets)
 * ========================================================================= */
function runRealShellParity() {
	if (process.platform === 'win32') return;
	const useBusybox = process.env.FSS4_DNS_CONFIG_JS_BUSYBOX === '1' || process.env.FSS4_BUSYBOX_APPLETS === '1';
	const busybox = process.env.FSS_TEST_BUSYBOX || 'busybox';
	const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'fss4-dns102-sh-'));
	try {
		const binDir = path.join(tmp, 'bin');
		const scratch = path.join(tmp, 'scratch');
		fs.mkdirSync(binDir);
		fs.mkdirSync(scratch);
		let appletDir = null;
		if (process.env.FSS4_BUSYBOX_APPLETS === '1') {
			appletDir = path.join(tmp, 'applets');
			fs.mkdirSync(appletDir);
			for (const a of ['cat', 'mkdir', 'rm', 'chmod', 'mktemp', 'mv', 'sha256sum', 'awk', 'sort', 'tr', 'sed', 'wc']) {
				fs.symlinkSync(busybox, path.join(appletDir, a));
			}
		}
		const env = Object.assign({}, process.env, {
			PATH: (appletDir ? appletDir + ':' : '') + binDir + ':' + process.env.PATH,
			TMPDIR: scratch,
			FSS4_JQ_BIN: process.env.FSS4_TEST_JQ || 'jq',
			LC_ALL: 'C'
		});
		const runSh = (scriptPath, args, stdinObj, extraEnv) => {
			const cmd = useBusybox ? [busybox, 'ash', scriptPath].concat(args) : ['sh', scriptPath].concat(args);
			const res = spawnSync(cmd[0], cmd.slice(1), {
				input: typeof stdinObj === 'string' ? stdinObj : JSON.stringify(stdinObj),
				encoding: 'utf8',
				env: Object.assign({}, env, extraEnv || {}),
				timeout: 60000,
				cwd: ROOT
			});
			assert.equal(res.status, 0, `${path.basename(scriptPath)} failed rc=${res.status}: ${res.stderr}`);
			assert.equal(res.stderr, '', `${path.basename(scriptPath)} unexpected stderr: ${res.stderr}`);
			return JSON.parse(res.stdout);
		};

		/* 9a. Real ss_fss4_routes.sh parity for BOTH china and smart resolvers! */
		const EPOCH = Routes.makeEpoch();
		const snap = {
			snapshotId: 'SH102', epoch: EPOCH, schema: 2, edition: 'full',
			nodes: [
				{locator: 2, uid: 'A:u2', identity: 'u2', source: 'A', type: 4, state: 'ready', server: 'n2.invalid', a: ['203.0.113.2'], aaaa: ['2001:db8::2']},
				{locator: 41, uid: 'A:u41', identity: 'u41', source: 'A', type: 4, state: 'ready', server: 'n41.invalid', a: ['203.0.113.41'], aaaa: ['2001:db8::41']}
			],
			refs: [
				{owner: 'sys', role: 'system', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
				{owner: 'def', role: 'fallback', family: 'both', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
				{owner: 'video', role: 'service', family: '4', active: true, binding: 'fixed', uid: 'A:u2', locator: 2, front: 'inherit', frontUid: null},
				{owner: 'video', role: 'service', family: '6', active: true, binding: 'reject', uid: null, locator: null, front: 'inherit', frontUid: null}
			],
			rules: [{id: 'video', enabled: 1, target_node_id: '2', ipv6_mode: 'reject', domains: ['video.invalid']}],
			kv: {ss_basic_mode: '7', ss_basic_proxy_ipv6: '1', ss_basic_node_ipv4_only: '0', ss_basic_proxy_ipv6_priority: 'fallback'},
			acl: {rows: [{index: 1, id: 'tv', match: 'mac', ip: null, mac: '02:00:00:00:00:26', name: 'TV', mode: '7', port: '443', udp: null, quic: null}], mainMode: 7, dnsHijack: true},
			capabilities: {udp: true, ext: true, mangle: true}
		};
		const snapFile = path.join(tmp, 'snap.json');
		const tdir = path.join(tmp, 'tables');
		fs.mkdirSync(tdir);
		fs.writeFileSync(snapFile, JSON.stringify(snap));

		const jsStore = DC.createDnsConfigStore({chinaDnsData: REAL_DNS.china, trustDnsData: REAL_DNS.trust, epoch: EPOCH});
		const jsDual = jsStore.evaluateDnsRouting({
			snapshot: snap, entry6: true, policy6: 'fallback', nodeV4Only: false,
			samples: [{label: 'v6', family: '6', domain: 'video.invalid'}]
		});
		for (const resName of ['china', 'smart']) {
			const cReq = Routes.makeCompileRequest(Routes.makeCompileData({
				snapshotId: 'SH102', epoch: EPOCH, view: 'draft', resolver: resName,
				nodeV4Only: false, entry6: true, policy6: 'fallback'
			}));
			const shEnv = runSh(ROUTES_SH, ['routes.compile'], cReq, {FSS4_ROUTES_SNAPSHOT_FILE: snapFile, FSS4_ROUTES_TABLE_DIR: tdir});
			assert.deepEqual(shEnv, jsDual.byResolver[resName].compileEnv, 'ss_fss4_routes.sh compile parity mismatch for ' + resName);
			const tReq = Routes.makeTraceRequest(Routes.makeTraceData({tableId: shEnv.data.tableId, epoch: EPOCH, device: Routes.makeDevice({family: '6', domain: 'video.invalid', dnsSource: resName === 'smart' ? 'smartdns' : 'chinadns-ng'})}));
			const shTr = runSh(ROUTES_SH, ['routes.trace'], tReq, {FSS4_ROUTES_SNAPSHOT_FILE: snapFile, FSS4_ROUTES_TABLE_DIR: tdir});
			assert.deepEqual(shTr.data, jsDual.byResolver[resName].traces[0].trace, 'ss_fss4_routes.sh trace parity mismatch for ' + resName);
		}

		/* 9b. Real ss_fss4_dns.sh compile & node-lookup parity (conflict detection + NO_NODE_A)! */
		const dnsCompileIn = {
			store: {
				kv: {
					fss_data_schema: '2', ss_basic_dns_plan: '2', ss_basic_node_ipv4_only: '1',
					fss_node_order: '2',
					fss_node_2: JSON.stringify({_id: '2', type: '4', server: 'shared.node.invalid', _identity: 'u2', _airport_identity: 'airA'})
				}
			},
			scopeState: {
				dedicatedSources: [
					{domain: 'shared.node.invalid', kind: 'node', source: 'airB', group: 'airport_airB', upstream: 'doh_b', aaaa: 'keep'}
				],
				choiceOrder: ['airport_airB', 'node']
			},
			req: {epoch: EPOCH, changes: []}
		};
		const shDnsComp = runSh(DNS_SH, ['compile'], dnsCompileIn, {});
		assert.equal(shDnsComp.warnings.length, 1);
		assert.equal(shDnsComp.warnings[0].code, 'DNS_POLICY_CONFLICT');
		assert.equal(shDnsComp.warnings[0].domain, 'shared.node.invalid');
		assert.equal(shDnsComp.warnings[0].chosenGroup, 'airport_airB');

		const jsConf = DC.analyzeDomainConflicts({
			nodeV4Only: true,
			nodes: [{locator: 2, uid: 'u2', type: 4, server: 'shared.node.invalid', source: 'airA'}],
			dedicatedSources: [{domain: 'shared.node.invalid', kind: 'node', source: 'airB', group: 'airport_airB', upstream: 'doh_b', aaaa: 'keep'}],
			choiceOrder: ['airport_airB', 'node']
		});
		assert.equal(jsConf.conflicts.length, 1);
		assert.equal(jsConf.conflicts[0].domain, shDnsComp.warnings[0].domain);
		assert.equal(jsConf.conflicts[0].activeChoice.group, shDnsComp.warnings[0].chosenGroup);

		const shNodeLookup = runSh(DNS_SH, ['node-lookup'], {nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'reject']}, {});
		const jsNodeLookup = DC.evaluateNodeLookup({nodeV4Only: true, nodeA: 0, nodeAAAA: 1, business6: ['node', 'reject']});
		assert.equal(shNodeLookup.code, 'NO_NODE_A');
		assert.equal(jsNodeLookup.code, shNodeLookup.code);
		assert.equal(jsNodeLookup.businessIPv6Changed, shNodeLookup.businessIPv6Changed);

		/* S108-07 real ss_fss4_dns.sh node-lookup parity */
		const shS10807 = runSh(DNS_SH, ['node-lookup'], {nodeV4Only: false, nodeA: 0, nodeAAAA: 1, wan6: true, business6: ['node', 'inherit', 'reject']}, {});
		const jsS10807 = DC.evaluateNodeLookup({nodeV4Only: false, nodeA: 0, nodeAAAA: 1, wan6: true, business6: ['node', 'inherit', 'reject']});
		assert.equal(shS10807.server, 'AAAA');
		assert.equal(jsS10807.server, shS10807.server);
		assert.deepEqual(jsS10807.businessAAAA, shS10807.businessAAAA);

		/* S108-08 real ss_fss4_dns.sh event parity (WAN6 delayed + stale callback epoch 4 vs wanEpoch 5) */
		const shWanEv = runSh(DNS_SH, ['event'], {
			state: {config6: 'node', runtime6: 'pending', change4: false, wanEpoch: 5, queue: [], backoff: {attempts: 0, delaySec: 0, nextAtSec: 0}},
			events: [{type: 'wan6_callback', version: 12, wanEpoch: 4}],
			context: {currentVersion: 13, wanEpoch: 5, wan6Ready: true, nowSec: 110}
		}, {});
		const jsWanEv = DC.evaluateWan6Scenario({wanEpoch: 5, callbackEpoch: 4, rule6: 'node'});
		assert.equal(shWanEv.dirty, false);
		assert.equal(shWanEv.state.runtime6, jsWanEv.runtime6);
		assert.equal(Boolean(shWanEv.state.change4), jsWanEv.change4);
		assert.equal(jsWanEv.discard, true);
	} finally {
		fs.rmSync(tmp, {recursive: true, force: true});
	}
}

runRealShellParity();
console.log('tests/fss4_dns_config.js: all checks passed');
