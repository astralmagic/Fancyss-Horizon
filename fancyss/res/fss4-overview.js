(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.Fss4Overview = factory();
}(this, function() {
    'use strict';
    function number(n) { return typeof n === 'number' && isFinite(n) && n >= 0 ? n : null; }
    function revisionId(n) { return number(n) !== null && n % 1 === 0 && n <= 9007199254740991; }
    function ready(n) { return n && typeof n.uid === 'string' && n.uid.trim() && n.valid === true && n.run === true; }
    function uniqueNodes(nodes) {
        var seen = Object.create(null);
        return Array.isArray(nodes) && nodes.every(function(n) {
            if (!n || typeof n.uid !== 'string' || !n.uid || n.uid !== n.uid.trim() || seen[n.uid] ||
                n.valid !== true || typeof n.run !== 'boolean' || typeof n.shunt !== 'boolean' || (n.shunt && !n.run)) return false;
            seen[n.uid] = true;
            return true;
        });
    }
    // Only carry identity and capabilities across the import/welcome boundary.
    function savedImport(vm, saved, capability) {
        var r = vm && vm.lastImportResult, ret = r && r.postImportReturn;
        if (!ret || r.ok !== true || ret.isFirstTimeImport !== true || ret.requiresSeparateEnableConfirm !== true ||
            ret.exitKeepsServiceStopped !== true || ret.serviceStarted !== false || ret.serviceRunning !== false ||
            r.serviceStarted !== false || r.serviceRunning !== false || vm.serviceRunning !== false ||
            !vm.rolesSnapshot || vm.rolesSnapshot.serviceRunning !== false || r.rolesUnchanged !== true ||
            r.refsGraphVerified !== true || r.concurrentDraftsUntouched !== true || r.profilesCreated !== 0 ||
            r.loadedRevision !== null || vm.loadedRevision !== null || r.savedRevision !== vm.savedRevision ||
            !revisionId(r.savedRevision) || r.savedRevision < 1 || ['full','lite'].indexOf(vm.edition) < 0 ||
            !Array.isArray(saved) || !saved.length || !Array.isArray(r.importedNodes) ||
            saved.length !== r.importedCount || saved.length !== r.importedNodes.length || saved.length !== vm.savedNodeCount ||
            saved.length !== ret.importedCount || saved.length !== r.writes || typeof capability !== 'function') return null;
        var locators = Object.create(null), nodes = saved.map(function(n,i) {
            var row = r.importedNodes[i];
            if (!row || !n || !revisionId(n.locator) || !n.locator || locators[n.locator] || row.locator !== n.locator ||
                row.uid !== n.uid || !/^manual:imp_[a-f0-9]+$/.test(n.uid) || String(row.protocolType) !== String(n.type)) return null;
            locators[n.locator] = true;
            var cap = capability(n.type,n.ss_obfs,vm.edition,false,
                n.xray_use_json === '1' || n.v2ray_use_json === '1' || n.use_json === '1');
            return cap && {uid:n.uid,valid:cap.save === true,run:cap.run,shunt:cap.shunt};
        });
        if (!uniqueNodes(nodes)) return null;
        return {nodes:nodes,revision:r.savedRevision,enabled:false};
    }
    function choices(nodes) {
        var counts = Object.create(null);
        nodes = Array.isArray(nodes) ? nodes : [];
        nodes.forEach(function(n) { if (n && typeof n.uid === 'string') counts[n.uid] = (counts[n.uid] || 0) + 1; });
        var all = nodes.filter(function(n) { return ready(n) && counts[n.uid] === 1; }), shunt = all.filter(function(n) { return n.shunt === true; });
        return {run:all.map(id), shunt:shunt.map(id), mode:!all.length ? 'import' : !shunt.length ? 'single' : 'shunt',
            system:shunt.length === 1 ? shunt[0].uid : null, requiresSelection:shunt.length > 1};
    }
    function id(n) { return n.uid; }
    function start(x) {
        var nodes = copy(x.nodes || []), revision = revisionId(x.revision) ? x.revision : null, pending = null, activation = null;
        function view() {
            return {choices:choices(nodes), revision:revision, parsed:pending ? pending.count : 0,
                enabled:x.enabled, mode:x.mode || choices(nodes).mode, writes:0, activationPending:!!activation};
        }
        function cancel() { pending = null; activation = null; return view(); }
        function stage(handle, count) {
            cancel();
            if (typeof handle !== 'string' || !handle.trim() || !revisionId(count) || !count || x.enabled !== false || revision === null) return null;
            pending = {handle:handle,count:count};
            return {method:'change.preview', action:'import', apply:false, baseRevision:revision, count:count};
        }
        function imported(r) {
            if (!pending || !r || r.handle !== pending.handle || r.state !== 'saved_only' ||
                r.enabled !== false || r.previousRevision !== revision || !revisionId(r.savedRevision) ||
                r.savedRevision !== revision + 1 || !uniqueNodes(r.nodes) || r.nodes.length !== pending.count ||
                (r.serviceStarted !== undefined && r.serviceStarted !== false) ||
                (r.serviceRunning !== undefined && r.serviceRunning !== false) ||
                (r.rolesUnchanged !== undefined && r.rolesUnchanged !== true)) return false;
            nodes = copy(r.nodes); revision = r.savedRevision;
            cancel(); return true;
        }
        function preview(p) {
            activation = null;
            if (!p) return null;
            var c = choices(nodes), shunt = p.mode === 'shunt';
            if (x.enabled !== false || pending || revision === null || p.revision !== revision ||
                (!shunt && p.mode !== 'single') || (shunt ? c.shunt : c.run).indexOf(p.system) < 0) return null;
            if (shunt && p.fallback !== 'follow' && !(p.fallback === 'direct' && revisionId(p.ruleCount) && p.ruleCount > 0) &&
                c.shunt.indexOf(p.fallback) < 0) return null;
            activation = {mode:p.mode, system:p.system, fallback:shunt ? p.fallback : null,
                udp:false, ipv6:false, webRTC:false, devices:'selected', ports:'web', revision:revision};
            return {method:'change.preview', scope:'activation', plan:copy(activation), writes:0};
        }
        function confirm(p, current) {
            if (!activation || !p || current !== revision || p.outletConfirmed !== true || p.impactConfirmed !== true ||
                JSON.stringify(p.plan) !== JSON.stringify(activation)) { activation = null; return null; }
            var plan = activation;
            activation = null;
            return {scope:'activation', requiresTransaction:true, plan:plan, writes:0};
        }
        return {view:view, stage:stage, imported:imported, cancel:cancel, preview:preview, confirm:confirm};
    }
    function copy(v) { return JSON.parse(JSON.stringify(v)); }
    function evidence(value) { return value === true ? 'yes' : value === false ? 'no' : 'unknown'; }
    function overview(x) {
        var live = x.loaded || {}, rev = revisionId(live.revision) ? live.revision : null,
            saved = revisionId(x.savedRevision) ? x.savedRevision : null;
        var unsafe = (rev !== null && (saved === null || rev > saved)) ||
            (x.guardState !== undefined && x.guardState !== 'unchanged') ||
            (x.externalDrift !== undefined && x.externalDrift !== false) ||
            (x.startFailed !== undefined && typeof x.startFailed !== 'boolean') ||
            (live.loadedVerified !== undefined && live.loadedVerified !== true);
        if (unsafe) rev = null;
        var pending = rev !== null && saved !== null && rev < saved;
        var state = x.startFailed === true ? 'failed' : unsafe ? 'unknown' : x.running === false ? 'stopped' :
            x.running === true && rev !== null ? 'running' : 'unknown';
        var verified = state === 'running', seen = Object.create(null), count = 0, invalid = 0;
        if (!verified) live = {};
        var rows = !verified || !Array.isArray(live.services) ? [] : live.services.map(function(r,i) {
            if (!r || typeof r !== 'object') r = {invalid:true};
            if (r.invalid) invalid++;
            function leg(v) {
                if (!v || !v.tag) return null;
                if (!seen[v.tag]) { count++; seen[v.tag] = true; }
                return {tag:v.tag,front:v.front || null, latencyMs:number(v.latencyMs)};
            }
            return {order:i+1, name:r.name, invalid:!!r.invalid, ipv4:leg(r.ipv4), ipv6:leg(r.ipv6)};
        });
        return {state:state, saved:saved, loaded:rev, pending:pending, draft:x.draft === true, invalid:invalid,
            mode:verified ? live.mode : null, entry:verified ? live.entry : null, system:verified ? live.system : null,
            fallback:verified ? live.fallback : null, devices:verified ? number(live.devices) : null,
            ports:verified ? live.ports : null, rows:rows, targets:verified && Array.isArray(live.services) ? count : null,
            nodeIPv4Only:evidence(live.nodeIPv4Only), wan6:evidence(live.wan6),
            businessIPv6:evidence(verified && live.wan6 === true ? live.businessIPv6 : null),
            source:live.source || null, sampledAt:number(live.sampledAt), uptime:number(live.uptime),
            memory:number(live.memory), upload:number(live.upload), download:number(live.download),
            bundles:number(live.bundles), dns:verified ? live.dns : null, process:evidence(live.process),
            domestic:evidence(live.domestic), proxy:evidence(live.proxy), clientVerified:false, writes:0};
    }
    function toggle(x, enabled) {
        var v = overview(x);
        if (typeof enabled !== 'boolean' || (enabled ? v.state !== 'stopped' : v.state !== 'running') || v.saved === null) return null;
        return {method:'change.preview', scope:'service', enabled:enabled, revision:v.saved,
            impact:enabled ? 'selected_devices' : 'possible_direct', requiresConfirm:true, writes:0};
    }
    // The production bridge currently attests only dns.plan. Never promote a
    // successful DNS apply into service, proxy, route or client health.
    function dnsReadback(p) {
        var e = p && p.epoch, r = p && p.runtimeEvidence;
        if (!e || p.ok !== true || p.writes !== 0 || p.realWriteScope !== 'dns.plan' ||
            !revisionId(e.savedRevision) || e.savedRevision !== p.savedRevision ||
            !revisionId(e.wanEpoch) || !revisionId(e.runEpoch) || typeof e.bootId !== 'string' || !e.bootId ||
            ['bootId','wanEpoch','runEpoch','loadedRevision','resourceDigest','capabilityDigest'].some(function(k) {
                return e[k] !== p[k];
            })) return null;
        var result = {saved:e.savedRevision,loaded:null,plan:null,state:'unknown',writes:0};
        if (p.guardState !== 'unchanged' || p.externalDrift !== false || p.serviceEnabled !== true ||
            !revisionId(e.loadedRevision) || e.loadedRevision > e.savedRevision || !r ||
            r.schema !== 1 || r.kind !== 'fss4-real-dns-runtime' || r.source !== 'real_dns_executor' ||
            r.bootId !== e.bootId || r.wanEpoch !== e.wanEpoch || r.runEpoch !== e.runEpoch ||
            !revisionId(r.savedRevision) || r.savedRevision > e.savedRevision || r.savedRevision < r.loadedRevision ||
            r.loadedRevision !== e.loadedRevision || r.dnsPlan !== p.loadedDns ||
            ['1','2'].indexOf(p.loadedDns) < 0 || r.verified !== true ||
            typeof r.lastRequestId !== 'string' || !r.lastRequestId ||
            ['udp','tcp','query'].some(function(k) { return r[k] !== 'verified' || r[k+'Verified'] !== true; })) return result;
        result.loaded = e.loadedRevision;
        result.plan = p.loadedDns;
        result.state = result.loaded === result.saved ? 'verified' : 'pending';
        return result;
    }
    function runtimeReadback(p) {
        if (!p || p.schema !== 1 || p.kind !== 'xray-observation' || p.writes !== 0 ||
            !revisionId(p.sampledAt) || !p.sampledAt || (p.listenerOwner !== null && p.listenerOwner !== true)) return null;
        if (p.order === 'unknown') {
            if (p.rules !== null || p.outbounds !== null) return null;
        } else if (['matched','different'].indexOf(p.order) < 0 || !p.listenerOwner ||
            !revisionId(p.rules) || !revisionId(p.outbounds) || !p.outbounds ||
            p.rules > 8192 || p.outbounds > p.rules) return null;
        var view = {owner:p.listenerOwner,order:p.order,rules:p.rules,outbounds:p.outbounds,
            sampledAt:p.sampledAt,clientVerified:false,writes:0}, v=p.traffic, s=p.samples;
        // A DNS receipt is independently verified by the bridge. Never infer
        // DNS state from Xray listeners, and never turn a read into authority.
        var dns=p.dnsReceipt;
        if (dns && revisionId(dns.savedRevision) && revisionId(dns.loadedRevision) &&
            dns.loadedRevision <= dns.savedRevision && ['1','2'].indexOf(dns.savedPlan) >= 0 &&
            ['1','2'].indexOf(dns.loadedPlan) >= 0 &&
            (dns.savedRevision !== dns.loadedRevision || dns.savedPlan === dns.loadedPlan)) {
            view.dnsReceipt = {savedRevision:dns.savedRevision,loadedRevision:dns.loadedRevision,
                savedPlan:dns.savedPlan,loadedPlan:dns.loadedPlan};
        }
        if (p.listenerOwner && p.metrics && revisionId(p.metrics.uptime) && revisionId(p.metrics.rssKiB)) {
            view.metrics = {uptime:p.metrics.uptime,rssKiB:p.metrics.rssKiB};
        }
        if (p.order === 'matched' && v && revisionId(v.targets) && v.targets > 0 && v.targets <= p.outbounds &&
            revisionId(v.upload) && revisionId(v.download)) {
            view.traffic = {targets:v.targets,upload:v.upload,download:v.download};
            if (revisionId(v.shared) && v.shared <= v.targets && v.shared <= p.rules-v.targets) {
                view.traffic.shared = v.shared;
            }
        }
        var sampleTtl = s && revisionId(s.maxAge) && s.maxAge >= 10 && s.maxAge <= 180 ? s.maxAge : 10;
        if (p.listenerOwner && s && ['daemon','serve'].indexOf(s.source) >= 0 && revisionId(s.at) &&
            s.at <= p.sampledAt && p.sampledAt-s.at < sampleTtl) {
            view.samples = {source:s.source,at:s.at};
            if (sampleTtl > 10) view.samples.maxAge = sampleTtl;
            ['china','foreign4','foreign6'].forEach(function(k) {
                view.samples[k] = ['ok','failed'].indexOf(s[k]) >= 0 ? s[k] : 'unknown';
            });
        }
        return view;
    }
    return {savedImport:savedImport,runtimeReadback:runtimeReadback,choices:choices,start:start,overview:overview,toggle:toggle,dnsReadback:dnsReadback};
}));
