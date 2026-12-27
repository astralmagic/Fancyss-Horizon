(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.Fss4Overview = factory();
}(this, function() {
    'use strict';
    function number(n) { return typeof n === 'number' && isFinite(n) && n >= 0 ? n : null; }
    function ready(n) { return n && n.uid && n.valid === true && n.run === true; }
    function choices(nodes) {
        var all = (nodes || []).filter(ready), shunt = all.filter(function(n) { return n.shunt === true; });
        return {run:all.map(id), shunt:shunt.map(id), mode:!all.length ? 'import' : !shunt.length ? 'single' : 'shunt',
            system:shunt.length === 1 ? shunt[0].uid : null, requiresSelection:shunt.length > 1};
    }
    function id(n) { return n.uid; }
    function start(x) {
        var nodes = (x.nodes || []).slice(), revision = number(x.revision), pending = null, activation = null;
        function view() {
            return {choices:choices(nodes), revision:revision, parsed:pending ? pending.count : 0,
                enabled:x.enabled, mode:x.mode || choices(nodes).mode, writes:0, activationPending:!!activation};
        }
        function cancel() { pending = null; activation = null; return view(); }
        function stage(handle, count) {
            cancel();
            if (!handle || !number(count) || count % 1 || x.enabled !== false || revision === null) return null;
            pending = {handle:handle,count:count};
            return {method:'change.preview', action:'import', apply:false, baseRevision:revision, count:count};
        }
        function imported(r) {
            if (!pending || !r || r.handle !== pending.handle || r.state !== 'saved_only' ||
                r.enabled !== false || r.previousRevision !== revision || number(r.savedRevision) === null ||
                r.savedRevision <= revision || !Array.isArray(r.nodes)) return false;
            nodes = r.nodes.slice(); revision = r.savedRevision;
            cancel(); return true;
        }
        function preview(p) {
            activation = null;
            var c = choices(nodes), shunt = p.mode === 'shunt';
            if (x.enabled !== false || pending || revision === null || p.revision !== revision ||
                (!shunt && p.mode !== 'single') || (shunt ? c.shunt : c.run).indexOf(p.system) < 0) return null;
            if (shunt && p.fallback !== 'follow' && !(p.fallback === 'direct' && number(p.ruleCount) > 0) &&
                c.shunt.indexOf(p.fallback) < 0) return null;
            activation = {mode:p.mode, system:p.system, fallback:shunt ? p.fallback : null,
                udp:false, ipv6:false, webRTC:false, devices:'selected', ports:'web', revision:revision};
            return {method:'change.preview', scope:'activation', plan:copy(activation), writes:0};
        }
        function confirm(p, current) {
            if (!activation || !p || current !== revision || !p.outletConfirmed || !p.impactConfirmed ||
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
        var live = x.loaded || {}, rev = number(live.revision), saved = number(x.savedRevision);
        var pending = rev !== null && saved !== null && rev !== saved;
        var state = x.startFailed ? 'failed' : x.running === false ? 'stopped' :
            x.running === true && rev !== null ? 'running' : 'unknown';
        var verified = state === 'running', seen = Object.create(null), count = 0, invalid = 0;
        var rows = !verified || !Array.isArray(live.services) ? [] : live.services.map(function(r,i) {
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
    return {choices:choices,start:start,overview:overview,toggle:toggle};
}));
