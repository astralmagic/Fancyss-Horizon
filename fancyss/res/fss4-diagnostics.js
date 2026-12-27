(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory(require('./fss4-routes'));
    else root.Fss4Diagnostics = factory(root.Fss4Routes);
}(this, function(Routes) {
    'use strict';
    function trace(req, table) {
        if (!Routes.checkTraceRequestData(req)) return {error:'INVALID_REQUEST'};
        var r = Routes.computeRoutesTraceModel(req, table);
        if (r.__fault) return {error:r.__fault.code};
        var status = Routes.traceStatus(r), loaded = table.view === 'loaded' && req.epoch.loadedRevision !== null;
        var path = r.entered ? r.path : [];
        return {status:status, reason:r.reason, label:Routes.traceResultLabel(r),
            acl:r.aclId, rule:r.entered ? r.ruleId : null, path:path, source:r.source,
            action:r.action, family:r.family, loaded:loaded, revision:loaded ? req.epoch.loadedRevision : req.epoch.savedRevision,
            prediction:true, canProbe:loaded && status === 'matched' && ['proxy','direct'].indexOf(r.action) >= 0,
            repair:!r.entered ? 'acl' : r.action === 'blocked' ? 'roles' : r.source === 'system' ? 'failover' : 'rules'};
    }
    function key(req, route) {
        return Routes.canon([req,route.acl,route.rule,route.action,route.path,route.source]);
    }
    function inspect(req, table, observations, now, maxAge) {
        var r = trace(req,table);
        var view = {route:r, installed:'unknown', request:'not_started', client:'unknown', writes:0};
        if (r.error || !r.loaded) return view;
        ['installed','request','client'].forEach(function(name) {
            var s = observations && observations[name];
            if (!s) return;
            if (!s.route || !s.query || s.kind !== name || !Routes.isUint(now) || !Routes.isUint(maxAge) ||
                !Routes.isUint(s.at) || s.at > now || now - s.at >= maxAge ||
                key(s.query,s.route) !== key(req,r)) { view[name] = 'expired'; return; }
            if (name !== 'installed' && (!r.canProbe || s.samePath !== true)) { view[name] = 'limited'; return; }
            view[name] = ['ok','failed','timeout','empty'].indexOf(s.result) >= 0 ? s.result : 'unknown';
        });
        view.clientVerified = view.client === 'ok';
        return view;
    }
    function aggregate(rows) {
        var byTag = Object.create(null), count = 0, up = 0, down = 0;
        (rows || []).forEach(function(row) {
            if (!row || !row.tag) return;
            if (!byTag[row.tag]) count++;
            var prev = byTag[row.tag];
            if (!prev || row.at > prev.at) byTag[row.tag] = row;
        });
        Object.keys(byTag).forEach(function(tag) {
            var r = byTag[tag];
            up = up !== null && Routes.isUint(r.up) ? up + r.up : null;
            down = down !== null && Routes.isUint(r.down) ? down + r.down : null;
        });
        return {targets:count, upload:count ? up : null, download:count ? down : null};
    }
    // No timers or transport on entry. One outstanding request per mounted view.
    function session() {
        var serial = 0, active = null, last = null;
        function leave() { serial++; active = null; last = null; }
        function expire(now) {
            if (active && now >= active.until) { last = {result:'timeout', id:active.id}; active = null; }
        }
        function begin(req, table, now) {
            if (!Routes.isUint(now)) return null;
            expire(now);
            var r = trace(req,table);
            if (active || !r.canProbe) return null;
            active = {id:++serial, binding:key(req,r), from:now, until:now+10000};
            last = null;
            return {id:serial, timeoutMs:10000, retries:0, scope:'diagnostics', writes:0};
        }
        function receive(reply, req, table, now) {
            if (!Routes.isUint(now)) return false;
            expire(now);
            if (!active || !reply || active.id !== reply.id || now < active.from) return false;
            var r = trace(req,table), expected = active.binding;
            active = null;
            if (!r.canProbe || expected !== key(req,r) || !reply.query || !reply.route ||
                key(reply.query,reply.route) !== expected || reply.kind !== 'request') return false;
            last = JSON.parse(JSON.stringify(reply));
            return true;
        }
        return {begin:begin, receive:receive, leave:leave, read:function(now) { expire(now); return last; }};
    }
    return {trace:trace, inspect:inspect, aggregate:aggregate, session:session};
}));
