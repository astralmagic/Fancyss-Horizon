(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.Fss4Logs = factory();
}(this, function() {
    'use strict';
    var groups = ['cdn','apple-cn','google-cn','gfwlist','chnlist'];
    var downloads = {plugin:null, subscription:null, foreign:6, domestic:7, dig:10, resolver:11};
    function uint(v) { return typeof v === 'number' && v >= 0 && v <= 9007199254740991 && Math.floor(v) === v; }
    function domain(v) {
        return typeof v === 'string' && v.length <= 253 && v.split('.').length > 1 &&
            v.split('.').every(function(l) { return /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(l); });
    }
    function prepare(x,p) {
        var error = null, custom = p.group === 'custom';
        if (!uint(x.loadedRevision)) error = 'NO_LOADED_REVISION';
        else if (x.online !== true) error = 'OFFLINE';
        else if (x.spaceReady !== true) error = 'SPACE_UNKNOWN_OR_LOW';
        else if (custom ? !domain(p.domain) : groups.indexOf(p.group) === -1) error = 'INVALID_TARGET';
        else if (p.type !== 'A' && p.type !== 'AAAA') error = 'INVALID_FAMILY';
        else if (x.toolReady !== true && ['temporary','persistent'].indexOf(p.install) < 0) error = 'TOOL_REQUIRED';
        return {error:error, loadedRevision:x.loadedRevision, draftExcluded:x.draft === true, writes:0,
            target:custom && !error ? p.domain.toLowerCase() : custom ? null : p.group, type:p.type,
            install:x.toolReady === true ? null : p.install, clearCache:x.cacheRequired === true,
            needsConfirm:x.toolReady !== true || x.cacheRequired === true};
    }
    function restart(x) {
        if (!uint(x.loadedRevision) || x.running !== true || x.dnsmasq !== 'active') return null;
        return {method:'change.preview',scope:'dnsmasq.restart',revision:x.loadedRevision,
            impact:'brief_dns_interruption',requiresConfirm:true,writes:0};
    }
    function dns() {
        var seq = 0, active = {}, results = {}, key;
        function begin(x,p,confirmed) {
            var v = prepare(x,p);
            if (v.error || (v.needsConfirm && confirmed !== JSON.stringify(v))) return null;
            var k = JSON.stringify([v.target,v.loadedRevision,x.runEpoch]);
            if (key !== k) { active = {}; results = {}; key = k; }
            delete results[p.type];
            v.id = ++seq;
            active[p.type] = JSON.parse(JSON.stringify(v));
            return v;
        }
        function accept(r) {
            var task = r && active[r.type];
            if (!task || r.id !== task.id || r.target !== task.target || r.loadedRevision !== task.loadedRevision ||
                ['ok','timeout','refused','empty','failed'].indexOf(r.state) < 0) return false;
            delete active[r.type];
            results[r.type] = {state:r.state, loadedRevision:task.loadedRevision, duration:uint(r.duration) ? r.duration : null,
                upstream:['local','domestic','trusted','proxy'].indexOf(r.upstream) < 0 ? 'unknown' : r.upstream,
                type:task.type, businessVerified:false};
            return true;
        }
        return {begin:begin, accept:accept, read:function() {return JSON.parse(JSON.stringify(results));},
            reset:function() {active = {}; results = {}; key = null;}};
    }
    function logs(limit) {
        var size = [1000,2000,3000,4000].indexOf(limit) >= 0 ? limit : 1000;
        var state = Object.create(null), selected, seq = 0;
        Object.keys(downloads).forEach(function(name) {
            state[name] = {items:[], paused:false, status:'empty', truncated:false, cursor:null};
        });
        function select(name) {
            if (!state[name]) return false;
            selected = name; seq++; return true;
        }
        function pause(value) { if (selected) { state[selected].paused = value === true; seq++; } }
        function poll() {
            var s = state[selected];
            return !s || s.paused ? null : {id:++seq,source:selected,cursor:s.cursor};
        }
        function accept(r) {
            var s = state[selected];
            if (!s || s.paused || !r || r.source !== selected || r.id !== seq) return false;
            seq++;
            if (!Array.isArray(r.rows)) { s.status = 'failed'; return false; }
            r.rows.forEach(function(row) {
                if (!row || !uint(row.seq) || !uint(row.at) || !uint(row.version) ||
                    ['start','success','failed','timeout','refused','protected','registration','rollback'].indexOf(row.event) < 0 ||
                    (s.cursor !== null && row.seq <= s.cursor)) return;
                s.cursor = row.seq;
                s.items.push({seq:row.seq, at:row.at, version:row.version, event:row.event});
                if (s.items.length > size) { s.items.shift(); s.truncated = true; }
            });
            s.truncated = s.truncated || r.truncated === true;
            s.status = !s.items.length ? 'empty' : r.history === true ? 'history' : 'live';
            return true;
        }
        function read() {
            var s = state[selected];
            return !s ? null : {source:selected, status:s.paused ? 'paused' : s.status,
                truncated:s.truncated, items:s.items.map(function(r) {return {seq:r.seq,at:r.at,version:r.version,event:r.event};})};
        }
        function download(from,to) {
            var v = read();
            if (!v || !downloads[selected] || state[selected].status === 'failed' || !uint(from) || !uint(to) || from > to) return null;
            return {source:selected, action:downloads[selected], from:from, to:to, truncated:v.truncated,
                items:v.items.filter(function(r) { return r.at >= from && r.at <= to; })};
        }
        return {select:select,pause:pause,poll:poll,accept:accept,read:read,download:download};
    }
    return {groups:groups.slice(),sources:Object.keys(downloads),prepare:prepare,dns:dns,restart:restart,logs:logs};
}));
