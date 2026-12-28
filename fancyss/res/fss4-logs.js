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
            v.runEpoch = x.runEpoch;
            v.id = ++seq;
            active[p.type] = JSON.parse(JSON.stringify(v));
            return v;
        }
        function accept(r) {
            var task = r && active[r.type];
            if (!task || r.runEpoch !== task.runEpoch || r.id !== task.id || r.target !== task.target || r.loadedRevision !== task.loadedRevision ||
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
    // Fixed same-origin files already published by the status and DNS tools.
    // Never invoke the legacy download action or persist the response body.
    function fileFor(source,group) {
        var files = {plugin:'ss_log',subscription:'ss_subscribe_log',foreign:'ssf_status',
            domestic:'ssc_status',dig:'dns_dig_result'};
        if (source === 'resolver') {
            var i = groups.indexOf(group);
            return i < 0 ? null : '/_temp/' + ['dns_cdn','dns_cdn_apple','dns_cdn_google','dns_gfwlist','dns_cdn_china'][i] + '.txt';
        }
        return Object.prototype.hasOwnProperty.call(files,source) ? '/_temp/' + files[source] + '.txt' : null;
    }
    function parseHistory(source,raw) {
        if (typeof raw !== 'string' || raw.length > 2097152 || /^\s*</.test(raw)) return null;
        var rows = [], unrecognized = false;
        raw.split(/\r?\n/).forEach(function(line,i) {
            if (!line || line.length > 4096 || line.indexOf('XU6J03M6') >= 0) return;
            var event, match, time = null;
            if (source === 'domestic' || source === 'foreign') {
                match = /^⌚([012]\d:[0-5]\d:[0-5]\d)\s+.*? ms 🌎 \S+ (OK|failed)(?:\s|$)/.exec(line);
                if (!match || Number(match[1].slice(0,2)) > 23) return;
                time = match[1]; event = match[2] === 'OK' ? 'success' : 'failed';
            } else if (source === 'resolver') {
                match = /^\d+\s+\S+\s+(mainland_ip!|overseas_ip!|-{3,})\s/.exec(line);
                if (!match) return;
                event = match[1][0] === '-' ? 'failed' : 'success';
            } else if (source === 'dig' && /^;;/.test(line)) {
                if (/status: REFUSED\b/.test(line)) event = 'refused';
                else if (/timed out/.test(line)) event = 'timeout';
                else if (/status: (NXDOMAIN|SERVFAIL)\b/.test(line)) event = 'failed';
                else if (/^;; flags:.*\bANSWER: [1-9]\d*,/.test(line)) event = 'success';
            } else {
                match = /^【(\d{8} [0-2]\d:[0-5]\d:[0-5]\d)】[:：]\s*(.*)/.exec(line);
                if (!match) return;
                time = match[1];
                var msg = match[2];
                if (/失败|异常|不一致/.test(msg)) event = 'failed';
                else if (/超时/.test(msg)) event = 'timeout';
                else if (/保护/.test(msg)) event = 'protected';
                else if (/回滚/.test(msg)) event = 'rollback';
                else if (/登记/.test(msg)) event = 'registration';
                else if (/成功/.test(msg)) event = 'success';
                else if (/开始/.test(msg)) event = 'start';
            }
            if (event) rows.push({seq:i+1, at:null, time:time, version:null, event:event});
        });
        unrecognized = rows.length === 0 && raw.replace(/XU6J03M6/g,'').trim() !== '';
        return unrecognized ? null : rows;
    }
    function logs(limit) {
        var size = [1000,2000,3000,4000].indexOf(limit) >= 0 ? limit : 1000;
        var state = Object.create(null), selected, seq = 0;
        Object.keys(downloads).forEach(function(name) {
            state[name] = {items:[], paused:false, status:'empty', truncated:false, cursor:null};
        });
        function resetSource(name) {
            if (!state[name]) return;
            seq++;
            state[name] = {items:[], paused:state[name].paused, status:'empty', truncated:false, cursor:null};
        }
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
                truncated:s.truncated, items:s.items.map(function(r) {return {seq:r.seq,at:r.at,time:r.time || null,version:r.version,event:r.event};})};
        }
        // A legacy file can rotate or shrink. Replace a complete snapshot
        // atomically, and discard responses after pause or source changes.
        function refresh(fetchFile,group) {
            var token = poll(), path = token && fileFor(token.source,group);
            if (!path || typeof fetchFile !== 'function') return Promise.resolve(false);
            function finish(rows) {
                var s = state[selected];
                if (!s || token.id !== seq || token.source !== selected || s.paused) return false;
                seq++;
                if (!rows) { s.status = 'failed'; return false; }
                s.items = rows.slice(-size);
                s.cursor = null;
                s.truncated = rows.length > size;
                s.status = rows.length ? 'history' : 'empty';
                return true;
            }
            return Promise.resolve().then(function() {
                if (token.id !== seq) return null;
                return fetchFile(path,{method:'GET',credentials:'same-origin',mode:'same-origin',redirect:'error',cache:'no-store'});
            }).then(function(r) {
                if (!r || r.status !== 200 || r.redirected ||
                    (r.headers && Number(r.headers.get('content-length')) > 2097152)) return null;
                return r.text();
            }).then(function(raw) { return finish(parseHistory(token.source,raw)); }).catch(function() { return finish(null); });
        }
        function download(from,to) {
            var v = read();
            if (!v || !downloads[selected] || state[selected].status === 'failed' || !uint(from) || !uint(to) || from > to) return null;
            return {source:selected, action:downloads[selected], from:from, to:to, truncated:v.truncated,
                items:v.items.filter(function(r) { return r.at === null ?
                    from === 0 && to === 9007199254740991 : r.at >= from && r.at <= to; })};
        }
        return {select:select,resetSource:resetSource,pause:pause,poll:poll,accept:accept,read:read,refresh:refresh,download:download};
    }
    var presets = ['www.qq.com','www.apple.com.cn','www.google.cn','www.google.com','www.baidu.com'];
    function sampleName(group) { return presets[groups.indexOf(group)] || null; }
    function sample(p,group,type,host) {
        var name = group === 'custom' && domain(host) ? host.toLowerCase() : sampleName(group);
        if (!p || !name || (type !== 'A' && type !== 'AAAA') || p.group !== group ||
            p.type !== type || p.schema !== 1 || p.kind !== 'dns-sample' || p.writes !== 0 ||
            !uint(p.loadedRevision) || !uint(p.sampledAt) || !p.sampledAt || [null,'cache','loopback','external'].indexOf(p.upstream) < 0 ||
            ['1','2'].indexOf(p.plan) < 0 || !uint(p.count) || p.count > 4096 ||
            (p.elapsedMs !== null && (!uint(p.elapsedMs) || p.elapsedMs > 10000)) ||
            ['ok','failed','timeout','refused','nxdomain','empty'].indexOf(p.result) < 0 ||
            (p.aliases != null && (!uint(p.aliases) || p.aliases > 16 || ['ok','empty'].indexOf(p.result) < 0)) ||
            (p.result === 'ok') !== (p.count > 0)) return null;
        return {target:name,type:type,plan:p.plan,revision:p.loadedRevision,
            sampledAt:p.sampledAt,result:p.result,count:p.count,elapsedMs:p.elapsedMs,aliases:uint(p.aliases) ? p.aliases : null,
            upstream:p.upstream,clientVerified:false,writes:0};
    }
    return {sampleName:sampleName,sample:sample,groups:groups.slice(),sources:Object.keys(downloads),prepare:prepare,dns:dns,restart:restart,logs:logs};
}));
