(function(root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory(require('./fss4-health'), require('./fss4-shunt-exec'));
    else root.Fss4Failover = factory(root.Fss4Health, root.Fss4ShuntExec);
}(this, function(Health, ShuntExec) {
    'use strict';
    function find(nodes, key, value) {
        var found = nodes.filter(function(n) { return String(n[key]) === String(value); });
        return found.length === 1 ? found[0] : null;
    }
    function inspect(x) {
        var schema = Number(x.schema), kv = x.kv || {}, nodes = x.nodes || [];
        var id = Health.readFailoverBackup(kv, schema), uid = Health.readFailoverBackupIdentity(kv, schema);
        var backup = id === null ? null : find(nodes, 'locator', id);
        var error = null;
        if (schema !== 1 && schema !== 2) error = 'UNKNOWN_SCHEMA';
        else if (id !== null && !backup) error = 'MISSING';
        else if (uid && (!backup || uid !== backup.uid)) error = 'IDENTITY_MISMATCH';
        else if (backup && backup.uid === x.system) error = 'SELF';
        else if (backup) error = Health.candidateNodeCheck(backup.uid, backup, x.view, {shunt:x.shunt}).reason;
        if (error === 'OK') error = null;
        var migrated = Health.migratePolicy({kv:kv, schema:schema, shunt:x.shunt, nodes:nodes,
            grantId:x.grantId, grantVerified:x.authorized === true, scopeMatch:x.scopeMatch === true});
        var p = migrated.policy;
        if (error || (p.mode === 'auto' && !x.grantId)) p.mode = p.mode === 'off' ? 'off' : 'notify';
        return {policy:p, reason:error || migrated.reason, backup:error || !backup ? null : backup.uid,
            interval:Health.intervalRange(p.intervalClass), historyLines:p.historyLines,
            sampling:Health.backgroundSamplingEnabled(p.mode), restore:'manual', writes:0};
    }
    function editBackup(x, uid) {
        var node = uid === null ? null : find(x.nodes || [], 'uid', uid), kv = {}, schema = Number(x.schema);
        if (schema !== 1 && schema !== 2) return {error:'UNKNOWN_SCHEMA'};
        if (uid !== null && (!node || !node.uid || !/^[1-9][0-9]*$/.test(String(node.locator)) ||
            x.system === uid || node.compatible !== true || !Health.candidateNodeCheck(uid,node,x.view,{shunt:x.shunt}).ok)) {
            return {error:'INVALID_BACKUP'};
        }
        kv[schema === 2 ? 'fss_node_failover_backup' : 'ss_failover_s4_3'] = node ? String(node.locator) : '';
        kv[schema === 2 ? 'fss_node_failover_identity' : 'fss_failover_node_identity'] = node ? node.uid : '';
        if (schema === 2 && x.kv && x.kv.fss_failover_node_identity) kv.fss_failover_node_identity = '';
        if (schema === 1 && x.kv && x.kv.ss_failover_node_identity) kv.ss_failover_node_identity = '';
        return {fields:kv, requiresPreview:true, writes:0};
    }
    function rehearse(x, policy) {
        var p = policy || inspect(x).policy, result = {writes:0, action:p.action, backup:p.backup, restore:'manual',
            affects:[], unchanged:[], errors:[], interval:Health.intervalRange(p.intervalClass), historyLines:p.historyLines};
        if (['off','notify','auto'].indexOf(p.mode) < 0 || Health.policyError(p) ||
            (p.mode !== 'off' && !Health.policyThresholdsValid(p))) result.errors.push('INVALID_POLICY');
        if (['switch','close','restart'].indexOf(p.action) < 0 || (x.shunt && p.action !== 'switch')) result.errors.push('ACTION_FORBIDDEN');
        if (p.mode === 'auto' && (x.authorized !== true || x.scopeMatch !== true || !p.grantId || p.grantId !== x.grantId)) result.errors.push('GRANT_REQUIRED');
        if (p.action === 'switch') {
            if (['backup','next','best_latency'].indexOf(p.strategy) < 0) result.errors.push('INVALID_STRATEGY');
            if (p.strategy === 'backup' && (!p.backup || editBackup(x,p.backup).error)) result.errors.push('INVALID_BACKUP');
        }
        (x.refs || []).forEach(function(ref) {
            var follows = ref.binding === 'follow' && ref.active === true;
            var changes = ref.role === 'system' || follows || (ref.role === 'backup' && p.action === 'switch' && p.strategy === 'backup');
            result[changes ? 'affects' : 'unchanged'].push(ref.owner + '.' + ref.family);
            if (follows && ref.frontOk === false) result.errors.push('FOLLOW_CHAIN_INVALID');
        });
        result.eligible = p.mode === 'auto' && !result.errors.length;
        return result;
    }
    function evaluate(x, req, ctx) {
        var preview = rehearse(x,req.policy);
        var held = {preview:preview,writes:0,handoff:null};
        if (!preview.eligible || !Health.epochStrictMatches(x.epoch,req.epoch) || req.system !== x.system ||
            !ctx || ctx.shunt !== x.shunt) return held;
        var evaluation = Health.evaluateHealthModel(req,ctx).out;
        held.decision = evaluation;
        if (!evaluation || evaluation.decision !== 'request_action' || req.policy.action !== 'switch') return held;
        var v = ctx.verification, node = find(x.nodes,'uid',evaluation.candidate);
        if (!node || editBackup(x,node.uid).error || !v || v.candidate !== node.uid || v.verified !== true ||
            !Health.epochStrictMatches(x.epoch,v.epoch) || !v.sampleId || !req.window.length || v.sampleId !== req.window[req.window.length-1].sampleId || !v.pathDigest || !x.refs ||
            !x.refs.some(function(r) { return r.role === 'system' && r.uid === x.system; }) ||
            x.refs.some(function(r) { return r.binding === 'follow' && r.active && r.frontOk !== true; })) return held;
        var system = find(x.nodes,'uid',x.system), backup = find(x.nodes,'uid',inspect(x).backup);
        if (!system || (req.policy.strategy === 'backup' && (!backup || backup.uid !== node.uid))) return held;
        var swap = req.policy.strategy === 'backup';
        held.handoff = ShuntExec.buildFailoverHandoff({schema:Number(x.schema), grantId:x.grantId,
            candidate:node, candidateChainVerified:true, verifiedPathDigest:v.pathDigest,
            currentSystemUid:x.system, currentSystemLocator:system.locator,
            currentBackupUid:backup && backup.uid, currentBackupLocator:backup && backup.locator,
            nextBackupUid:swap ? x.system : (backup ? backup.uid : ''),
            nextBackupLocator:swap ? system.locator : (backup ? backup.locator : ''),
            followOwners:x.refs.filter(function(r) {return r.active && r.binding === 'follow';}).map(function(r) {return r.owner;}),
            fixedRoles:preview.unchanged});
        return held;
    }
    return {inspect:inspect,editBackup:editBackup,rehearse:rehearse,evaluate:evaluate};
}));
