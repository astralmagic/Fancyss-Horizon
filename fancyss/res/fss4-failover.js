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
        else if (backup && !find(nodes, 'uid', backup.uid)) error = 'IDENTITY_MISMATCH';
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
            find(x.nodes,'locator',node.locator) !== node || x.system === uid || node.compatible !== true || !Health.candidateNodeCheck(uid,node,x.view,{shunt:x.shunt}).ok)) {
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
        if (!x || !req || !Array.isArray(x.refs) || x.refs.some(function(r) {return !r;}) ||
            !Array.isArray(x.nodes) || x.nodes.some(function(n) {return !n;})) return {preview:null,writes:0,handoff:null};
        var preview = rehearse(x,req.policy);
        var held = {preview:preview,writes:0,handoff:null};
        if (!preview.eligible || !Health.checkEvaluateData(req) || !Health.epochStrictMatches(x.epoch,req.epoch) ||
            req.system !== x.system || !ctx || ctx.shunt !== x.shunt || ctx.system !== x.system ||
            (ctx.schema !== undefined && ctx.schema !== Number(x.schema)) ||
            !ctx.policy || Health.canon(ctx.policy) !== Health.canon(req.policy) || !ctx.grant ||
            ctx.grant.grantId !== x.grantId || ctx.grant.policyVersion !== x.epoch.savedRevision ||
            ctx.nowMs !== req.nowMs || Health.canon(ctx.order || []) !== Health.canon(req.order) ||
            !Array.isArray(ctx.refs) || !Array.isArray(x.refs) || !Array.isArray(x.nodes)) return held;
        var evaluation = Health.evaluateHealthModel(req,ctx).out;
        held.decision = evaluation;
        if (!evaluation || evaluation.decision !== 'request_action' || req.policy.action !== 'switch') return held;
        var v = ctx.verification, node = find(x.nodes,'uid',evaluation.candidate);
        if (!node || editBackup(x,node.uid).error || !v || v.candidate !== node.uid || v.verified !== true ||
            !Health.epochStrictMatches(x.epoch,v.epoch) || !v.sampleId || !req.window.length ||
            v.sampleId !== req.window[req.window.length-1].sampleId || v.landingUid !== node.uid ||
            !Array.isArray(v.path) || v.path[v.path.length-1] !== node.uid ||
            (v.pathDigest && v.pathDigest !== v.verifiedPathDigest)) return held;
        var follows = [], systemCount = 0;
        for (var i=0; i<x.refs.length; i++) {
            var ref = x.refs[i];
            if (ref.role === 'system') {
                if (ref.uid !== x.system || ref.active !== true) return held;
                systemCount++;
            } else if (ref.binding === 'follow' && ref.active !== false) {
                var token = ref.owner + '.' + ref.family;
                if (ref.active !== true || ref.frontOk !== true || follows.indexOf(token) >= 0) return held;
                follows.push(token);
            }
        }
        var current = ctx.refs.filter(function(r) {return r && r.role === 'system';});
        if (systemCount !== 1 || current.length !== 1 || current[0].uid !== x.system || current[0].active !== true ||
            ctx.refs.some(function(r) {return !r || (r.binding === 'follow' && r.active === true && r.frontOk === false);})) return held;
        // Reuse #109's server-side model for the proof, current grant, event and each active family.
        var proof = ctx.proof;
        if (ctx.proofs) {
            var matches = Array.isArray(ctx.proofs) ? ctx.proofs.filter(function(p) {return p && p.proofId === v.proofId;}) :
                [ctx.proofs[v.proofId]];
            if (matches.length !== 1 || !matches[0] || (proof && Health.canon(proof) !== Health.canon(matches[0]))) return held;
            proof = matches[0];
        }
        if (!proof || !v.proofId || proof.proofId !== v.proofId || proof.ok !== true ||
            !Health.isUint(proof.expiresAtMs) || proof.sampleId !== v.sampleId || !Array.isArray(proof.followOwners) ||
            follows.some(function(token) {
                var check = ctx.followVerifications && ctx.followVerifications[token];
                return !check || check.ok !== true || check.landingUid !== node.uid ||
                    String(check.family) !== token.slice(token.lastIndexOf('.')+1) ||
                    !Array.isArray(check.path) || check.path[check.path.length-1] !== node.uid ||
                    !proof.followPathDigests || !proof.followPathDigests[token];
            })) return held;
        var verified = Health.handoffHealthModel({grantId:x.grantId,epoch:x.epoch,eventId:req.eventId,
            sampleId:v.sampleId,candidate:node.uid,proofId:v.proofId,verifiedPathDigest:v.verifiedPathDigest,
            followOwners:follows},ctx);
        if (verified.fault || !verified.out || verified.out.decision !== 'submitted') return held;
        var system = find(x.nodes,'uid',x.system), backup = find(x.nodes,'uid',inspect(x).backup);
        if (!system || find(x.nodes,'locator',system.locator) !== system || (req.policy.strategy === 'backup' && (!backup || backup.uid !== node.uid))) return held;
        var swap = req.policy.strategy === 'backup';
        if (swap && Health.readFailoverBackupIdentity(x.kv,x.schema) !== backup.uid) return held;
        var handoff = ShuntExec.buildFailoverHandoff({schema:Number(x.schema), grantId:x.grantId,epoch:x.epoch,
            candidate:node, candidateChainVerified:true, verifiedPathDigest:v.verifiedPathDigest,
            currentSystemUid:x.system, currentSystemLocator:system.locator,
            currentBackupUid:backup && backup.uid, currentBackupLocator:backup && backup.locator,
            nextBackupUid:swap ? x.system : (backup ? backup.uid : ''),
            nextBackupLocator:swap ? system.locator : (backup ? backup.locator : ''),
            followOwners:follows, fixedRoles:preview.unchanged});
        if (!handoff.ok) return held;
        // #124 also exposes legacy aliases. Preview only the active storage and authorized roles.
        handoff.changes = handoff.changes.filter(function(c) {
            if (c.field === 'shunt.runner') return true;
            if (handoff.schema === 1) return c.field === 'ssconf_basic_node' ||
                (swap && (c.field === 'ss_failover_s4_3' || c.field === 'fss_failover_node_identity'));
            return c.field === 'fss_node_current' || c.field === 'fss_node_current_identity' ||
                (swap && (c.field === 'fss_node_failover_backup' || c.field === 'fss_node_failover_identity'));
        });
        handoff.previewRequest.data.changes = handoff.changes.slice();
        held.handoff = handoff;
        return held;
    }
    return {inspect:inspect,editBackup:editBackup,rehearse:rehearse,evaluate:evaluate};
}));
