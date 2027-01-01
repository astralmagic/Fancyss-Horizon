'use strict';
// Shared Issue #310 PR1 contract matcher and isolated RED runner. Test-only; no production dependency.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');

function loadFixture() {
    return JSON.parse(fs.readFileSync(path.join(__dirname, 'fss4_ux_flow_pr1.json'), 'utf8'));
}

function userViewActions(uv) {
    const out = [];
    if (uv && uv.primaryAction && typeof uv.primaryAction === 'object') out.push(uv.primaryAction);
    if (uv && Array.isArray(uv.secondaryActions)) {
        for (const a of uv.secondaryActions) if (a && typeof a === 'object') out.push(a);
    }
    return out;
}

function countByIdOrLabel(actions, ids, labelReText) {
    const re = new RegExp(labelReText);
    return actions.filter(a => ids.includes(a.id) || re.test(String(a.label || ''))).length;
}

function countLoadSavedActions(uv, fixture) {
    return countByIdOrLabel(userViewActions(uv), fixture.actionIds.loadSaved, fixture.actionIds.loadSavedLabelRe);
}

function countManualQueryActions(uv, fixture) {
    return countByIdOrLabel(userViewActions(uv), fixture.actionIds.manualQuery, fixture.actionIds.manualQueryLabelRe);
}

function mainTextOfUserView(uv) {
    return [
        uv && uv.title,
        uv && uv.message,
        uv && uv.primaryAction && uv.primaryAction.label,
        ...((uv && Array.isArray(uv.secondaryActions)) ? uv.secondaryActions.map(a => a && a.label) : []),
    ].filter(v => typeof v === 'string').join(' | ');
}

function assertUserView(uv, expect, fixture, options = {}) {
    assert.ok(uv && typeof uv === 'object' && !Array.isArray(uv), 'userView must be a plain object');
    assert.ok(fixture.states.allEnum.includes(uv.state), `userView.state must be in frozen enum, got ${uv.state}`);
    if (expect.state !== undefined) assert.equal(uv.state, expect.state, 'userView.state');
    assert.equal(typeof uv.title, 'string', 'userView.title must be string');
    assert.ok(uv.title.length > 0, 'userView.title must be non-empty');
    assert.equal(typeof uv.message, 'string', 'userView.message must be string');
    assert.ok(uv.message.length > 0, 'userView.message must be non-empty');
    if (expect.message !== undefined) assert.equal(uv.message, expect.message, 'userView.message');

    assert.ok(uv.primaryAction && typeof uv.primaryAction === 'object' && !Array.isArray(uv.primaryAction),
        'userView.primaryAction must be a single {id,label} action object');
    assert.equal(typeof uv.primaryAction.id, 'string');
    assert.ok(uv.primaryAction.id.length > 0);
    assert.equal(typeof uv.primaryAction.label, 'string');
    assert.ok(uv.primaryAction.label.length > 0);
    if (expect.primaryAction) {
        assert.equal(uv.primaryAction.id, expect.primaryAction.id, 'userView.primaryAction.id');
        assert.equal(uv.primaryAction.label, expect.primaryAction.label, 'userView.primaryAction.label');
    }
    assert.notEqual(uv.primaryAction.id, 'save_only', '仅保存 cannot be primary action');
    assert.ok(Array.isArray(uv.secondaryActions), 'userView.secondaryActions must be an array');
    for (const a of uv.secondaryActions) {
        assert.ok(a && typeof a.id === 'string' && typeof a.label === 'string', 'secondaryActions items must be {id,label}');
    }

    assert.equal(uv.autoApply, false, 'userView.autoApply must be false');
    assert.equal(uv.autoRetry, false, 'userView.autoRetry must be false (never auto re-confirm)');

    if (expect.draftKept !== undefined) assert.equal(uv.draftKept, expect.draftKept, 'userView.draftKept');
    if (expect.autoQuery !== undefined) assert.equal(uv.autoQuery, expect.autoQuery, 'userView.autoQuery');
    if (expect.manualQueryRequired !== undefined) {
        assert.equal(uv.manualQueryRequired, expect.manualQueryRequired, 'userView.manualQueryRequired');
    }

    const actionIds = userViewActions(uv).map(a => a.id);
    for (const id of (expect.forbidActionIds || [])) {
        assert.ok(!actionIds.includes(id), `action id ${id} must not appear in userView actions, got ${JSON.stringify(actionIds)}`);
    }
    for (const id of (expect.mustActionIds || [])) {
        assert.ok(actionIds.includes(id), `expected action id ${id} in userView actions, got ${JSON.stringify(actionIds)}`);
    }
    if (expect.loadSavedCount !== undefined) {
        assert.equal(countLoadSavedActions(uv, fixture), expect.loadSavedCount,
            'load-saved/apply-saved action count in userView');
    }
    for (const want of (expect.mustSecondaryActions || [])) {
        assert.ok(uv.secondaryActions.some(a => a.id === want.id && a.label === want.label),
            `secondaryActions must include ${want.id} '${want.label}', got ${JSON.stringify(uv.secondaryActions)}`);
    }

    if (expect.riskRequired === false) {
        assert.ok(!uv.riskConfirmation || uv.riskConfirmation.required !== true, 'normal change must not require risk confirmation');
    }
    if (expect.riskRequired === true) {
        assert.ok(uv.riskConfirmation && uv.riskConfirmation.required === true, 'riskConfirmation.required must be true');
        if (expect.riskImpact !== undefined) assert.equal(uv.riskConfirmation.impact, expect.riskImpact, 'riskConfirmation.impact');
    }

    const td = uv.technicalDetails;
    assert.ok(td && typeof td === 'object' && !Array.isArray(td), 'userView.technicalDetails must be an object');
    if (options.receipt) {
        const r = options.receipt;
        assert.equal(td.requestId, r.requestId, 'technicalDetails.requestId');
        assert.equal(td.savedRevision, r.savedRevision, 'technicalDetails.savedRevision');
        assert.equal(td.loadedRevision, r.loadedRevision, 'technicalDetails.loadedRevision');
        assert.equal(td.bootId, r.bootId, 'technicalDetails.bootId');
        assert.equal(td.wanEpoch, r.wanEpoch, 'technicalDetails.wanEpoch');
        assert.equal(td.runEpoch, r.runEpoch, 'technicalDetails.runEpoch');
        assert.equal(td.guardState, r.guardState, 'technicalDetails.guardState');
        assert.equal(td.rollback, r.rollback, 'technicalDetails.rollback');
        assert.equal(td.nextAction, r.nextAction, 'technicalDetails.nextAction');
        assert.deepEqual(td.components, r.components, 'technicalDetails.components');
    }
    if (options.faultData) {
        const d = options.faultData;
        assert.equal(td.code, d.code, 'technicalDetails.code');
        assert.equal(td.path, d.path, 'technicalDetails.path');
        assert.equal(td.retry, d.retry, 'technicalDetails.retry');
        if (d.requestId !== null && d.requestId !== undefined) assert.equal(td.requestId, d.requestId, 'technicalDetails.requestId');
    }

    const mainText = mainTextOfUserView(uv);
    // Frozen action label 应用已保存版本 is asserted verbatim above; exclude it from the '保存版' version-label token scan.
    const tokenScanText = mainText.split(fixture.actions.applySaved.label).join('');
    for (const tok of fixture.technical.mainForbiddenTokens) {
        assert.ok(!tokenScanText.includes(tok), `main user area must not contain protocol token '${tok}': ${mainText}`);
    }
    const dynamicForbidden = (expect.extraForbiddenStrings || []).concat([
        options.receipt && options.receipt.requestId,
        options.receipt && options.receipt.failure && options.receipt.failure.code,
        options.faultData && options.faultData.code,
        options.faultData && options.faultData.requestId,
    ]).filter(Boolean);
    for (const tok of dynamicForbidden) {
        assert.ok(!mainText.includes(tok), `main user area must not contain raw identifier/code '${tok}': ${mainText}`);
    }
    return uv;
}

async function runNamedSuite(label, cases, fn) {
    const passed = [];
    const failed = [];
    for (const c of cases) {
        const name = c.id || c.name;
        try {
            await fn(c);
            passed.push(name);
            console.log(`[PR1-PASS] ${label} :: ${name}`);
        } catch (e) {
            const isAssertion = e instanceof assert.AssertionError;
            const msg = String((e && e.message) || e).split('\n')[0].slice(0, 400);
            failed.push({id: name, assertion: isAssertion, error: msg, kind: isAssertion ? 'expected-RED' : 'non-assertion-error'});
            console.log(`[PR1-RED] ${label} :: ${name} :: ${isAssertion ? 'ASSERTION' : 'NON-ASSERTION'} :: ${msg}`);
        }
    }
    const summary = {label, total: cases.length, pass: passed.length, red: failed.length, failed, passed};
    console.log(`PR1_SUITE_SUMMARY ${JSON.stringify({label: summary.label, total: summary.total, pass: summary.pass, red: summary.red, nonAssertionErrors: failed.filter(f => !f.assertion).length})}`);
    return summary;
}

function summarizeSuites(suites) {
    const total = suites.reduce((n, s) => n + s.total, 0);
    const pass = suites.reduce((n, s) => n + s.pass, 0);
    const red = suites.reduce((n, s) => n + s.red, 0);
    const nonAssertion = suites.reduce((n, s) => n + s.failed.filter(f => !f.assertion).length, 0);
    const out = {total, pass, red, nonAssertionErrors: nonAssertion};
    console.log(`PR1_ALL_SUMMARY ${JSON.stringify(out)}`);
    return out;
}

module.exports = {
    loadFixture,
    userViewActions,
    countLoadSavedActions,
    countManualQueryActions,
    mainTextOfUserView,
    assertUserView,
    runNamedSuite,
    summarizeSuites,
};
