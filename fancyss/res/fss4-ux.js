/* Fancyss Horizon product workspace. Legacy management has a separate document lifecycle. */
(function (root, factory) {
    if (typeof module === 'object' && module.exports) module.exports = factory();
    else root.Fss4UX = factory();
})(typeof window === 'undefined' ? this : window, function () {
    'use strict';
    var plugins = [], own = function (o, k) { return Object.prototype.hasOwnProperty.call(o, k); };
    function clone(v) { return v == null ? v : JSON.parse(JSON.stringify(v)); }
    function equal(a, b) {
        if (a === b) return true;
        if (!a || !b || typeof a !== 'object' || typeof b !== 'object' || Array.isArray(a) !== Array.isArray(b)) return false;
        return Object.keys(a).length === Object.keys(b).length &&
            Object.keys(a).every(function (k) { return own(b, k) && equal(a[k], b[k]); });
    }
    // Keep edits keyed by logical object and branch. An encoded list is never the unit of undo.
    function drafts(saved, changed) {
        var edits = Object.create(null);
        function items() {
            return Object.keys(edits).map(function (k) {
                var e = edits[k];
                return Object.assign({}, e, {value:clone(e.value), base:clone(e.base)});
            });
        }
        return {
            get:function (key, fallback) {
                return clone(own(edits, key) ? edits[key].value : (fallback === undefined ? saved(key) : fallback));
            },
            set:function (key, value, meta) {
                meta = meta || {};
                var old = edits[key], base = old ? old.base : own(meta, 'base') ? meta.base : saved(key);
                if (equal(base, value)) delete edits[key];
                else edits[key] = Object.assign({}, old, meta, {key:key, base:clone(base), value:clone(value)});
                changed();
            },
            revert:function (key) { delete edits[key]; changed(); },
            items:items,
            clear:function () { edits = Object.create(null); changed(); }
        };
    }

    function create(win, mount) {
        var doc = win.document, nav = win.Fss4Nav, state = {}, routes = Object.create(null), positions = Object.create(null);
        var current, params = {}, startup = true, dialog, cancelFn, trigger, toastTimer, body, footer, bar, primary, secondary, banner, message;
        var lite = String(win.PKG_TYPE || '').toLowerCase() === 'lite';
        // Only these non-sensitive overrides may survive this browser session.
        // In particular neither node order nor temporary privacy controls belong here.
        var prefsKey = 'fss4.ux.display.v1', localPrefs = Object.create(null);
        function validPref(key, value) {
            if (typeof value !== 'string') return false;
            if (key === 'ss_basic_row') return /^(1[0-9]|2[0-7])$/.test(value);
            return /^ss_basic_(qrcode|dragable|node_cards|tablet|noserver)$/.test(key) && /^[01]$/.test(value);
        }
        try {
            var stored = JSON.parse(win.localStorage.getItem(prefsKey));
            if (stored && typeof stored === 'object' && !Array.isArray(stored)) {
                Object.keys(stored).forEach(function (k) {
                    if (validPref(k, stored[k])) localPrefs[k] = stored[k];
                });
            }
        } catch (ignore) { /* Private browsing or malformed preferences. */ }
        function db() { return win.db_ss || {}; }
        function fss() { return win.db_fss || {}; }
        function saved(key, fallback) { return own(db(), key) ? db()[key] : fallback; }
        function pref(key, fallback) {
            var device = String(saved(key, ''));
            return own(localPrefs, key) ? localPrefs[key] : validPref(key, device) ? device : fallback;
        }
        function setPref(key, value) {
            if (!validPref(key, value)) return;
            if (String(saved(key)) === value) delete localPrefs[key];
            else localPrefs[key] = value;
            persistPrefs();
        }
        function hasPrefs() { return Object.keys(localPrefs).length > 0; }
        function persistPrefs() {
            try {
                if (hasPrefs()) win.localStorage.setItem(prefsKey, JSON.stringify(localPrefs));
                else win.localStorage.removeItem(prefsKey);
                state.prefsTemporary = false;
            } catch (ignore) {
                state.prefsTemporary = true;
                toast('浏览器存储不可用，更改只在当前页面生效。');
            }
            render();
        }
        function clearPrefs() { localPrefs = Object.create(null); persistPrefs(); }
        var uxDns = {bridge:null, probe:null, session:null, grantUntil:0, connecting:null, busy:false, reconciling:false, blocked:false,
            pending:null, history:[], lastUserView:null, flow:null, token:0};
        var baseEvidenceFn = null, baseReceiptsFn = null, baseQueryOriginalFn = null, baseGuardBannerFn = null,
            baseGuardButtonFn = null, baseStartReceiptsFn = null, baseInvalidateTransportFn = null, baseSyncSavedStateFn = null;
        var session = drafts(saved, drawFooter);
        function purge() { if (state.purgeNodeDrafts) state.purgeNodeDrafts(); if (state.purgeBackupDraft) state.purgeBackupDraft(); }
        function revert(key) { session.revert(key); purge(); }
        function append(parent, child) {
            if (child == null || child === false) return;
            if (Array.isArray(child)) child.forEach(function (c) { append(parent,c); });
            else parent.appendChild(child.nodeType ? child : doc.createTextNode(String(child)));
        }
        function el(tag, attrs) {
            var node = doc.createElement(tag);
            for (var i = 2; i < arguments.length; i++) append(node, arguments[i]);
            Object.keys(attrs || {}).forEach(function (k) {
                var v = attrs[k];
                if (v == null) return;
                if (k.indexOf('on') === 0 && typeof v === 'function') node.addEventListener(k.slice(2), v);
                else if (['value','checked','disabled','selected','readOnly','hidden','multiple','required'].indexOf(k) >= 0) node[k] = v;
                else if (k === 'style' && typeof v === 'object') Object.assign(node.style, v);
                else if (v !== false || k.indexOf('aria-') === 0) node.setAttribute(k, String(v));
            });
            return node;
        }
        function put(node, children) { node.textContent = ''; append(node, children); }
        function block(cls) { return function () { return el('div', {class:cls}, Array.prototype.slice.call(arguments)); }; }
        var box = block('box'), row = block('row'), stack = block('stack'), grid = block('grid'), tools = block('tools');
        function btn(text, fn, cls, attrs) {
            return el('button', Object.assign({type:'button', class:cls || 'ghost', onclick:fn},attrs), text);
        }
        function link(text, route, p) { return btn(text, function () { go(route,p); }, 'link sm'); }
        function top(title, subtitle, action) {
            return el('div',{class:'row ux-top'},el('div',{},el('h2',{},title),subtitle ? el('div',{class:'sub'},subtitle) : null),action);
        }
        function tag(text,kind) { return el('span',{class:'tag '+(kind || '')},text); }
        function note(text,kind) { return el('div',{class:'note '+(kind || '')},text); }
        function line(label,value) { return el('div',{class:'line'},el('span',{class:'sub'},label),el('div',{},value)); }
        function field(label,control,hint) {
            return el('label',{class:'field'},el('span',{},label),control,hint ? el('small',{},hint) : null);
        }
        function input(value,change,attrs) {
            return el('input',Object.assign({type:'text',value:value == null ? '' : value,autocomplete:'off',
                onchange:function(e){ if(change) change(e.target.value,e); }},attrs));
        }
        function select(options,value,change,attrs) {
            return el('select',Object.assign({value:value == null ? '' : String(value),onchange:function(e){ if(change) change(e.target.value,e); }},attrs),
                options.map(function(o){ return el('option',{value:String(o[0]),disabled:!!o[2]},o[1]); }));
        }
        function toggle(label,checked,change,attrs) {
            return el('label',{class:'toggle'},el('input',Object.assign({type:'checkbox',checked:!!checked,role:'switch',
                onchange:function(e){ if(change) change(e.target.checked,e); }},attrs)),el('span',{},label));
        }
        function toast(text) {
            message.hidden = false;
            message.textContent = text;
            win.clearTimeout(toastTimer);
            toastTimer = win.setTimeout(function () { message.hidden = true; },4000);
        }
        function target(id) {
            if (dialog) {
                var list = dialog.querySelectorAll('[id],[data-ux-field]');
                for (var j=0; j<list.length; j++) {
                    if (list[j].id===id || list[j].id==='ux-'+id || list[j].getAttribute('data-ux-field')===id) return list[j];
                }
            }
            var n = doc.getElementById(id) || doc.getElementById('ux-'+id);
            if (n && mount.contains(n)) return n;
            var all = mount.querySelectorAll('[data-ux-field]');
            for (var i=0; i<all.length; i++) if (all[i].getAttribute('data-ux-field') === id) return all[i];
        }
        function focus(id) {
            win.requestAnimationFrame(function () {
                var node = typeof id === 'string' ? target(id) : id;
                if (node && node.isConnected && (!dialog || dialog.contains(node))) {
                    node.focus({preventScroll:true});
                    node.scrollIntoView({block:'nearest'});
                }
            });
        }
        var modalLayers = [];
        function syncTopModal() {
            var topLayer = modalLayers.length ? modalLayers[modalLayers.length-1] : null;
            dialog = topLayer ? topLayer.mask : null;
            cancelFn = topLayer ? topLayer.cancelFn : null;
            trigger = topLayer ? topLayer.trigger : null;
        }
        function close() {
            if (!modalLayers.length) return;
            var layer = modalLayers.pop(), back = layer.trigger;
            if (layer.mask.parentNode) layer.mask.parentNode.removeChild(layer.mask);
            syncTopModal();
            var afterClose = layer.onAfterClose;
            layer.onAfterClose = null;
            if (!modalLayers.length) {
                doc.body.classList.remove('ux4-open');
                if (back && !back.isConnected && back.id) back = target(back.id);
                if (!back || !back.isConnected || back.disabled || back === doc.body) back = body;
                if (back && back.focus) back.focus({preventScroll:true});
            } else if (dialog && dialog.querySelector) {
                var f = dialog.querySelector('button:not([disabled]),input,select,h2');
                if (f && f.focus) f.focus({preventScroll:true});
            }
            if (afterClose) afterClose();
            drawFooter();
        }
        function closeAllModals() {
            while (modalLayers.length) close();
        }
        function cancelAction() { if (!modalLayers.length) return; var fn = modalLayers[modalLayers.length-1].cancelFn; close(); if (fn) fn(); }
        function cancel(label) { return btn(label || '取消',cancelAction,'ghost'); }
        function mountLayer(replaceTop, title, content, actions, onCancel, onAfterClose) {
            message.hidden = true;
            var mask, layer;
            if (replaceTop && modalLayers.length) {
                layer = modalLayers[modalLayers.length-1];
                mask = layer.mask;
                layer.cancelFn = onCancel;
                if (onAfterClose !== undefined) layer.onAfterClose = onAfterClose;
            } else {
                var trg = doc.activeElement;
                mask = el('div',{class:'ux4 ux4-mask',onclick:function(e){ if (e.target === mask && dialog === mask) cancelAction(); }});
                mask.style.zIndex = String(100000 + modalLayers.length * 20);
                layer = {mask:mask, cancelFn:onCancel, trigger:trg, onAfterClose:onAfterClose};
                modalLayers.push(layer);
                doc.body.appendChild(mask);
                doc.body.classList.add('ux4-open');
            }
            syncTopModal();
            var titleId = 'ux-dialog-title-' + modalLayers.length;
            var titleNode = el('h2',{id:titleId,tabindex:'-1'},title);
            put(mask,el('section',{class:'ux-dialog',role:'dialog','aria-modal':'true','aria-labelledby':titleId},
                titleNode,el('div',{class:'ux-dialog-body'},content),el('div',{class:'tools ux-actions'},actions)));
            if (titleNode.focus) titleNode.focus();
        }
        function modal(title,content,actions,onCancel,onAfterClose) { mountLayer(true,title,content,actions,onCancel,onAfterClose); }
        function pushModal(title,content,actions,onCancel,onAfterClose) { mountLayer(false,title,content,actions,onCancel,onAfterClose); }
        function keydown(e) {
            if (!dialog) return;
            if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); cancelAction(); }
            if (e.key !== 'Tab') return;
            var nodes = Array.prototype.filter.call(dialog.querySelectorAll('input,select,textarea,button,a[href],[tabindex]'),
                function(n){ return !n.disabled && n.tabIndex >= 0 && n.getClientRects().length; });
            var i = nodes.indexOf(doc.activeElement);
            if (!nodes.length || i < 0 || (e.shiftKey ? i===0 : i===nodes.length-1)) {
                e.preventDefault();
                if (nodes.length) nodes[e.shiftKey ? nodes.length-1 : 0].focus();
            }
        }
        function compat() { return null; }
        function showValue(item, value) {
            if (item.secret) return value == null || value === '' ? '空' : '已设置（隐藏）';
            if (item.describe) return item.describe(clone(value));
            if (value == null || value === '') return '未设置';
            if (typeof value === 'object') return Array.isArray(value) ? value.length+' 项' : '配置已调整';
            return String(value);
        }
        function review() {
            var all = session.items(), paths = all.some(function(it){return it.scope === 'paths';});
            var details = paths && state.pathChanges ? state.pathChanges(all) : null;
            function undo(it) {
                var linked = details ? details.linked(it) : [];
                function applyUndo() {
                    linked.forEach(function(entry){revert(entry.key);});
                    revert(it.key);
                    render();
                    if (session.items().length) review();
                    else close();
                }
                if (!linked.length) return applyUndo();
                modal('同时撤回关联项？',stack(note('以下修改依赖这项未保存更改，将一起撤回。','warn'),
                    linked.map(function(entry){return el('div',{},entry.label);})),
                    [btn('返回',review),btn('一起撤回',applyUndo,'danger')],review);
            }
            var actions = [btn('返回',close)], needsEdit = false;
            var hasFail = all.some(function(i){ return i.page === 'fail' && i.scope === 'failover.settings'; });
            var rows = all.map(function (it) {
                var apply = null;
                if (it.scope === 'paths') {
                    if (state.previewRetarget && state.retargetDraft && state.retargetDraft(it.key)) {
                        apply = btn(all.length === 1 ? '应用分流' : '应用此项',function(){state.previewRetarget(it.key);},'primary');
                        if (all.length === 1) { actions.push(apply); apply = null; }
                    } else needsEdit = true;
                }
                return box(stack(row(el('strong',{},it.label || '设置变更'),btn('撤回此项',function(){
                    undo(it);
                },'sm link',{'aria-label':'撤回此项 · '+(it.label || '设置')})),
                    line('当前',showValue(it,it.base)),
                    line('修改为',el('strong',{},showValue(it,it.value))),
                    details ? details.branch(it) : null,
                    tools(it.page && routes[it.page] ? btn('返回编辑',function(){
                        close();
                        if (details && details.edit(it)) return;
                        go(it.page);
                    },'link sm') : null, apply)));
            });
            if (hasFail && state.saveFailoverDirect) actions.push(btn('保存故障策略',function(){ state.saveFailoverDirect(); },'primary'));
            if (all.some(function(i){ return i.key === 'ss_basic_dns_plan'; })) actions.push(btn(u.evidence().canWriteDns ? '保存并生效' : '预览 DNS',function(){ u.dnsReview({op:'apply'}); },'primary'));
            modal(all.length ? '待应用修改（' + all.length + ' 项）' : '变更预览',stack(
                needsEdit ? note('部分出口暂时不能应用。请返回编辑，重新核对规则和节点。','warn') : null,
                rows.length ? rows : note('没有待处理的更改'),
                details ? details.kept : null,
                state.reviewNotes ? state.reviewNotes(all) : null),actions);
        }
        function discard() {
            var total = session.items().length;
            if (!total) return;
            session.clear();
            purge();
            render();
            toast('已放弃 ' + total + ' 项未保存更改');
        }
        function saveOnlyMenuNode(label, onclick, openMenu) {
            return el('details', {class:'ux-secondary-menu ux-save-only-menu', open:openMenu ? true : null,
                style:{'margin-top':'4px'}},
                el('summary', {style:{cursor:'pointer'}}, openMenu ? '次操作（更多选项）' : '更多操作'),
                el('div', {style:{'margin-top':'4px'}}, btn(label, onclick, 'ghost sm')));
        }
        var formStates = Object.create(null);
        function formState(key, defaultsFn) {
            var st = formStates[key] || (formStates[key] = {draft:null, defaultsFn:defaultsFn});
            st.defaultsFn = defaultsFn;
            return {
                key:key,
                get:function() { if (!st.draft) st.draft = clone(st.defaultsFn()); return st.draft; },
                update:function(fn) { var d = this.get(); fn(d); render(); },
                touch:function() { renderSaveBarSlots(); },
                dirty:function() { if (!st.draft) return false; if (equal(st.draft, st.defaultsFn())) { st.draft = null; return false; } return true; },
                clear:function() { st.draft = null; },
                discard:function() { st.draft = null; render(); }
            };
        }
        function anyFormDirty() {
            return Object.keys(formStates).some(function(k){ var st = formStates[k]; return st.draft && !equal(st.draft, st.defaultsFn()); });
        }
        function impactCopyLocal(kind, opts) {
            if (state.impactCopy) return state.impactCopy(kind, opts || {});
            opts = opts || {};
            var n = Number(opts.count) || 0;
            if (kind === 'restart') return {before: n > 1 ? '保存后插件会重启 ' + n + ' 次，网络会多次短暂中断' :
                (opts.directRestart ? '重启插件，网络会短暂中断' : '保存后重启插件，网络会短暂中断'), task: '插件正在重启，网络可能短暂中断', tone: 'warn'};
            if (kind === 'dns') return {before: '保存后重载 DNS，域名解析可能短暂中断', task: '正在重载 DNS', tone: 'warn'};
            if (kind === 'off') return {before: '所有设备将不再使用代理，网络会短暂中断。', task: '正在停用插件，网络可能短暂中断', tone: 'warn'};
            if (kind === 'idle') return {before: '插件未启用，设置会在启用后生效', task: '正在保存', tone: ''};
            return {before: '', task: '正在保存', tone: ''};
        }
        function impactFallbackOf(action, params, ctx) {
            params = params || {}; ctx = ctx || {};
            var on = String(ctx.enable != null ? ctx.enable : saved('ss_basic_enable', '0')) === '1';
            var mode = String(ctx.mode != null ? ctx.mode : saved('ss_basic_mode', '7'));
            if (action === 'power') return String(params.enable) === '0' ? 'off' : 'restart';
            if (action === 'restart') return on ? 'restart' : 'none';
            if (/^(device|list|family|exit|mode|manualFailover)$/.test(action)) return on ? 'restart' : 'none';
            if (action === 'rule') return on && mode === '7' ? 'restart' : 'none';
            if (action === 'preset') return on && mode === '7' && !!ctx.presetUsed ? 'restart' : 'none';
            if (action === 'upstreams') return params.apply === true && on ? 'restart' : 'none';
            if (action === 'dns' || action === 'dns-plan' || action === 'change') return 'dns';
            return 'none';
        }
        function impactElement(kind, opts) {
            if (!kind || kind === 'none') return null;
            var copy = impactCopyLocal(kind, opts || {});
            var text = (opts && opts.text) || copy.before;
            if (!text) return null;
            return el('div', {class:'ux-impact-note' + (copy.tone ? ' ' + copy.tone : ''), 'data-impact':kind}, text);
        }
        function impactLine(action, params, ctx) {
            ctx = ctx || {};
            var kind;
            if (typeof state.impactView === 'function') kind = state.impactView(action, params, ctx);
            else {
                kind = typeof state.impactOf === 'function' ? state.impactOf(action, params, ctx) : impactFallbackOf(action, params, ctx);
                if (kind === 'none' && ctx.enable !== '1' && String(ctx.enable != null ? ctx.enable : saved('ss_basic_enable', '0')) !== '1' &&
                    impactFallbackOf(action, params, Object.assign({}, ctx, {enable: '1'})) === 'restart') kind = 'idle';
            }
            return impactElement(kind, ctx);
        }
        function resolveBarImpact(impact) {
            if (!impact || impact === 'none') return {kind:null, opts:{}};
            if (typeof impact === 'string') return {kind:impact, opts:{}};
            if (typeof impact === 'object') {
                if (impact.kind) return {kind:impact.kind, opts:impact.ctx || impact};
                if (impact.action) {
                    var k = typeof state.impactView === 'function' ? state.impactView(impact.action, impact.params, impact.ctx) :
                        typeof state.impactOf === 'function' ? state.impactOf(impact.action, impact.params, impact.ctx) : null;
                    return {kind:k, opts:impact.ctx || {}};
                }
            }
            return {kind:null, opts:{}};
        }
        function fillSaveBar(node, fs, opts) {
            opts = opts || {};
            put(node, []);
            if (!fs.dirty()) return;
            if (fs.key === 'dns' && dnsTaskActive()) return;
            var busy = !!(opts.busy && opts.busy());
            var rawImpact = typeof opts.impact === 'function' ? opts.impact() : opts.impact;
            var resolved = resolveBarImpact(rawImpact);
            var label;
            if (busy) label = opts.busyLabel || '请稍候…';
            else if (typeof opts.saveLabel === 'function') label = opts.saveLabel();
            else if (rawImpact !== undefined && rawImpact !== null) label = resolved.kind === 'restart' ? '保存并生效' : '保存';
            else label = opts.saveLabel || '保存';
            var discardBtn = btn('放弃', function(){ if (opts.onDiscard) opts.onDiscard(); else fs.discard(); }, 'link sm', {disabled:busy});
            var saveBtn = btn(label, function(){ if (opts.onSave) opts.onSave(); }, 'primary', {disabled: busy || !!(opts.disabled && opts.disabled())});
            var impNode = impactElement(resolved.kind, resolved.opts);
            var barNode = el('div', {class:'ux-savebar' + (impNode ? ' has-impact' : '')},
                el('div', {class:'ux-savebar-title'}, el('strong',{}, opts.title || '有未保存的更改')),
                el('div', {class:'ux-savebar-side'}, impNode, tools(discardBtn, saveBtn)));
            node.appendChild(barNode);
        }
        var saveBarOpts = Object.create(null);
        function saveBar(fs, opts) {
            saveBarOpts[fs.key] = opts || {};
            var node = el('div',{'data-ux-savebar':fs.key});
            fillSaveBar(node, fs, saveBarOpts[fs.key]);
            return node;
        }
        function renderSaveBarSlots() {
            if (!mount || !mount.querySelectorAll) return;
            var nodes = mount.querySelectorAll('[data-ux-savebar]');
            for (var i = 0; i < nodes.length; i++) {
                var key = nodes[i].getAttribute('data-ux-savebar'), st = formStates[key];
                if (st) fillSaveBar(nodes[i], {key:key, dirty:function(){return st.draft && !equal(st.draft, st.defaultsFn());}, discard:function(){st.draft=null;render();}}, saveBarOpts[key] || {});
            }
        }
        function dnsTaskActive() {
            var st = state.uxDnsState && state.uxDnsState();
            return st && (st.busy || st.pending || st.guardActive);
        }
        function drawFooter() {
            if (!footer) return;
            if (current === 'dns') renderSaveBarSlots();
            var edits = session.items(), count = edits.length, ev = u.evidence() || {};
            var hasDnsEdit = edits.some(function(it){ return it.key === 'ss_basic_dns_plan'; });
            var retargets = edits.filter(function(it){ return state.previewRetarget && state.retargetDraft && state.retargetDraft(it.key); });
            var dnsReady = ev.canWriteDns && hasDnsEdit;
            var failItems = edits.filter(function(it){ return it.page === 'fail' && it.scope === 'failover.settings'; });
            var failReady = !!(failItems.length && state.canSavePolicy && state.canSavePolicy() && state.saveFailoverDirect);
            var singleRetarget = count === 1 && retargets.length === 1;
            var allFail = count > 0 && failItems.length === count && failReady;
            var applicableCount = retargets.length + (dnsReady ? 1 : 0) + (failReady ? failItems.length : 0);
            var allReceipts = state.receipts ? state.receipts() : [];
            var pendingList = allReceipts.filter(function(t){ return t && t.pending; });
            var ownPendingId = uxDns.pending && uxDns.pending.id;
            var otherPending = pendingList.some(function(t){ return !ownPendingId || t.id !== ownPendingId; });
            var uv = uxDns.lastUserView || null;
            var taskActive = dnsTaskActive();
            var guardActiveNow = taskActive && state.uxDnsState().guardActive;
            var savedOnlyState = !count && !uxDns.busy && !uxDns.pending && !guardActiveNow && (
                (uv && uv.state === 'saved_only') || uxSessionSavedOnly()
            );
            if (taskProgress.visible() && (taskProgress.active() || taskProgress.state() === 'success')) {
                footer.hidden = true; put(footer, []); return;
            }
            if (dialog || (!count && !taskActive && !savedOnlyState && !otherPending)) {
                footer.hidden = true;
                put(footer, []);
                return;
            }
            footer.hidden = false;
            var titleText = '', subText = '', primaryBtn = null, extraBtns = [];
            if (uxDns.busy) {
                titleText = uv && uv.state === 'executing' && uv.message ? uv.message : '正在校验';
                subText = '正在自动查询上次操作结果，无需手动操作';
                primaryBtn = btn('查看进度', function () { showUxFlowProgressModal(uxDns.flow, uv); }, 'ghost');
            } else if (guardActiveNow) {
                titleText = (uv && uv.state === 'protected' && uv.message) ? uv.message : '已暂停相关变更，需检查保护范围';
                primaryBtn = btn('查看保护与恢复入口', function () { openUxProtectionModal(); }, 'primary');
                if (uxDns.pending) extraBtns.push(btn('核对恢复', function () { openUxReconcileModal(uxDns.pending); }, 'sm ghost'));
            } else if (uxDns.pending) {
                titleText = (uv && uv.message) || '暂时无法确认结果，配置已保留';
                primaryBtn = btn('查询上次结果', function () { state.queryOriginal(); }, 'primary');
                extraBtns.push(btn('核对恢复', function () { openUxReconcileModal(uxDns.pending); }, 'sm ghost'));
            } else if (count && hasDnsEdit) {
                titleText = count + ' 项待生效，尚未改变流量';
                subText = applicableCount > 0 && applicableCount < count ? '本次仅提交 DNS 主方案，其余未保存更改保留' : (!ev.canWriteDns ? '当前连接未开放直接写入' : '');
                primaryBtn = btn('保存并生效', function () { u.dnsReview({op:'apply'}); }, 'primary');
                extraBtns.push(ev.canWriteDns ? saveOnlyMenuNode('仅保存（不应用到运行）', function () { u.dnsReview({op:'save'}); }, false) : null);
                extraBtns.push(btn('查看变更', review, 'sm link'));
            } else if (singleRetarget) {
                titleText = count + ' 项待生效，尚未改变流量';
                primaryBtn = btn('应用分流', function () { state.previewRetarget(edits[0].key); }, 'primary');
            } else if (allFail) {
                titleText = count + ' 项待生效，尚未改变流量';
                subText = '仅保存故障策略，不影响其他未保存更改';
                primaryBtn = btn('保存故障策略', function () { state.saveFailoverDirect(); }, 'primary');
            } else if (count) {
                titleText = count + (applicableCount > 0 ? ' 项待应用' : ' 项未保存更改');
                subText = applicableCount > 0 && applicableCount < count ? '含 ' + applicableCount + ' 项可直接应用' : (applicableCount === 0 ? '尚未应用到路由器' : '');
                primaryBtn = btn('查看变更', review, 'primary');
            } else if (savedOnlyState) {
                titleText = '已保存，尚未应用到运行';
                primaryBtn = btn('应用已保存版本', function () { u.dnsReview({op:'apply', keys:[], auto:true}); }, 'primary');
            } else if (otherPending) {
                if (taskProgress.state() === 'running') {
                    titleText = '正在应用设置'; subText = '任务仍在后台执行，可点击查看进度';
                    primaryBtn = btn('查看进度', function () { taskProgress.show(); taskProgress.expand(false); }, 'ghost');
                } else {
                titleText = '结果待核对';
                subText = '有任务正在核对结果';
                primaryBtn = btn('查询上次结果', function () { state.queryOriginal(); }, 'primary');
                if (current !== 'main') extraBtns.push(link('查看记录','main'));
                }
            } else {
                titleText = '暂无待提交的更改';
                subText = ev.loadedRevision == null ? '运行状态待核实' : '';
                primaryBtn = btn('查看方案', function () { go(current === 'home' ? 'rules' : 'home'); }, 'ghost');
            }
            put(footer,[el('div',{},el('strong',{},titleText),
                subText ? el('div',{class:'sub'},subText) : null),
                tools.apply(null, extraBtns.concat([
                    !taskActive && count ? btn('放弃更改',discard,'link') : null,
                    !taskActive && (singleRetarget || allFail) ? btn('查看变更', review, 'sm link') : null,
                    primaryBtn
                ]).filter(Boolean))]);
        }
        function power() {
            if (state.openPower) return state.openPower();
            toast('服务控制组件未加载，请刷新页面。');
        }
        var icons = {
            brand:'M6 12h12M8 5h6M10 19h6M8 5a2.5 2.5 0 1 0 0 .1M21 12a2.5 2.5 0 1 0 0 .1M10 19a2.5 2.5 0 1 0 0 .1M14 5l-4 7m4 0-4 7',
            overview:'M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z',
            shunt:'M6 7h12M6 17h12M5 7a2.5 2.5 0 1 1 0 .1M19 17a2.5 2.5 0 1 1 0 .1M18 7a2.5 2.5 0 1 0 0 .1M6 17a2.5 2.5 0 1 0 0 .1M14 7l-4 10',
            nodes:'M3 3h18v7H3zM3 14h18v7H3zM7 6v1m0 10v1',
            network:'M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM5 16v-4h14v4M12 8v4',
            diag:'M2 12h5l3-9 4 18 3-9h5',
            maint:'M3 6h4m5 0h9M3 18h9m5 0h4M12 6a2.5 2.5 0 1 0 0 .1M17 18a2.5 2.5 0 1 0 0 .1',
            system:'M3 6h4m5 0h9M3 18h9m5 0h4M12 6a2.5 2.5 0 1 0 0 .1M17 18a2.5 2.5 0 1 0 0 .1'
        };
        function icon(key) {
            if (!doc.createElementNS) return null;
            var svg=doc.createElementNS('http://www.w3.org/2000/svg','svg');
            var path=doc.createElementNS('http://www.w3.org/2000/svg','path');
            svg.setAttribute('viewBox','0 0 24 24');
            svg.setAttribute('aria-hidden','true');
            svg.setAttribute('class','ux-glyph');
            path.setAttribute('d',icons[key] || icons.overview);
            svg.appendChild(path);
            return svg;
        }
        function visibleSubPages(page) {
            return nav.PAGES.filter(function (p) { return p.group === page.group; });
        }
        function drawChrome(page) {
            var value = String(saved('ss_basic_enable',''));
            var protectedNow = !!(uxDns && ((uxDns.probe && uxDns.probe.guardState==='active') || (uxDns.pending && uxDns.pending.protected)));
            var taskAlert = protectedNow || !!(uxDns && (uxDns.pending || uxDns.blocked));
            if (!taskAlert && state.taskAttention) { try { taskAlert = !!state.taskAttention(); } catch (ignoreT) {} }
            var applying = taskProgress.active();
            var status = applying ? '应用中…' : protectedNow ? '保护中' : value==='1' ? '运行中' : value==='0' ? '已停用' : '读取中…';
            var pillCls = 'ux-status-pill ' + (protectedNow ? '' : value==='1' ? 'on' : value==='0' ? 'off' : '');
            put(bar,[tools(icon('brand'),el('strong',{class:'ux-brand'},'Fancyss Horizon')),
                tools(btn([el('span',{class:'ux-dot','aria-hidden':'true'}),status],function(){
                    if (taskProgress.active()) { taskProgress.show(); taskProgress.expand(true); return; }
                    if (state.openRuntimeModal) state.openRuntimeModal(); else power();
                },pillCls,{'aria-label':'运行状态与服务控制'}), btn('?',function(){
                    if (state.openHelpSearch) state.openHelpSearch('');
                },'ux-help-btn',{'aria-label':'搜索功能与帮助'}),
                taskAlert && state.openTasksModal ? btn('任务与恢复', function(){ state.openTasksModal(); }, 'ux-task-entry', {'aria-label':'任务与恢复'}) : null)]);
            function tab(text, selected, route) {
                return btn(text,function(){go(route);},selected ? 'on' : 'plain',{'aria-current':selected ? 'page' : 'false'});
            }
            put(primary,nav.GROUPS.map(function(g){return tab([icon(g.id),g.title],g.id===page.group,nav.PAGE_BY_ID[g.defaultPage].hash);}));
            var subs = visibleSubPages(page);
            secondary.style.display = subs.length > 1 ? '' : 'none';
            put(secondary,subs.map(function(p){return tab(p.title,p.hash===current,p.hash);}));
        }
        function drawBanner() {
            if (!banner) return;
            var node = state.guardBanner ? state.guardBanner() : null;
            banner.textContent = '';
            banner.hidden = !node;
            if (node) banner.appendChild(node);
        }
        function render() {
            if (!current) return;
            var active = doc.activeElement, fieldId = active && (active.id || active.getAttribute('data-ux-field'));
            var page = nav.PAGE_BY_HASH[current];
            drawChrome(page);
            drawBanner();
            body.setAttribute('data-page',current);
            body.setAttribute('aria-label',page.title);
            put(body,routes[current] ? routes[current]() : stack(top(page.title,''),note('页面组件未加载，请刷新页面。')));
            drawFooter();
            if (fieldId && !dialog && !doc.contains(active)) {
                var n = target(fieldId);
                if (n) n.focus({preventScroll:true});
            }
        }
        function currentPageDirty() {
            var st = formStates[current];
            return !!(st && st.draft && !equal(st.draft, st.defaultsFn()));
        }
        function handleAutoOpen(p) {
            var kind = p && p.open;
            if (!kind) return;
            delete p.open;
            if (kind === 'runtime') { if (state.openRuntimeModal) state.openRuntimeModal(); else power(); }
            else if (kind === 'help') { if (state.openHelpSearch) state.openHelpSearch(p.q || ''); }
            else if (kind === 'tasks') { var taskId = p.task || ''; delete p.task; if (state.openTasksModal) state.openTasksModal(taskId); }
            else if (kind === 'import') { if (state.openImportHub) state.openImportHub(p.importTab || 'uri'); }
            else if (kind === 'defaults') { if (state.openSubDefaults) state.openSubDefaults(); }
            else if (kind === 'viewPrefs') { if (state.openViewPrefs) state.openViewPrefs(); }
            else if (kind === 'newNode') { if (state.openNodeEditor) state.openNodeEditor(null); }
            else if (kind === 'exit') { if (state.openExit) state.openExit(); }
            else if (kind === 'mode') { if (state.openMode) state.openMode(); }
        }
        function navigate(hash, replace, forceLeave) {
            var resolved = nav.resolveRoute(hash), nextPage = nav.PAGE_BY_ID[resolved.pageId], next = nextPage.hash;
            var was = current, oldY = win.scrollY || 0;
            if (was && was !== next && !forceLeave && currentPageDirty()) {
                var currentHash = nav.buildHashForPage(nav.PAGE_BY_HASH[was].id, params);
                if (win.location.hash !== currentHash && win.history && win.history.replaceState) win.history.replaceState(null, '', currentHash);
                var targetHash = resolved.fullHash, targetReplace = replace !== false;
                modal('放弃未保存的更改？',stack(note('本页有未保存的更改，离开后这些更改将丢失。')),
                    [btn('继续编辑',function(){close();},'ghost'),btn('放弃并离开',function(){
                        if (formStates[was]) formStates[was].draft = null;
                        close();
                        navigate(targetHash, targetReplace, true);
                    },'primary')]);
                return;
            }
            if (was) positions[was] = {y:oldY, id:doc.activeElement && doc.activeElement.id};
            if (modalLayers.length) closeAllModals();
            message.hidden = true;
            if (was && state.onDiagnosticsLeave) state.onDiagnosticsLeave(was,next);
            if (was && was!==next && state.onNodePageLeave) state.onNodePageLeave(was,next);
            current = next;
            params = Object.assign({}, resolved.params || {});
            var useReplace = replace || !!resolved.legacyFrom;
            if (win.location.hash !== resolved.fullHash && win.history) win.history[useReplace ? 'replaceState' : 'pushState'](null,'',resolved.fullHash);
            var pos = positions[current];
            if (!startup && was !== current) win.scrollTo(0, (pos && !params.focus && !params.field) ? pos.y : 0);
            render();
            var key = params.field || params.focus || params.anchor;
            if (key && !params.open) {
                var node = target(key);
                if (node && !node.disabled) focus(node);
            }
            handleAutoOpen(params);
            if (!dialog) {
                if (!key && pos && pos.id && target(pos.id)) target(pos.id).focus({preventScroll:true});
                else if (!startup && !params.open) body.focus({preventScroll:true});
            }
            startup = false;
            if (state.observeRoute) state.observeRoute(next);
            if (!startup && state.checkTransport) state.checkTransport(next);
        }
        function go(route, p) {
            if (nav.PAGE_BY_HASH[route]) {
                var page = nav.PAGE_BY_HASH[route];
                navigate(nav.buildHashForPage(page.id, p || {}), false);
            } else {
                navigate('#' + route + (nav.serializeParams ? nav.serializeParams(p || {}) : ''), false);
            }
        }
        function dnsPlanLabel(v) { return v === '1' ? 'ChinaDNS-NG' : v === '2' ? 'SmartDNS' : '待核实'; }
        function dnsCurrentValue() { return String(u.get('ss_basic_dns_plan', u.saved('ss_basic_dns_plan', '1'))); }
        function dnsEnabledFlag() { return win.FSS4_REAL_DNS_TRANSPORT_ENABLED === undefined || win.FSS4_REAL_DNS_TRANSPORT_ENABLED === true; }
        function useUxProbe(p) {
            uxDns.probe = p || null;
            uxDns.grantUntil = p && p.dnsPlanAuthorized === true ? Date.now() + 1000 * Number(p.sessionTtlSec || 0) : 0;
        }
        function uxSessionSavedOnly() {
            if (!uxDns.session || typeof uxDns.session.getUserStatusView !== 'function') return false;
            if (uxDns.session.getDraftCount && uxDns.session.getDraftCount() > 0) return false;
            var uv = uxDns.session.getUserStatusView();
            return !!(uv && uv.state === 'saved_only');
        }
        function uxEvidence() {
            var base = baseEvidenceFn ? baseEvidenceFn() : {savedRevision:null, loadedRevision:null, dnsPlan:null, canWriteDns:false};
            if (!uxDns.probe && !uxDns.session) return base;
            var p = uxDns.probe || {};
            var versions = uxDns.session && typeof uxDns.session.getVersions === 'function' ? uxDns.session.getVersions() : {};
            var savedRev = versions.savedRevision !== undefined && versions.savedRevision !== null ? versions.savedRevision : (p.savedRevision === undefined ? base.savedRevision : p.savedRevision);
            var loadedRev = own(versions, 'loadedRevision') ? versions.loadedRevision : (own(p, 'loadedRevision') ? p.loadedRevision : base.loadedRevision);
            var loadedPlan = loadedRev == null ? null : (p.loadedDns != null ? p.loadedDns : base.dnsPlan);
            var tools = p.tools || {};
            var baseReceipts = baseReceiptsFn ? baseReceiptsFn() : [];
            var ownId = uxDns.pending && uxDns.pending.id;
            var otherTaskPending = baseReceipts.some(function(r) { return r && r.pending && (!ownId || r.id !== ownId); });
            var otherBlocked = Boolean(state.syncRequired && state.syncRequired());
            var hasPending = Boolean(uxDns.pending || uxDns.busy || uxDns.blocked || otherTaskPending || otherBlocked);
            var chOk = Boolean(uxDns.session && typeof uxDns.session.probeChannel === 'function' && uxDns.session.probeChannel().ok);
            var readyOk = Boolean(p.ok && p.hasSessionToken && p.guardState === 'unchanged' && !p.legacyLockBusy && !p.externalDrift && !hasPending && chOk);
            var allowed = Boolean(dnsEnabledFlag() && readyOk && p.dnsPlanAuthorized === true && Date.now() < uxDns.grantUntil &&
                p.dnsBefore === String(u.saved('ss_basic_dns_plan', '1')) &&
                p.savedRevision === savedRev && p.loadedRevision === loadedRev &&
                Array.isArray(p.allowedScopes) && p.allowedScopes.length === 1 && p.allowedScopes[0] === 'dns.plan');
            var canLoad = allowed && p.serviceEnabled === true && tools.ssconfig === true && tools.listenerCheck === true &&
                (tools.dnsclient === true || tools.dig === true || (tools.nslookup === true && String(u.saved('ss_basic_dns_serverx')) === '1'));
            return Object.assign({}, base, {
                savedRevision: savedRev == null ? null : savedRev,
                loadedRevision: loadedRev == null ? null : loadedRev,
                dnsPlan: loadedPlan == null ? null : loadedPlan,
                canWriteDns: allowed,
                canLoadDns: canLoad
            });
        }
        function rememberUxTask(task) {
            try {
                if (!win.sessionStorage) return;
                if (task) win.sessionStorage.setItem('fss4.ux.pending.v1', JSON.stringify({id:task.id, kind:'dns', at:task.at}));
                else win.sessionStorage.removeItem('fss4.ux.pending.v1');
            } catch (ignore) {}
        }
        function recordUxHistory(task, text, receipt) {
            uxDns.pending = null;
            rememberUxTask(null);
            uxDns.history = uxDns.history.filter(function(h) { return h.id !== task.id; });
            uxDns.history.unshift({id:task.id, title:'DNS 主方案', result:text, at:Date.now(), pending:false,
                status:receipt ? receipt.state : 'failed', savedRevision:receipt && receipt.savedRevision,
                loadedRevision:receipt && receipt.loadedRevision});
            if (uxDns.history.length > 30) uxDns.history.pop();
        }
        function keepUxTaskUnknown(task) {
            uxDns.pending = task;
            task.protected = false;
            rememberUxTask(task);
            if (!uxDns.lastUserView || uxDns.lastUserView.state !== 'unknown') {
                uxDns.lastUserView = uxUserStatus({fault:{code:'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:task.id}});
            }
        }
        function keepUxTaskProtected(task, uv) {
            uxDns.pending = task;
            task.protected = true;
            rememberUxTask(task);
            if (!uxDns.probe) useUxProbe({ok:true, guardState:'active'});
            else uxDns.probe.guardState = 'active';
            uxDns.lastUserView = uv || uxUserStatus({fault:{code:'GUARD_ACTIVE', path:'guard', retry:'reconcile', writes:null, requestId:task.id}});
        }
        function uxTxnModule() {
            if (win.Fss4Txn) return win.Fss4Txn;
            if (typeof Fss4Txn !== 'undefined') return Fss4Txn;
            if (typeof require === 'function') { try { return require('./fss4-txn'); } catch (ignore) {} }
            return null;
        }
        function uxUserStatus(input) {
            var T = uxTxnModule();
            if (T && typeof T.userStatusViewModel === 'function') return T.userStatusViewModel(input);
            return {state:'unknown', title:'结果待确认', message:'暂时无法确认结果，配置已保留',
                primaryAction:{id:'query_original', label:'查询上次结果'}, secondaryActions:[{id:'reconcile', label:'核对恢复'}],
                technicalDetails:{}};
        }
        function sessionUserView(s) {
            if (s && typeof s.getUserStatusView === 'function') {
                try { return s.getUserStatusView(); } catch (ignore) {}
            }
            return null;
        }
        function ensureUxDns() {
            if (uxDns.session && uxDns.probe) return Promise.resolve(uxDns);
            if (uxDns.connecting) return uxDns.connecting;
            if (!win.Fss4Transport || typeof win.Fss4Transport.createRouterTransport !== 'function' || !win.Fss4Drafts) return Promise.resolve(null);
            if (!uxDns.bridge && state.sharedDnsBridge) {
                var shared = state.sharedDnsBridge();
                if (shared) uxDns.bridge = shared;
            }
            if (!uxDns.bridge) uxDns.bridge = win.Fss4Transport.createRouterTransport(win.FSS4_REAL_DNS_TRANSPORT_OPTS || {});
            var bridge = uxDns.bridge;
            uxDns.connecting = Promise.resolve(bridge.probe()).then(function(p) {
                uxDns.connecting = null;
                useUxProbe(p);
                if (p && p.ok && typeof bridge.createDraftSessionOpts === 'function') {
                    var opts = bridge.createDraftSessionOpts({schema:String(u.fss().fss_data_schema) === '2' ? 2 : 1});
                    uxDns.session = win.Fss4Drafts.createDraftSession(opts);
                } else uxDns.session = null;
                return uxDns.session ? uxDns : null;
            }, function() { uxDns.connecting = null; useUxProbe(null); return null; });
            return uxDns.connecting;
        }
        function resyncAndRepreviewUx(op, keys, openPreview, targetValue, autoFlag) {
            if (uxDns.busy || uxDns.pending) return Promise.resolve(null);
            uxDns.blocked = false;
            uxDns.lastUserView = null;
            uxDns.session = null;
            useUxProbe(null);
            function doProbeAndPreview() {
                return ensureUxDns().then(function() {
                    drawFooter();
                    u.render();
                    if (openPreview) return startUxPreview(op === 'save' ? 'save' : 'apply', Array.isArray(keys) ? keys : ['ss_basic_dns_plan'], targetValue, undefined, !!autoFlag);
                    u.toast('已重新核对连接与权限');
                    return null;
                });
            }
            if (win.$ && typeof win.$.ajax === 'function') {
                return new Promise(function(resolve) {
                    readSnapshot(win, function(ss, fss) {
                        var priorIntent = session.get('ss_basic_dns_plan', null);
                        win.db_ss = ss;
                        win.db_fss = fss;
                        if (priorIntent !== null && String(priorIntent) !== String(u.saved('ss_basic_dns_plan', '1'))) {
                            session.revert('ss_basic_dns_plan');
                            session.set('ss_basic_dns_plan', String(priorIntent), {base:String(u.saved('ss_basic_dns_plan', '1')), label:'DNS 主方案', page:'dns', describe:dnsPlanLabel, scope:'dns.plan'});
                        }
                        doProbeAndPreview().then(resolve, function() { resolve(null); });
                    }, function() {
                        doProbeAndPreview().then(resolve, function() { resolve(null); });
                    });
                });
            }
            return doProbeAndPreview();
        }
        function uxPollOptions(flow) {
            var o = {pollIntervalMs:150, maxPolls:40, maxDurationMs:20000};
            var custom = win.FSS4_UX_FLOW_POLL_OPTS;
            if (custom && typeof custom === 'object') Object.keys(custom).forEach(function(k) { o[k] = custom[k]; });
            if (flow && flow.pollOptions) Object.keys(flow.pollOptions).forEach(function(k) { o[k] = flow.pollOptions[k]; });
            return o;
        }
        function techDetailsNode(lines) {
            var box = el('details', {class:'ux-tech-details', 'data-fss4-technical-details':'1', style:{'margin-top':'10px'}},
                el('summary', {}, '技术详情'));
            (lines || []).filter(function(v) { return v !== null && v !== undefined && v !== ''; }).forEach(function(v) {
                box.appendChild(el('div', {class:'sub', style:{'word-break':'break-all'}}, v));
            });
            return box;
        }
        function userStatusTechLines(uv, extra) {
            var td = (uv && uv.technicalDetails) || {};
            var lines = [];
            ['planId','requestId','code','path','retry','savedRevision','loadedRevision','baseRevision','bootId','wanEpoch','runEpoch','guardState','rollback','nextAction'].forEach(function(k) {
                if (td[k] !== null && td[k] !== undefined) lines.push(k + '=' + (typeof td[k] === 'object' ? JSON.stringify(td[k]) : String(td[k])));
            });
            if (td.components && Object.keys(td.components).length) lines.push('components=' + JSON.stringify(td.components));
            if (Array.isArray(extra)) extra.forEach(function(x) { if (x) lines.push(x); });
            return lines;
        }
        function isFlowModalVisible(flow) {
            if (!flow || !dialog) return false;
            var root = dialog.querySelector ? dialog.querySelector('[data-ux-flow-root]') : null;
            return Boolean(root && root.getAttribute('data-ux-flow-root') === String(flow.token));
        }
        function renderFlowModal(flow, title, contentNodes, actions, onCancel) {
            var root = el('div', {'data-ux-flow-root':String(flow ? flow.token : 0)}, contentNodes);
            if (isFlowModalVisible(flow)) modal(title, root, actions, onCancel);
            else pushModal(title, root, actions, onCancel);
        }
        function cancelUxFlow(flow) {
            flow.closed = true;
            if (uxDns.flow === flow && !flow.running) uxDns.flow = null;
        }
        function showUxFlowProgressModal(flow, out) {
            var uv = out && out.view && out.view.userView ? out.view.userView : (out && out.userView ? out.userView : (uvFromSession() || uxDns.lastUserView));
            function uvFromSession() { return sessionUserView(uxDns.session); }
            var msg = uv && uv.message ? uv.message : (out && out.receipt && out.receipt.state === 'loading' ? '正在加载' : '正在校验');
            var bodyNodes = [
                el('div', {'data-user-state':'executing', class:'ux-flow-status'}, el('strong', {}, msg)),
                note('已提交的任务会自动查询到最终结果，无需手动操作。'),
                note('正在写入配置并核对设备返回结果，请稍候。', 'warn')
            ];
            if (flow) bodyNodes.push(techDetailsNode(userStatusTechLines(uv)));
            var actions = flow ? [btn('收起窗口', close, 'ghost')] : [btn('关闭', close, 'ghost')];
            if (flow) renderFlowModal(flow, '正在执行', bodyNodes, actions, function() {});
            else modal('正在执行', stack(bodyNodes), actions);
        }
        function actionButtonForUv(uv, fallbackClose) {
            var pa = uv && uv.primaryAction;
            var id = pa && pa.id;
            if (id === 'save_and_apply') return btn('保存并生效', function() { close(); u.dnsReview({op:'apply', auto:true}); }, 'primary');
            if (id === 'apply_saved') return btn('应用已保存版本', function() { close(); u.dnsReview({op:'apply', keys:[], auto:true}); }, 'primary');
            if (id === 'query_original') return btn('查询上次结果', function() { queryUxOriginalTask(); }, 'primary');
            if (id === 'repreview') return btn('重新预览', function() {
                var op = uxDns.flow && uxDns.flow.op === 'save' ? 'save' : 'apply';
                var keys = uxDns.flow && Array.isArray(uxDns.flow.keys) ? uxDns.flow.keys.slice() : ['ss_basic_dns_plan'];
                close();
                resyncAndRepreviewUx(op, keys, true, (uxDns.flow && uxDns.flow.target) || uxDns.lastPlanTarget);
            }, 'primary');
            if (id === 'view_protection') return btn('查看保护与恢复入口', function() { openUxProtectionModal(); }, 'primary');
            if (id === 'reconcile') return btn('核对恢复', function() { openUxReconcileModal(uxDns.pending); }, 'primary');
            if (id === 'view_progress') return btn('查看进度', function() { showUxFlowProgressModal(uxDns.flow, null); }, 'primary');
            if (id === 'view_diff') return btn(pa.label || '查看差异', function() {
                close();
                if (session.items().length) return review();
                var fromPlan = String(u.saved('ss_basic_dns_plan', '1')), toPlan = String(uxDns.lastPlanTarget || dnsCurrentValue());
                modal('变更预览', stack(note('以下 DNS 主方案修改为待应用修改：'), box(line('DNS 主方案', dnsPlanLabel(fromPlan) + ' → ' + dnsPlanLabel(toPlan)))), [btn('关闭', close, 'primary')]);
            }, 'primary');
            if (id === 'view_result') return btn(pa.label || '查看结果', function() { close(); }, 'primary');
            return btn(pa && pa.label ? pa.label : '关闭', function() { close(); }, 'primary');
        }
        function secondaryButtonsForUv(uv) {
            var out = [];
            var list = (uv && Array.isArray(uv.secondaryActions)) ? uv.secondaryActions : [];
            list.forEach(function(a) {
                if (!a || !a.id) return;
                if (a.id === 'save_only') out.push(saveOnlyMenuNode(a.label || '仅保存（不应用到运行）', function() { close(); u.dnsReview({op:'save'}); }, true));
                else if (a.id === 'discard') out.push(btn('放弃更改', function() { close(); discard(); }, 'ghost'));
                else if (a.id === 'reconcile') out.push(btn('核对恢复', function() { openUxReconcileModal(uxDns.pending); }, 'ghost'));
                else if (a.id === 'view_plan') out.push(btn(a.label || '查看方案', function() { close(); go('dns'); }, 'ghost'));
                else if (a.id === 'view_diff') out.push(btn(a.label || '查看差异', function() { close(); review(); }, 'ghost'));
                else if (a.id === 'repair') out.push(btn(a.label || '修复', function() { openUxProtectionModal(); }, 'ghost'));
            });
            return out;
        }
        function renderConflictDiffs(cv) {
            if (!cv || !Array.isArray(cv.conflictDiffs) || !cv.conflictDiffs.length) return null;
            return stack(note('冲突内容对比（已保留你的未保存更改，未覆盖最新值）：', 'warn'),
                cv.conflictDiffs.map(function(cd) {
                    return box(line(cd.object || cd.label || cd.field || '配置项', cd.reason || '版本已变化'),
                        el('div', {class:'sub'}, '你的未保存值：' + String(cd.observedDraftText !== undefined ? cd.observedDraftText : cd.draftBeforeText || '') +
                            ' · 最新值：' + String(cd.liveText !== undefined ? cd.liveText : '')));
                }));
        }
        function renderUxConfirmCard(flow, pv, cv) {
            var s = uxDns.session;
            var uv = cv && cv.userView ? cv.userView : sessionUserView(s);
            var ev = u.evidence() || {};
            var all = session.items();
            var diffRows = all.filter(function(it) { return it.key === 'ss_basic_dns_plan'; }).map(function(it) {
                return box(line(it.label || 'DNS 主方案', it.describe ? showValue(it, it.base) : String(it.base)),
                    el('div', {}, '修改为 ', el('strong', {}, it.describe ? showValue(it, it.value) : String(it.value))));
            });
            if (!diffRows.length && flow.keys.length && String(flow.target) !== String(u.saved('ss_basic_dns_plan', '1'))) {
                diffRows.push(box(line('DNS 主方案', dnsPlanLabel(String(u.saved('ss_basic_dns_plan', '1')))), el('div', {}, '修改为 ', el('strong', {}, dnsPlanLabel(String(flow.target))))));
            }
            var pc = pv.plan && Array.isArray(pv.plan.changes) ? pv.plan.changes : [];
            var bodyNodes = [];
            bodyNodes.push(el('div', {'data-user-state':uv ? uv.state : 'editing', class:'ux-flow-status'}, el('strong', {}, uv && uv.message ? uv.message : (all.length + ' 项待生效，尚未改变流量'))));
            bodyNodes.push(line('影响范围', pc.length ? 'DNS 主方案（仅写入主方案设置）' : '应用已保存的 DNS 版本（不重复写入配置值）'));
            if (diffRows.length) bodyNodes.push(el('div', {class:'ux-flow-diffs'}, diffRows));
            else bodyNodes.push(note(pc.length ? 'DNS 主方案：' + dnsPlanLabel(pc[0].before) + ' → ' + dnsPlanLabel(pc[0].after) : '应用已保存版本，不重复修改配置值。'));
            var effects = cv && Array.isArray(cv.effectLabels) && cv.effectLabels.length ? cv.effectLabels.join('、') : (flow.op === 'save' ? '不应用到运行（不重载服务）' : 'DNS 重载、UDP/TCP 连通验证、实际查询验证');
            bodyNodes.push(line('预计动作', flow.op === 'save' ? '仅写入主方案设置，不应用到运行' : effects));
            bodyNodes.push(note(cv && cv.untouchedText ? cv.untouchedText : '保持不变：其他业务配置、兜底、节点与规则均不写入'));
            if (all.some(function(it) { return it.key !== 'ss_basic_dns_plan'; })) bodyNodes.push(note('其余未保存更改不在本次提交范围内，将继续保留。'));
            if (flow.op === 'save') bodyNodes.push(note('只保存主方案，不重载服务；保存后需明确选择“应用已保存版本”才会应用到运行。', 'warn'));
            var riskReq = Boolean((cv && cv.requiresFullRestartConfirm) || (uv && uv.riskConfirmation && uv.riskConfirmation.required));
            if (riskReq) bodyNodes.push(note('风险确认：' + ((uv && uv.riskConfirmation && uv.riskConfirmation.impact) || '当前代理连接会短暂中断'), 'warn'));
            if (flow.op === 'apply' && !ev.canLoadDns) bodyNodes.push(note('服务停用或缺少加载验证工具，当前不能执行应用；可改用下方仅保存。', 'warn'));

            var actions = [u.cancel()];
            if (flow.op === 'apply' && flow.keys.length > 0 && ev.canLoadDns && (uxSessionSavedOnly() || (uxDns.lastUserView && uxDns.lastUserView.state === 'saved_only'))) {
                actions.push(btn('应用已保存版本', function() { startUxPreview('apply', [], flow.target, flow.onSaved); }, 'ghost'));
            }
            if (flow.op === 'save') {
                if (ev.canWriteDns) actions.push(btn('返回保存并生效', function() { startUxPreview('apply', ['ss_basic_dns_plan'], flow.target, flow.onSaved); }, 'ghost'));
                actions.push(btn('确认仅保存', function() { confirmUxFlow(flow); }, 'primary'));
            } else {
                if (ev.canWriteDns) actions.push(saveOnlyMenuNode('仅保存（不应用到运行）', function() { startUxPreview('save', ['ss_basic_dns_plan'], flow.target, flow.onSaved); }, true));
                actions.push(btn('确认并生效', function() { confirmUxFlow(flow); }, 'primary', {disabled: !ev.canLoadDns}));
            }
            var techExtra = [];
            if (pv.plan) {
                if (pv.plan.planId) techExtra.push('planId=' + pv.plan.planId);
                if (pv.plan.baseRevision !== undefined) techExtra.push('baseRevision=' + pv.plan.baseRevision);
                techExtra.push('scope: dns.plan');
            }
            if (flow.requestId) techExtra.push('requestId=' + flow.requestId);
            if (cv && cv.versionsText) techExtra.push(cv.versionsText);
            bodyNodes.push(techDetailsNode(userStatusTechLines(uv, techExtra)));
            renderFlowModal(flow, flow.op === 'save' ? '仅保存主方案' : '保存并生效', bodyNodes, actions, function() { cancelUxFlow(flow); });
        }
        function retryAutoFlowAction(flow) {
            return {label:'重新应用', fn:function() {
                dismissAutoCard(flow);
                u.dnsReview({op:flow.op, keys:flow.keys, targetValue:flow.target, auto:true});
            }};
        }
        function syncAutoFlowAction(flow) {
            return {label:'同步最新配置', primary:true, fn:function() {
                dismissAutoCard(flow);
                if (state.syncSavedState) state.syncSavedState();
            }};
        }
        function failAutoEarly(flow, title, message) {
            flow.done = true;
            dnsProgress(flow).fail(title, {message:message, actions:[syncAutoFlowAction(flow), retryAutoFlowAction(flow)]});
            drawFooter();
        }
        function startUxPreview(op, keys, targetValue, onSaved, autoFlag) {
            var flow = {token:++uxFlowToken, op:op === 'save' ? 'save' : 'apply', keys:Array.isArray(keys) ? keys.slice() : ['ss_basic_dns_plan'], closed:false, submitting:false, running:false};
            flow.autoConfirm = !!autoFlag;
            if (uxDns.flow && uxDns.flow !== flow && isFlowModalVisible(uxDns.flow)) close();
            if (typeof onSaved === 'function') flow.onSaved = onSaved;
            else if (uxDns.flow && uxDns.flow.onSaved) flow.onSaved = uxDns.flow.onSaved;
            uxDns.flow = flow;
            flow.target = targetValue !== undefined && targetValue !== null ? String(targetValue) : dnsCurrentValue();
            uxDns.lastPlanTarget = flow.target;
            if (flow.autoConfirm) {
                var psteps = !flow.keys.length ? ['准备恢复点', '加载已保存配置', '运行验证'] :
                    flow.op === 'save' ? ['校验与备份', '写入配置', '核对结果'] : ['校验与备份', '写入配置', '重载与验证'];
                flow.progressHandle = taskProgress.start({title: flow.op === 'save' && flow.keys.length ? '正在保存 DNS 方案' : '正在应用 DNS 设置',
                    subtitle:'DNS 主方案', steps:psteps, indeterminate:true, status:'正在检查设置…'});
            } else {
                renderFlowModal(flow, flow.op === 'save' ? '仅保存主方案' : '保存并生效',
                    [el('div', {class:'ux-flow-status'}, el('strong', {}, '正在校验方案')), note('正在生成服务端预览…')],
                    [u.cancel()], function() { cancelUxFlow(flow); });
            }
            var chainPromise = ensureUxDns().then(function(ctx) {
                if (flow.closed || uxDns.flow !== flow) {
                    flow.done = true; dismissAutoCard(flow);
                    return {ok:false, code:'CANCELLED'};
                }
                if (!ctx || !ctx.session) {
                    flow.done = true;
                    if (flow.autoConfirm) failAutoEarly(flow, '当前无法连接设备', '当前连接未开放直接写入，本次未写入配置。');
                    else { dismissAutoCard(flow); renderUxPreviewFailure(flow, {code:'TRANSPORT_UNAVAILABLE', message:'当前连接未开放直接写入'}, op); }
                    return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
                }
                var ev = u.evidence() || {};
                if (!ev.canWriteDns) {
                    flow.done = true;
                    if (flow.autoConfirm) failAutoEarly(flow, '当前无法修改 DNS 主方案', '当前通道未开放写入权限或处于保护状态，本次未写入配置。');
                    else { dismissAutoCard(flow); showUxDnsReadonlyModal(ev); }
                    return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
                }
                var s = ctx.session;
                if (flow.keys.length) {
                    var chk = state.dnsCheck ? state.dnsCheck(flow.target) : {ok:true};
                    if (chk && !chk.ok) {
                        flow.done = true;
                        if (flow.autoConfirm) failAutoEarly(flow, '方案需检查', chk.message || '所选方案参数不可用，请先检查上游配置。');
                        else renderFlowModal(flow, '方案需检查', [note(chk.message || '所选方案参数不可用，请先检查上游配置。', 'warn')], [u.cancel()], function() { cancelUxFlow(flow); });
                        return {ok:false, code:'INVALID_INPUT'};
                    }
                    s.setFieldDraft('ss_basic_dns_plan', flow.target);
                } else if (s.revert) {
                    s.revert('ss_basic_dns_plan');
                }
                var popts = flow.keys.length ? {keys:[flow.keys[0]]} : {keys:[]};
                return Promise.resolve(s.preview(flow.op, popts)).then(function(pv) {
                    if (flow.closed || uxDns.flow !== flow) { flow.done = true; dismissAutoCard(flow); return pv; }
                    if (!pv || !pv.ok || !pv.plan) { renderUxPreviewFailure(flow, pv || {code:'INVALID_RESPONSE'}, flow.op); return pv; }
                    flow.previewRes = pv;
                    flow.requestId = pv.requestId;
                    if (flow.autoConfirm) {
                        dnsProgress(flow).update({indeterminate:true, step:0, status:'校验通过，正在提交应用…'});
                        return confirmUxFlow(flow).then(function() { return pv; });
                    }
                    renderUxConfirmCard(flow, pv, s.getConfirmViewModel(flow.op));
                    return pv;
                });
            }, function() {
                flow.done = true;
                if (flow.autoConfirm) {
                    if (flow.closed) dismissAutoCard(flow);
                    else failAutoEarly(flow, '连接中断，DNS 设置未执行', '未能连接设备完成预检，本次未写入配置。');
                } else {
                    dismissAutoCard(flow);
                    if (!flow.closed) renderUxPreviewFailure(flow, {code:'TRANSPORT_UNAVAILABLE'}, flow.op);
                }
                return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
            });
            chainPromise = chainPromise.then(null, function() {
                flow.done = true;
                if (flow.autoConfirm) {
                    if (flow.closed) dismissAutoCard(flow);
                    else if (taskProgress.state() !== 'error') failAutoEarly(flow, '操作未完成，请重试', '预览请求过程中断，本次未写入配置，请重新应用。');
                } else {
                    dismissAutoCard(flow);
                    if (!flow.closed) renderUxPreviewFailure(flow, {code:'TRANSPORT_UNAVAILABLE'}, flow.op);
                }
                return {ok:false, code:'PREVIEW_INTERRUPTED'};
            });
            if (flow.autoConfirm) flow.autoChain = chainPromise;
            return chainPromise;
        }
        function renderUxPreviewFailure(flow, res, op) {
            if (flow) flow.done = true;
            res = res || {code:'INVALID_RESPONSE'};
            var faultData = res.fault || {code:res.code || 'PREVIEW_FAILED', path:'preview', retry:res.code === 'CONFLICT' ? 'preview' : 'repair', writes:res.writes === undefined ? 0 : res.writes, requestId:null};
            var uv = (res.view && res.view.userView) || (res.confirmView && res.confirmView.userView) || uxUserStatus({fault:faultData});
            if (flow && flow.autoConfirm) {
                if (res.code === 'NO_CHANGE') { dismissAutoCard(flow); u.toast('当前无新的 DNS 差异，未修改配置'); return; }
                if (res.code !== 'CONFLICT' && uv.state !== 'conflict' && uv.state !== 'protected') {
                    dnsProgress(flow).fail('方案校验未通过', {message:uv.message || '本次未写入配置，请检查后重试。',
                        actions:[syncAutoFlowAction(flow), retryAutoFlowAction(flow)]});
                    drawFooter();
                    return;
                }
            }
            dismissAutoCard(flow);
            if (res.code === 'NO_CHANGE') {
                renderFlowModal(flow, 'DNS 主方案', [
                    el('div', {'data-user-state':'clean'}, el('strong', {}, '当前无新的 DNS 差异')),
                    note('选中项没有可提交的 DNS 变更，未写入任何配置。')
                ], [btn('关闭', close, 'primary')], function() { flow.closed = true; });
                return;
            }
            uxDns.lastUserView = uv.state === 'editing' ? null : uv;
            var bodyNodes = [el('div', {'data-user-state':uv.state}, el('strong', {}, uv.message))];
            bodyNodes.push(renderConflictDiffs(res.confirmView || (uxDns.session && uxDns.session.getConfirmViewModel(op)) || null));
            var actions = [btn('关闭', close, 'ghost')];
            if (res.code === 'CONFLICT' || uv.state === 'conflict' || (uv.primaryAction && uv.primaryAction.id === 'repreview' && u.evidence().canWriteDns)) {
                actions.unshift(btn('重新预览', function() { close(); resyncAndRepreviewUx(op, flow.keys, true, flow.target); }, 'primary'));
            }
            bodyNodes.push(techDetailsNode(userStatusTechLines(uv)));
            renderFlowModal(flow, '变更预览', bodyNodes, actions, function() { cancelUxFlow(flow); });
            drawFooter();
        }
        function verifyUxSettled(task, r) {
            if (!uxDns.bridge || !uxDns.session) return Promise.resolve(false);
            var value = String((uxDns.session.getSavedKv ? uxDns.session.getSavedKv() : {})['ss_basic_dns_plan'] || task.target || '');
            function check(p) {
                if (!p || p.ok === false || !r.receipt) return false;
                if (p.dnsBefore !== value || p.savedRevision !== r.receipt.savedRevision) return false;
                if (r.receipt.state === 'loaded' && p.loadedRevision !== r.receipt.loadedRevision) return false;
                if (p.guardState !== 'unchanged' || p.externalDrift) return false;
                if (r.receipt.bootId && p.bootId && p.bootId !== r.receipt.bootId) return false;
                if (r.receipt.wanEpoch !== undefined && p.wanEpoch !== undefined && p.wanEpoch !== r.receipt.wanEpoch) return false;
                if (r.receipt.state === 'loaded' && p.loadedDns != null && String(p.loadedDns) !== value) return false;
                return true;
            }
            function readOnce() {
                return Promise.resolve(uxDns.bridge.probe()).then(function(p) { useUxProbe(p); return p; }, function() { return null; });
            }
            return readOnce().then(function(p) {
                if (check(p)) return true;
                return readOnce().then(function(p2) { return check(p2); });
            });
        }
        function settleUxOutcome(task, r, fromQuery, flow) {
            var isLoadedOk = Boolean(r && r.receipt && r.receipt.requestId === task.id && r.receipt.state === 'loaded' && r.loadedVerified === true && (!r.view || r.view.loadedVerified !== false));
            var isSavedOk = Boolean(r && r.receipt && r.receipt.requestId === task.id && r.receipt.state === 'saved_only' && r.ok);
            if (isLoadedOk || isSavedOk) {
                return verifyUxSettled(task, r).then(function(verified) {
                    if (verified) {
                        var value = String(uxDns.session.getSavedKv()['ss_basic_dns_plan'] || task.target);
                        var newer = session.get('ss_basic_dns_plan', null);
                        u.db()['ss_basic_dns_plan'] = value;
                        session.revert('ss_basic_dns_plan');
                        if (newer !== null && String(newer) !== value) {
                            session.set('ss_basic_dns_plan', String(newer), {base:value, label:'DNS 主方案', page:'dns', describe:dnsPlanLabel, scope:'dns.plan'});
                        }
                        if (uxDns.session.revert) uxDns.session.revert('ss_basic_dns_plan');
                        var savedCb = (flow && flow.onSaved) || (uxDns.flow && uxDns.flow.onSaved);
                        if (!task.loadOnly && typeof savedCb === 'function') { try { savedCb(); } catch (ignoreSavedCb) {} }
                        if (flow) flow.onSaved = null;
                        var uv = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                        uxDns.lastUserView = uv;
                        uxDns.blocked = false;
                        recordUxHistory(task, r.receipt.state === 'loaded' ? '已生效，运行配置已核对' : '已保存，尚未应用到运行', r.receipt);
                        return uv;
                    }
                    return markUxUnknown(task, r, '设备状态已变化，结果待核对');
                });
            }
            if (fromQuery) {
                if (r && r.receipt && r.receipt.requestId === task.id) {
                    var rst = r.receipt.state;
                    if (rst === 'protected' || r.receipt.guardState === 'active') {
                        var puv = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                        keepUxTaskProtected(task, puv);
                        return Promise.resolve(puv);
                    }
                    if (rst === 'failed' || rst === 'old_running') {
                        var fuv = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                        uxDns.lastUserView = fuv;
                        recordUxHistory(task, fuv.message || '执行未完成', r.receipt);
                        return Promise.resolve(fuv);
                    }
                    if (rst === 'unknown' && !r.code) {
                        var uvk = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                        uxDns.lastUserView = uvk;
                        keepUxTaskUnknown(task);
                        return Promise.resolve(uvk);
                    }
                }
                return Promise.resolve(markUxUnknown(task, r, '上次操作结果仍未知'));
            }
            // Non-query results from runTransaction.
            if (r && r.kind === 'fault' && !r.receipt) {
                var cfuv = (r.view && r.view.userView) || uxUserStatus({fault:r.fault || {code:r.code || 'CHANGE_FAILED', path:'confirm', retry:'preview', writes:r.writes === undefined ? 0 : r.writes, requestId:null}});
                if (r.code === 'CONFLICT' || r.code === 'INPUT_CHANGED' || r.code === 'REPLAN' || r.code === 'EXPIRED') uxDns.blocked = true;
                uxDns.lastUserView = cfuv;
                recordUxHistory(task, cfuv.message || '提交未受理');
                return Promise.resolve(cfuv);
            }
            if (r && r.receipt && r.receipt.requestId === task.id) {
                var st = r.receipt.state;
                if (st === 'protected' || r.receipt.guardState === 'active') {
                    var puv2 = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                    keepUxTaskProtected(task, puv2);
                    return Promise.resolve(puv2);
                }
                if (st === 'failed' || st === 'old_running') {
                    var fuv2 = (r.view && r.view.userView) || uxUserStatus({receipt:r.receipt});
                    uxDns.lastUserView = fuv2;
                    recordUxHistory(task, fuv2.message || '执行未完成', r.receipt);
                    return Promise.resolve(fuv2);
                }
            }
            return refreshUxProbeThen(function() { return markUxUnknown(task, r, null); });
        }
        function refreshUxProbeThen(cb) {
            if (!uxDns.bridge || typeof uxDns.bridge.probe !== 'function') return Promise.resolve(cb());
            return Promise.resolve(uxDns.bridge.probe()).then(function(p) { useUxProbe(p); return cb(); }, function() { return cb(); });
        }
        function markUxUnknown(task, r, text) {
            var uv = (r && r.receipt && r.receipt.state === 'unknown' && r.view && r.view.userView) ? r.view.userView :
                uxUserStatus({fault:{code:(r && r.code) || 'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:task.id}});
            uxDns.lastUserView = uv;
            keepUxTaskUnknown(task, text || uv.message);
            return uv;
        }
        function renderUxResult(flow, uv, r) {
            uv = uv || uxDns.lastUserView || sessionUserView(uxDns.session);
            var bodyNodes = [el('div', {'data-user-state':uv ? uv.state : '', 'data-loaded-verified':(r && r.loadedVerified) ? '1' : '0', class:'ux-flow-status'}, el('strong', {}, uv && uv.title ? uv.title + ' · ' + uv.message : (uv ? uv.message : '结果待确认')))];
            if (r && r.conflictDiffs && r.conflictDiffs.length) bodyNodes.push(renderConflictDiffs(r.confirmView || (uxDns.session && uxDns.session.getConfirmViewModel(flow ? flow.op : null))));
            if (uv && uv.state === 'unknown') bodyNodes.push(note('未保存的更改已保留，不会自动重复提交；可继续查询上次结果。', 'warn'));
            if (uv && uv.state === 'success') bodyNodes.push(note('保存与加载已完成，运行配置已核对。'));
            if (uv && uv.state === 'saved_only') bodyNodes.push(note('主方案已写入保存设置，尚未应用到当前运行。'));
            var primary = actionButtonForUv(uv, true);
            var actions = secondaryButtonsForUv(uv);
            if (primary) actions.push(primary);
            actions.push(btn('关闭', close, 'ghost'));
            var cv = uxDns.session && uxDns.session.getConfirmViewModel ? uxDns.session.getConfirmViewModel(flow && flow.op) : null;
            var extra = [];
            if (r && r.receipt) {
                if (r.receipt.requestId) extra.push('requestId=' + r.receipt.requestId);
                extra.push('保存版 ' + r.receipt.savedRevision + ' / 已加载版 ' + r.receipt.loadedRevision);
                if (r.receipt.guardState) extra.push('guardState=' + r.receipt.guardState);
                if (r.receipt.rollback) extra.push('rollback=' + r.receipt.rollback);
                if (r.receipt.nextAction) extra.push('nextAction=' + r.receipt.nextAction);
                if (r.receipt.components) extra.push('components=' + JSON.stringify(r.receipt.components));
                if (r.receipt.failure) extra.push('failure=' + JSON.stringify(r.receipt.failure));
            }
            if (cv && cv.planId) extra.push('planId=' + cv.planId);
            bodyNodes.push(techDetailsNode(userStatusTechLines(uv, extra)));
            if (flow) renderFlowModal(flow, uv && uv.title ? uv.title : '变更结果', bodyNodes, actions, function() { flow.closed = true; });
            else modal(uv && uv.title ? uv.title : '变更结果', stack(bodyNodes), actions);
        }
        function dismissAutoCard(flow) {
            if (flow && flow.progressHandle) flow.progressHandle.dismiss();
            else if (flow && flow.autoConfirm) taskProgress.dismiss();
        }
        function dnsProgress(flow) { return (flow && flow.progressHandle) || taskProgress; }
        var DNS_STAGE_PROGRESS = {
            accepted:{percent:22, step:1, status:'已受理，正在准备恢复点…'},
            saved:{percent:50, step:1, status:'配置已保存，准备重载解析服务…'},
            loading:{percent:75, step:2, status:'正在重载 DNS 并验证连通性…'}
        };
        function applyDnsStage(target, key) {
            var m = key && DNS_STAGE_PROGRESS[key];
            if (target && m) target.update({percent:m.percent, step:m.step, status:m.status});
        }
        function stopDnsStagePoll(flow) {
            if (flow && flow.stagePollTimer) { try { win.clearTimeout(flow.stagePollTimer); } catch (ignoreS) {} flow.stagePollTimer = null; }
        }
        function startDnsStagePoll(flow, taskId) {
            stopDnsStagePoll(flow);
            if (!win.Fss4Transport || typeof win.Fss4Transport.queryViaHttp !== 'function') return;
            var api = win.Fss4Transport, opts = win.FSS4_REAL_DNS_TRANSPORT_OPTS || {};
            var lastState = '';
            function beat() {
                if (!flow.running || flow.done || uxDns.flow !== flow) return;
                flow.stagePollTimer = win.setTimeout(beat, 1200);
                try {
                    Promise.resolve(api.queryViaHttp(taskId, opts)).then(function(env) {
                        if (!flow.running || flow.done || !env || !env.data) return;
                        var st = env.data.state;
                        if (!st || st === lastState || !DNS_STAGE_PROGRESS[st]) return;
                        lastState = st;
                        if (flow.autoConfirm) applyDnsStage(dnsProgress(flow), st);
                    }, function() {}).catch(function() {});
                } catch (ignoreP) {}
            }
            flow.stagePollTimer = win.setTimeout(beat, 350);
        }
        function confirmUxFlow(flow) {
            if (!flow || flow.submitting || flow.done || flow.closed || uxDns.busy) return Promise.resolve({ok:false, code:'DUPLICATE_IGNORED'});
            var s = uxDns.session;
            function retryAutoButton() {
                return {label:'重新应用', primary:true, fn:function() {
                    u.dnsReview({op:flow.op, keys:flow.keys, targetValue:flow.target, auto:true});
                }};
            }
            if (!s || !flow.previewRes) {
                if (flow.autoConfirm) {
                    flow.done = true;
                    if (flow.progressHandle) flow.progressHandle.fail('DNS 设置未执行', {message:'预览信息已失效，本次未写入配置。',
                        extra:['任务编号：' + (flow.requestId || '')], actions:[retryAutoButton()]});
                    else dismissAutoCard(flow);
                    drawFooter();
                }
                return Promise.resolve({ok:false, code:'NO_PLAN'});
            }
            if (typeof s.isPlanCurrent === 'function' && !s.isPlanCurrent()) {
                if (flow.autoConfirm) {
                    flow.done = true;
                    if (flow.progressHandle) flow.progressHandle.fail('配置已变化，本次未写入', {message:'设备配置在应用前已更新，未覆盖最新配置。',
                        extra:['任务编号：' + (flow.requestId || '')],
                        actions:[{label:'按最新配置重新应用', primary:true, fn:function() {
                            resyncAndRepreviewUx(flow.op, flow.keys, true, flow.target, true);
                        }}]});
                    drawFooter();
                    return Promise.resolve({ok:false, code:'REPLAN', draftKept:true});
                }
                return Promise.resolve(runReuseFailure(flow));
            }
            var evNow = uxEvidence();
            if (!evNow.canWriteDns || (flow.op === 'apply' && !evNow.canLoadDns)) {
                uxDns.lastUserView = uxUserStatus({fault:{code:'TRANSPORT_UNAVAILABLE', path:'transport', retry:'query', writes:0, requestId:null}});
                if (flow.autoConfirm) {
                    flow.done = true;
                    dnsProgress(flow).fail('当前无法执行该 DNS 操作', {message:'服务停用或未开放写入通道，本次未写入配置。', actions:[retryAutoButton()]});
                } else renderUxResult(flow, uxDns.lastUserView, null);
                drawFooter();
                return Promise.resolve({ok:false, code:'TRANSPORT_UNAVAILABLE'});
            }
            flow.submitting = true;
            flow.running = true;
            uxDns.busy = true;
            var task = {id:flow.requestId, kind:'dns', target:flow.target, loadOnly:flow.keys.length === 0, op:flow.op, at:Date.now()};
            uxDns.pending = task;
            rememberUxTask(task);
            uxDns.lastUserView = uxUserStatus({receipt:{requestId:task.id, state:'accepted', savedRevision:s.getVersions().savedRevision, loadedRevision:s.getVersions().loadedRevision,
                bootId:'', wanEpoch:0, runEpoch:0, components:{dns:'pending'}, guardState:'unchanged', rollback:'not_required', nextAction:'query', failure:null}});
            if (flow.autoConfirm) {
                dnsProgress(flow).update({indeterminate:true, step:1, status: flow.op === 'save' ? '正在写入保存设置…' : '正在写入配置并备份…'});
            } else showUxFlowProgressModal(flow, {userView:uxDns.lastUserView});
            drawFooter();
            var ropts = Object.assign({}, uxPollOptions(flow), {reusePreview:true, keys:flow.keys, requestId:flow.requestId,
                onUpdate:function(out) {
                    if (!flow.autoConfirm && isFlowModalVisible(flow)) showUxFlowProgressModal(flow, out);
                    if (flow.autoConfirm && out && out.receipt && out.receipt.state) applyDnsStage(dnsProgress(flow), out.receipt.state);
                    drawFooter();
                }});
            startDnsStagePoll(flow, task.id);
            return Promise.resolve(s.runTransaction(flow.op, ropts)).then(function(r) {
                flow.done = true;
                flow.running = false;
                stopDnsStagePoll(flow);
                if (flow.autoConfirm) dnsProgress(flow).update({indeterminate:true, status:'已收到设备结果，正在核对运行状态…'});
                return settleUxOutcome(task, r, false, flow).then(function(uv) {
                    uxDns.busy = false;
                    uxDns.lastUserView = uv;
                    if (flow.autoConfirm) {
                        if (uv && uv.state === 'success') dnsProgress(flow).succeed(flow.op === 'save' ? '已保存' : '设置已生效', flow.op === 'save' ? '已保存，尚未应用到运行' : 'DNS 设置已生效并通过运行核对');
                        else if (uv && uv.state === 'saved_only') dnsProgress(flow).succeed('已保存（未应用到运行）', '主方案已保存，尚未应用到当前运行');
                        else if (uv && (uv.state === 'unknown' || uv.state === 'protected' || uv.state === 'conflict')) {
                            dismissAutoCard(flow); renderUxResult(flow, uv, r);
                        } else dnsProgress(flow).fail('DNS 设置未完成', {message:(uv && (uv.message || uv.title)) || '设备未确认完成', extra:['任务编号：' + task.id],
                            actions:[{label:'同步最新配置', primary:true, fn:function() {
                                dismissAutoCard(flow);
                                if (state.syncSavedState) state.syncSavedState();
                            }}]});
                        u.render(); drawFooter();
                        return uv;
                    }
                    drawFooter();
                    if (isFlowModalVisible(flow)) renderUxResult(flow, uv, r);
                    else u.toast(uv.message || '任务状态已更新');
                    u.render();
                    return r;
                });
            }, function() {
                flow.done = true;
                flow.running = false;
                stopDnsStagePoll(flow);
                uxDns.busy = false;
                var uv = markUxUnknown(task, {code:'TRANSPORT_UNAVAILABLE'}, null);
                drawFooter();
                dismissAutoCard(flow);
                if (flow.autoConfirm || isFlowModalVisible(flow)) renderUxResult(flow, uv, null);
                else u.toast(uv.message || '任务状态已更新');
                return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
            });
        }
        function runReuseFailure(flow) {
            flow.done = true;
            var uv = uxUserStatus({fault:{code:'REPLAN', path:'plan', retry:'preview', writes:0, requestId:flow.requestId || null}});
            uxDns.lastUserView = uv;
            renderUxResult(flow, uv, null);
            drawFooter();
            return {ok:false, code:'REPLAN', draftKept:true};
        }
        function settleRestoredDnsQuery(task, reply) {
            var d = reply && reply.kind === 'response' && reply.data;
            if (!d && reply && reply.receipt) d = reply.receipt;
            if (d && d.requestId === task.id) {
                if (d.state === 'protected' || d.guardState === 'active') {
                    var puv = uxUserStatus({receipt:d});
                    keepUxTaskProtected(task, puv);
                    return Promise.resolve(puv);
                }
                if (d.state === 'unknown' && d.nextAction === 'reconcile' && (d.guardState === 'active' || d.guardState === 'unknown')) {
                    keepUxTaskUnknown(task);
                    return refreshUxProbeThen(function() {
                        if (uxDns.probe && uxDns.probe.guardState === 'active') {
                            var guv = uxUserStatus({fault:{code:'GUARD_ACTIVE', path:'guard', retry:'reconcile', writes:null, requestId:task.id}});
                            keepUxTaskProtected(task, guv);
                            return guv;
                        }
                        return uxDns.lastUserView;
                    });
                }
                if (/^(failed|saved_only|loaded|old_running)$/.test(d.state)) {
                    // Historical receipt after reload cannot prove current loaded version without syncing.
                    uxDns.blocked = true;
                    var huv = uxUserStatus({receipt:d});
                    uxDns.lastUserView = huv;
                    recordUxHistory(task, d.state === 'failed' ? '任务失败，请同步配置后再处理' : '已收到终态回执，请同步最新配置', d);
                    return Promise.resolve(huv);
                }
            }
            keepUxTaskUnknown(task);
            return Promise.resolve(uxDns.lastUserView);
        }
        function queryUxOriginalTask() {
            if (!uxDns.pending || uxDns.busy) return Promise.resolve(null);
            var task = uxDns.pending;
            uxDns.busy = true;
            drawFooter();
            if (!dialog) modal('查询上次结果', stack(note('正在查询上次结果…')), [btn('关闭', close, 'ghost')]);
            if (task.restoredFromStorage) {
                return ensureUxDns().then(function() {
                    if (uxDns.bridge && typeof uxDns.bridge.queryViaHttp === 'function') {
                        return Promise.resolve(uxDns.bridge.queryViaHttp(task.id));
                    }
                    if (win.Fss4Transport && typeof win.Fss4Transport.queryViaHttp === 'function') {
                        return Promise.resolve(win.Fss4Transport.queryViaHttp(task.id, win.FSS4_REAL_DNS_TRANSPORT_OPTS || {}));
                    }
                    if (uxDns.session && typeof uxDns.session.queryOriginal === 'function') {
                        return Promise.resolve(uxDns.session.queryOriginal({requestId:task.id}));
                    }
                    return {ok:false, kind:'fault', code:'TRANSPORT_UNAVAILABLE'};
                }).then(function(reply) {
                    uxDns.busy = false;
                    return settleRestoredDnsQuery(task, reply);
                }, function() {
                    uxDns.busy = false;
                    return markUxUnknown(task, {code:'TRANSPORT_UNAVAILABLE'}, null);
                }).then(function(uv) {
                    uxDns.lastUserView = uv;
                    drawFooter();
                    u.render();
                    renderUxResult(null, uv, null);
                    return uv;
                });
            }
            return ensureUxDns().then(function() {
                if (!uxDns.session || typeof uxDns.session.queryOriginal !== 'function') return {ok:false, kind:'fault', code:'TRANSPORT_UNAVAILABLE'};
                return Promise.resolve(uxDns.session.queryOriginal({requestId:task.id}));
            }).then(function(q) {
                uxDns.busy = false;
                return settleUxOutcome(task, q || {ok:false, code:'TRANSPORT_UNAVAILABLE'}, true, null);
            }, function() {
                uxDns.busy = false;
                return markUxUnknown(task, {code:'TRANSPORT_UNAVAILABLE'}, null);
            }).then(function(uv) {
                uxDns.lastUserView = uv;
                drawFooter();
                u.render();
                renderUxResult(null, uv, null);
                return uv;
            });
        }
        function openUxProtectionModal() {
            var bodyNodes = [
                note('已暂停相关变更，需检查保护范围。', 'warn'),
                note('保护状态下不会自动写入或自动重试。请先核对保护范围与上次操作结果。')
            ];
            if (uxDns.pending) bodyNodes.push(btn('查询上次结果', function() { close(); state.queryOriginal(); }, 'sm ghost'));
            bodyNodes.push(techDetailsNode(['guardState=' + ((uxDns.probe && uxDns.probe.guardState) || 'unknown')]));
            modal('保护与恢复', stack(bodyNodes), [
                u.cancel(),
                btn('核对恢复', function() { openUxReconcileModal(uxDns.pending); }, 'ghost'),
                btn('关闭', close, 'primary')
            ]);
        }
        function makeUxReconcileRequestId() {
            var hex = '';
            try {
                if (win.crypto && typeof win.crypto.getRandomValues === 'function') {
                    var buf = new Uint32Array(3);
                    win.crypto.getRandomValues(buf);
                    for (var i = 0; i < buf.length; i++) hex += ('00000000' + buf[i].toString(16)).slice(-8);
                }
            } catch (ignore) {}
            if (!hex) hex = String(Date.now().toString(16)) + String(Math.floor(Math.random() * 0xffffffffff).toString(16));
            return 'REC_' + hex;
        }
        function reconcileTaskStillPending(origTask) {
            return Boolean(origTask && uxDns.pending && uxDns.pending.id === origTask.id);
        }
        function finishReconcileStateModal(uv, message) {
            drawFooter();
            u.render();
            if (uv) renderUxResult(null, uv, null);
            else if (dialog) close();
            if (message) u.toast(message);
        }
        function runUxManualReconcile(task) {
            if (uxDns.reconciling || uxDns.busy) return Promise.resolve(null);
            var origTask = task || uxDns.pending || null;
            var origId = (origTask && origTask.id) ||
                (uxDns.session && uxDns.session.getRequestId && uxDns.session.getRequestId()) || null;
            uxDns.reconciling = true;
            uxDns.busy = true;
            drawFooter();
            modal('核对恢复', stack(note('正在先查询上次结果并核对保护状态，不会重新提交配置…')), [btn('关闭', close, 'ghost')]);

            var lastQuery = null;
            return ensureUxDns().then(function(ctx) {
                if (!ctx || !ctx.session || !uxDns.bridge) {
                    throw new Error('ux_reconcile_channel_unavailable');
                }
                var s = uxDns.session;
                if (origId && typeof s.queryOriginal === 'function') {
                    return Promise.resolve(s.queryOriginal({requestId:origId})).then(function(q) {
                        lastQuery = q || null;
                    }, function() { lastQuery = null; });
                }
                return null;
            }).then(function() {
                var bridge = uxDns.bridge;
                if (bridge && typeof bridge.probe === 'function') {
                    return Promise.resolve(bridge.probe()).then(function(p) { useUxProbe(p); }, function() {});
                }
            }).then(function() {
                var s = uxDns.session, bridge = uxDns.bridge, uvAfter = uxDns.lastUserView || null;
                if (origTask && reconcileTaskStillPending(origTask) && lastQuery) {
                    var settleP = uxDns.pending.restoredFromStorage ?
                        settleRestoredDnsQuery(uxDns.pending, lastQuery) :
                        settleUxOutcome(uxDns.pending, lastQuery, true, null);
                    return Promise.resolve(settleP).then(function(uv) {
                        uvAfter = uv;
                        var pNow = uxDns.probe || {};
                        return {guardActive: pNow.guardState === 'active' || Boolean(uxDns.pending && uxDns.pending.protected) || Boolean(lastQuery && lastQuery.receipt && (lastQuery.receipt.state === 'protected' || lastQuery.receipt.guardState === 'active')), uv:uvAfter};
                    });
                }
                var pCur = uxDns.probe || {};
                return {
                    guardActive: pCur.guardState === 'active' || Boolean(uxDns.pending && uxDns.pending.protected) || Boolean(lastQuery && lastQuery.receipt && (lastQuery.receipt.state === 'protected' || lastQuery.receipt.guardState === 'active')),
                    uv: uvAfter
                };
            }).then(function(info) {
                uxDns.reconciling = false;
                uxDns.busy = false;
                var s = uxDns.session, bridge = uxDns.bridge;
                if (info.guardActive) {
                    // Active guard is lifted ONLY by a complete change.reconcile success that covers this pending/protected task.
                    if (!bridge || typeof bridge.reconcileGuard !== 'function') {
                        var pv0 = uxUserStatus({fault:{code:'GUARD_ACTIVE', path:'guard', retry:'reconcile', writes:null, requestId:origId}});
                        uxDns.lastUserView = pv0;
                        finishReconcileStateModal(pv0, '当前通道不支持恢复核对，保护与任务已保留。');
                        return {ok:false, code:'RECONCILE_UNAVAILABLE'};
                    }
                    uxDns.reconciling = true;
                    uxDns.busy = true;
                    drawFooter();
                    modal('核对恢复', stack(note('上次结果查询完成，正在向设备提交核对请求并解除保护…')), [btn('关闭', close, 'ghost')]);
                    var recId = makeUxReconcileRequestId();
                    var stillPend = reconcileTaskStillPending(origTask);
                    var mustCoverId = stillPend ? origTask.id :
                        (origId && (!lastQuery || !lastQuery.receipt || lastQuery.receipt.state === 'unknown' || lastQuery.receipt.state === 'protected' || lastQuery.receipt.guardState === 'active') ? origId : null);
                    return Promise.resolve(bridge.reconcileGuard({requestId:recId})).then(function(rr) {
                        var clearedOk = !mustCoverId ? Array.isArray(rr && rr.clearedTasks) :
                            (Array.isArray(rr && rr.clearedTasks) && rr.clearedTasks.indexOf(mustCoverId) !== -1);
                        var fullOk = Boolean(rr && rr.ok === true && rr.requestId === recId && rr.reconciled === true &&
                            rr.guardState === 'unchanged' && clearedOk);
                        if (!fullOk) {
                            uxDns.reconciling = false; uxDns.busy = false;
                            if (uxDns.probe) uxDns.probe.guardState = 'active';
                            var puvFail = stillPend ? (uxDns.lastUserView || uxUserStatus({fault:{code:uxDns.pending.protected ? 'GUARD_ACTIVE' : 'RECONCILE_REQUIRED', path:'guard', retry:uxDns.pending.protected ? 'reconcile' : 'query', writes:null, requestId:origTask.id}})) :
                                uxUserStatus({fault:{code:'GUARD_ACTIVE', path:'guard', retry:'reconcile', writes:null, requestId:origId}});
                            if (stillPend) {
                                if (uxDns.pending.protected) keepUxTaskProtected(uxDns.pending, puvFail);
                                else keepUxTaskUnknown(uxDns.pending);
                            }
                            uxDns.lastUserView = puvFail;
                            finishReconcileStateModal(puvFail, '核对恢复未完整成功，保护与任务保护状态保持不变。');
                            return {ok:false, code:(rr && rr.code) || 'RECONCILE_INCOMPLETE'};
                        }
                        // Server change.reconcile succeeded; clear only the task(s) proven reconciled, never others blindly.
                        if (stillPend) recordUxHistory(origTask, '核对恢复已核对并解除保护', {state:'reconciled'});
                        else if (!uxDns.pending) rememberUxTask(null);
                        if (s && typeof s.reconcile === 'function') s.reconcile({confirmed:true});
                        if (uxDns.probe) uxDns.probe.guardState = 'unchanged';
                        uxDns.blocked = true;
                        uxDns.lastUserView = null;
                        uxDns.reconciling = false; uxDns.busy = false;
                        refreshUxProbeThen(function() {
                            uxDns.session = null;
                            if (uxDns.bridge && typeof uxDns.bridge.createDraftSessionOpts === 'function' && win.Fss4Drafts) {
                                uxDns.session = win.Fss4Drafts.createDraftSession(uxDns.bridge.createDraftSessionOpts({schema:String(u.fss().fss_data_schema) === '2' ? 2 : 1}));
                            }
                            u.render();
                        });
                        finishReconcileStateModal(null, '保护已核对解除，请同步最新配置后再继续操作。');
                        return {ok:true, reconciled:true};
                    }, function() {
                        uxDns.reconciling = false; uxDns.busy = false;
                        var puvErr = stillPend && uxDns.lastUserView ? uxDns.lastUserView : uxUserStatus({fault:{code:'GUARD_ACTIVE', path:'guard', retry:'reconcile', writes:null, requestId:origId}});
                        if (stillPend && uxDns.pending && uxDns.pending.protected) keepUxTaskProtected(uxDns.pending, puvErr);
                        uxDns.lastUserView = puvErr;
                        finishReconcileStateModal(puvErr, '恢复核对未完成，保护与任务状态保持不变。');
                        return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
                    });
                }
                // Guard is NOT active: never call change.reconcile, never wipe an unresolved local lock.
                if (reconcileTaskStillPending(origTask)) {
                    // Original task query did not reach a trusted terminal state: keep pending id, storage and unknown lock.
                    keepUxTaskUnknown(uxDns.pending);
                    uxDns.lastUserView = uxUserStatus({fault:{code:'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:origTask.id}});
                    finishReconcileStateModal(uxDns.lastUserView, '暂时无法确认上次操作结果，已保留未保存的更改与保护状态。');
                    return {ok:false, code:'ORIGINAL_TASK_UNRESOLVED', draftKept:true};
                }
                finishReconcileStateModal(info.uv || null, info.uv && info.uv.message ? info.uv.message : '已确认上次操作结果。');
                return {ok:true, reconciled:false};
            }, function() {
                uxDns.reconciling = false;
                uxDns.busy = false;
                var puv = uxDns.pending ? (uxDns.lastUserView || uxUserStatus({fault:{code:'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:origId}})) :
                    uxUserStatus({fault:{code:'TRANSPORT_UNAVAILABLE', path:'transport', retry:'query', writes:null, requestId:null}});
                uxDns.lastUserView = puv;
                finishReconcileStateModal(puv, '通道不可用，未能完成恢复核对；任务与保护状态均已保留。');
                return {ok:false, code:'TRANSPORT_UNAVAILABLE'};
            });
        }
        function openUxReconcileModal(task) {
            var t = task || uxDns.pending || null;
            var rid = (t && t.id) || (uxDns.session && uxDns.session.getRequestId && uxDns.session.getRequestId()) || null;
            var bodyNodes = [
                note('核对上次操作会先查询设备端结果，确认完成后才会清除任务记录。', 'warn'),
                note('查询失败、断线或保护未解除时，会保留未保存的更改，不会自动重新提交。')
            ];
            var tech = [];
            if (rid) tech.push('requestId=' + rid);
            tech.push('guardState=' + String((uxDns.probe && uxDns.probe.guardState) || 'unknown'));
            bodyNodes.push(techDetailsNode(tech));
            modal('核对恢复', stack(bodyNodes), [u.cancel(), btn('确认核对恢复', function() { runUxManualReconcile(task); }, 'primary')]);
        }
        function showUxDnsReadonlyModal(ev) {
            ev = ev || u.evidence() || {};
            var v = dnsCurrentValue(), stored = String(u.saved('ss_basic_dns_plan', '1')), dirty = v !== String(stored);
            var nodes = [
                line('主方案', dirty ? dnsPlanLabel(stored) + ' → ' + dnsPlanLabel(v) : dnsPlanLabel(stored)),
                line('当前运行方案', ev.dnsPlan ? dnsPlanLabel(ev.dnsPlan) : '运行状态待核实'),
                note(uxDns.pending ? '有未核实的任务，请先查询上次结果或核对保护状态。' : '当前连接未开放直接写入。', 'warn')
            ];
            var actions = [u.cancel()];
            if (uxDns.pending) actions.push(btn('查询上次结果', function() { close(); state.queryOriginal(); }, 'primary'));
            if (!uxDns.pending && dnsEnabledFlag() && !uxDns.busy && (!uxDns.probe || uxDns.probe.guardState !== 'active')) {
                actions.push(btn('重新核对', function() {
                    close();
                    resyncAndRepreviewUx('apply', ['ss_basic_dns_plan'], false);
                }, 'primary'));
            }
            nodes.push(techDetailsNode(['savedRevision=' + String(ev.savedRevision), 'loadedRevision=' + String(ev.loadedRevision), 'canWrite=' + (ev.canWriteDns ? '1' : '0')]));
            modal('DNS 主方案', stack(nodes), actions);
        }
        function showUxDnsOverview(ev, v, stored) {
            var rtEv = null;
            if (uxDns.bridge && typeof uxDns.bridge.getRuntimeEvidence === 'function') {
                try { rtEv = uxDns.bridge.getRuntimeEvidence(); } catch (ignore) { rtEv = null; }
            }
            if (!rtEv && uxDns.probe && uxDns.probe.runtimeEvidence) rtEv = uxDns.probe.runtimeEvidence;
            var verifiedRuntime = Boolean(rtEv && rtEv.verified === true &&
                rtEv.udp === 'verified' && rtEv.tcp === 'verified' && rtEv.query === 'verified' &&
                rtEv.dnsPlan !== null && rtEv.dnsPlan !== undefined && String(rtEv.dnsPlan) === String(stored) &&
                ev.savedRevision !== null && ev.savedRevision !== undefined &&
                ev.loadedRevision !== null && ev.loadedRevision === ev.savedRevision &&
                (rtEv.loadedRevision === undefined || rtEv.loadedRevision === null || rtEv.loadedRevision === ev.loadedRevision) &&
                (!uxDns.probe || uxDns.probe.dnsBefore == null || uxDns.probe.dnsBefore === String(stored)));
            var nodes = [
                line('主方案', dnsPlanLabel(stored)),
                line('当前运行方案', ev.dnsPlan ? dnsPlanLabel(ev.dnsPlan) : '运行状态待核实'),
                note(verifiedRuntime ? '当前配置已生效。' : '运行状态待核实。')
            ];
            var actions = [u.cancel(), btn('查看方案', function() { close(); go('dns'); }, 'ghost')];
            if (uxSessionSavedOnly() || (uxDns.lastUserView && uxDns.lastUserView.state === 'saved_only')) {
                actions.push(btn('应用已保存版本', function() { startUxPreview('apply', []); }, 'primary'));
            }
            actions.push(btn('关闭', close, 'ghost'));
            nodes.push(techDetailsNode(['savedRevision=' + String(ev.savedRevision), 'loadedRevision=' + String(ev.loadedRevision)]));
            modal('DNS 主方案', stack(nodes), actions);
        }
        function installUxUnifiedFlow() {
            baseEvidenceFn = u.evidence;
            baseReceiptsFn = state.receipts;
            baseQueryOriginalFn = state.queryOriginal;
            baseGuardBannerFn = state.guardBanner;
            baseGuardButtonFn = state.guardButton;
            baseStartReceiptsFn = state.startReceipts;
            baseInvalidateTransportFn = state.invalidateTransport;
            baseSyncSavedStateFn = state.syncSavedState;
            state.uxDnsOwnsDns = true;
            state.openUxProtection = openUxProtectionModal;
            state.uxDnsSavedOnly = function() {
                return uxSessionSavedOnly() || Boolean(uxDns.lastUserView && uxDns.lastUserView.state === 'saved_only');
            };
            state.uxDnsState = function() {
                return {
                    pending: uxDns.pending,
                    busy: uxDns.busy,
                    blocked: uxDns.blocked,
                    guardActive: Boolean((uxDns.probe && uxDns.probe.ok && uxDns.probe.guardState === 'active') ||
                        (uxDns.pending && uxDns.pending.protected) ||
                        (uxDns.lastUserView && uxDns.lastUserView.state === 'protected'))
                };
            };
            u.evidence = function() { return (!uxDns.probe && !uxDns.session) ? baseEvidenceFn() : uxEvidence(); };
            state.receipts = function() {
                var base = baseReceiptsFn ? baseReceiptsFn() : [];
                var mine = [];
                if (uxDns.pending) {
                    mine.push({id:uxDns.pending.id, title:'DNS 主方案', at:uxDns.pending.at,
                        result:uxDns.busy ? '正在核对' : (uxDns.pending.protected ? '配置已保护，请核对并恢复' : '结果未知，请查询上次结果'), pending:true});
                }
                mine = mine.concat(uxDns.history);
                var ids = {};
                mine.forEach(function(r) { ids[r.id] = true; });
                return mine.concat(base.filter(function(r) { return !ids[r.id]; }));
            };
            state.queryOriginal = function() {
                if (uxDns.pending) return queryUxOriginalTask();
                return baseQueryOriginalFn ? baseQueryOriginalFn.apply(state, arguments) : Promise.resolve(null);
            };
            state.startReceipts = function() {
                try {
                    var raw = win.sessionStorage && win.sessionStorage.getItem('fss4.ux.pending.v1');
                    var p = raw ? JSON.parse(raw) : null;
                    if (p && p.kind === 'dns' && /^[A-Za-z0-9_.:-]{1,96}$/.test(p.id)) {
                        uxDns.pending = {id:p.id, kind:'dns', at:Number(p.at) || Date.now(), restoredFromStorage:true};
                        uxDns.lastUserView = uxUserStatus({fault:{code:'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:p.id}});
                    }
                } catch (ignore) {}
                var ret = baseStartReceiptsFn ? baseStartReceiptsFn.apply(state, arguments) : null;
                if (uxDns.pending) {
                    drawFooter();
                    ensureUxDns().then(function() { drawFooter(); u.render(); });
                }
                return ret;
            };
            state.guardButton = function() {
                if ((uxDns.probe && uxDns.probe.guardState === 'active' && uxDns.probe.ok) || (uxDns.pending && uxDns.pending.protected)) {
                    return u.btn('核对保护状态', function() { openUxProtectionModal(); }, 'sm primary', {disabled:uxDns.busy});
                }
                if (uxDns.blocked && !uxDns.pending) {
                    return u.btn('重新核对', function() { resyncAndRepreviewUx('apply', ['ss_basic_dns_plan'], false); }, 'sm primary', {disabled:uxDns.busy});
                }
                return baseGuardButtonFn ? baseGuardButtonFn() : null;
            };
            state.guardBanner = function() {
                if ((uxDns.probe && uxDns.probe.guardState === 'active' && uxDns.probe.ok) || (uxDns.pending && uxDns.pending.protected)) {
                    return u.row(u.el('span', {}, '写入保护已开启，核对恢复后方可继续写入。'),
                        u.btn('核对保护状态', function() { openUxProtectionModal(); }, 'sm primary'));
                }
                if (uxDns.blocked && !uxDns.pending) {
                    return u.row(u.el('span', {}, '配置状态已变更，请先同步最新配置。'),
                        u.btn('重新核对', function() { resyncAndRepreviewUx('apply', ['ss_basic_dns_plan'], false); }, 'sm primary'));
                }
                return baseGuardBannerFn ? baseGuardBannerFn() : null;
            };
            if (baseInvalidateTransportFn) state.invalidateTransport = function() {
                baseInvalidateTransportFn.apply(state, arguments);
                if (uxDns.bridge && typeof uxDns.bridge.close === 'function') { try { uxDns.bridge.close(); } catch (ignore) {} }
                uxDns.bridge = null; uxDns.session = null; useUxProbe(null);
            };
            if (baseSyncSavedStateFn) state.syncSavedState = function(silent) {
                if (!uxDns.pending) { uxDns.blocked = false; uxDns.session = null; useUxProbe(null); }
                return baseSyncSavedStateFn.apply(state, arguments);
            };
            u.dnsReview = function(opts) {
                opts = opts || {};
                if (opts.auto && uxDns.flow && uxDns.flow.autoConfirm && !uxDns.flow.done && !uxDns.flow.closed) {
                    var af = uxDns.flow;
                    if (af.progressHandle) { af.progressHandle.show(); }
                    else { taskProgress.show(); }
                    return af.autoChain || Promise.resolve(null);
                }
                if (!opts.auto && uxDns.flow && uxDns.flow.autoConfirm && !uxDns.flow.done && !uxDns.flow.closed) {
                    u.toast('正在应用 DNS 设置，请稍候…');
                    return Promise.resolve({ok:false, code:'BUSY'});
                }
                if (opts.auto && taskProgress.active()) {
                    u.toast('正在应用其他设置，请稍候…');
                    return Promise.resolve({ok:false, code:'BUSY'});
                }
                var ev = u.evidence() || {};
                var hasTv = opts.targetValue !== undefined && opts.targetValue !== null;
                var v = hasTv ? String(opts.targetValue) : dnsCurrentValue(), stored = String(u.saved('ss_basic_dns_plan', '1')), dirty = v !== String(stored);
                if (uxDns.busy) {
                    if (uxDns.flow && uxDns.flow.autoConfirm) {
                        if (uxDns.flow.progressHandle) { uxDns.flow.progressHandle.show(); }
                        else { taskProgress.show(); }
                        return uxDns.flow.autoChain || Promise.resolve(null);
                    }
                    showUxFlowProgressModal(uxDns.flow, null);
                    return;
                }
                if (uxDns.pending) {
                    var puv = uxDns.lastUserView || uxUserStatus({fault:{code:'RECONCILE_REQUIRED', path:'query', retry:'query', writes:null, requestId:uxDns.pending.id}});
                    renderUxResult(null, puv, null);
                    return;
                }
                if (!ev.canWriteDns) { showUxDnsReadonlyModal(ev); return; }
                if (opts.keys && opts.keys.length === 0) return startUxPreview('apply', [], v, opts.onSaved, !!opts.auto);
                if (opts.op === 'save') return startUxPreview('save', ['ss_basic_dns_plan'], v, opts.onSaved, !!opts.auto);
                if (!dirty) { showUxDnsOverview(ev, v, stored); return; }
                return startUxPreview('apply', ['ss_basic_dns_plan'], hasTv ? v : undefined, opts.onSaved, !!opts.auto);
            };
        }
        var uxFlowToken = 0;
        function createTaskProgressWidget() {
            var S = {root:null, headBtns:null, titleEl:null, subEl:null, statusEl:null, elapsedEl:null,
                barEl:null, trackEl:null, stepsEl:null, detailPanel:null, detailList:null, extraEl:null, actionsEl:null,
                running:false, closedByUser:false, minimized:false, detailsOpen:false,
                startedAt:0, steps:[], activeStep:0, events:[], extras:[], state:'idle', token:0, hideTimer:null, tickTimer:null, lastStatus:''};

            function owns(owner) { return owner === undefined || owner === S.token; }
            function pad2(n) { return n < 10 ? '0' + n : String(n); }
            function clockText(ms) { var d = new Date(ms); return pad2(d.getHours()) + ':' + pad2(d.getMinutes()) + ':' + pad2(d.getSeconds()); }
            function elapsedText() {
                var sec = Math.max(0, Math.floor((Date.now() - S.startedAt) / 1000));
                return sec >= 60 ? Math.floor(sec / 60) + '分' + (sec % 60) + '秒' : sec + ' 秒';
            }
            function clearTimers() {
                if (S.tickTimer) { try { win.clearTimeout(S.tickTimer); } catch (e1) {} S.tickTimer = null; }
                if (S.hideTimer) { try { win.clearTimeout(S.hideTimer); } catch (e2) {} S.hideTimer = null; }
            }
            function detachDom() { if (S.root && S.root.parentNode) S.root.parentNode.removeChild(S.root); }
            function mount() {
                if (!S.root) buildRoot();
                else if (!S.root.parentNode && doc.body) doc.body.appendChild(S.root);
            }
            function paintSteps() {
                if (!S.stepsEl) return;
                var chips = [];
                for (var i = 0; i < S.steps.length; i++) {
                    var st = (i < S.activeStep || S.state === 'success') ? 'done' : (i === S.activeStep && S.running ? 'on' : 'todo');
                    chips.push(el('span', {class:'ux-tf-step ' + st, 'data-step-state':st}, S.steps[i]));
                }
                put(S.stepsEl, chips);
            }
            function renderTimeline() {
                if (!S.detailList) return;
                var rows = [];
                for (var i = 0; i < S.events.length; i++) rows.push(el('li', {class:'ux-tf-event'}, clockText(S.events[i].at) + ' · ' + S.events[i].text));
                put(S.detailList, rows);
            }
            function pushEvent(text) {
                if (!text) return;
                if (S.events.length && S.events[S.events.length - 1].text === text) return;
                S.events.push({at:Date.now(), text:String(text)});
                if (S.events.length > 40) S.events.shift();
                renderTimeline();
            }
            function renderExtras() {
                if (!S.extraEl) return;
                S.extraEl.textContent = S.extras.join('\n');
                S.extraEl.hidden = !S.extras.length;
            }
            function addExtras(extra) {
                if (!extra) return;
                var lines = Array.isArray(extra) ? extra : String(extra).split('\n');
                for (var i = 0; i < lines.length; i++) if (lines[i] !== null && lines[i] !== undefined && String(lines[i]).length) S.extras.push(String(lines[i]));
                if (S.extras.length > 80) S.extras = S.extras.slice(-80);
                renderExtras();
            }
            function syncView() {
                if (!S.root) return;
                S.root.hidden = false;
                S.root.className = 'ux4 ux-task-float' + (S.minimized ? ' is-mini' : '') + (S.state === 'success' ? ' is-ok' : S.state === 'error' ? ' is-err' : '');
                S.root.setAttribute('data-task-state', S.state);
                if (S.detailPanel) S.detailPanel.hidden = !S.detailsOpen || S.minimized;
            }
            function paintHeadButtons() {
                if (!S.headBtns) return;
                var list = [];
                if (!S.minimized) list.push(btn(S.detailsOpen ? '收起详情' : '详情', function() { doExpand(!S.detailsOpen, undefined); }, 'link sm ux-tf-toggle'));
                if (S.running) {
                    list.push(btn(S.minimized ? '展开' : '最小化', function() {
                        S.minimized = !S.minimized; S.closedByUser = false;
                        paintHeadButtons(); syncView();
                    }, 'ghost sm ux-tf-min', {'aria-label':S.minimized ? '展开进度卡' : '最小化进度卡'}));
                } else {
                    list.push(btn('关闭', function() { doClose(undefined); }, 'ghost sm ux-tf-close', {'aria-label':'关闭进度卡'}));
                }
                put(S.headBtns, list);
            }
            function paintActions(actions) {
                if (!S.actionsEl) return;
                var out = [];
                (actions || []).forEach(function(a) {
                    if (a && a.label && typeof a.fn === 'function') out.push(btn(a.label, function() { a.fn(); }, a.primary ? 'primary' : 'ghost sm'));
                });
                var hasClose = (actions || []).some(function(a) { return a && a.label === '关闭'; });
                if (S.state === 'error' && !hasClose) out.push(btn('关闭', function() { doClose(undefined); }, 'ghost'));
                put(S.actionsEl, out);
                S.actionsEl.hidden = !out.length;
            }
            function buildRoot() {
                S.root = el('section', {class:'ux4 ux-task-float', 'data-ux-task-float':'1', 'aria-live':'polite'});
                S.titleEl = el('strong', {class:'ux-tf-title'}, '正在应用设置');
                S.elapsedEl = el('span', {class:'ux-tf-elapsed sub'}, '0 秒');
                S.headBtns = el('div', {class:'ux-tf-head-btns'});
                var headRow = el('div', {class:'ux-tf-head'}, [el('span', {class:'ux-tf-dot', 'aria-hidden':'true'}), S.titleEl, S.elapsedEl, S.headBtns]);
                S.barEl = el('div', {class:'ux-tf-bar indet'});
                S.trackEl = el('div', {class:'ux-tf-track', role:'progressbar', 'aria-label':'任务进度', 'aria-valuemin':'0', 'aria-valuemax':'100'}, [S.barEl]);
                S.subEl = el('div', {class:'sub ux-tf-sub'}, '');
                S.statusEl = el('div', {class:'ux-tf-status', role:'status'}, '');
                S.stepsEl = el('div', {class:'ux-tf-steps'});
                S.actionsEl = el('div', {class:'tools ux-tf-actions', hidden:true});
                S.detailList = el('ul', {class:'ux-tf-events'});
                S.extraEl = el('pre', {class:'ux-tf-extra', hidden:true});
                S.detailPanel = el('div', {class:'ux-tf-details', hidden:true}, [S.detailList, S.extraEl]);
                var bodyEl = el('div', {class:'ux-tf-body'}, [S.trackEl, S.subEl, S.statusEl, S.stepsEl, S.actionsEl, S.detailPanel]);
                S.root.appendChild(headRow);
                S.root.appendChild(bodyEl);
            }
            function startTicker() {
                var tok = S.token;
                function beat() {
                    if (!S.running || tok !== S.token || !S.root) return;
                    S.elapsedEl.textContent = elapsedText();
                    S.tickTimer = win.setTimeout(beat, 1000);
                }
                S.tickTimer = win.setTimeout(beat, 1000);
            }
            function doUpdate(opts, silent, owner) {
                if (!owns(owner) || !S.root) return;
                if (typeof opts.step === 'number' && opts.step >= 0) S.activeStep = opts.step;
                if (opts.indeterminate) {
                    S.trackEl.hidden = false;
                    S.barEl.className = 'ux-tf-bar indet';
                    S.barEl.style.width = '';
                    S.trackEl.removeAttribute('aria-valuenow');
                } else if (typeof opts.percent === 'number') {
                    var p = Math.max(0, Math.min(100, Math.round(opts.percent)));
                    S.trackEl.hidden = false;
                    S.barEl.className = 'ux-tf-bar';
                    S.barEl.style.width = p + '%';
                    S.trackEl.setAttribute('aria-valuenow', String(p));
                }
                if (opts.title) S.titleEl.textContent = opts.title;
                if (opts.subtitle !== undefined) { S.subEl.textContent = opts.subtitle || ''; S.subEl.hidden = !opts.subtitle; }
                if (opts.status) {
                    S.statusEl.textContent = opts.status;
                    if (opts.status !== S.lastStatus) {
                        S.lastStatus = opts.status;
                        if (!silent) pushEvent(opts.status);
                    }
                }
                if (opts.extra) addExtras(opts.extra);
                paintSteps(); syncView();
            }
            function doSucceed(title, detailText, force, owner) {
                if (!owns(owner)) return;
                var hideQuietly = S.closedByUser && !force;
                clearTimers();
                S.closedByUser = false; S.running = false; S.state = 'success'; S.minimized = false;
                if (hideQuietly) {
                    detachDom();
                    if (S.root) S.root.hidden = true;
                    toast(title || '设置已生效');
                    return;
                }
                mount();
                S.titleEl.textContent = title || '已生效';
                S.statusEl.textContent = detailText || '设置已完成';
                S.elapsedEl.textContent = elapsedText();
                S.barEl.className = 'ux-tf-bar';
                S.barEl.style.width = '100%';
                S.trackEl.hidden = false;
                S.trackEl.setAttribute('aria-valuenow', '100');
                S.activeStep = S.steps.length;
                paintSteps(); pushEvent(title || '已完成'); paintActions([]); paintHeadButtons(); syncView();
                var tok = S.token;
                S.hideTimer = win.setTimeout(function() {
                    if (tok === S.token && S.state === 'success' && !S.detailsOpen) doClose(owner);
                }, 4000);
            }
            function doFail(title, opts, owner) {
                opts = opts || {};
                if (!owns(owner)) return;
                clearTimers();
                S.closedByUser = false; S.minimized = false; S.detailsOpen = true; S.running = false; S.state = 'error';
                mount();
                S.titleEl.textContent = title || '设置未生效';
                S.statusEl.textContent = opts.message || '';
                addExtras(opts.extra);
                S.trackEl.hidden = true;
                pushEvent(opts.message || title || '未完成');
                paintActions(opts.actions || []);
                paintHeadButtons(); syncView();
            }
            function doClose(owner) {
                if (!owns(owner)) return;
                clearTimers();
                S.closedByUser = true;
                detachDom();
            }
            function doDismiss(owner) {
                if (!owns(owner)) return;
                clearTimers();
                S.closedByUser = true; S.running = false; S.state = 'idle';
                detachDom();
                S.root = null;
            }
            function doShow(owner) {
                if (!owns(owner) || !S.root) return;
                S.closedByUser = false; S.minimized = false;
                mount();
                if (S.running && !S.tickTimer) startTicker();
                paintHeadButtons(); syncView();
            }
            function doExpand(open, owner) {
                if (!owns(owner)) return;
                S.detailsOpen = open !== false; S.closedByUser = false; S.minimized = false;
                mount();
                paintHeadButtons(); syncView();
            }
            function makeHandle(owner) {
                return {
                    update: function(o) { doUpdate(o || {}, false, owner); },
                    succeed: function(t, d, force) { doSucceed(t, d, force, owner); },
                    fail: function(t, o) { doFail(t, o, owner); },
                    close: function() { doClose(owner); },
                    dismiss: function() { doDismiss(owner); },
                    show: function() { doShow(owner); },
                    expand: function(o) { doExpand(o, owner); }
                };
            }
            var api = {
                start: function(opts) {
                    opts = opts || {};
                    clearTimers();
                    S.token += 1;
                    S.steps = (Array.isArray(opts.steps) && opts.steps.length ? opts.steps.slice() : ['校验设置', '应用设置', '核对结果']);
                    S.activeStep = 0; S.events = []; S.extras = []; S.lastStatus = '';
                    S.running = true; S.state = 'running'; S.closedByUser = false; S.minimized = false;
                    S.detailsOpen = !!opts.detailsOpen; S.startedAt = Date.now();
                    detachDom();
                    S.root = null;
                    buildRoot();
                    S.titleEl.textContent = opts.title || '正在应用设置';
                    S.subEl.textContent = opts.subtitle || '';
                    S.subEl.hidden = !opts.subtitle;
                    S.elapsedEl.textContent = '0 秒';
                    var initialStatus = opts.status || S.steps[0] || '正在准备…';
                    doUpdate({status:initialStatus, step:0, indeterminate:opts.indeterminate || opts.percent === undefined || opts.percent === null, percent:opts.percent}, true, S.token);
                    S.lastStatus = initialStatus;
                    pushEvent(initialStatus);
                    paintActions([]); paintHeadButtons(); syncView();
                    mount();
                    startTicker();
                    return makeHandle(S.token);
                },
                update: function(o) { doUpdate(o || {}, false, undefined); },
                succeed: function(t, d, f) { doSucceed(t, d, f, undefined); },
                fail: function(t, o) { doFail(t, o, undefined); },
                close: function() { doClose(undefined); },
                dismiss: function() { doDismiss(undefined); },
                show: function() { doShow(undefined); },
                expand: function(o) { doExpand(o, undefined); },
                active: function() { return !!S.running; },
                visible: function() { return !!(S.root && S.root.parentNode && !S.root.hidden); },
                state: function() { return S.state; },
                node: function() { return S.root; }
            };
            return api;
        }
        var taskProgress = createTaskProgressWidget();
        var u = {
            win:win, state:state, drawFooter:drawFooter, readSnapshot:readSnapshot, db:db, fss:fss, saved:saved, lite:lite, get:session.get, set:session.set,
            pref:pref, setPref:setPref, hasPrefs:hasPrefs, clearPrefs:clearPrefs,
            revert:revert, items:session.items, review:review, el:el, btn:btn, top:top, row:row, grid:grid, stack:stack,
            tools:tools, box:box, tag:tag, field:field, line:line, note:note, link:link, select:select, toggle:toggle,
            input:input,modal:modal,pushModal:pushModal,closeAllModals:closeAllModals,close:close,cancel:cancel,toast:toast,focus:focus,compat:compat,modalDepth:function(){ return modalLayers.length; },formState:formState,saveBar:saveBar,impactLine:impactLine,
            currentModal:function(){return dialog;}, progress:taskProgress,
            go:go, params:function(){return params;}, route:function(){return current;}, render:render,
            page:function(k,fn){ if (!nav.PAGE_BY_HASH[k]) throw new Error('Non-canonical page registration '+k); if (routes[k]) throw new Error('Duplicate page '+k); routes[k]=fn; },
            evidence:function(){return {savedRevision:null,loadedRevision:null,dnsPlan:null,canWriteDns:false};}
        };
        plugins.forEach(function(fn){fn(u);});
        installUxUnifiedFlow();
        u.dnsApplyDraft = function(planValue, opts) {
            opts = opts || {};
            return u.dnsReview({op:'apply', targetValue:String(planValue), onSaved:opts.onSaved, auto:opts.auto !== false});
        };
        bar = el('div',{class:'ux-bar row'});
        primary = el('nav',{class:'ux-nav','aria-label':'一级导航'});
        secondary = el('nav',{class:'ux-subnav','aria-label':'二级导航'});
        banner = el('div',{class:'ux-banner',hidden:true});
        body = el('main',{class:'ux-body',tabindex:'-1'});
        footer = el('div',{class:'ux-footer row','aria-live':'polite'});
        message = el('div',{class:'ux-toast',role:'status',hidden:true});
        put(mount,[bar,primary,secondary,banner,body,footer,message]);
        doc.addEventListener('keydown',keydown,true);
        win.addEventListener('hashchange',function(){navigate(win.location.hash,true);});
        win.addEventListener('beforeunload',function(e){
            if (session.items().length || anyFormDirty()) { e.preventDefault(); e.returnValue=''; }
        });
        var initial=win.location.hash || (/[?&](?:tab|page)=/.test(win.location.search) ? win.location.search.slice(1) : '');
        navigate(initial || (pref('ss_basic_tablet','0')==='1' ? '#nodes' : '#home'),true);
        if (state.ensureAcl) state.ensureAcl();
        if (state.startReceipts) state.startReceipts();
        return u;
    }
    function enabled() { return true; }
    function readSnapshot(win, onOk, onFail) {
        var results = {}, left = 3, failed = false;
        function finish(key, val) {
            if (failed) return;
            results[key] = val;
            if (--left > 0) return;
            var ss = results.ss, meta = results.meta, nodes = results.nodes;
            var fss = Object.assign({}, meta, nodes);
            if (String(meta.fss_data_schema) !== '2' && ss.ss_failover_s4_3) {
                return fetchOne('/_api/fss_failover_node_identity', function (legacy) {
                    if (own(legacy, 'fss_failover_node_identity')) fss.fss_failover_node_identity = legacy.fss_failover_node_identity;
                    onOk(ss, fss);
                }, function () {
                    // Do not fail full reload if optional legacy identity key is unavailable.
                    onOk(ss, fss);
                });
            }
            onOk(ss, fss);
        }
        function fetchOne(url, ok, err) {
            win.$.ajax({type:'GET',url:url,dataType:'json',cache:false,timeout:12000,error:err,success:function(data){
                var v = data && data.result && data.result[0];
                if (!v || typeof v !== 'object' || Array.isArray(v)) return err();
                ok(v);
            }});
        }
        function fail() {
            if (failed) return;
            failed = true;
            onFail();
        }
        fetchOne('/_api/ss', function (v) { finish('ss', v); }, fail);
        fetchOne('/_api/fss_data', function (v) { finish('meta', v); }, fail);
        fetchOne('/_api/fss_node', function (v) { finish('nodes', v); }, fail);
    }
    function boot(win) {
        var doc = win.document, host = doc.getElementById('FormTitle');
        if (!host) return false;
        var root = doc.createElement('div');
        root.className='ux4 ux-panel';
        root.id='fss4-workspace';
        // Do not initialize or bind the old editors. The compatibility link loads a separate document.
        host.parentNode.removeChild(host);
        doc.body.appendChild(root);
        doc.body.classList.add('ux4-host');
        function retry() {
            root.textContent='配置读取失败，未套用默认值。';
            var b=doc.createElement('button');
            b.type='button'; b.textContent='重新读取'; b.onclick=load; root.appendChild(b);
        }
        function load() {
            root.textContent='正在读取网络方案…';
            readSnapshot(win, function (ss, fss) {
                win.db_ss = ss;
                win.db_fss = fss;
                create(win, root);
            }, retry);
        }
        load();
        return true;
    }
    return {register:function(fn){plugins.push(fn);},drafts:drafts,create:create,enabled:enabled,boot:boot,readSnapshot:readSnapshot};
});
