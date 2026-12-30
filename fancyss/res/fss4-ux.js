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
        var current, params = {}, startup = true, dialog, cancelFn, trigger, toastTimer, body, footer, bar, primary, secondary, message;
        var lite = String(win.PKG_TYPE || '').toLowerCase() === 'lite';
        function db() { return win.db_ss || {}; }
        function fss() { return win.db_fss || {}; }
        function saved(key, fallback) { return own(db(), key) ? db()[key] : fallback; }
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
        function close() {
            if (!dialog) return;
            var back = trigger;
            dialog.parentNode.removeChild(dialog);
            dialog = trigger = cancelFn = null;
            doc.body.classList.remove('ux4-open');
            // ACL and capability reads can finish while a modal is open and replace the opener.
            if (back && !back.isConnected && back.id) back = target(back.id);
            if (!back || !back.isConnected || back.disabled || back === doc.body) back = body;
            back.focus({preventScroll:true});
        }
        function cancelAction() { var fn = cancelFn; close(); if (fn) fn(); }
        function cancel() { return btn('取消',cancelAction,'ghost'); }
        function modal(title,content,actions,onCancel) {
            message.hidden = true;
            if (!dialog) {
                trigger = doc.activeElement;
                dialog = el('div',{class:'ux4 ux4-mask',onclick:function(e){ if (e.target === dialog) cancelAction(); }});
                doc.body.appendChild(dialog);
                doc.body.classList.add('ux4-open');
            }
            cancelFn = onCancel;
            var titleNode = el('h2',{id:'ux-dialog-title',tabindex:'-1'},title);
            put(dialog,el('section',{class:'ux-dialog',role:'dialog','aria-modal':'true','aria-labelledby':'ux-dialog-title'},
                titleNode,el('div',{class:'ux-dialog-body'},content),el('div',{class:'tools ux-actions'},actions)));
            titleNode.focus();
        }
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
        function compat(route, fieldId, label, style) {
            return btn(label || '打开兼容管理',function(){
                var href = win.location.pathname + '?view=classic#' + encodeURIComponent(route) +
                    (fieldId ? '?field=' + encodeURIComponent(fieldId) : '');
                modal('进入兼容管理',stack(note('草稿不会传入新页面。应用时可能短暂断网。','warn'),
                    line('本页保留',session.items().length+' 项草稿')),
                    [cancel(),el('a',{href:href,target:'_blank',rel:'noopener noreferrer',class:'ghost'},'继续打开')]);
            },style || 'sm link');
        }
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
                    render(); review();
                }
                if (!linked.length) return applyUndo();
                modal('同时撤回关联项？',stack(note('以下修改依赖这项草稿，将一起撤回。','warn'),
                    linked.map(function(entry){return el('div',{},entry.label);})),
                    [btn('返回',review),btn('一起撤回',applyUndo,'danger')],review);
            }
            var actions = [btn('返回',close)], compatNeeded = false;
            var rows = all.map(function (it) {
                var apply = null;
                if (it.scope === 'paths') {
                    if (state.previewRetarget && state.retargetDraft && state.retargetDraft(it.key)) {
                        apply = btn(all.length === 1 ? '应用分流' : '应用此项',function(){state.previewRetarget(it.key);},'primary');
                        if (all.length === 1) { actions.push(apply); apply = null; }
                    } else compatNeeded = true;
                }
                return box(stack(row(el('strong',{},it.label || '设置变更'),btn('撤回此项',function(){
                    undo(it);
                },'sm link',{'aria-label':'撤回此项 · '+(it.label || '设置')})),
                    line('当前',showValue(it,it.base)),
                    line('草稿',el('strong',{},showValue(it,it.value))),
                    details ? details.branch(it) : null,
                    it.page && routes[it.page] ? btn('返回编辑',function(){
                        close();
                        if (details && details.edit(it)) return;
                        go(it.page);
                    },'link sm') : null, apply));
            });
            if (compatNeeded) actions.push(compat('rules',null,'去兼容管理编辑','primary'));
            if (all.some(function(i){ return i.key === 'ss_basic_dns_plan'; })) actions.push(btn('查看 DNS 变更',u.dnsReview,'primary'));
            modal(all.length ? all.length+' 项草稿' : '变更预览',stack(
                compatNeeded ? note('没有应用按钮的分流项需在兼容管理中编辑。') : null,
                rows.length ? rows : note('没有待处理的更改'),
                details ? details.kept : null,
                state.reviewNotes ? state.reviewNotes(all) : null),actions);
        }
        function discard() {
            modal('放弃全部草稿？',note('将撤回 '+session.items().length+' 项修改，已保存和运行中的设置保持不变。','warn'),
                [cancel(),btn('确认放弃',function(){ close(); session.clear(); purge(); render(); toast('草稿已放弃'); },'danger')]);
        }
        function drawFooter() {
            if (!footer) return;
            var edits = session.items(), count = edits.length, ev = u.evidence();
            var ready = count === 1 && ev.canWriteDns && edits[0].key === 'ss_basic_dns_plan';
            var pending = state.receipts && state.receipts().some(function(t){return t.pending;});
            var canApply = count === 1 && state.previewRetarget && state.retargetDraft && state.retargetDraft(edits[0].key);
            var message = count && !ready && !canApply ? '仅预览' : '';
            if (pending) message = '原任务尚待核对';
            else if (ev.savedRevision != null && ev.savedRevision !== ev.loadedRevision && !count) {
                message = ev.loadedRevision == null ? 'DNS 已保存 · 未核实加载' : 'DNS 已保存 · 尚未加载';
            }
            put(footer,[el('div',{},el('strong',{}, count ? count+(ready || canApply?' 项待应用':' 项草稿') : '没有待应用的修改'),
                message ? el('div',{class:'sub'},message) : null),
                tools(pending && current!=='main' ? link('查看原任务','main') : null,
                    count ? btn('放弃草稿',discard,'link') : null,
                    count ? btn(ready?'预览并应用':'查看变更',review,'primary') :
                        btn('查看方案',function(){go(current==='home'?'rules':'home');},'ghost'))]);
        }
        function power() {
            var active = String(saved('ss_basic_enable','0'))==='1', enable = !active;
            var possible = !enable || (state.canEnable && state.canEnable());
            modal(enable ? '预览启用方案' : '预览停用服务',stack(
                line('当前服务',active ? '已设置启用' : '已设置停用'),
                line('其他草稿',session.items().length+' 项，不会自动提交'),
                note(possible ? '启停需要独立授权。当前仅可核对影响，服务状态保持不变。' : '请先选择可用的出口并检查设备范围。','warn')),
                [cancel(),link('核对方案',enable ? 'welcome' : 'status')]);
        }
        var icons = {
            brand:'M6 12h12M8 5h6M10 19h6M8 5a2.5 2.5 0 1 0 0 .1M21 12a2.5 2.5 0 1 0 0 .1M10 19a2.5 2.5 0 1 0 0 .1M14 5l-4 7m4 0-4 7',
            overview:'M3 3h7v10H3zM14 3h7v6h-7zM3 17h7v4H3zM14 13h7v8h-7z',
            shunt:'M6 7h12M6 17h12M5 7a2.5 2.5 0 1 1 0 .1M19 17a2.5 2.5 0 1 1 0 .1M18 7a2.5 2.5 0 1 0 0 .1M6 17a2.5 2.5 0 1 0 0 .1M14 7l-4 10',
            nodes:'M3 3h18v7H3zM3 14h18v7H3zM7 6v1m0 10v1',
            network:'M9 3h6v5H9zM2 16h6v5H2zM16 16h6v5h-6zM5 16v-4h14v4M12 8v4',
            diag:'M2 12h5l3-9 4 18 3-9h5',
            maint:'M3 6h4m5 0h9M3 18h9m5 0h4M12 6a2.5 2.5 0 1 0 0 .1M17 18a2.5 2.5 0 1 0 0 .1'
        };
        function icon(key) {
            if (!doc.createElementNS) return null;
            var svg=doc.createElementNS('http://www.w3.org/2000/svg','svg');
            var path=doc.createElementNS('http://www.w3.org/2000/svg','path');
            svg.setAttribute('viewBox','0 0 24 24');
            svg.setAttribute('aria-hidden','true');
            svg.setAttribute('class','ux-glyph');
            path.setAttribute('d',icons[key]);
            svg.appendChild(path);
            return svg;
        }
        function drawChrome(page) {
            var value = String(saved('ss_basic_enable',''));
            var status = value==='1' ? '已设为启用' : value==='0' ? '已设为停用' : '未读取开关';
            put(bar,[tools(icon('brand'),el('strong',{class:'ux-brand'},'Fancyss Horizon'),tag(saved('ss_basic_version_local') || '4.0'),tag(lite ? 'Lite' : 'Full')),
                tools(btn([el('span',{class:'ux-track','aria-hidden':'true'}),status],power,'ux-power',
                    {'aria-label':'查看启停影响','aria-pressed':value==='1' ? true : value==='0' ? false : 'mixed'}))]);
            function tab(text, selected, route) {
                return btn(text,function(){go(route);},selected ? 'on' : 'plain',{'aria-current':selected ? 'page' : 'false'});
            }
            put(primary,nav.GROUPS.map(function(g){return tab([icon(g.id),g.title],g.id===page.group,nav.PAGE_BY_ID[g.defaultPage].hash);}));
            put(secondary,nav.PAGES.filter(function(p){return p.group===page.group;}).map(function(p){return tab(p.title,p.hash===current,p.hash);}));
        }
        function render() {
            if (!current) return;
            var active = doc.activeElement, fieldId = active && (active.id || active.getAttribute('data-ux-field'));
            var page = nav.PAGE_BY_HASH[current];
            drawChrome(page);
            body.setAttribute('data-page',current);
            body.setAttribute('aria-label',page.title);
            put(body,routes[current] ? routes[current]() : stack(top(page.title,'当前安装缺少页面组件'),compat(current)));
            drawFooter();
            if (fieldId && !dialog && !doc.contains(active)) {
                var n = target(fieldId);
                if (n) n.focus({preventScroll:true});
            }
        }
        function navigate(hash, replace) {
            var resolved = nav.resolveRoute(hash), next = nav.PAGE_BY_ID[resolved.pageId].hash;
            var was = current, oldY = win.scrollY || 0;
            if (was) positions[was] = {y:oldY, id:doc.activeElement && doc.activeElement.id};
            if (dialog) cancelAction();
            message.hidden = true;
            if (was && state.onDiagnosticsLeave) state.onDiagnosticsLeave(was,next);
            if (was && was!==next && state.onNodePageLeave) state.onNodePageLeave(was,next);
            current = next;
            params = resolved.params || {};
            if (win.location.hash !== resolved.fullHash) {
                win.history[replace ? 'replaceState' : 'pushState'](null,'',resolved.fullHash);
            }
            var pos = positions[current];
            if (!startup) win.scrollTo(0, pos ? pos.y : 0);
            render();
            var key = params.field || params.focus || params.anchor;
            if (key) {
                var node = target(key);
                if (node && !node.disabled) focus(node);
                else if (state.locateField) state.locateField(key,body);
            } else if (pos && pos.id && target(pos.id)) {
                target(pos.id).focus({preventScroll:true});
            } else if (!startup && !dialog) body.focus({preventScroll:true});
            if (pos && current!==was) win.scrollTo(0,pos.y);
            if (state.observeRoute) state.observeRoute(next);
            if (!startup && state.checkTransport) state.checkTransport(next);
            startup = false;
        }
        function go(route, p) {
            var page = nav.PAGE_BY_HASH[route];
            navigate(page ? nav.buildHashForPage(page.id,p || {}) : route,false);
        }
        var u = {
            win:win, state:state, db:db, fss:fss, saved:saved, lite:lite, get:session.get, set:session.set,
            revert:revert, items:session.items, review:review, el:el, btn:btn, top:top, row:row, grid:grid, stack:stack,
            tools:tools, box:box, tag:tag, field:field, line:line, note:note, link:link, select:select, toggle:toggle,
            input:input, modal:modal, close:close, cancel:cancel, toast:toast, focus:focus, compat:compat,
            go:go, params:function(){return params;}, route:function(){return current;}, render:render,
            page:function(k,fn){ if (routes[k]) throw new Error('Duplicate page '+k); routes[k]=fn; },
            evidence:function(){return {savedRevision:null,loadedRevision:null,dnsPlan:null,canWriteDns:false};}
        };
        plugins.forEach(function(fn){fn(u);});
        bar = el('div',{class:'ux-bar row'});
        primary = el('nav',{class:'ux-nav','aria-label':'一级导航'});
        secondary = el('nav',{class:'ux-subnav','aria-label':'二级导航'});
        body = el('main',{class:'ux-body',tabindex:'-1'});
        footer = el('div',{class:'ux-footer row','aria-live':'polite'});
        message = el('div',{class:'ux-toast',role:'status',hidden:true});
        put(mount,[bar,primary,secondary,body,footer,message]);
        doc.addEventListener('keydown',keydown,true);
        win.addEventListener('hashchange',function(){navigate(win.location.hash,true);});
        win.addEventListener('beforeunload',function(e){
            if (session.items().length) { e.preventDefault(); e.returnValue=''; }
        });
        var initial=win.location.hash || (/[?&](?:tab|page)=/.test(win.location.search) ? win.location.search.slice(1) : '');
        navigate(initial || (String(saved('ss_basic_tablet'))==='1' ? '#nodes' : '#home'),true);
        if (state.ensureAcl) state.ensureAcl();
        if (state.startReceipts) state.startReceipts();
        return u;
    }
    function enabled(win) { return !/(?:^|[?&])view=classic(?:&|$)/.test(win.location.search); }
    function boot(win) {
        var doc = win.document, host = doc.getElementById('FormTitle');
        if (!host) return false;
        var root = doc.createElement('div');
        root.className='ux4 ux-panel';
        root.id='fss4-workspace';
        // Do not initialize or bind the old editors. The compatibility link loads a separate document.
        host.parentNode.insertBefore(root,host);
        host.parentNode.removeChild(host);
        doc.body.classList.add('ux4-host');
        function retry() {
            root.textContent='配置读取失败，未套用默认值。';
            var b=doc.createElement('button');
            b.type='button'; b.textContent='重新读取'; b.onclick=load; root.appendChild(b);
        }
        function read(url, cb) {
            win.$.ajax({type:'GET',url:url,dataType:'json',cache:false,timeout:12000,error:retry,success:function(data){
                var v = data && data.result && data.result[0];
                if (!v || typeof v !== 'object' || Array.isArray(v)) return retry();
                cb(v);
            }});
        }
        function load() {
            root.textContent='正在读取网络方案…';
            read('/_api/ss',function(ss){
                read('/_api/fss_data',function(meta){
                    read('/_api/fss_node',function(nodes){
                        win.db_ss=ss;
                        win.db_fss=Object.assign({},meta,nodes);
                        if (String(meta.fss_data_schema) !== '2' && ss.ss_failover_s4_3) {
                            return read('/_api/fss_failover_node_identity',function(legacy){
                                if (own(legacy,'fss_failover_node_identity')) win.db_fss.fss_failover_node_identity=legacy.fss_failover_node_identity;
                                create(win,root);
                            });
                        }
                        create(win,root);
                    });
                });
            });
        }
        load();
        return true;
    }
    return {register:function(fn){plugins.push(fn);},drafts:drafts,create:create,enabled:enabled,boot:boot};
});
