// Test-only DOM and jQuery-lite harness. Lives under tests/ and is never packaged by build.sh.
'use strict';

const vm = require('node:vm');

function isElementDisplayed(el) {
    if (!el) return false;
    let cur = el.nodeType === 3 ? el.parentNode : el;
    while (cur && cur.nodeType !== 9) {
        if (cur.hidden || cur._hidden) return false;
        const st = cur.style || {};
        if (st.display === 'none' || st.visibility === 'hidden') return false;
        const win = (cur.ownerDocument && cur.ownerDocument.defaultView) || (typeof window !== 'undefined' ? window : null);
        if (win && typeof win.getComputedStyle === 'function') {
            try {
                const cs = win.getComputedStyle(cur);
                if (cs && (cs.display === 'none' || cs.visibility === 'hidden')) return false;
            } catch (_) {}
        }
        if (cur.getClientRects && cur.ownerDocument && cur.ownerDocument._realBrowser) {
            try { if (cur.getClientRects().length === 0 && cur.tagName !== 'HTML' && cur.tagName !== 'BODY') return false; } catch (_) {}
        }
        cur = cur.parentNode;
    }
    return true;
}

function createJQueryLite(win, doc) {
    function isVis(el) {
        if (!el || el.nodeType !== 1) return false;
        let cur = el;
        while (cur && cur.nodeType !== 9) {
            if (cur.hidden || (cur._hidden && cur.ownerDocument && cur.ownerDocument._isMiniDom)) return false;
            const st = cur.style || {};
            if (st.display === 'none' || st.visibility === 'hidden') return false;
            if (win.getComputedStyle) {
                try {
                    const cs = win.getComputedStyle(cur);
                    if (cs && (cs.display === 'none' || cs.visibility === 'hidden')) return false;
                } catch (_) {}
            }
            cur = cur.parentNode;
        }
        return true;
    }
    function camel(name) { return name.replace(/-([a-z])/g, (_, c) => c.toUpperCase()); }
    function defaultDisplay(el) {
        const t = String(el.tagName || '').toLowerCase();
        if (t === 'tr') return 'table-row';
        if (t === 'td' || t === 'th') return 'table-cell';
        if (/^(span|a|label|strong|em|code|i|b|small)$/.test(t)) return 'inline';
        if (t === 'input' || t === 'button' || t === 'select' || t === 'img') return 'inline-block';
        return 'block';
    }
    function parseFragment(target, html) {
        const trimmed = String(html || '').replace(/^\s+/, '');
        const tagM = /^<([a-zA-Z]+)/.exec(trimmed);
        const tag = tagM ? tagM[1].toLowerCase() : '';
        // Mirror jQuery wrapMap so tr/td/thead fragments never lose tags in innerHTML parsing.
        let wrap = null, depth = 0;
        if (tag === 'tr') { wrap = ['<table><tbody>', '</tbody></table>']; depth = 2; }
        else if (tag === 'td' || tag === 'th') { wrap = ['<table><tbody><tr>', '</tr></tbody></table>']; depth = 3; }
        else if (tag === 'thead' || tag === 'tbody' || tag === 'tfoot' || tag === 'colgroup' || tag === 'caption') { wrap = ['<table>', '</table>']; depth = 1; }
        else if (tag === 'option' || tag === 'optgroup') { wrap = ['<select>', '</select>']; depth = 1; }
        if (wrap) {
            const div = doc.createElement('div');
            div.innerHTML = wrap[0] + html + wrap[1];
            let ctx = div;
            for (let d = 0; d < depth; d++) ctx = ctx && ctx.firstChild;
            const f = doc.createDocumentFragment ? doc.createDocumentFragment() : doc.createElement('div');
            if (ctx) while (ctx.firstChild) f.appendChild(ctx.firstChild);
            return f;
        }
        if (doc.createRange && typeof doc.createRange === 'function') {
            try { const r = doc.createRange(); r.selectNodeContents(target && target.nodeType === 1 ? target : (doc.body || doc.documentElement)); return r.createContextualFragment(html); } catch (_) {}
        }
        const tmp = doc.createElement('div');
        tmp.innerHTML = html;
        const f = doc.createDocumentFragment ? doc.createDocumentFragment() : doc.createElement('div');
        while (tmp.firstChild) f.appendChild(tmp.firstChild);
        return f;
    }
    function matchesSimple(el, sel) {
        if (!el || el.nodeType !== 1) return false;
        if (sel === ':visible') return isVis(el);
        if (typeof el.matches === 'function') {
            try { return el.matches(sel); } catch (_) {}
        }
        if (typeof el.msMatchesSelector === 'function') return el.msMatchesSelector(sel);
        const d = doc.createElement('div');
        void d;
        return miniMatches(el, sel);
    }
    function miniMatches(el, sel) {
        if (sel.includes(',')) return sel.split(',').some(s => miniMatches(el, s.trim()));
        const parts = sel.trim().split(/\s+/);
        if (parts.length > 1) {
            if (!miniMatches(el, parts[parts.length - 1])) return false;
            let anc = el.parentNode, idx = parts.length - 2;
            while (anc && anc.nodeType === 1 && idx >= 0) {
                if (miniMatches(anc, parts[idx])) idx--;
                anc = anc.parentNode;
            }
            return idx < 0;
        }
        let s = parts[0].replace(/:visible/g, '');
        const tagM = /^[a-zA-Z][\w-]*|^\*/.exec(s);
        if (tagM && tagM[0] !== '*' && String(el.tagName).toLowerCase() !== tagM[0].toLowerCase()) return false;
        const re = /#([\w-]+)|\.([\w-]+)|\[([^\]=]+)(?:([*]?=)("([^"]*)"|'([^']*)'|[^\]]+))?\]/g;
        let m;
        while ((m = re.exec(s))) {
            if (m[1] && (el.id || el.getAttribute('id')) !== m[1]) return false;
            if (m[2] && String(el.className || '').split(/\s+/).indexOf(m[2]) === -1) return false;
            if (m[3]) {
                const v = el.getAttribute(m[3]);
                if (v === null || v === undefined) return false;
                if (m[4]) {
                    const expected = m[5].replace(/^["']|["']$/g, '');
                    if (m[4] === '*=' ? String(v).indexOf(expected) === -1 : v !== expected) return false;
                }
            }
        }
        return true;
    }
    function matchesSelector(el, sel) {
        if (sel === ':visible') return isVis(el);
        if (sel.indexOf(':visible') !== -1) {
            const clean = sel.replace(/:visible/g, '');
            if (!clean) return isVis(el);
            if (!matchesSelector(el, clean)) return false;
            return isVis(el);
        }
        if (typeof el.matches === 'function') {
            try { return el.matches(sel); } catch (_) {}
        }
        return miniMatches(el, sel);
    }
    function queryAll(sel, root) {
        if (!sel) return [];
        let clean = String(sel);
        const needSel = clean.indexOf(':selected') !== -1, needChk = clean.indexOf(':checked') !== -1;
        clean = clean.replace(/:selected|:checked/g, '');
        const scopes = root ? [root] : [doc];
        const out = [], seen = [];
        for (const sc of scopes) {
            const nodes = sc.querySelectorAll ? sc.querySelectorAll(clean) : [];
            for (let i = 0; i < nodes.length; i++) {
                const n = nodes[i];
                if (needSel && !(n.selected || (n.tagName === 'OPTION' && n.parentNode && n.parentNode.value === n.value))) continue;
                if (needChk && !n.checked) continue;
                if (seen.indexOf(n) !== -1) continue;
                seen.push(n);
                out.push(n);
            }
        }
        return out;
    }
    function toNodes(input, context) {
        if (input == null || input === false) return [];
        if (typeof input === 'string') {
            if (/^\s*</.test(input)) {
                const f = parseFragment(context || doc.body || doc.documentElement, input);
                return Array.prototype.slice.call(f.childNodes || []);
            }
            if (context) return queryAll(input, context instanceof JQ ? context.nodes[0] : context);
            return queryAll(input, doc);
        }
        if (input instanceof JQ) return input.nodes.slice();
        if (input === win) return [win];
        if (Array.isArray(input) || (typeof input !== 'function' && typeof input.length === 'number' && input.nodeType === undefined && input !== win)) {
            return Array.prototype.slice.call(input);
        }
        return [input];
    }
    function JQ(nodes) {
        this.nodes = nodes || [];
        this.length = this.nodes.length;
        for (let i = 0; i < this.nodes.length; i++) this[i] = this.nodes[i];
    }
    function $(input, context) {
        if (typeof input === 'string' && /^\s*</.test(input) && context && typeof context === 'object' && !(context instanceof JQ) && !context.nodeType && typeof context !== 'function' && !Array.isArray(context)) {
            const w = new JQ(toNodes(input, null));
            for (const k of Object.keys(context)) {
                if (k === 'text') w.text(context[k]);
                else if (k === 'html') w.html(context[k]);
                else if (k === 'css') w.css(context[k]);
                else if (/^on/.test(k) && typeof context[k] === 'function') w.on(k.slice(2), context[k]);
                else w.attr(k, context[k]);
            }
            return w;
        }
        return new JQ(toNodes(input, context));
    }
    JQ.prototype = {
        constructor: JQ,
        end() { return this._prev || $([]); },
        get length() { return this.nodes.length; },
        set length(v) { this._len = v; },
        each(fn) { this.nodes.slice().forEach((n, i) => fn.call(n, i, n)); return this; },
        eq(i) { const idx = i < 0 ? this.nodes.length + i : i; const out = $(this.nodes[idx] ? [this.nodes[idx]] : []); out._prev = this; return out; },
        first() { return this.eq(0); },
        last() { return this.eq(-1); },
        get(i) { return this.nodes[i]; },
        slice(a, b) { const out = $(this.nodes.slice(a, b)); out._prev = this; return out; },
        toArray() { return this.nodes.slice(); },
        on(types, selOrFn, maybeFn) {
            let selector = null, handler = maybeFn;
            if (typeof selOrFn === 'string') selector = selOrFn; else handler = selOrFn;
            const list = String(types || '').split(/\s+/).filter(Boolean);
            return this.each(function() {
                const el = this;
                if (!el.__jqEvents) el.__jqEvents = [];
                for (const spec of list) {
                    const dot = spec.indexOf('.');
                    const type = dot === -1 ? spec : spec.slice(0, dot);
                    const ns = dot === -1 ? '' : spec.slice(dot + 1);
                    if (!type) continue;
                    const targetEl = el;
                    const rec = { type, ns, origFn: handler, wrapped: null };
                    rec.wrapped = function(ev) {
                        ev = ev || { target: targetEl };
                        if (!ev.target) try { ev.target = targetEl; } catch (_) {}
                        if (selector) {
                            let t = ev.target;
                            while (t && t !== targetEl) {
                                if (matchesSelector(t, selector)) return handler.call(t, ev);
                                t = t.parentNode;
                            }
                            return undefined;
                        }
                        return handler.call(targetEl, ev);
                    };
                    targetEl.__jqEvents.push(rec);
                    if (targetEl.addEventListener) targetEl.addEventListener(type, rec.wrapped, false);
                    else targetEl['on' + type] = rec.wrapped;
                }
            });
        },
        off(types) {
            const specs = String(types || '').split(/\s+/).filter(Boolean);
            return this.each(function() {
                const el = this;
                if (!el.__jqEvents) return;
                const keep = [];
                for (const rec of el.__jqEvents) {
                    let match = !specs.length;
                    for (const s of specs) {
                        const dot = s.indexOf('.');
                        const t = dot === -1 ? s : s.slice(0, dot);
                        const ns = dot === -1 ? '' : s.slice(dot + 1);
                        if ((!t || rec.type === t) && (!ns || rec.ns === ns)) match = true;
                    }
                    if (match) {
                        if (el.removeEventListener) el.removeEventListener(rec.type, rec.wrapped, false);
                    } else keep.push(rec);
                }
                el.__jqEvents = keep;
            });
        },
        trigger(type) {
            const base = String(type || '').split('.')[0];
            return this.each(function() {
                const el = this;
                if (base === 'click' && typeof el.click === 'function') { el.click(); return; }
                let ev;
                if (win.Event) { try { ev = new win.Event(base, { bubbles: true, cancelable: true }); } catch (_) {} }
                if (!ev) ev = { type: base, bubbles: true, preventDefault() {}, stopPropagation() {} };
                if (el.dispatchEvent) el.dispatchEvent(ev);
                else if (typeof el['on' + base] === 'function') el['on' + base](ev);
            });
        },
        click(fn) { if (fn) return this.on('click', fn); return this.trigger('click'); },
        css(prop, val) {
            if (typeof prop === 'object') {
                return this.each(function() { for (const k in prop) this.style[camel(k)] = prop[k]; });
            }
            if (val !== undefined) return this.each(function() { this.style[camel(prop)] = val; });
            const n = this.nodes[0];
            if (!n) return undefined;
            if (win.getComputedStyle) { try { return win.getComputedStyle(n)[camel(prop)]; } catch (_) {} }
            return n.style[camel(prop)];
        },
        show() {
            return this.each(function() {
                this.hidden = false;
                if (this.removeAttribute) this.removeAttribute('hidden');
                if (!this.style.display || this.style.display === 'none') this.style.display = defaultDisplay(this);
            });
        },
        hide() { return this.each(function() { this.style.display = 'none'; }); },
        toggle(state) {
            return this.each(function() {
                const visible = state === undefined ? !isVis(this) : !!state;
                if (visible) $(this).show(); else $(this).hide();
            });
        },
        fadeIn(a) { const r = this.show(); if (typeof a === "function") this.each(function(){ a.call(this); }); return r; }, fadeOut(a, b, c) { const cb = [a,b,c].find(x => typeof x === "function"); const r = this.hide(); if (cb) this.each(function(){ cb.call(this); }); return r; },
        slideDown() { return this.show(); }, slideUp() { return this.hide(); },
        animate(props, a, b, c) {
            this.css(props || {});
            const cb = [a, b, c].find(x => typeof x === 'function');
            if (cb) this.each(function() { cb.call(this); });
            return this;
        },
        stop() { return this; },
        addClass(cls) { return this.each(function() { String(cls || '').split(/\s+/).filter(Boolean).forEach(c => { if (this.classList) this.classList.add(c); else this.className = (this.className + ' ' + c).trim(); }); }); },
        removeClass(cls) { return this.each(function() { String(cls || '').split(/\s+/).filter(Boolean).forEach(c => { if (this.classList) this.classList.remove(c); else this.className = this.className.replace(new RegExp('(^|\\s)' + c + '(?=\\s|$)', 'g'), ' ').replace(/\s+/g, ' ').trim(); }); }); },
        hasClass(cls) { const n = this.nodes[0]; return !!(n && String(n.className || '').split(/\s+/).indexOf(cls) !== -1); },
        toggleClass(cls, state) { return this.each(function() { const on = state === undefined ? !$(this).hasClass(cls) : state; if (on) $(this).addClass(cls); else $(this).removeClass(cls); }); },
        attr(name, val) {
            if (typeof name === 'object') { for (const k in name) this.attr(k, name[k]); return this; }
            if (val === undefined) { const n = this.nodes[0]; if (!n) return undefined; if (n.getAttribute) { const v = n.getAttribute(name); return v === null ? (name in n ? n[name] : undefined) : v; } return n[name]; }
            return this.each(function() { if (val === null) this.removeAttribute(name); else this.setAttribute(name, String(val)); });
        },
        removeAttr(name) { return this.each(function() { this.removeAttribute(name); }); },
        prop(name, val) {
            if (typeof name === 'object') { for (const k in name) this.prop(k, name[k]); return this; }
            if (val === undefined) { const n = this.nodes[0]; return n ? n[name] : undefined; }
            return this.each(function() { this[name] = val; });
        },
        data(k, v) {
            if (!this.nodes[0]) return v === undefined ? undefined : this;
            if (v === undefined) return this.nodes[0].__jqData ? this.nodes[0].__jqData[k] : undefined;
            return this.each(function() { if (!this.__jqData) this.__jqData = {}; this.__jqData[k] = v; });
        },
        val(v) {
            const n = this.nodes[0];
            if (v === undefined) return n ? n.value : undefined;
            return this.each(function() { this.value = v; });
        },
        html(v) {
            if (v === undefined) { const n = this.nodes[0]; return n ? n.innerHTML : undefined; }
            return this.each(function() {
                if (this.innerHTML !== undefined) this.innerHTML = String(v);
            });
        },
        text(v) {
            if (v === undefined) { const n = this.nodes[0]; return n ? (n.textContent || '') : undefined; }
            return this.each(function() { this.textContent = String(v); });
        },
        append(content) { insertContent(this.nodes, content, 'append'); return this; },
        prepend(content) { insertContent(this.nodes, content, 'prepend'); return this; },
        before(content) { insertContent(this.nodes, content, 'before'); return this; },
        after(content) { insertContent(this.nodes, content, 'after'); return this; },
        empty() { return this.each(function() { while (this.firstChild) this.removeChild(this.firstChild); }); },
        remove() { return this.each(function() { if (this.parentNode) this.parentNode.removeChild(this); }); },
        clone() { return $((this.nodes[0] ? [this.nodes[0].cloneNode(true)] : [])); },
        parent(sel) { const p = this.nodes.map(n => n.parentNode).filter(Boolean); const uniq = p.filter((x, i) => p.indexOf(x) === i); return $(sel ? uniq.filter(n => matchesSelector(n, sel)) : uniq); },
        children(sel) { const out = []; for (const n of this.nodes) { for (const c of (n.children || [])) { if (!sel || matchesSelector(c, sel)) out.push(c); } } return $(out); },
        find(sel) { const out = []; for (const n of this.nodes) { for (const m of queryAll(sel, n)) if (out.indexOf(m) === -1) out.push(m); } const r = $(out); r._prev = this; return r; },
        closest(sel) { const out = []; for (const n of this.nodes) { let cur = n; while (cur && cur.nodeType === 1) { if (matchesSelector(cur, sel)) { if (out.indexOf(cur) === -1) out.push(cur); break; } cur = cur.parentNode; } } return $(out); },
        filter(fn) { return $(this.nodes.filter((n, i) => typeof fn === 'function' ? fn.call(n, i, n) : matchesSelector(n, fn))); },
        is(sel) { if (sel === ':visible') return isVis(this.nodes[0]); return !!(this.nodes[0] && matchesSelector(this.nodes[0], sel)); },
        width(v) { if (this.nodes[0] === win && v === undefined) return win.innerWidth || 1280; if (v === undefined) return this.nodes[0] ? (this.nodes[0].clientWidth || 700) : 0; return this.css('width', v + 'px'); },
        height(v) { if (this.nodes[0] === win && v === undefined) return win.innerHeight || 800; if (v === undefined) return this.nodes[0] ? (this.nodes[0].clientHeight || 500) : 0; return this.css('height', v + 'px'); },
        outerWidth() { const n = this.nodes[0]; return n && n.getBoundingClientRect ? (n.getBoundingClientRect().width || this.width()) : this.width(); },
        outerHeight() { const n = this.nodes[0]; return n && n.getBoundingClientRect ? (n.getBoundingClientRect().height || this.height()) : this.height(); },
        innerHeight() { return this.height(); },
        innerWidth() { return this.width(); },
        offset(pos) {
            const n = this.nodes[0];
            if (pos) return this.each(function() { this.style.top = pos.top + 'px'; this.style.left = pos.left + 'px'; });
            if (!n) return { top: 0, left: 0 };
            return typeof n.getBoundingClientRect === 'function' ? n.getBoundingClientRect() : { top: 0, left: 0 };
        },
        scrollTop(v) { return v === undefined ? (this.nodes[0] ? this.nodes[0].scrollTop || 0 : 0) : this.each(function() { this.scrollTop = v; }); },
        removeData(k) { return this.each(function() { if (this.__jqData) delete this.__jqData[k]; }); },
        map(fn) { const out = []; this.nodes.forEach((n, i) => { const v = fn.call(n, i, n); if (v != null) { if (Array.isArray(v)) out.push(...v); else out.push(v); } }); return $(out); },
        not(sel) { return $(this.nodes.filter(n => !matchesSelector(n, sel))); },
        hover(a, b) { return this.on('mouseenter', a).on('mouseleave', b || a); },
        bind(t, fn) { return this.on(t, fn); },
        unbind(t) { return t ? this.off(t) : this.off(); },
        replaceWith(content) {
            return this.each(function() {
                if (!this.parentNode) return;
                const f = typeof content === 'string' ? parseFragment(this.parentNode, content) : content;
                this.parentNode.insertBefore(f, this);
                this.parentNode.removeChild(this);
            });
        },
        insertBefore(target) { const t = $(target).nodes[0]; if (t && t.parentNode) this.nodes.forEach(n => t.parentNode.insertBefore(n, t)); return this; },
        insertAfter(target) { const t = $(target).nodes[0]; if (t && t.parentNode) this.nodes.forEach(n => t.parentNode.insertBefore(n, t.nextSibling || null)); return this; },
        detach() { return this.remove(); },
        focus() { if (this.nodes[0] && this.nodes[0].focus) this.nodes[0].focus(); return this; }
    };
    function insertContent(targets, content, mode) {
        return targets.forEach(function(target, idx) {
            const contents = (content instanceof JQ ? content.nodes.slice() : (Array.isArray(content) ? content.slice() : [content]));
            for (const item of contents) {
                let node;
                if (typeof item === 'string') {
                    const ctxTarget = (mode === 'before' || mode === 'after') && target.parentNode ? target.parentNode : target;
                    const f = parseFragment(ctxTarget, item);
                    node = f;
                } else {
                    node = item;
                    if (targets.length > 1 && idx < targets.length - 1 && node.cloneNode) node = node.cloneNode(true);
                }
                if (mode === 'append') target.appendChild(node);
                else if (mode === 'prepend') target.insertBefore(node, target.firstChild || null);
                else if (mode === 'before' && target.parentNode) target.parentNode.insertBefore(node, target);
                else if (mode === 'after' && target.parentNode) target.parentNode.insertBefore(node, target.nextSibling || null);
            }
        });
    }
    Object.defineProperty(JQ.prototype, 'length', { get() { return this.nodes.length; }, set(_) {} });

    $.fn = JQ.prototype;
    $.extend = function(...args) {
        let deep = false, i = 0;
        if (typeof args[0] === 'boolean') { deep = args[0]; i = 1; }
        const target = args[i++] || {};
        for (; i < args.length; i++) {
            const src = args[i];
            if (!src) continue;
            for (const k in src) {
                if (deep && src[k] && typeof src[k] === 'object' && !Array.isArray(src[k])) target[k] = $.extend(true, target[k] || {}, src[k]);
                else target[k] = src[k];
            }
        }
        return target;
    };
    $.each = function(obj, fn) {
        if (Array.isArray(obj) || typeof obj.length === 'number' && typeof obj !== 'string') {
            for (let i = 0; i < obj.length; i++) if (fn.call(obj[i], i, obj[i]) === false) break;
        } else {
            for (const k in obj) if (Object.prototype.hasOwnProperty.call(obj, k) && fn.call(obj[k], k, obj[k]) === false) break;
        }
        return obj;
    };
    $.trim = s => String(s == null ? '' : s).trim();
    $.isArray = Array.isArray;
    $.inArray = (item, arr) => (arr || []).indexOf(item);
    $.isFunction = f => typeof f === 'function';
    $.ajax = function(opts) {
        opts = opts || {};
        if (win.__fssAjax) return win.__fssAjax(opts);
        const method = (opts.type || opts.method || 'GET').toUpperCase();
        let url = opts.url || '/';
        if (opts.cache === false && method === 'GET') url += (url.includes('?') ? '&' : '?') + '_=' + Date.now();
        const ctrl = win.AbortController ? new win.AbortController() : null;
        const xhr = { readyState: 1, aborted: false, abort() { this.aborted = true; if (ctrl) ctrl.abort(); } };
        (async () => {
            let res = null, data = null, err = null;
            try {
                res = await win.fetch(url, { method, body: opts.data, signal: ctrl ? ctrl.signal : undefined, headers: opts.data ? { 'Content-Type': 'application/json' } : {} });
                const text = await res.text();
                data = text;
                if (opts.dataType === 'json') { try { data = JSON.parse(text); } catch (_) { data = {}; } }
            } catch (e) { err = e; }
            if (xhr.aborted) return;
            xhr.readyState = 4;
            if (!err && res && (res.ok || res.status === 200)) {
                if (opts.success) opts.success(data, 'success', xhr);
            } else if (opts.error) {
                opts.error(xhr, err ? 'error' : 'error', err);
            }
        })();
        return xhr;
    };
    $.ajaxSetup = function() {};
    $.merge = function(first, second) { Array.prototype.push.apply(first, second); return first; };
    return $;
}

const VOID_TAGS = new Set(['area', 'base', 'br', 'col', 'embed', 'hr', 'img', 'input', 'link', 'meta', 'param', 'source', 'track', 'wbr']);
const RAW_TEXT_TAGS = new Set(['script', 'style']);

function decodeEntities(text) {
    return String(text || '')
        .replace(/&#(\d+);/g, (_, n) => String.fromCharCode(Number(n)))
        .replace(/&#x([0-9a-f]+);/gi, (_, n) => String.fromCharCode(parseInt(n, 16)))
        .replace(/&nbsp;/g, ' ')
        .replace(/&quot;/g, '"')
        .replace(/&#39;/g, "'")
        .replace(/&lt;/g, '<')
        .replace(/&gt;/g, '>')
        .replace(/&amp;/g, '&');
}
function encodeEntities(text) {
    return String(text || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}
function kebab(name) { return String(name).replace(/[A-Z]/g, m => '-' + m.toLowerCase()); }

class MNode {
    constructor(doc, nodeType) {
        this.ownerDocument = doc || null;
        this.nodeType = nodeType;
        this.parentNode = null;
        this._childNodes = [];
        this._listeners = [];
        this.style = { setProperty(n, v) { this[kebab(n).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] = v; }, getPropertyValue(n) { return this[kebab(n).replace(/-([a-z])/g, (_, c) => c.toUpperCase())] || ''; } };
    }
    get childNodes() { return this._childNodes; }
    get firstChild() { return this._childNodes[0] || null; }
    get lastChild() { return this._childNodes[this._childNodes.length - 1] || null; }
    get nextSibling() {
        if (!this.parentNode) return null;
        const a = this.parentNode._childNodes, i = a.indexOf(this);
        return i >= 0 ? (a[i + 1] || null) : null;
    }
    get previousSibling() {
        if (!this.parentNode) return null;
        const a = this.parentNode._childNodes, i = a.indexOf(this);
        return i > 0 ? a[i - 1] : null;
    }
    get children() { return this._childNodes.filter(n => n.nodeType === 1); }
    appendChild(node) {
        if (!node) return node;
        if (node.nodeType === 11) {
            const kids = node._childNodes.slice();
            for (const k of kids) this.appendChild(k);
            return node;
        }
        if (node.parentNode) node.parentNode.removeChild(node);
        node.parentNode = this;
        if (!node.ownerDocument && this.nodeType === 9) node.ownerDocument = this;
        else if (!node.ownerDocument) node.ownerDocument = this.ownerDocument;
        this._childNodes.push(node);
        return node;
    }
    insertBefore(node, ref) {
        if (!node) return node;
        if (node.nodeType === 11) {
            const kids = node._childNodes.slice();
            let anchor = ref || null;
            for (const k of kids) { this.insertBefore(k, anchor); }
            return node;
        }
        if (ref === node) return node;
        if (node.parentNode) node.parentNode.removeChild(node);
        let idx = ref ? this._childNodes.indexOf(ref) : -1;
        if (idx < 0) idx = this._childNodes.length;
        node.parentNode = this;
        if (!node.ownerDocument) node.ownerDocument = this.nodeType === 9 ? this : this.ownerDocument;
        this._childNodes.splice(idx, 0, node);
        return node;
    }
    removeChild(node) {
        const idx = this._childNodes.indexOf(node);
        if (idx !== -1) this._childNodes.splice(idx, 1);
        node.parentNode = null;
        return node;
    }
    replaceChild(newNode, oldNode) {
        this.insertBefore(newNode, oldNode);
        this.removeChild(oldNode);
        return oldNode;
    }
    contains(other) {
        let cur = other;
        while (cur) { if (cur === this) return true; cur = cur.parentNode; }
        return false;
    }
    addEventListener(type, fn, capture) {
        this._listeners.push({ type, fn, capture: !!capture });
    }
    removeEventListener(type, fn) {
        this._listeners = this._listeners.filter(l => !(l.type === type && l.fn === fn));
    }
}

class MText extends MNode {
    constructor(doc, text) { super(doc, 3); this.nodeValue = String(text || ''); }
    get textContent() { return this.nodeValue; }
    set textContent(v) { this.nodeValue = String(v === undefined ? '' : v); }
    get nodeName() { return '#text'; }
    cloneNode() { return new MText(this.ownerDocument, this.nodeValue); }
}

class MFragment extends MNode {
    constructor(doc) { super(doc, 11); }
    get textContent() { return this._childNodes.map(n => n.textContent || '').join(''); }
    cloneNode(deep) { const f = new MFragment(this.ownerDocument); if (deep) for (const c of this._childNodes) f.appendChild(c.cloneNode(true)); return f; }
}

function camelize(s) { return String(s).replace(/-([a-z])/g, (_, c) => c.toUpperCase()); }

class MElement extends MNode {
    constructor(doc, tagName) {
        super(doc, 1);
        this.tagName = String(tagName || 'div').toUpperCase();
        this._attrs = Object.create(null);
        this.value = '';
        this.checked = false;
        this.disabled = false;
        this.selected = false;
        this.scrollTop = 0;
        this.scrollLeft = 0;
        this.scrollHeight = 200;
        this.clientHeight = 200;
        this.clientWidth = 700;
        this._hidden = false;
        this.dataset = new Proxy({}, {
            get: (t, prop) => this.getAttribute('data-' + kebab(String(prop))),
            set: (t, prop, val) => { this.setAttribute('data-' + kebab(String(prop)), String(val)); return true; }
        });
        const el = this;
        this.classList = {
            add(...names) { const s = new Set(String(el.className || '').split(/\s+/).filter(Boolean)); names.forEach(n => s.add(n)); el.className = Array.from(s).join(' '); },
            remove(...names) { const rm = new Set(names); el.className = String(el.className || '').split(/\s+/).filter(c => c && !rm.has(c)).join(' '); },
            contains(n) { return String(el.className || '').split(/\s+/).indexOf(n) !== -1; },
            toggle(n, force) { const on = force === undefined ? !this.contains(n) : !!force; if (on) this.add(n); else this.remove(n); return on; }
        };
    }
    get nodeName() { return this.tagName; }
    get id() { return this._attrs.id || ''; }
    set id(v) { this._attrs.id = String(v); }
    get className() { return this._attrs['class'] || ''; }
    set className(v) { this._attrs['class'] = String(v); }
    get hidden() { return this._hidden || Object.prototype.hasOwnProperty.call(this._attrs, 'hidden'); }
    set hidden(v) {
        this._hidden = !!v;
        if (v) this._attrs.hidden = ''; else delete this._attrs.hidden;
    }
    get type() { return (this._attrs.type || (this.tagName === 'INPUT' ? 'text' : '')).toLowerCase(); }
    set type(v) { this._attrs.type = String(v); }
    get options() { return this.tagName === 'SELECT' ? this.getElementsByTagName('option') : []; }
    get selectedIndex() {
        const opts = this.options;
        for (let i = 0; i < opts.length; i++) if (opts[i].value === this.value || opts[i].selected) return i;
        return opts.length ? 0 : -1;
    }
    get textContent() { return this._childNodes.map(n => n.textContent || '').join(''); }
    set textContent(v) {
        for (const c of this._childNodes) c.parentNode = null;
        this._childNodes = [];
        if (v !== '' && v !== null && v !== undefined) this.appendChild(new MText(this.ownerDocument, String(v)));
    }
    get innerHTML() {
        return this._childNodes.map(n => serializeNode(n)).join('');
    }
    set innerHTML(html) {
        for (const c of this._childNodes) c.parentNode = null;
        this._childNodes = [];
        const frag = parseHTMLFragment(this.ownerDocument, String(html === undefined ? '' : html));
        for (const c of frag._childNodes.slice()) this.appendChild(c);
    }
    get outerHTML() { return serializeNode(this); }
    setAttribute(name, val) {
        name = String(name).toLowerCase();
        val = String(val);
        this._attrs[name] = val;
        if (name === 'hidden') this._hidden = true;
        if (name === 'value' && this.tagName !== 'OPTION') this.value = val;
        if (name === 'checked') this.checked = true;
        if (name === 'selected') this.selected = true;
        if (name === 'style') this.style = parseStyleText(val, this.style);
    }
    getAttribute(name) {
        name = String(name).toLowerCase();
        return Object.prototype.hasOwnProperty.call(this._attrs, name) ? this._attrs[name] : null;
    }
    hasAttribute(name) { return this.getAttribute(name) !== null; }
    removeAttribute(name) {
        name = String(name).toLowerCase();
        delete this._attrs[name];
        if (name === 'hidden') this._hidden = false;
    }
    appendChild(node) {
        super.appendChild(node);
        if (this.tagName === 'SELECT' && node.nodeType === 1 && node.tagName === 'OPTION' && this.value === '' && node.selected) this.value = node.value;
        return node;
    }
    querySelectorAll(selector) { return querySelectorAllIn(this, selector, false); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    getElementsByTagName(tag) {
        const out = [];
        const t = String(tag).toUpperCase();
        walk(this, n => { if (n !== this && n.nodeType === 1 && (t === '*' || n.tagName === t)) out.push(n); });
        return out;
    }
    matches(selector) { return matchesSelector(el(this), selector); }
    msMatchesSelector(selector) { return matchesSelector(el(this), selector); }
    focus() {
        if (isElementDisplayed(this)) {
            const doc = this.ownerDocument;
            if (doc) doc.activeElement = this;
        }
    }
    blur() { const doc = this.ownerDocument; if (doc && doc.activeElement === this) doc.activeElement = doc.body; }
    click() {
        if (this.disabled) return;
        if (this.tagName === 'INPUT' && this.type === 'checkbox') this.checked = !this.checked;
        dispatchMiniEvent(this, { type: 'click', bubbles: true, cancelable: true });
    }
    scrollIntoView() { this._scrolledIntoView = (this._scrolledIntoView || 0) + 1; }
    getBoundingClientRect() {
        if (!isElementDisplayed(this)) return { top: 0, left: 0, right: 0, bottom: 0, width: 0, height: 0, x: 0, y: 0 };
        const w = parseInt(this.style.width || this.getAttribute('width') || '600', 10) || 600;
        const h = parseInt(this.style.height || '32', 10) || 32;
        return { top: 10, left: 10, x: 10, y: 10, right: 10 + w, bottom: 10 + h, width: w, height: h };
    }
    getClientRects() { return isElementDisplayed(this) ? [this.getBoundingClientRect()] : []; }
    cloneNode(deep) {
        const copy = new MElement(this.ownerDocument, this.tagName);
        for (const k in this._attrs) copy.setAttribute(k, this._attrs[k]);
        copy.value = this.value;
        copy.checked = this.checked;
        if (deep) for (const c of this._childNodes) copy.appendChild(c.cloneNode(true));
        return copy;
    }
}
function el(e) { return e; }
function parseStyleText(text, target) {
    const st = target || {};
    for (const part of String(text || '').split(';')) {
        const idx = part.indexOf(':');
        if (idx === -1) continue;
        const k = part.slice(0, idx).trim();
        const v = part.slice(idx + 1).trim();
        if (k) st[camelize(k)] = v;
    }
    return st;
}
function serializeNode(node) {
    if (node.nodeType === 3) return encodeEntities(node.nodeValue).replace(/&amp;#(\d+);/g, '&#$1;');
    if (node.nodeType === 11) return node._childNodes.map(serializeNode).join('');
    if (node.nodeType !== 1) return '';
    const tag = node.tagName.toLowerCase();
    let attrs = '';
    for (const k in node._attrs) attrs += ' ' + k + '="' + encodeEntities(node._attrs[k]) + '"';
    if (!VOID_TAGS.has(tag)) {
        const inner = RAW_TEXT_TAGS.has(tag) ? node._childNodes.map(c => c.nodeValue || c.textContent || '').join('') : node.innerHTML;
        return '<' + tag + attrs + '>' + inner + '</' + tag + '>';
    }
    return '<' + tag + attrs + '>';
}

function walk(root, fn) {
    fn(root);
    for (const c of root._childNodes || []) walk(c, fn);
}

function splitSelectorGroups(sel) {
    const groups = [];
    let cur = '', depth = 0, quote = null;
    const s = String(sel || '');
    for (let i = 0; i < s.length; i++) {
        const ch = s[i];
        if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
        if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
        if (ch === '[' || ch === '(') depth++;
        if (ch === ']' || ch === ')') depth--;
        if (ch === ',' && depth === 0) { if (cur.trim()) groups.push(cur.trim()); cur = ''; continue; }
        cur += ch;
    }
    if (cur.trim()) groups.push(cur.trim());
    return groups;
}

function tokenizeComplexSelector(sel) {
    const normalized = sel.trim().replace(/\s*>\s*/g, ' > ');
    const raw = [];
    let cur = '', depth = 0, quote = null;
    for (const ch of normalized) {
        if (quote) { cur += ch; if (ch === quote) quote = null; continue; }
        if (ch === '"' || ch === "'") { quote = ch; cur += ch; continue; }
        if (ch === '[' || ch === '(') depth++;
        if (ch === ']' || ch === ')') depth--;
        if (depth === 0 && /\s/.test(ch)) { if (cur) { raw.push(cur); cur = ''; } }
        else cur += ch;
    }
    if (cur) raw.push(cur);
    const steps = [];
    for (const t of raw) {
        if (t === '>') { if (steps.length) steps[steps.length - 1].nextComb = '>'; continue; }
        if (steps.length && !steps[steps.length - 1].nextComb) steps[steps.length - 1].nextComb = ' ';
        steps.push({ kind: 'compound', text: t });
    }
    return steps;
}

function matchCompound(elNode, compound) {
    if (!elNode || elNode.nodeType !== 1) return false;
    let s = compound;
    if (s.endsWith(':visible')) {
        if (!isElementDisplayed(elNode)) return false;
        s = s.slice(0, -8);
    }
    const tagM = /^[a-zA-Z][\w-]*|^\*/.exec(s);
    if (tagM) {
        if (tagM[0] !== '*' && elNode.tagName !== tagM[0].toUpperCase()) return false;
        s = s.slice(tagM[0].length);
    }
    const re = /#([\w-]+)|\.([\w-]+)|\[([^\]=\s~*^$]+)(?:([*~^$]?=)("([^"]*)"|'([^']*)'|[^\]]*))?\]/g;
    let m, matchedAnySpecial = false;
    while ((m = re.exec(s))) {
        matchedAnySpecial = true;
        if (m[1]) { if (elNode.id !== m[1]) return false; continue; }
        if (m[2]) {
            if (String(elNode.className || '').split(/\s+/).indexOf(m[2]) === -1) return false;
            continue;
        }
        const attrName = m[3];
        const val = elNode.getAttribute(attrName);
        if (val === null || val === undefined) return false;
        if (m[4]) {
            const op = m[4];
            const expected = String(m[5]).replace(/^["']|["']$/g, '');
            if (op === '=' && val !== expected) return false;
            if (op === '*=' && val.indexOf(expected) === -1) return false;
            if (op === '~=' && val.split(/\s+/).indexOf(expected) === -1) return false;
        }
    }
    if (!matchedAnySpecial && !tagM) return false;
    return true;
}

function matchSteps(elNode, steps, idx) {
    if (!matchCompound(elNode, steps[idx].text)) return false;
    if (idx === 0) return true;
    const comb = steps[idx - 1].nextComb || ' ';
    let anc = elNode.parentNode;
    if (comb === '>') return anc && anc.nodeType === 1 ? matchSteps(anc, steps, idx - 1) : false;
    while (anc && anc.nodeType !== 9) {
        if (anc.nodeType === 1 && matchSteps(anc, steps, idx - 1)) return true;
        anc = anc.parentNode;
    }
    return false;
}

function matchesSelector(elNode, selector) {
    if (!elNode || elNode.nodeType !== 1) return false;
    const groups = splitSelectorGroups(selector);
    for (const g of groups) {
        const steps = tokenizeComplexSelector(g);
        if (steps.length && matchSteps(elNode, steps, steps.length - 1)) return true;
    }
    return false;
}

function querySelectorAllIn(root, selector, includeRoot) {
    const out = [];
    walk(root, n => {
        if (n.nodeType !== 1) return;
        if (!includeRoot && n === root) return;
        if (matchesSelector(n, selector) && out.indexOf(n) === -1) out.push(n);
    });
    return out;
}

function parseHTMLFragment(doc, html) {
    const frag = new MFragment(doc);
    const stack = [frag];
    const lower = html.toLowerCase();
    let i = 0;
    while (i < html.length) {
        if (html[i] === '<') {
            if (html.slice(i, i + 4) === '<!--') {
                const endC = html.indexOf('-->', i + 4);
                i = endC === -1 ? html.length : endC + 3;
                continue;
            }
            if (html[i + 1] === '!' || html[i + 1] === '?') {
                const endB = html.indexOf('>', i + 2);
                i = endB === -1 ? html.length : endB + 1;
                continue;
            }
            if (html[i + 1] === '/') {
                const endC = html.indexOf('>', i + 2);
                const closeTag = html.slice(i + 2, endC === -1 ? html.length : endC).trim().toLowerCase();
                for (let s = stack.length - 1; s > 0; s--) {
                    if (stack[s].tagName.toLowerCase() === closeTag) { stack.length = s; break; }
                }
                i = endC === -1 ? html.length : endC + 1;
                continue;
            }
            const nameM = /^<([a-zA-Z][a-zA-Z0-9:-]*)/.exec(html.slice(i, i + 40));
            if (!nameM) {
                stack[stack.length - 1].appendChild(new MText(doc, '<'));
                i++;
                continue;
            }
            const tag = nameM[1].toLowerCase();
            let j = i + nameM[0].length;
            const attrs = [];
            let selfClosing = false;
            while (j < html.length) {
                while (j < html.length && /\s/.test(html[j])) j++;
                if (html[j] === '>') { j++; break; }
                if (html[j] === '/' && html[j + 1] === '>') { selfClosing = true; j += 2; break; }
                let aName = '';
                while (j < html.length && !/[\s=>/]/.test(html[j])) aName += html[j++];
                if (!aName) { j++; continue; }
                while (j < html.length && /\s/.test(html[j])) j++;
                let aVal = '';
                if (html[j] === '=') {
                    j++;
                    while (j < html.length && /\s/.test(html[j])) j++;
                    if (html[j] === '"' || html[j] === "'") {
                        const q = html[j++];
                        const endQ = html.indexOf(q, j);
                        aVal = html.slice(j, endQ === -1 ? html.length : endQ);
                        j = endQ === -1 ? html.length : endQ + 1;
                    } else {
                        while (j < html.length && !/[\s>]/.test(html[j])) aVal += html[j++];
                    }
                }
                attrs.push([aName.toLowerCase(), decodeEntities(aVal)]);
            }
            // Implicitly close sibling row/cell/option elements.
            const topName = stack[stack.length - 1].tagName ? stack[stack.length - 1].tagName.toLowerCase() : '';
            if (tag === 'tr' && topName === 'tr') stack.pop();
            if ((tag === 'td' || tag === 'th') && (topName === 'td' || topName === 'th')) stack.pop();
            if (tag === 'option' && topName === 'option') stack.pop();
            const elNode = new MElement(doc, tag);
            for (const [k, v] of attrs) elNode.setAttribute(k, v);
            stack[stack.length - 1].appendChild(elNode);
            if (RAW_TEXT_TAGS.has(tag) && !selfClosing) {
                const closeIdx = lower.indexOf('</' + tag, j);
                const rawEnd = closeIdx === -1 ? html.length : closeIdx;
                const rawText = html.slice(j, rawEnd);
                if (rawText) elNode.appendChild(new MText(doc, rawText));
                const gt = html.indexOf('>', rawEnd);
                i = gt === -1 ? html.length : gt + 1;
            } else {
                if (!selfClosing && !VOID_TAGS.has(tag)) stack.push(elNode);
                i = j;
            }
            continue;
        }
        let nextLt = html.indexOf('<', i);
        if (nextLt === -1) nextLt = html.length;
        const txt = decodeEntities(html.slice(i, nextLt));
        if (txt) stack[stack.length - 1].appendChild(new MText(doc, txt));
        i = nextLt;
    }
    return frag;
}

function dispatchMiniEvent(target, init) {
    const doc = target.nodeType === 9 ? target : target.ownerDocument;
    const win = doc && doc.defaultView;
    const ev = {
        type: init.type,
        bubbles: init.bubbles !== false,
        cancelable: init.cancelable !== false,
        defaultPrevented: false,
        shiftKey: !!init.shiftKey,
        target,
        currentTarget: null,
        _stopped: false,
        _immediateStopped: false,
        preventDefault() { if (this.cancelable !== false) this.defaultPrevented = true; },
        stopPropagation() { this._stopped = true; },
        stopImmediatePropagation() { this._stopped = true; this._immediateStopped = true; }
    };
    const chain = [];
    let cur = target;
    while (cur) { chain.push(cur); cur = cur.parentNode || (cur.nodeType === 9 && win ? win : null); }
    const invokeOn = (node, phase) => {
        ev.currentTarget = node;
        ev._immediateStopped = false;
        const listeners = (node._listeners || []).filter(l => l.type === ev.type && (phase === 'capture' ? l.capture : !l.capture));
        for (const l of listeners) {
            l.fn.call(node, ev);
            if (ev._immediateStopped) break;
        }
        if (phase !== 'capture' && typeof node['on' + ev.type] === 'function' && !ev._immediateStopped) {
            try { node['on' + ev.type].call(node, ev); } catch (_) {}
        }
    };
    for (let i = chain.length - 1; i >= 0 && !ev._stopped; i--) invokeOn(chain[i], 'capture');
    if (!ev._stopped) invokeOn(target, 'atTargetBubble');
    if (ev.bubbles) {
        for (let i = 1; i < chain.length && !ev._stopped; i++) invokeOn(chain[i], 'bubble');
    }
    return ev;
}

class MDocument extends MNode {
    constructor(win) {
        super(null, 9);
        this.ownerDocument = this;
        this.defaultView = win || null;
        this._isMiniDom = true;
        this._realBrowser = false;
        this.hidden = false;
        this.visibilityState = 'visible';
        this.documentElement = new MElement(this, 'html');
        this.head = new MElement(this, 'head');
        this.body = new MElement(this, 'body');
        this.documentElement.appendChild(this.head);
        this.documentElement.appendChild(this.body);
        this._childNodes = [this.documentElement];
        this.documentElement.parentNode = this;
        this.activeElement = this.body;
    }
    createElement(tag) { return new MElement(this, tag); }
    createTextNode(t) { return new MText(this, t); }
    createDocumentFragment() { return new MFragment(this); }
    createRange() {
        const doc = this;
        return { createContextualFragment(html) { return parseHTMLFragment(doc, html); } };
    }
    getElementById(id) {
        id = String(id);
        if (!this._idCache) this._idCache = Object.create(null);
        const cached = this._idCache[id];
        if (cached && this.documentElement.contains(cached) && cached.id === id) return cached;
        let found = null;
        walk(this.documentElement, n => {
            if (n.nodeType !== 1 || !n.id) return;
            this._idCache[n.id] = n;
            if (n.id === id) found = n;
        });
        return found;
    }
    querySelectorAll(selector) { return querySelectorAllIn(this.documentElement, selector, true); }
    querySelector(selector) { return this.querySelectorAll(selector)[0] || null; }
    getElementsByTagName(tag) { return this.documentElement.getElementsByTagName(tag); }
    dispatchEvent(ev) { return dispatchMiniEvent(this, { ...ev, type: ev.type, bubbles: ev.bubbles !== false }); }
}

function createFakeScheduler() {
    let now = 0, seq = 1;
    const tasks = new Map();
    function setTimeoutFn(fn, delay) {
        const id = seq++;
        tasks.set(id, { id, time: now + Math.max(0, Number(delay) || 0), fn, repeat: 0 });
        return id;
    }
    function clearTimeoutFn(id) { tasks.delete(id); }
    function setIntervalFn(fn, delay) {
        const id = seq++;
        tasks.set(id, { id, time: now + Math.max(1, Number(delay) || 1), fn, repeat: Math.max(1, Number(delay) || 1) });
        return id;
    }
    function clearIntervalFn(id) { tasks.delete(id); }
    function stepTo(targetTime) {
        let guard = 0;
        while (guard++ < 10000) {
            let next = null;
            for (const t of tasks.values()) if (t.time <= targetTime && (!next || t.time < next.time || (t.time === next.time && t.id < next.id))) next = t;
            if (!next) break;
            now = next.time;
            if (next.repeat) next.time += next.repeat;
            else tasks.delete(next.id);
            next.fn();
        }
        now = targetTime;
    }
    return {
        setTimeout: setTimeoutFn, clearTimeout: clearTimeoutFn,
        setInterval: setIntervalFn, clearInterval: clearIntervalFn,
        now: () => now,
        advance(ms) { stepTo(now + ms); },
        pendingCount() { return tasks.size; },
        pendingTasks() { return Array.from(tasks.values()).map(t => ({ id: t.id, delay: t.time - now, repeat: !!t.repeat })); }
    };
}

function createMiniWindow(options = {}) {
    const scheduler = options.scheduler || createFakeScheduler();
    const win = {
        scheduler,
        innerWidth: options.innerWidth || 1280,
        innerHeight: options.innerHeight || 900,
        scrollX: 0, scrollY: 0,
        location: null,
        _listeners: [],
        setTimeout: scheduler.setTimeout, clearTimeout: scheduler.clearTimeout,
        setInterval: scheduler.setInterval, clearInterval: scheduler.clearInterval,
        getComputedStyle(elNode) {
            const cls = ' ' + String((elNode && elNode.className) || '') + ' ';
            const cssHiddenDisplay = cls.indexOf(' content_status ') !== -1 || cls.indexOf(' contentM_qis ') !== -1;
            const cssHiddenVis = cls.indexOf(' fancyss_qis ') !== -1 || cls.indexOf(' content_status_ext ') !== -1;
            return {
                display: elNode.style && elNode.style.display ? elNode.style.display : (cssHiddenDisplay ? 'none' : (elNode.tagName === 'TR' ? 'table-row' : (elNode.tagName === 'TD' || elNode.tagName === 'TH' ? 'table-cell' : 'block'))),
                visibility: elNode.style && elNode.style.visibility ? elNode.style.visibility : (cssHiddenVis ? 'hidden' : 'visible')
            };
        },
        scrollTo(x, y) {
            if (typeof x === 'object') { win.scrollX = x.left || 0; win.scrollY = x.top || 0; }
            else { win.scrollX = Number(x) || 0; win.scrollY = Number(y) || 0; }
        },
        addEventListener(type, fn, cap) { win._listeners.push({ type, fn, capture: !!cap }); },
        removeEventListener(type, fn) { win._listeners = win._listeners.filter(l => !(l.type === type && l.fn === fn)); },
        atob(s) { return Buffer.from(String(s), 'base64').toString('binary'); },
        btoa(s) { return Buffer.from(String(s), 'binary').toString('base64'); },
        alert() {}
    };
    const loc = {
        _hash: options.hash || '', pathname: '/Module_shadowsocks.asp', search: options.search || '', protocol: 'http:', hostname: 'router.test', origin: 'http://router.test',
        get hash() { return this._hash; },
        set hash(v) {
            let h = String(v || '');
            if (h && h.charAt(0) !== '#') h = '#' + h;
            const old = this._hash;
            this._hash = h;
            if (old !== h) win.__onLocationHashChanged && win.__onLocationHashChanged(old);
        },
        toString() { return this.origin + this.pathname + this.search + this._hash; }
    };
    win.location = loc;
    const doc = new MDocument(win);
    win.document = doc;
    doc.addEventListener = MNode.prototype.addEventListener.bind(doc);
    doc.removeEventListener = MNode.prototype.removeEventListener.bind(doc);

    const history = {
        entries: [loc._hash], index: 0,
        get length() { return this.entries.length; },
        pushState(st, title, url) {
            const h = url === undefined || url === null ? loc._hash : String(url);
            const hashPart = h.slice(h.indexOf('#') === -1 ? h.length : h.indexOf('#'));
            loc._hash = hashPart;
            this.entries = this.entries.slice(0, this.index + 1);
            this.entries.push(hashPart);
            this.index = this.entries.length - 1;
        },
        replaceState(st, title, url) {
            const h = url === undefined || url === null ? loc._hash : String(url);
            const hashPart = h.slice(h.indexOf('#') === -1 ? h.length : h.indexOf('#'));
            loc._hash = hashPart;
            this.entries[this.index] = hashPart;
        },
        back() { this.go(-1); },
        forward() { this.go(1); },
        go(delta) {
            const next = this.index + delta;
            if (next < 0 || next >= this.entries.length) return;
            const oldHash = loc._hash;
            this.index = next;
            loc._hash = this.entries[this.index];
            const pop = { type: 'popstate', state: null, bubbles: false, preventDefault() {}, stopPropagation() {} };
            for (const l of win._listeners.filter(x => x.type === 'popstate')) l.fn(pop);
            if (oldHash !== loc._hash) {
                const hc = { type: 'hashchange', bubbles: false, preventDefault() {}, stopPropagation() {} };
                for (const l of win._listeners.filter(x => x.type === 'hashchange')) l.fn(hc);
            }
        }
    };
    win.history = history;
    win.__onLocationHashChanged = function(oldHash) {
        // Direct location.hash assignment creates a history entry like a browser navigation.
        const last = history.entries[history.index];
        if (last !== loc._hash) {
            history.entries = history.entries.slice(0, history.index + 1);
            history.entries.push(loc._hash);
            history.index = history.entries.length - 1;
        }
        for (const l of win._listeners.filter(x => x.type === 'hashchange')) l.fn({ type: 'hashchange', oldURL: oldHash, newURL: loc._hash, bubbles: false });
    };
    win.Event = function(type, init) { return { type, bubbles: !(init && init.bubbles === false), cancelable: true, preventDefault() { this.defaultPrevented = true; }, stopPropagation() {} }; };
    return { win, doc, scheduler, history };
}

function buildLegacyDomFromAsp(aspText, doc, $, vmCtx) {
    // Extract the body markup of FormTitle and turn inline .forms scripts into real DOM rows via ss-menu.js.
    const formTitleIdx = aspText.indexOf('<table width="760px"');
    const startIdx = aspText.lastIndexOf('<table class="content"', formTitleIdx);
    const bodySlice = aspText.slice(startIdx);
    const bodyFrag = parseHTMLFragment(doc, bodySlice);
    for (const c of bodyFrag._childNodes.slice()) doc.body.appendChild(c);
    // Execute inline table scripts using real ss-menu.js createFormFields + forms plugin.
    const scripts = doc.body.getElementsByTagName('script');
    const toRun = scripts.slice().filter(s => {
        const src = s.getAttribute('src') || '';
        return !src && s.textContent && s.textContent.trim();
    });
    for (const sc of toRun) {
        let code = sc.textContent.replace(/<%[^%]*%>/g, 'test');
        // Skip scripts that belong to unrelated non-form popups only when they fail; run all form scripts.
        try { vm.runInContext(code, vmCtx); } catch (_) {}
    }
}

module.exports = {
    isElementDisplayed, createJQueryLite,
    MiniDocument: MDocument, MElement, MText, createMiniWindow, createFakeScheduler,
    parseHTMLFragment, serializeNode, matchesSelector, buildLegacyDomFromAsp
};
