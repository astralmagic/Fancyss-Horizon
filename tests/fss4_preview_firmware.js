// Browser test-only router firmware shims. Served from tests/ by the local test server, never packaged.
(function () {
    'use strict';
    window.__fssPageErrors = [];
    window.addEventListener('error', function (e) {
        window.__fssPageErrors.push(String(e && (e.message || (e.error && e.error.stack)) || e));
    });
    window.nvram = window.nvram || {};
    window.isArray = Array.isArray;
    window.showhide = function (id, show) { var el = typeof id === 'string' ? document.getElementById(id) : id; if (el) el.style.display = show ? '' : 'none'; };
    window.is_function = function (v) { return typeof v === 'function'; };
    window.tabtitle = [''];
    window.tablink = [''];
    window.show_menu = function (hook) {
        if (typeof hook === 'function') hook();
        var m = document.getElementById('mainMenu');
        if (m) m.innerHTML = '<div style="padding:10px;color:#9cc4ff;font-size:13px;">软件中心 / 科学上网</div>';
        var s = document.getElementById('subMenu');
        if (s) s.innerHTML = '';
    };
    function b64Encode(str) {
        return btoa(unescape(encodeURIComponent(String(str || ''))));
    }
    function b64Decode(str) {
        try {
            var clean = String(str || '').replace(/\s+/g, '');
            if (!clean || !/^[A-Za-z0-9+/=_-]+$/.test(clean)) return String(str || '');
            return decodeURIComponent(escape(atob(clean)));
        } catch (_) { return String(str || ''); }
    }
    window.Base64 = { encode: b64Encode, decode: b64Decode };
    window.htmlEscape = window.htmlEscape || function (s) {
        return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    };
    window.validator = new Proxy({ checkAll: function () { return true; } }, {
        get: function (t, k) { return Object.prototype.hasOwnProperty.call(t, k) ? t[k] : function () { return true; }; }
    });
    window.clientList = {};
    window.client_function = window.client_function || {};
    window.tableApi = {
        genFullScreen: function () {
            return '<div class="fullScreen" style="position:fixed;top:0;left:0;right:0;bottom:0;background:rgba(0,0,0,.6);z-index:140;"></div>';
        },
        removeElement: function (cls) {
            var nodes = document.querySelectorAll('.' + cls);
            for (var i = 0; i < nodes.length; i++) if (nodes[i].parentNode) nodes[i].parentNode.removeChild(nodes[i]);
        }
    };
    window.QRCode = function (el, opts) {
        if (!el) return;
        var box = document.createElement('div');
        box.style.cssText = 'width:' + (opts && opts.width || 180) + 'px;height:' + (opts && opts.height || 180) + 'px;background:#fff;color:#111;border:8px solid #fff;font-size:11px;word-break:break-all;box-sizing:border-box;';
        box.textContent = 'QR-CODE ' + String(opts && opts.text || '').slice(0, 48);
        el.appendChild(box);
    };
    window.QRCode.CorrectLevel = { H: 2 };
    window.require = function (deps, cb) { if (typeof cb === 'function') cb(); };

    if (window.$ && window.$.fn && !window.$.fn.tableDnD) window.$.fn.tableDnD = function () { return this; };
    var layerSeq = 1;
    var layerRegistry = {};
    function focusables(root) {
        var list = root.querySelectorAll('button, a[href], input, select, textarea, [tabindex]');
        var out = [];
        for (var i = 0; i < list.length; i++) {
            var el = list[i];
            if (el.disabled || el.getAttribute('tabindex') === '-1') continue;
            out.push(el);
        }
        return out;
    }
    var layer = {
        open: function (opts) {
            opts = opts || {};
            var idx = layerSeq++;
            var el = document.createElement('div');
            el.id = 'layui-layer' + idx;
            el.className = 'layui-layer';
            el.setAttribute('data-layer-index', String(idx));
            el.style.cssText = 'position:fixed;left:50%;top:10vh;transform:translateX(-50%);width:min(680px,calc(100vw - 24px));max-height:82vh;overflow:auto;background:#1d2733;color:#fff;border:1px solid #6b8fb8;border-radius:8px;z-index:' + (1000 + idx) + ';box-shadow:0 12px 40px rgba(0,0,0,.6);';
            el.innerHTML =
                '<div class="layui-layer-title" style="padding:10px 14px;font-weight:700;border-bottom:1px solid #3a4b5e;"></div>' +
                '<div class="layui-layer-content" style="padding:12px 14px;"></div>' +
                '<div class="layui-layer-btn" style="padding:10px;text-align:center;"></div>' +
                '<a class="layui-layer-close" href="javascript:;" style="position:absolute;right:10px;top:8px;color:#fff;">×</a>';
            el.querySelector('.layui-layer-title').textContent = opts.title === false || opts.title == null ? '' : String(opts.title);
            var contentBox = el.querySelector('.layui-layer-content');
            if (Array.isArray(opts.content)) contentBox.textContent = 'Iframe: ' + opts.content[0];
            else if (typeof opts.content === 'string') contentBox.innerHTML = opts.content;
            else if (opts.content && opts.content.nodeType === 1) contentBox.appendChild(opts.content);
            var btnBox = el.querySelector('.layui-layer-btn');
            var btns = Array.isArray(opts.btn) ? opts.btn : [];
            btns.forEach(function (label, bi) {
                var a = document.createElement('a');
                a.href = 'javascript:;';
                a.className = 'layui-layer-btn' + bi;
                a.textContent = label;
                a.style.cssText = 'display:inline-block;margin:0 5px;padding:6px 12px;background:#2b6cb0;color:#fff;border-radius:4px;text-decoration:none;';
                a.addEventListener('click', function (ev) {
                    ev.preventDefault();
                    var cb = bi === 0 ? (opts.yes || opts.btn1) : (bi === 1 ? opts.btn2 : (bi === 2 ? opts.btn3 : null));
                    var ret;
                    if (cb) ret = cb(idx, el);
                    if (ret !== false) layer.close(idx);
                });
                btnBox.appendChild(a);
            });
            el.querySelector('.layui-layer-close').addEventListener('click', function (ev) {
                ev.preventDefault();
                var ret = opts.cancel ? opts.cancel(idx, el) : undefined;
                if (ret !== false) layer.close(idx);
            });
            document.body.appendChild(el);
            layerRegistry[idx] = { el: el, opts: opts };
            if (typeof opts.success === 'function') {
                try { opts.success(el, idx); } catch (_) {}
            }
            return idx;
        },
        close: function (idx) {
            var rec = layerRegistry[idx];
            if (!rec) {
                var el0 = document.getElementById('layui-layer' + idx);
                if (el0) el0.parentNode.removeChild(el0);
                return;
            }
            delete layerRegistry[idx];
            if (rec.el.parentNode) rec.el.parentNode.removeChild(rec.el);
            if (typeof rec.opts.end === 'function') {
                try { rec.opts.end(); } catch (_) {}
            }
        },
        closeAll: function () { Object.keys(layerRegistry).forEach(function (k) { layer.close(Number(k)); }); },
        msg: function (text) {
            var el = document.createElement('div');
            el.className = 'layui-layer layui-layer-msg';
            el.textContent = String(text || '');
            el.style.cssText = 'position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:rgba(20,30,40,.95);color:#fff;padding:8px 14px;border-radius:6px;z-index:2000;max-width:90vw;';
            document.body.appendChild(el);
            setTimeout(function () { if (el.parentNode) el.parentNode.removeChild(el); }, 1600);
            return layerSeq++;
        },
        confirm: function (msg, opts, yes, no) {
            return layer.open({ title: (opts && opts.title) || '确认', content: msg, btn: ['确定', '取消'], yes: function (i) { if (yes) yes(i); }, btn2: function (i) { if (no) no(i); } });
        },
        tips: function () { return 0; },
        style: function (idx, obj) { var el = document.getElementById('layui-layer' + idx); if (el && obj) { for (var k in obj) el.style[k] = obj[k]; } }
    };
    window.layer = layer;
})();
