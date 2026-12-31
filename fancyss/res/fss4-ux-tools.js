/* Search, built-in collections, read-only defaults/WebRTC and scoped display preferences. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var e=u.el, w=u.win, nav=w.Fss4Nav, s=u.state;
        var searchText='', libraryText='', usedOnly=false, policy='', helpLimit=30;
        function external(name,href) {
            return e('a',{class:'ghost',href:href,target:'_blank',rel:'noopener noreferrer'},name+' ↗');
        }
        function searchBox(initial, title, update) {
            var input=u.input(initial,null,{id:'ux-search-'+u.route(),type:'search','aria-label':title,placeholder:title,
                oninput:function(){update(input.value);}});
            return u.row(input,u.btn('清空',function(){ input.value='';update('');input.focus(); },'sm'));
        }
        function folded(value){return String(value || '').toLowerCase().replace(/\s+/g,'');}
        function help() {
            var results=e('div',{class:'stack'}), repo='https://github.com/astralmagic/Fancyss-Horizon';
            if (u.params().q) searchText=u.params().q;
            function redraw(){
                var seen=Object.create(null), matches=[], term=folded(searchText);
                function add(page,text,field,full) {
                    if (!page || !text || seen[page.hash+'/'+field]) return;
                    seen[page.hash+'/'+field]=true;
                    matches.push(u.row(e('div',{},e('strong',{},text),
                        e('div',{class:'sub'},page.title,' · ',full?'仅 Full 支持':'Full / Lite')),
                        u.link(full && u.lite?'查看限制':'前往',page.hash,field?{field:field}:{})));
                }
                nav.PAGES.forEach(function(p){
                    if (!term || folded(p.title).indexOf(term)>=0) add(p,p.title,'',false);
                });
                if (term) {
                    nav.searchHelp(searchText,{edition:u.lite?'lite':'full'}).forEach(function(r){
                        add(nav.PAGE_BY_ID[r.pageId],r.label || r.title,r.fieldId || '',r.availability==='limited');
                    });
                    s.catalog.forEach(function(f){
                        var page=nav.PAGE_BY_HASH[f.p];
                        if (folded([f.n,f.old,f.raw,(f.alias || []).join(' '),page.title].join(' ')).indexOf(term)<0) return;
                        add(page,f.n,/^[a-zA-Z0-9_]+$/.test(f.raw) ? f.raw : '',f.full);
                    });
                }
                results.textContent='';
                results.appendChild(matches.length ? u.stack(e('small',{'aria-live':'polite'},matches.length+' 个结果'),
                    u.box(u.stack(matches.slice(0,helpLimit))),matches.length>helpLimit ?
                        u.btn('显示更多',function(){helpLimit+=30;redraw();},'link'):null) :
                    u.note('未找到对应功能，请换用旧名称或清空搜索查看目录。'));
            }
            redraw();
            return u.stack(u.top('使用帮助','',u.link('返回概览','home')),
                searchBox(searchText,'查找功能',function(v){searchText=v;helpLimit=30;redraw();}),results,
                u.box(u.stack(e('h3',{},'默认出口'),
                    e('p',{},'单节点模式使用当前节点。分流模式统一出口后，插件代理请求随未命中出口。'),
                    u.row(u.link('查看规则','rules'),u.link('版本与规则','update')))),
                u.tools(external('版本说明',repo+'/releases'),external('更新日志',repo+'/blob/next/4.0/Changelog.txt'),
                    external('插件帮助',repo),s.openSecureConnection ? u.btn('安全连接',s.openSecureConnection,'ghost') : null,
                    u.compat('home',null,'进入兼容管理','ghost'),
                    e('a',{href:'/Module_Softcenter.asp',class:'ghost'},'返回软件中心')));
        }
        function library() {
            var api=w.Fss4ShuntRules, raw=w.SHUNT_PRESET_MANIFEST;
            if (!api || !Array.isArray(raw) || !raw.length) return u.stack(u.top('内置合集','无法读取内置规则清单'),u.link('核对资源','update'));
            var built=api.normalizeBuiltInManifest(raw), model=s.pathModel(), entries=built.items;
            var valid=built.count===raw.length && Object.keys(built.byId).length===built.count && entries.every(function(item){
                return item.id && item.label && ['proxy','direct','neutral'].indexOf(item.policy)>=0 &&
                    item.manifestCounts && item.manifestCounts.total>0;
            });
            var actions={direct:'建议直连',proxy:'建议代理',neutral:'需要选择动作'};
            function refs(id){return model.rules.filter(function(r){return r.preset===id;});}
            var list=e('div',{class:'stack'});
            function paint(){
                list.textContent='';
                var matches=api.searchBuiltInPresets(entries,libraryText).filter(function(item){
                    return (!policy || item.policy===policy) && (!usedOnly || refs(item.id).length);
                });
                list.appendChild(e('small',{'aria-live':'polite'},'显示 '+matches.length+' / '+entries.length+' 组'));
                if (!matches.length) list.appendChild(u.note('无匹配结果，请清空搜索或调整筛选。'));
                matches.forEach(function(item){
                    var count=refs(item.id).length;
                    var action = count ?
                        u.btn('定位规则', function(){u.go('rules',{preset:item.id});}, 'sm link',
                            {id:'ux-library-'+item.id, 'aria-label':'定位规则 '+item.label}) :
                        u.btn('添加规则',function(){s.addRule(item.id);},'sm ghost',
                            {id:'ux-library-'+item.id, 'aria-label':'添加规则 '+item.label,disabled:!valid || !s.addRule});
                    list.appendChild(u.box(u.stack(u.row(e('strong',{},item.label),u.tag(actions[item.policy]),action),
                        e('div',{class:'sub'},item.description),
                        u.row(e('small',{},'域名 '+item.manifestCounts.site+' · IP '+item.manifestCounts.ip+' · 引用 '+count),
                            e('small',{},'随包 · '+(built.version && built.version!=='bundled' ? built.version : u.saved('ss_basic_version_local','当前版本')))))));
                });
            }
            paint();
            return u.stack(u.top('内置合集','',u.link('定制规则','custom')),
                !valid ? u.note('清单不完整，请核对资源版本。','warn') : null,
                searchBox(libraryText,'搜索名称、别名或说明',function(v){libraryText=v;paint();}),
                u.grid(u.select([['','全部动作'],['proxy','建议代理'],['direct','建议直连'],['neutral','中性合集']],policy,
                    function(v){policy=v;paint();},{'aria-label':'推荐动作'}),u.toggle('只看已用',usedOnly,function(v){usedOnly=v;paint();})),list);
        }
        function defaults() {
            var profiles=!!String(u.saved('ss_subprof_ids','')).trim(), omit=['ss_online_links'];
            var schedule=['ss_basic_node_update','ss_basic_node_update_day','ss_basic_node_update_hr'];
            if (profiles) omit=omit.concat(schedule);
            var edits=u.items().filter(function(x){return x.page==='defaults' && omit.indexOf(x.key)===-1;});
            function reset(){
                edits.forEach(function(x){if (u.get(x.key)===x.value) u.revert(x.key);});
            }
            function save(){
                var patch={}, rows=[], invalid=false, timed=false;
                edits.forEach(function(x){
                    if (/^ss_basic_hy2_(up|dl)_speed$/.test(x.key) && !/^(?:[1-9][0-9]{0,5})?$/.test(x.value))
                        invalid='速率应留空或填写正整数，最多六位。';
                    if (/^ss_basic_(include|exclude)$/.test(x.key) &&
                        (x.value.length>300 || /[\x00-\x1f\x7f]|:\/\//.test(x.value))) invalid='关键词限 300 字，不能包含链接或控制符。';
                    if (schedule.indexOf(x.key)!==-1) timed=true;
                    patch[x.key]=x.value;
                    rows.push(u.line(x.label, (x.describe?x.describe(x.base):x.base)+' → '+(x.describe?x.describe(x.value):x.value)));
                });
                if (invalid) return u.toast(invalid);
                if (timed && u.get(schedule[0],u.saved(schedule[0],'0'))==='1') {
                    schedule.forEach(function(k,i){patch[k]=String(u.get(k,u.saved(k,['1','6','3'][i])));});
                }
                return s.nativeAction({action:'subDefaults',title:'保存订阅默认值',label:'确认保存',params:patch,
                    details:u.stack(rows,patch.ss_basic_sub_ai==='1'?u.note('允许不安全连接会跳过证书校验。','warn'):null,
                        u.note(timed?'同时核对订阅计划，不立即更新。':'不覆盖已有档案，不立即更新。')),onSuccess:reset});
            }
            return u.stack(u.top('订阅默认值','',u.link('订阅档案','profiles')),
                u.form('defaults',{omit:omit}),
                u.row(u.btn('撤销修改',function(){reset();u.render();},'ghost',{disabled:!edits.length}),
                    u.btn('保存订阅默认值',save,'primary',{disabled:!edits.length || !s.nativeAction})));
        }
        // Browser overrides are independent of the router defaults and of the business order.
        function prefs() {
            var labels = {row:'节点列表显示行数', node_cards:'默认使用卡片视图', noserver:'隐藏服务器地址',
                qrcode:'允许二维码与分享', tablet:'默认进入节点库首页', dragable:'允许调整节点顺序'};
            var defaults = {row:'15', node_cards:'1', noserver:'0', qrcode:'1', tablet:'0', dragable:'1'};
            function values() {
                var current = {};
                Object.keys(defaults).forEach(function (name) {
                    current[name] = u.pref('ss_basic_' + name, defaults[name]);
                });
                return current;
            }
            var params = values();
            function display(name, value) {
                return name === 'row' ? value + ' 行' : value === '1' ? '开' : '关';
            }
            var diff = [];
            Object.keys(defaults).forEach(function (name) {
                var base = String(u.saved('ss_basic_' + name, defaults[name]));
                if (base !== params[name]) diff.push(u.line(labels[name], display(name, base) + ' → ' + display(name, params[name])));
            });
            function save() {
                if (!s.nativeAction) return u.toast('当前设备不支持保存显示偏好。');
                s.nativeAction({action:'preferences', params:params, title:'设为路由器默认值', details:u.stack(diff), label:'确认保存',
                    onSuccess:function () {
                        // Keep later edits and any value that has not yet been read back.
                        var latest = values();
                        if (Object.keys(params).every(function (name) {
                            return latest[name] === params[name] && String(u.saved('ss_basic_' + name, defaults[name])) === params[name];
                        })) u.clearPrefs();
                    }});
            }
            function prefToggle(name) {
                var key = 'ss_basic_' + name, title = labels[name];
                var on = params[name] === '1';
                return u.toggle(title, on, function (checked) {
                    u.setPref(key, checked ? '1' : '0');
                }, {id:'ux-'+key, 'data-ux-field':key, 'aria-label':title});
            }
            var rowVal = params.row;
            var rowOpts = [];
            for (var n = 10; n <= 27; n++) rowOpts.push([String(n), n + ' 行']);
            return u.stack(u.top('显示与排序',s.prefsTemporary ? '仅当前页面生效' : '当前浏览器立即生效',u.link('回到节点库','nodes')),
                u.box(u.stack(
                    u.field('节点列表显示行数', u.select(rowOpts, rowVal, function (v) { u.setPref('ss_basic_row', v); },
                        {id:'ux-ss_basic_row', 'data-ux-field':'ss_basic_row', 'aria-label':'节点列表显示行数'})),
                    prefToggle('node_cards'), prefToggle('noserver'), prefToggle('qrcode'),
                    prefToggle('tablet'), prefToggle('dragable'))),
                u.tools(u.hasPrefs() ? u.btn('恢复默认偏好', u.clearPrefs, 'ghost') : null,
                    diff.length && u.hasPrefs() ? u.btn('设为路由器默认值', save, 'primary') : null),
                s.orderControl ? s.orderControl() : null);
        }
        function rtc() {
            if (s.familyPage) return s.familyPage('rtc');
            var proxy=String(u.saved('ss_basic_block_webrtc_action','reject'))==='proxy';
            var target=String(u.saved('ss_basic_block_webrtc_node',''));
            var enabled=String(u.saved('ss_basic_block_webrtc','0'))==='1';
            var missing=enabled && proxy && target && !s.nodes(true).some(function(n){return n.id===target && !n.blocked;});
            return u.stack(u.top('WebRTC','已保存设置',u.compat('rtc',null,'在兼容管理中修改','primary sm')),
                u.readonlyForm('rtc'),
                missing ? u.note('固定节点已失效，请前往兼容管理重新选择。','warn') : null,
                u.box(u.stack(u.line('常用端口','3478–3481、5349、19302–19309'),u.line('放行端口','DNS、DHCP、NTP'))),
                u.link('返回入口概览','devices'));
        }
        u.page('help',help);
        u.page('library',library);
        u.page('defaults',defaults);
        u.page('prefs',prefs);
        u.page('rtc',rtc);
    });
})();
