/* Search, built-in collections, read-only defaults/WebRTC and instant session display preferences. */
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
                u.box(u.stack(e('h3',{},'系统代理与未命中出口'),
                    e('p',{},'系统代理供插件内部请求和检测使用。设备流量先看入口，进入分流后没有命中规则的流量才走未命中出口。'),
                    u.row(u.link('查看规则','rules'),u.link('版本与规则','update')))),
                u.tools(external('版本说明',repo+'/releases'),external('更新日志',repo+'/blob/next/4.0/Changelog.txt'),
                    external('插件帮助',repo),u.compat('home',null,'进入兼容管理','ghost'),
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
                        u.compat('rules', 'open_new_shunt_rule_editor', '去兼容管理添加', 'sm ghost');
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
            return u.stack(u.top('订阅默认值','已保存设置',u.compat('defaults',null,'在兼容管理中修改','primary sm')),
                u.readonlyForm('defaults'),
                u.tools(u.link('订阅档案','profiles'),u.compat('defaults',null,'同步或批量管理节点','ghost')));
        }
        // Display preferences apply immediately in this session without polluting business drafts or beforeunload.
        function prefs() {
            function prefToggle(key, title, def) {
                var on = String(u.pref(key, def)) === '1';
                return u.toggle(title, on, function (checked) {
                    u.setPref(key, checked ? '1' : '0');
                }, {id:'ux-'+key, 'data-ux-field':key, 'aria-label':title});
            }
            var rowVal = String(u.pref('ss_basic_row', '15'));
            var rowOpts = [];
            for (var n = 10; n <= 27; n++) rowOpts.push([String(n), n + ' 行']);
            if (!rowOpts.some(function(o){return o[0]===rowVal;})) rowOpts.unshift([rowVal, rowVal + ' 行']);
            return u.stack(u.top('显示与排序','当前浏览器立即生效',u.link('回到节点库','nodes')),
                u.box(u.stack(
                    u.field('节点列表显示行数', u.select(rowOpts, rowVal, function (v) { u.setPref('ss_basic_row', v); },
                        {id:'ux-ss_basic_row', 'data-ux-field':'ss_basic_row', 'aria-label':'节点列表显示行数'})),
                    prefToggle('ss_basic_node_cards', '默认使用卡片视图', '1'),
                    prefToggle('ss_basic_noserver', '隐藏服务器地址', '0'),
                    prefToggle('ss_basic_qrcode', '允许展示节点二维码', '1'),
                    prefToggle('ss_basic_tablet', '默认进入节点库首页', '0'))),
                u.tools(u.link('查看节点库','nodes'),
                    u.hasPrefs() ? u.btn('恢复默认偏好',function(){u.clearPrefs();u.toast('已恢复为已保存的显示偏好');},'ghost') : null,
                    u.compat('prefs',null,'在兼容管理中永久保存','ghost')));
        }
        function rtc() {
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
