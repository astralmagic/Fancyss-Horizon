/* Search, built-in collections, subscriptions and display/network preferences. */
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
            return u.stack(u.top('使用帮助','按菜单、旧名称、协议或设置查找功能',u.link('返回概览','home')),
                searchBox(searchText,'查找功能',function(v){searchText=v;helpLimit=30;redraw();}),results,
                u.box(u.stack(e('h3',{},'系统代理与未命中出口'),
                    e('p',{},'系统代理供插件内部请求和检测使用。设备流量先看入口，进入分流后没有命中规则的流量才走未命中出口。'),
                    u.row(u.link('查看规则','rules'),u.link('版本与规则','update')))),
                u.tools(external('版本说明',repo+'/releases'),external('更新日志',repo+'/blob/next/4.0/Changelog.txt'),
                    external('插件帮助',repo),e('a',{href:'/Module_Softcenter.asp',class:'ghost'},'返回软件中心')));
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
                    list.appendChild(u.box(u.stack(u.row(e('strong',{},item.label),u.tag(actions[item.policy]),u.btn(count?'定位规则':'添加规则',
                        function(){u.go('rules',{preset:item.id});},'sm '+(count?'link':'ghost'),
                        {id:'ux-library-'+item.id,disabled:!valid && !count,'aria-label':(count?'定位规则 ':'添加规则 ')+item.label})),
                        e('div',{class:'sub'},item.description),
                        u.row(e('small',{},'域名 '+item.manifestCounts.site+' · IP '+item.manifestCounts.ip+' · 引用 '+count),
                            e('small',{},'随包 · '+(built.version && built.version!=='bundled' ? built.version : u.saved('ss_basic_version_local','当前版本')))))));
                });
            }
            paint();
            return u.stack(u.top('内置合集','选择合集后在规则编辑器核对出口和顺序',u.link('定制规则','custom')),
                !valid ? u.note('清单不完整，暂停添加。请核对资源版本。','warn') : null,
                searchBox(libraryText,'搜索名称、别名或说明',function(v){libraryText=v;paint();}),
                u.grid(u.select([['','全部动作'],['proxy','建议代理'],['direct','建议直连'],['neutral','中性合集']],policy,
                    function(v){policy=v;paint();},{'aria-label':'推荐动作'}),u.toggle('只看已用',usedOnly,function(v){usedOnly=v;paint();})),list);
        }
        function summary(route,label) {
            var pending=u.items().filter(function(x){return x.page===route;});
            u.modal(label,u.stack(u.note('仅预览当前范围。独立操作需在兼容管理中核对已保存参数，不携带这里的草稿。'),
                u.line('本页修改',pending.map(function(i){return i.label;}).join('、') || '无'),
                u.line('其他页面',u.items().length-pending.length+' 项保持不变')),
                [u.cancel(),u.compat(route)]);
        }
        function defaults() {
            return u.stack(u.top('订阅默认值','档案有单独设置时优先使用档案值，未覆盖的项目使用下列公共设置。',u.link('查看档案','profiles')),
                u.form('defaults'),u.tools(u.btn('仅保存设置',function(){summary('defaults','仅保存设置 · 不下载订阅');}),
                    u.btn('保存并订阅',function(){summary('defaults','检查公共订阅来源和节点变化');})),
                u.box(u.stack(e('h3',{},'批量删除'),u.note('删除前检查身份及所有引用，未确认前不会更改节点库。','warn'),
                    u.tools(u.btn('删除全部订阅节点',function(){s.bulkNodes(true);}),u.btn('删除全部节点',function(){s.bulkNodes(false);},'danger')))));
        }
        function prefs() {
            var changed=u.items().filter(function(i){return i.page==='prefs';});
            return u.stack(u.top('显示与排序','在当前会话预览。不会改变节点用途或当前流量。',u.link('回到节点库','nodes')),
                u.form('prefs'),u.tools(u.link('预览节点库','nodes'),u.btn('撤销显示修改',function(){
                    changed.forEach(function(i){u.revert(i.key);});u.render();
                },'ghost',{disabled:!changed.length}),u.compat('prefs')));
        }
        function rtc() {
            var proxy=u.get('ss_basic_block_webrtc_action',u.saved('ss_basic_block_webrtc_action','reject'))==='proxy';
            var target=u.get('ss_basic_block_webrtc_node',u.saved('ss_basic_block_webrtc_node',''));
            var enabled=u.get('ss_basic_block_webrtc',u.saved('ss_basic_block_webrtc','0'))==='1';
            var missing=enabled && proxy && target && !s.nodes().some(function(n){return n.id===target && !n.blocked;});
            return u.stack(u.top('WebRTC','管理实时通话和浏览器的连接路径',u.link('返回入口概览','devices')),
                u.form('rtc'),missing ? u.note('固定节点已失效，请重新选择。不会自动回退到首个节点。','warn'):null,
                u.note(!enabled?'当前未启用，保留此前配置。':proxy?'转发可能增加实时通话时延。':'直接拦截可能影响语音或视频连接。','warn'),
                u.box(u.stack(u.line('常用端口','3478–3481、5349、19302–19309'),u.line('所有端口仍保留','DNS、DHCP、NTP'))));
        }
        u.page('help',help);
        u.page('library',library);
        u.page('defaults',defaults);
        u.page('prefs',prefs);
        u.page('rtc',rtc);
    });
})();
