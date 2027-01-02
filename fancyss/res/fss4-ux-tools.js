/* UX-G. Global feature/help search modal and secure connection (SSH forward) check. */
(function () {
    'use strict';
    window.Fss4UX.register(function (u) {
        var e = u.el, w = u.win, s = u.state, nav = w.Fss4Nav;
        var repo = 'https://github.com/astralmagic/Fancyss-Horizon';
        var localUntil = 0, checkGeneration = 0;

        var HELP_ITEMS = [
            {title:'网络概览', page:'home', keywords:'home overview 首页 概览 网络状态 当前方案'},
            {title:'使用方式与主模式', page:'home', opener:'openMode', keywords:'ss_basic_mode 使用方式 主模式 分流模式 单节点模式 系统代理 白名单 黑名单 gfw chn 全局'},
            {title:'选择当前出口节点', page:'rules', opener:'openExit', keywords:'当前节点 选择出口 更换节点 切换节点 ssconf_basic_node 出口节点'},
            {title:'插件开关', page:'home', opener:'openPower', keywords:'ss_basic_enable 插件开关 科学上网开关 启动 停止 启用 停用 服务控制 服务开关 启用服务 停用服务'},
            {title:'分流规则', page:'rules', keywords:'rules 分流规则 规则列表 路由规则 shunt 代理规则 直连规则'},
            {title:'内置分流合集', page:'rules', params:{tab:'presets'}, keywords:'presets 内置合集 规则合集 流媒体 应用合集 netflix youtube 国内 国外 分流模板'},
            {title:'自定义规则与合集', page:'rules', params:{tab:'presets', kind:'custom'}, keywords:'custom 自定义合集 自建规则 域名规则 规则编辑 ss_basic_shunt_rules shunt_rule_action shunt_rule_target'},
            {title:'规则前置与落地节点', page:'rules', keywords:'前置代理 落地节点 链式代理 中转 dialer target shunt_rule_dialer 前置链'},
            {title:'分流默认出口设置', page:'rules', keywords:'ss_basic_shunt_unified 未命中出口 默认出口 兜底出口'},
            {title:'黑白名单', page:'lists', keywords:'lists wan 黑白名单 名单 直连名单 代理名单 ss_wan_white_domain ss_wan_black_domain'},
            {title:'直连白名单', page:'lists', params:{kind:'white'}, keywords:'white 白名单 直连域名 ss_wan_white_domain 白名单域名'},
            {title:'代理黑名单', page:'lists', params:{kind:'black'}, keywords:'black 黑名单 代理域名 ss_wan_black_domain 黑名单域名'},
            {title:'节点库', page:'nodes', keywords:'nodes 节点库 节点列表 服务器节点 节点管理 ssconf_basic_name'},
            {title:'新增节点', page:'nodes', opener:'openNodeEditor', args:[null], keywords:'newNode 新增节点 添加节点 手动添加 add_ss_node_conf 新建节点'},
            {title:'导入分享链接', page:'subscriptions', opener:'openImportHub', args:['uri'], keywords:'uri 导入链接 分享链接 订阅链接导入 vmess vless ss:// ssr:// trojan hysteria2 tuic anytls 导入'},
            {title:'订阅管理与订阅档案', page:'subscriptions', keywords:'subscriptions profiles 订阅管理 订阅地址 订阅档案 ss_subprof 机场订阅'},
            {title:'订阅默认值', page:'subscriptions', opener:'openSubDefaults', keywords:'defaults subDefaults 订阅默认值 默认订阅设置 ss_basic_online_ua ss_basic_include ss_basic_exclude 关键词过滤'},
            {title:'节点显示偏好', page:'nodes', opener:'openViewPrefs', keywords:'prefs 显示偏好 节点列表行数 卡片视图 隐藏地址 二维码 拖拽排序 首页偏好 ss_basic_row ss_basic_qrcode ss_basic_dragable ss_basic_tablet ss_basic_noserver ss_basic_node_cards'},
            {title:'延迟测试与节点测速', page:'speed', keywords:'speed 延迟测试 测速 节点延迟 ping 测速排序'},
            {title:'定时测速设置', page:'speed', keywords:'定时测速 测速计划 ss_basic_lt_cru_opts ss_basic_lt_cru_time ss_basic_latency_val 延迟测速网址'},
            {title:'设备访问控制', page:'devices', keywords:'acl 访问控制 设备访问 按设备分流 设备例外 绕过代理 内网设备 ss_acl_default_mode ss_acl_mode'},
            {title:'访问控制匹配方式', page:'devices', params:{field:'acl_match'}, keywords:'acl_match ss_acl_match 匹配方式 mac地址匹配 ip匹配 ss_acl_ip ss_acl_mac'},
            {title:'设备代理端口与 UDP 设置', page:'devices', keywords:'ss_acl_port ss_acl_udp ss_acl_quic 端口代理 udp代理 设备udp'},
            {title:'IPv6 代理开关', page:'network', params:{focus:'ss_basic_proxy_ipv6'}, keywords:'ipv6 开启ipv6代理 ss_basic_proxy_ipv6 IPv6开关 双栈 dual 网络'},
            {title:'IPv6 代理优先级', page:'network', params:{focus:'ipv6'}, needIpv6:true, keywords:'ipv6 优先级 ss_basic_proxy_ipv6_priority IPv6优先 双栈优先级'},
            {title:'IPv6 代理出口', page:'network', params:{focus:'ipv6'}, keywords:'ipv6 出口 ss_basic_proxy_ipv6_node ss_basic_proxy_ipv6_outbound IPv6指定出口'},
            {title:'节点域名仅解析 IPv4', page:'dns', params:{focus:'ss_basic_node_ipv4_only'}, keywords:'ipv4_only ss_basic_node_ipv4_only 节点域名仅解析ipv4 仅ipv4解析 节点解析限制'},
            {title:'WebRTC 防泄漏', page:'network', params:{focus:'rtc'}, keywords:'webrtc WebRTC 防泄漏 泄露保护 ss_basic_block_webrtc ss_basic_block_webrtc_action ss_basic_block_webrtc_node'},
            {title:'屏蔽 QUIC', page:'devices', params:{field:'ss_acl_default_quic'}, keywords:'quic 屏蔽quic 阻断quic ss_acl_default_quic ss_basic_block_quic udp443'},
            {title:'DNS 设置与主方案', page:'dns', keywords:'dns DNS设置 DNS主方案 解析方案 ss_basic_dns_plan 主方案'},
            {title:'ChinaDNS-NG 设置', page:'dns', params:{engine:'china'}, keywords:'china chinadns ChinaDNS-NG ss_basic_chng 国内dns 上游dns'},
            {title:'SmartDNS 设置', page:'dns', params:{engine:'smart'}, keywords:'smart smartdns SmartDNS ss_basic_smrt 分组解析 国内组 国外组'},
            {title:'DNS 转发与上游服务器', page:'dns', keywords:'upstreams dns转发 上游服务器 dnsmasq 转发规则 DNS服务器 自定义dns'},
            {title:'路径诊断', page:'diag', keywords:'diag 路径诊断 路径检查 分流诊断 出口检查 检查路径 命中规则'},
            {title:'DNS 测试', page:'diag', params:{tab:'dns'}, keywords:'dig dns 测试 DNS测试 dig查询 域名解析查询 快捷测试 ss_basic_dig_opt_usr'},
            {title:'日志中心', page:'logs', keywords:'logs 日志 查看日志 日志中心 导出日志 ss_log'},
            {title:'插件日志', page:'logs', params:{tabName:'plugin'}, keywords:'插件日志 plugin ss_log.txt 运行日志'},
            {title:'订阅日志', page:'logs', params:{tabName:'subscription'}, keywords:'订阅日志 subscription ss_subscribe_log 订阅更新日志'},
            {title:'国外检测历史', page:'logs', params:{tabName:'foreign'}, keywords:'国外历史 foreign ssf_status 国外检测 连通性日志'},
            {title:'国内检测历史', page:'logs', params:{tabName:'domestic'}, keywords:'国内历史 domestic ssc_status 国内检测 连通性日志'},
            {title:'DNS 日志', page:'logs', params:{tabName:'dig'}, keywords:'dig DNS日志 DIG日志 dns_dig_result 域名查询日志'},
            {title:'解析日志', page:'logs', params:{tabName:'resolver'}, keywords:'解析日志 resolver dns解析 分流解析 dns_cdn'},
            {title:'故障与监测设置', page:'protection', keywords:'fail protection 故障转移 故障与监测 故障监控 故障提醒 ss_failover_enable'},
            {title:'故障提醒条件', page:'protection', params:{focus:'ss_failover_c1'}, keywords:'提醒条件 触发条件 ss_failover_c1 ss_failover_c2 ss_failover_c3 连续检测失败 近期失败 平均延迟'},
            {title:'故障提醒阈值', page:'protection', params:{focus:'ss_failover_s1'}, keywords:'阈值 ss_failover_s1 ss_failover_s2_1 ss_failover_s2_2 ss_failover_s3_1 ss_failover_s3_2 失败次数 延迟上限'},
            {title:'备用节点选择', page:'protection', params:{focus:'ss_failover_s4_3'}, keywords:'备用节点 故障备用 fss_node_failover_backup ss_failover_s4_3'},
            {title:'检测间隔', page:'protection', params:{focus:'ss_basic_interval'}, keywords:'检测间隔 ss_basic_interval 状态检测时间间隔 检测频率 间隔时间'},
            {title:'历史记录上限', page:'protection', params:{focus:'ss_failover_s5'}, keywords:'ss_failover_s5 历史上限 历史记录上限 日志保留行数'},
            {title:'国外检测网址', page:'protection', params:{focus:'ss_basic_furl'}, keywords:'国外检测网址 ss_basic_furl 国外检测目标 连通性检测地址'},
            {title:'国内检测网址', page:'protection', params:{focus:'ss_basic_curl'}, keywords:'国内检测网址 ss_basic_curl 国内检测目标 连通性检测地址'},
            {title:'切换到备用节点', page:'protection', keywords:'切换到备用节点 主备切换 切换出口 手动故障转移 核对备用'},
            {title:'任务与恢复', page:'home', opener:'openTasksModal', keywords:'tasks main 任务与恢复 任务记录 操作记录 任务历史 回执 未确认任务'},
            {title:'版本更新与规则更新', page:'system', params:{tab:'update'}, keywords:'update 版本更新 固件更新 xray核心 规则更新 版本信息 更新管理'},
            {title:'备份与恢复配置', page:'system', params:{tab:'backup'}, keywords:'backup 备份 恢复 配置备份 恢复配置 ss_file 导出备份'},
            {title:'定时重启与计划任务', page:'system', params:{tab:'schedule', focus:'cron'}, keywords:'cron 定时重启 定时任务 计划重启 ss_reboot_check 重启计划'},
            {title:'核心与性能选项', page:'system', params:{tab:'schedule', focus:'core'}, keywords:'core 性能设置 tfo TCP Fast Open ss_basic_tfo 节点热切 热重载 ss_basic_xray_node_hot_switch ss_basic_shunt_hot_reload ss_basic_mcore'},
            {title:'安全连接（SSH 转发）', page:'home', opener:'openSecureConnection', keywords:'安全连接 ssh 隧道 端口转发 https wss 加密连接 凭据安全'}
        ];

        function pageTitle(hash) {
            var p = nav && nav.PAGE_BY_HASH ? nav.PAGE_BY_HASH[hash] : null;
            return p ? p.title : hash;
        }
        function folded(value) { return String(value || '').toLowerCase().replace(/\s+/g, ''); }
        function external(name, href) {
            return e('a', {class:'btn link', href:href, target:'_blank', rel:'noopener noreferrer'}, name + ' ↗');
        }

        // Secure connection (SSH local forward) modal, sharing tunnel.check logic.
        function requestId(prefix) {
            var bytes = new Uint32Array(3);
            w.crypto.getRandomValues(bytes);
            return prefix + '_' + Array.prototype.join.call(bytes, '_');
        }
        function routeClient() {
            return w.Fss4Transport.createRouterTransport(Object.assign({}, w.FSS4_REAL_DNS_TRANSPORT_OPTS || {}, {wsTimeoutMs:120000}));
        }
        function tunnelPage() {
            var options = w.FSS4_REAL_DNS_TRANSPORT_OPTS || {};
            return !!(w.location && w.location.origin === 'http://127.0.0.1:18080' && w.isSecureContext === true &&
                !options.wsFactory && !options.WebSocket && !options.httpPost && !options.wsUrl &&
                !options.allowCustomOrigin && !options.apiUrl);
        }
        function isTunnelReady() {
            return tunnelPage() && localUntil > Date.now();
        }
        function openSecureModal() {
            var generation = ++checkGeneration, local = tunnelPage();
            function cancel() { if (generation === checkGeneration) ++checkGeneration; }
            function test() {
                if (!tunnelPage() || generation !== checkGeneration || !w.crypto || !w.crypto.getRandomValues ||
                    !w.Fss4Transport || !w.Fss4Transport.createRouterTransport) return;
                var c = routeClient(), id = requestId('LT');
                function result(ok) {
                    c.close();
                    if (generation !== checkGeneration) return;
                    localUntil = ok && tunnelPage() ? Date.now() + 600000 : 0;
                    u.close(); u.render();
                    u.toast(localUntil ? '安全连接已核对，10 分钟内可提交凭据。' : '安全连接核对未通过，请检查两条转发和登录状态。');
                }
                u.modal('核对安全连接', u.note('正在核对路由器会话…'), [u.cancel()], cancel);
                return c.tunnelCheck(id).then(function(r) { result(r && r.requestId === id && r.loopback === true && r.writes === 0); },
                    function() { result(false); });
            }
            if (local && localUntil > Date.now()) {
                return u.modal('安全连接', u.note('安全连接已建立。请保持 SSH 连接，使用完毕后关闭终端。'),
                    [u.cancel(), u.btn('停止提交凭据', function() { localUntil = 0; u.close(); u.render(); })]);
            }
            var host = w.location && w.location.hostname, port = w.location && w.location.port;
            if (local || !/^[0-9a-zA-Z.-]+$/.test(host || '')) host = 'ROUTER';
            if (local || w.location.protocol !== 'http:' || !/^[1-9][0-9]{0,4}$/.test(port || '')) port = '80';
            var command = 'ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:18080:127.0.0.1:' + port +
                ' -L 127.0.0.1:18083:127.0.0.1:803 -p SSH_PORT USER@' + host;
            var instructions = local ? u.note('请确认两个本机端口均由你启动的同一条 SSH 连接转发至此路由器。') :
                u.stack(u.note('使用 HTTPS 和 WSS，或在已启用局域网 SSH 的设备上转发两个端口。'),
                    e('code', {style:'display:block;white-space:pre-wrap;overflow-wrap:anywhere'}, command),
                    u.note('将 SSH_PORT、USER 和路由器地址替换为实际值，核对管理端口并保持终端打开。'),
                    e('div', {}, '在本机浏览器打开 http://127.0.0.1:18080/Module_shadowsocks.asp 登录后再试。'));
            u.modal('安全连接', instructions, [u.cancel(), local ? u.btn('核对连接', test, 'primary') : null]);
        }
        if (typeof s.openSecureConnection !== 'function') s.openSecureConnection = openSecureModal;

        s.openHelpSearch = function(queryText) {
            var searchText = queryText == null ? '' : String(queryText), results = e('div', {class:'stack'});
            function ipv6Enabled() { return String(u.saved('ss_basic_proxy_ipv6', '0')) === '1'; }
            function goItem(it) {
                if (it.needIpv6 && !ipv6Enabled()) {
                    u.close();
                    u.go('network', {focus:'ss_basic_proxy_ipv6'});
                    return;
                }
                u.close();
                if (it.opener && typeof s[it.opener] === 'function') {
                    s[it.opener].apply(s, it.args || []);
                    return;
                }
                u.go(it.page, it.params || {});
            }
            function matches() {
                var tokens = String(searchText || '').toLowerCase().split(/\s+/).filter(Boolean).map(folded);
                return HELP_ITEMS.filter(function(it) {
                    if (!tokens.length) return true;
                    var hay = folded(it.title + ' ' + it.keywords + ' ' + pageTitle(it.page));
                    return tokens.every(function(tk) { return hay.indexOf(tk) >= 0; });
                });
            }
            function redraw() {
                results.textContent = '';
                var list = matches();
                var rows = list.map(function(it) {
                    var right;
                    if (it.needIpv6 && !ipv6Enabled()) {
                        right = e('div', {class:'stack', style:{alignItems:'flex-end'}},
                            e('small', {class:'sub'}, '需先开启 IPv6 代理'),
                            u.btn('前往开启', function() { goItem(it); }, 'sm ghost'));
                    } else {
                        right = u.btn('前往', function() { goItem(it); }, 'sm primary');
                    }
                    return u.row(e('div', {}, e('strong', {}, it.title),
                        e('div', {class:'sub'}, '所在页面：' + pageTitle(it.page))), right);
                });
                results.appendChild(list.length ? u.stack(e('small', {'aria-live':'polite'}, list.length + ' 个结果'), u.stack(rows)) :
                    u.note('未找到相关功能，请尝试其他关键词或英文名称。'));
            }
            var input = u.input(searchText, null, {id:'ux-search-help', type:'search',
                'aria-label':'搜索功能与帮助', placeholder:'搜索功能或设置项',
                oninput:function() { searchText = input.value; redraw(); }});
            redraw();
            var secure = !!(s.profileTransportSecure && s.profileTransportSecure()) || isTunnelReady();
            var content = u.stack(
                u.row(input, u.btn('清空', function() { input.value = ''; searchText = ''; redraw(); input.focus(); }, 'sm ghost')),
                results,
                u.box(u.row(e('span', {}, '安全连接：' + (secure ? '已建立' : '未建立')),
                    u.btn(secure ? '重新检查' : '建立安全连接', function() { openSecureModal(); }, 'sm ghost')))
            );
            var actions = [
                external('插件帮助', repo),
                external('更新日志', repo + '/blob/next/4.0/Changelog.txt'),
                e('a', {class:'btn link', href:'/Module_Softcenter.asp'}, '返回软件中心'),
                u.cancel('关闭')
            ];
            u.modal('搜索功能与帮助', content, actions);
        };
    });
})();
