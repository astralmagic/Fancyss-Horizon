/* Original 3.6.10 control catalog. Keys and aliases are internal navigation targets only.
 * Dynamic objects are edited by the page that owns them, never by this static form.
 */
(function () {
    'use strict';
    var choices2 = [["8.8.8.8","Google DNS · 8.8.8.8"],["8.8.4.4","Google DNS · 8.8.4.4"],["2001:4860:4860::8888","Google DNS · 2001:4860:4860::8888"],["2001:4860:4860::8844","Google DNS · 2001:4860:4860::8844"],["1.1.1.1","Cloudflare DNS · 1.1.1.1"],["1.0.0.1","Cloudflare DNS · 1.0.0.1"],["1.1.1.2","Cloudflare DNS · 1.1.1.2"],["1.0.0.2","Cloudflare DNS · 1.0.0.2"],["1.1.1.3","Cloudflare DNS · 1.1.1.3"],["1.0.0.3","Cloudflare DNS · 1.0.0.3"],["2606:4700:4700::1111","Cloudflare DNS · 2606:4700:4700::1111"],["2606:4700:4700::1001","Cloudflare DNS · 2606:4700:4700::1001"],["2606:4700:4700::1112","Cloudflare DNS · 2606:4700:4700::1112"],["2606:4700:4700::1002","Cloudflare DNS · 2606:4700:4700::1002"],["2606:4700:4700::1113","Cloudflare DNS · 2606:4700:4700::1113"],["2606:4700:4700::1003","Cloudflare DNS · 2606:4700:4700::1003"],["2606:4700:4700::1003","Cloudflare DNS · 2606:4700:4700::1003"],["2606:4700:4700::1003","Cloudflare DNS · 2606:4700:4700::1003"],["9.9.9.9","Quad9 · 9.9.9.9"],["149.112.112.112","Quad9 · 149.112.112.112"],["9.9.9.10","Quad9 · 9.9.9.10"],["149.112.112.10","Quad9 · 149.112.112.10"],["9.9.9.11","Quad9 · 9.9.9.11"],["149.112.112.11","Quad9 · 149.112.112.11"],["208.67.222.222","Cisco OpenDNS/Cisco Umbrella · 208.67.222.222"],["208.67.220.220","Cisco OpenDNS/Cisco Umbrella · 208.67.220.220"],["208.67.222.220","Cisco OpenDNS/Cisco Umbrella · 208.67.222.220"],["208.67.220.222","Cisco OpenDNS/Cisco Umbrella · 208.67.220.222"],["208.67.222.123","Cisco OpenDNS/Cisco Umbrella · 208.67.222.123"],["208.67.220.123","Cisco OpenDNS/Cisco Umbrella · 208.67.220.123"],["2620:119:35::35","Cisco OpenDNS/Cisco Umbrella · 2620:119:35::35"],["2620:119:53::53","Cisco OpenDNS/Cisco Umbrella · 2620:119:53::53"],["2620:119:35::123","Cisco OpenDNS/Cisco Umbrella · 2620:119:35::123"],["2620:119:53::123","Cisco OpenDNS/Cisco Umbrella · 2620:119:53::123"],["185.222.222.222","DNS.SB · 185.222.222.222"],["45.11.45.11","DNS.SB · 45.11.45.11"],["2a09::","DNS.SB · 2a09::"],["2a11::","DNS.SB · 2a11::"],["94.140.14.14","AdGuard · 94.140.14.14"],["94.140.15.15","AdGuard · 94.140.15.15"],["94.140.14.140","AdGuard · 94.140.14.140"],["94.140.14.141","AdGuard · 94.140.14.141"],["94.140.14.15","AdGuard · 94.140.14.15"],["94.140.15.16","AdGuard · 94.140.15.16"],["2a10:50c0::ad1:ff","AdGuard · 2a10:50c0::ad1:ff"],["2a10:50c0::ad2:ff","AdGuard · 2a10:50c0::ad2:ff"],["2a10:50c0::1:ff","AdGuard · 2a10:50c0::1:ff"],["2a10:50c0::2:ff","AdGuard · 2a10:50c0::2:ff"],["2a10:50c0::bad1:ff","AdGuard · 2a10:50c0::bad1:ff"],["2a10:50c0::bad2:ff","AdGuard · 2a10:50c0::bad2:ff"],["4.2.2.1","Level 3 Parent DNS · 4.2.2.1"],["4.2.2.2","Level 3 Parent DNS · 4.2.2.2"],["4.2.2.3","Level 3 Parent DNS · 4.2.2.3"],["4.2.2.4","Level 3 Parent DNS · 4.2.2.4"],["4.2.2.5","Level 3 Parent DNS · 4.2.2.5"],["4.2.2.6","Level 3 Parent DNS · 4.2.2.6"],["80.80.80.80","Freenom World DNS · 80.80.80.80"],["80.80.81.81","Freenom World DNS · 80.80.81.81"],["101.101.101.101","TWNIC DNS Quad 101 · 101.101.101.101"],["101.102.103.104","TWNIC DNS Quad 101 · 101.102.103.104"],["2001:de4::101","TWNIC DNS Quad 101 · 2001:de4::101"],["2001:de4::102","TWNIC DNS Quad 101 · 2001:de4::102"],["dns.twnic.tw@101.101.101.101","TWNIC DNS Quad 101 · dns.twnic.tw@101.101.101.101"],["168.95.1.1","HiNet 中华电信 DNS · 168.95.1.1"],["168.95.192.1","HiNet 中华电信 DNS · 168.95.192.1"],["2001:b000:168::1","HiNet 中华电信 DNS · 2001:b000:168::1"],["2001:b000:168::2","HiNet 中华电信 DNS · 2001:b000:168::2"],["custom","自定义地址"]];
    var choices3 = [["isp","运营商 DNS（示例）"],["223.5.5.5","阿里公共DNS · 223.5.5.5"],["223.6.6.6","阿里公共DNS · 223.6.6.6"],["2400:3200::1","阿里公共DNS · 2400:3200::1"],["2400:3200:baba::1","阿里公共DNS · 2400:3200:baba::1"],["119.29.29.29","DNSPod DNS · 119.29.29.29"],["119.28.28.28","DNSPod DNS · 119.28.28.28"],["2402:4e00::","DNSPod DNS · 2402:4e00::"],["2402:4e00:1::","DNSPod DNS · 2402:4e00:1::"],["114.114.114.114","114 DNS · 114.114.114.114"],["114.114.114.115","114 DNS · 114.114.114.115"],["114.114.114.119","114 DNS · 114.114.114.119"],["114.114.115.119","114 DNS · 114.114.115.119"],["114.114.114.110","114 DNS · 114.114.114.110"],["114.114.115.110","114 DNS · 114.114.115.110"],["52.80.66.66","OneDNS · 52.80.66.66"],["117.50.22.22","OneDNS · 117.50.22.22"],["2400:7fc0:849e:200::4","OneDNS · 2400:7fc0:849e:200::4"],["2400:7fc0:849e:200::4","OneDNS · 2400:7fc0:849e:200::4"],["117.50.10.10","OneDNS · 117.50.10.10"],["52.80.52.52","OneDNS · 52.80.52.52"],["2400:7fc0:849e:200::8","OneDNS · 2400:7fc0:849e:200::8"],["2404:c2c0:85d8:901::8","OneDNS · 2404:c2c0:85d8:901::8"],["117.50.60.30","OneDNS · 117.50.60.30"],["52.80.60.30","OneDNS · 52.80.60.30"],["1.2.4.8","CNNIC DNS · 1.2.4.8"],["210.2.4.8","CNNIC DNS · 210.2.4.8"],["180.76.76.76","百度DNS · 180.76.76.76"],["180.184.1.1","字节跳动DNS · 180.184.1.1"],["180.184.2.2","字节跳动DNS · 180.184.2.2"],["159.226.8.6","教育网DNS · 159.226.8.6"],["159.226.8.7","教育网DNS · 159.226.8.7"],["2001:cc0::1","教育网DNS · 2001:cc0::1"],["101.6.6.6","教育网DNS · 101.6.6.6"],["2402:f000:1:416:101:6:6:6","教育网DNS · 2402:f000:1:416:101:6:6:6"],["58.132.8.1","教育网DNS · 58.132.8.1"],["101.7.8.9","教育网DNS · 101.7.8.9"],["custom","自定义地址"]];
    var choices4 = [["223.5.5.5","阿里公共DNS · 223.5.5.5"],["223.6.6.6","阿里公共DNS · 223.6.6.6"],["2400:3200::1","阿里公共DNS · 2400:3200::1"],["2400:3200:baba::1","阿里公共DNS · 2400:3200:baba::1"],["119.28.28.28","DNSPod DNS · 119.28.28.28"],["2402:4e00::","DNSPod DNS · 2402:4e00::"],["2402:4e00:1::","DNSPod DNS · 2402:4e00:1::"],["114.114.114.114","114 DNS · 114.114.114.114"],["114.114.114.115","114 DNS · 114.114.114.115"],["114.114.114.119","114 DNS · 114.114.114.119"],["114.114.115.119","114 DNS · 114.114.115.119"],["114.114.114.110","114 DNS · 114.114.114.110"],["114.114.115.110","114 DNS · 114.114.115.110"],["52.80.66.66","OneDNS · 52.80.66.66"],["117.50.22.22","OneDNS · 117.50.22.22"],["2400:7fc0:849e:200::4","OneDNS · 2400:7fc0:849e:200::4"],["2400:7fc0:849e:200::4","OneDNS · 2400:7fc0:849e:200::4"],["117.50.10.10","OneDNS · 117.50.10.10"],["52.80.52.52","OneDNS · 52.80.52.52"],["2400:7fc0:849e:200::8","OneDNS · 2400:7fc0:849e:200::8"],["2404:c2c0:85d8:901::8","OneDNS · 2404:c2c0:85d8:901::8"],["117.50.60.30","OneDNS · 117.50.60.30"],["52.80.60.30","OneDNS · 52.80.60.30"],["1.2.4.8","CNNIC DNS · 1.2.4.8"],["210.2.4.8","CNNIC DNS · 210.2.4.8"],["180.76.76.76","百度DNS · 180.76.76.76"],["180.184.1.1","字节跳动DNS · 180.184.1.1"],["180.184.2.2","字节跳动DNS · 180.184.2.2"],["159.226.8.6","教育网DNS · 159.226.8.6"],["159.226.8.7","教育网DNS · 159.226.8.7"],["2001:cc0::1","教育网DNS · 2001:cc0::1"],["101.6.6.6","教育网DNS · 101.6.6.6"],["2402:f000:1:416:101:6:6:6","教育网DNS · 2402:f000:1:416:101:6:6:6"],["101.7.8.9","教育网DNS · 101.7.8.9"],["custom","自定义地址"]];
    var choices5 = [["dns.alidns.com@223.5.5.5","阿里公共DNS · dns.alidns.com@223.5.5.5"],["dns.alidns.com@223.6.6.6","阿里公共DNS · dns.alidns.com@223.6.6.6"],["dns.alidns.com@2400:3200::1","阿里公共DNS · dns.alidns.com@2400:3200::1"],["dns.alidns.com@2400:3200:baba::1","阿里公共DNS · dns.alidns.com@2400:3200:baba::1"],["dot.pub@120.53.53.53","DNSPod DNS · dot.pub@120.53.53.53"],["dot.pub@1.12.12.21","DNSPod DNS · dot.pub@1.12.12.21"],["dot.360.cn@180.163.249.75","360安全DNS · dot.360.cn@180.163.249.75"],["dot.360.cn@106.63.24.74","360安全DNS · dot.360.cn@106.63.24.74"],["dot.360.cn@36.99.170.86","360安全DNS · dot.360.cn@36.99.170.86"],["dot.onedns.net@106.75.177.177","OneDNS · dot.onedns.net@106.75.177.177"],["dot.onedns.net@106.75.165.71","OneDNS · dot.onedns.net@106.75.165.71"],["custom","自定义地址"]];
    var choices6 = [["dns.google.com@8.8.8.8","Google DNS · dns.google.com@8.8.8.8"],["dns.google.com@8.8.4.4","Google DNS · dns.google.com@8.8.4.4"],["1dot1dot1dot1.cloudflare-dns.com@1.1.1.1","Cloudflare DNS · 1dot1dot1dot1.cloudflare-dns.com@1.1.1.1"],["1dot1dot1dot1.cloudflare-dns.com@1.0.0.1","Cloudflare DNS · 1dot1dot1dot1.cloudflare-dns.com@1.0.0.1"],["one.one.one.one@1.1.1.1","Cloudflare DNS · one.one.one.one@1.1.1.1"],["one.one.one.one@1.0.0.1","Cloudflare DNS · one.one.one.one@1.0.0.1"],["dns.cloudflare.com@104.16.132.229","Cloudflare DNS · dns.cloudflare.com@104.16.132.229"],["dns.cloudflare.com@104.16.133.229","Cloudflare DNS · dns.cloudflare.com@104.16.133.229"],["security.cloudflare-dns.com@1.1.1.2","Cloudflare DNS · security.cloudflare-dns.com@1.1.1.2"],["security.cloudflare-dns.com@1.0.0.2","Cloudflare DNS · security.cloudflare-dns.com@1.0.0.2"],["family.cloudflare-dns.com@1.1.1.3","Cloudflare DNS · family.cloudflare-dns.com@1.1.1.3"],["family.cloudflare-dns.com@1.0.0.3","Cloudflare DNS · family.cloudflare-dns.com@1.0.0.3"],["dns.quad9.net@149.112.112.112","Quad9 · dns.quad9.net@149.112.112.112"],["dns.quad9.net@9.9.9.9","Quad9 · dns.quad9.net@9.9.9.9"],["dns9.quad9.net@149.112.112.9","Quad9 · dns9.quad9.net@149.112.112.9"],["dns9.quad9.net@9.9.9.9","Quad9 · dns9.quad9.net@9.9.9.9"],["dns.opendns.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · dns.opendns.com@208.67.220.220"],["dns.opendns.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · dns.opendns.com@208.67.222.222"],["dns.umbrella.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · dns.umbrella.com@208.67.220.220"],["dns.umbrella.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · dns.umbrella.com@208.67.222.222"],["dns.sse.cisco.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · dns.sse.cisco.com@208.67.220.220"],["dns.sse.cisco.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · dns.sse.cisco.com@208.67.222.222"],["familyshield.opendns.com@208.67.222.123","Cisco OpenDNS/Cisco Umbrella · familyshield.opendns.com@208.67.222.123"],["familyshield.opendns.com@208.67.222.123","Cisco OpenDNS/Cisco Umbrella · familyshield.opendns.com@208.67.222.123"],["dot.sb@185.222.222.222","DNS.SB · dot.sb@185.222.222.222"],["dns.sb@185.222.222.222","DNS.SB · dns.sb@185.222.222.222"],["dns.adguard-dns.com@94.140.15.1","AdGuard · dns.adguard-dns.com@94.140.15.1"],["dns.adguard-dns.com@94.140.14.14","AdGuard · dns.adguard-dns.com@94.140.14.14"],["unfiltered.adguard-dns.com@94.140.14.141","AdGuard · unfiltered.adguard-dns.com@94.140.14.141"],["unfiltered.adguard-dns.com@94.140.14.140","AdGuard · unfiltered.adguard-dns.com@94.140.14.140"],["family.adguard-dns.com@94.140.14.15","AdGuard · family.adguard-dns.com@94.140.14.15"],["family.adguard-dns.com@94.140.15.16","AdGuard · family.adguard-dns.com@94.140.15.16"],["custom","自定义地址"]];
    var fields = [
        {"p":"speed","n":"web延迟测试网址 - 国外","raw":"ss_basic_furl","old":"延迟测试设置","k":"furl","t":"select","o":[["http://www.google.com/generate_204","http://www.google.com/generate_204"],["http://www.gstatic.com/generate_204","http://www.gstatic.com/generate_204"],["http://developer.google.cn/generate_204","http://developer.google.cn/generate_204"],["http://connectivitycheck.gstatic.com/generate_204","http://connectivitycheck.gstatic.com/generate_204"],["http://edge.microsoft.com/captiveportal/generate_204","http://edge.microsoft.com/captiveportal/generate_204"],["http://cp.cloudflare.com","http://cp.cloudflare.com"],["http://captive.apple.com","http://captive.apple.com"],["http://www.google.com","http://www.google.com"],["http://www.google.com.hk","http://www.google.com.hk"],["http://www.google.com.tw","http://www.google.com.tw"]],"v":"http://www.google.com/generate_204"},
        {"p":"speed","n":"web延迟测试网址 - 国内","raw":"ss_basic_curl","old":"延迟测试设置","k":"curl","t":"select","o":[["http://www.baidu.com","http://www.baidu.com"],["http://www.sina.com","http://www.sina.com"],["http://www.weibo.com","http://www.weibo.com"],["http://www.163.com","http://www.163.com"],["http://connect.rom.miui.com/generate_204","http://connect.rom.miui.com/generate_204"],["http://connectivitycheck.platform.hicloud.com/generate_204","http://connectivitycheck.platform.hicloud.com/generate_204"],["http://wifi.vivo.com.cn/generate_204","http://wifi.vivo.com.cn/generate_204"],["http://www.apple.com/library/test/success.html","http://www.apple.com/library/test/success.html"],["http://connect.rom.miui.com/generate_204","http://connect.rom.miui.com/generate_204"],["http://www.msftconnecttest.com/connecttest.txt","http://www.msftconnecttest.com/connecttest.txt"]],"v":"http://www.baidu.com"},
        {"p":"speed","n":"定时测试节点延迟","raw":"ss_basic_lt_cru_opts","old":"延迟测试设置","k":"lt_cru_opts","t":"select","o":[["0","关闭定时测试"],["1","定时测试web延迟"]],"v":"0"},
        {"p":"speed","n":"测试间隔","raw":"ss_basic_lt_cru_time","old":"延迟测试设置","k":"lt_cru_time","t":"select","o":[["15","每隔15分钟"],["20","每隔20分钟"],["30","每隔30分钟"],["60","每隔60分钟"]],"v":"15"},
        {"p":"speed","n":"测速结果自动刷新","raw":"ss_basic_lt_web_time","old":"延迟测试设置","k":"lt_web_time","t":"select","o":[["0","关闭自动刷新"],["15","15分钟"],["20","20分钟"],["30","30分钟"],["60","60分钟"]],"v":"30"},
        {"p":"config","n":"单节点模式","raw":"ss_node_table_mode","old":"节点管理"},
        {"p":"config","n":"使用json配置","raw":"ss_node_table_v2ray_use_json","alias":["ss_basic_v2ray_use_json"],"old":"节点管理"},
        {"p":"config","n":"使用json配置","raw":"ss_node_table_xray_use_json","alias":["ss_basic_xray_use_json"],"old":"节点管理"},
        {"p":"config","n":"节点别名","raw":"ss_node_table_name","old":"节点管理"},
        {"p":"config","n":"服务器地址","raw":"ss_node_table_server","alias":["ss_basic_server"],"old":"节点管理"},
        {"p":"config","n":"服务器端口","raw":"ss_node_table_port","alias":["ss_basic_port"],"old":"节点管理"},
        {"p":"config","n":"密码","raw":"ss_node_table_password","alias":["ss_basic_password"],"old":"节点管理"},
        {"p":"config","n":"加密方式","raw":"ss_node_table_method","alias":["ss_basic_method"],"old":"节点管理"},
        {"p":"config","n":"混淆 (obfs)","raw":"ss_node_table_ss_obfs","alias":["ss_basic_ss_obfs"],"old":"节点管理"},
        {"p":"config","n":"混淆主机名 (obfs-host)","raw":"ss_node_table_ss_obfs_host","alias":["ss_basic_ss_obfs_host"],"old":"节点管理"},
        {"p":"config","n":"协议 (protocol)","raw":"ss_node_table_rss_protocol","alias":["ss_basic_rss_protocol"],"old":"节点管理"},
        {"p":"config","n":"协议参数 (protocol_param)","raw":"ss_node_table_rss_protocol_param","alias":["ss_basic_rss_protocol_param"],"old":"节点管理"},
        {"p":"config","n":"混淆 (obfs)","raw":"ss_node_table_rss_obfs","alias":["ss_basic_rss_obfs"],"old":"节点管理"},
        {"p":"config","n":"混淆参数 (obfs_param)","raw":"ss_node_table_rss_obfs_param","alias":["ss_basic_rss_obfs_param"],"old":"节点管理"},
        {"p":"config","n":"用户id (id)","raw":"ss_node_table_v2ray_uuid","alias":["ss_basic_v2ray_uuid"],"old":"节点管理"},
        {"p":"config","n":"额外ID (Alterld)","raw":"ss_node_table_v2ray_alterid","alias":["ss_basic_v2ray_alterid"],"old":"节点管理"},
        {"p":"config","n":"加密方式 (security)","raw":"ss_node_table_v2ray_security","alias":["ss_basic_v2ray_security"],"old":"节点管理"},
        {"p":"config","n":"传输协议 (network)","raw":"ss_node_table_v2ray_network","alias":["ss_basic_v2ray_network"],"old":"节点管理"},
        {"p":"config","n":"tcp伪装类型 (type)","raw":"ss_node_table_v2ray_headtype_tcp","alias":["ss_basic_v2ray_headtype_tcp"],"old":"节点管理"},
        {"p":"config","n":"kcp伪装类型 (type)","raw":"ss_node_table_v2ray_headtype_kcp","alias":["ss_basic_v2ray_headtype_kcp"],"old":"节点管理"},
        {"p":"config","n":"quic伪装类型 (type)","raw":"ss_node_table_v2ray_headtype_quic","alias":["ss_basic_v2ray_headtype_quic"],"old":"节点管理"},
        {"p":"config","n":"grpc模式","raw":"ss_node_table_v2ray_grpc_mode","alias":["ss_basic_v2ray_grpc_mode"],"old":"节点管理"},
        {"p":"config","n":"authority","raw":"ss_node_table_v2ray_grpc_authority","alias":["ss_basic_v2ray_grpc_authority"],"old":"节点管理"},
        {"p":"config","n":"伪装域名 (host)","raw":"ss_node_table_v2ray_network_host","alias":["ss_basic_v2ray_network_host"],"old":"节点管理"},
        {"p":"config","n":"路径 (path)","raw":"ss_node_table_v2ray_network_path","alias":["ss_basic_v2ray_network_path"],"old":"节点管理"},
        {"p":"config","n":"kcp seed","raw":"ss_node_table_v2ray_kcp_seed","alias":["ss_basic_v2ray_kcp_seed"],"old":"节点管理"},
        {"p":"config","n":"底层传输安全","raw":"ss_node_table_v2ray_network_security","alias":["ss_basic_v2ray_network_security"],"old":"节点管理"},
        {"p":"config","n":"跳过证书验证 (AllowInsecure)","raw":"ss_node_table_v2ray_network_security_ai","alias":["ss_basic_v2ray_network_security_ai"],"old":"节点管理"},
        {"p":"config","n":"ALPN · h2","raw":"ss_node_table_v2ray_network_security_alpn_h2","alias":["ss_basic_v2ray_network_security_alpn_h2"],"old":"节点管理"},
        {"p":"config","n":"ALPN · http/1.1","raw":"ss_node_table_v2ray_network_security_alpn_http","alias":["ss_basic_v2ray_network_security_alpn_http"],"old":"节点管理"},
        {"p":"config","n":"SNI","raw":"ss_node_table_v2ray_network_security_sni","alias":["ss_basic_v2ray_network_security_sni"],"old":"节点管理"},
        {"p":"config","n":"多路复用 (Mux)","raw":"ss_node_table_v2ray_mux_enable","alias":["ss_basic_v2ray_mux_enable"],"old":"节点管理"},
        {"p":"config","n":"Mux并发连接数","raw":"ss_node_table_v2ray_mux_concurrency","alias":["ss_basic_v2ray_mux_concurrency"],"old":"节点管理"},
        {"p":"config","n":"v2ray json","raw":"ss_node_table_v2ray_json","alias":["ss_basic_v2ray_json"],"old":"节点管理"},
        {"p":"config","n":"用户id (id)","raw":"ss_node_table_xray_uuid","alias":["ss_basic_xray_uuid"],"old":"节点管理"},
        {"p":"config","n":"加密 (encryption)","raw":"ss_node_table_xray_encryption","alias":["ss_basic_xray_encryption"],"old":"节点管理"},
        {"p":"config","n":"flow (流控模式，没有请留空)","raw":"ss_node_table_xray_flow","alias":["ss_basic_xray_flow"],"old":"节点管理"},
        {"p":"config","n":"传输协议 (network)","raw":"ss_node_table_xray_network","alias":["ss_basic_xray_network"],"old":"节点管理"},
        {"p":"config","n":"tcp伪装类型 (type)","raw":"ss_node_table_xray_headtype_tcp","alias":["ss_basic_xray_headtype_tcp"],"old":"节点管理"},
        {"p":"config","n":"伪装类型 (type)","raw":"ss_node_table_xray_headtype_kcp","alias":["ss_basic_xray_headtype_kcp"],"old":"节点管理"},
        {"p":"config","n":"quic伪装类型 (type)","raw":"ss_node_table_xray_headtype_quic","alias":["ss_basic_xray_headtype_quic"],"old":"节点管理"},
        {"p":"config","n":"grpc模式","raw":"ss_node_table_xray_grpc_mode","alias":["ss_basic_xray_grpc_mode"],"old":"节点管理"},
        {"p":"config","n":"authority","raw":"ss_node_table_xray_grpc_authority","alias":["ss_basic_xray_grpc_authority"],"old":"节点管理"},
        {"p":"config","n":"xhttp模式","raw":"ss_node_table_xray_xhttp_mode","alias":["ss_basic_xray_xhttp_mode"],"old":"节点管理"},
        {"p":"config","n":"伪装域名 (host)","raw":"ss_node_table_xray_network_host","alias":["ss_basic_xray_network_host"],"old":"节点管理"},
        {"p":"config","n":"路径 (path)","raw":"ss_node_table_xray_network_path","alias":["ss_basic_xray_network_path"],"old":"节点管理"},
        {"p":"config","n":"kcp seed","raw":"ss_node_table_xray_kcp_seed","alias":["ss_basic_xray_kcp_seed"],"old":"节点管理"},
        {"p":"config","n":"底层传输安全","raw":"ss_node_table_xray_network_security","alias":["ss_basic_xray_network_security"],"old":"节点管理"},
        {"p":"config","n":"跳过证书验证 (AllowInsecure)","raw":"ss_node_table_xray_network_security_ai","alias":["ss_basic_xray_network_security_ai"],"old":"节点管理"},
        {"p":"config","n":"pinnedPeerCertSha256","raw":"ss_node_table_xray_pcs","alias":["ss_basic_xray_pcs"],"old":"节点管理"},
        {"p":"config","n":"verifyPeerCertByName","raw":"ss_node_table_xray_vcn","alias":["ss_basic_xray_vcn"],"old":"节点管理"},
        {"p":"config","n":"ALPN · h3 (XHTTP，单独勾选)","raw":"ss_node_table_xray_network_security_alpn_h3","alias":["ss_basic_xray_network_security_alpn_h3"],"old":"节点管理"},
        {"p":"config","n":"ALPN · h2","raw":"ss_node_table_xray_network_security_alpn_h2","alias":["ss_basic_xray_network_security_alpn_h2"],"old":"节点管理"},
        {"p":"config","n":"ALPN · http/1.1","raw":"ss_node_table_xray_network_security_alpn_http","alias":["ss_basic_xray_network_security_alpn_http"],"old":"节点管理"},
        {"p":"config","n":"show","raw":"ss_node_table_xray_show","alias":["ss_basic_xray_show"],"old":"节点管理"},
        {"p":"config","n":"fingerprint","raw":"ss_node_table_xray_fingerprint","alias":["ss_basic_xray_fingerprint"],"old":"节点管理"},
        {"p":"config","n":"SNI","raw":"ss_node_table_xray_network_security_sni","alias":["ss_basic_xray_network_security_sni"],"old":"节点管理"},
        {"p":"config","n":"publicKey","raw":"ss_node_table_xray_publickey","alias":["ss_basic_xray_publickey"],"old":"节点管理"},
        {"p":"config","n":"shortId","raw":"ss_node_table_xray_shortid","alias":["ss_basic_xray_shortid"],"old":"节点管理"},
        {"p":"config","n":"spiderX","raw":"ss_node_table_xray_spiderx","alias":["ss_basic_xray_spiderx"],"old":"节点管理"},
        {"p":"config","n":"xray json","raw":"ss_node_table_xray_json","alias":["ss_basic_xray_json"],"old":"节点管理"},
        {"p":"config","n":"trojan 密码","raw":"ss_node_table_trojan_uuid","alias":["ss_basic_trojan_uuid"],"old":"节点管理"},
        {"p":"config","n":"跳过证书验证 (AllowInsecure)","raw":"ss_node_table_trojan_ai","alias":["ss_basic_trojan_ai"],"old":"节点管理"},
        {"p":"config","n":"pinnedPeerCertSha256","raw":"ss_node_table_trojan_pcs","alias":["ss_basic_trojan_pcs"],"old":"节点管理"},
        {"p":"config","n":"verifyPeerCertByName","raw":"ss_node_table_trojan_vcn","alias":["ss_basic_trojan_vcn"],"old":"节点管理"},
        {"p":"config","n":"SNI","raw":"ss_node_table_trojan_sni","alias":["ss_basic_trojan_sni"],"old":"节点管理"},
        {"p":"config","n":"tcp fast open","raw":"ss_node_table_trojan_tfo","alias":["ss_basic_trojan_tfo"],"old":"节点管理"},
        {"p":"config","n":"NaïveProxy 协议","raw":"ss_node_table_naive_prot","alias":["ss_basic_naive_prot"],"old":"节点管理","full":true},
        {"p":"config","n":"NaïveProxy 服务器","raw":"ss_node_table_naive_server","alias":["ss_basic_naive_server"],"old":"节点管理","full":true},
        {"p":"config","n":"NaïveProxy 端口","raw":"ss_node_table_naive_port","alias":["ss_basic_naive_port"],"old":"节点管理","full":true},
        {"p":"config","n":"NaïveProxy 账户","raw":"ss_node_table_naive_user","alias":["ss_basic_naive_user"],"old":"节点管理","full":true},
        {"p":"config","n":"NaïveProxy 密码","raw":"ss_node_table_naive_pass","alias":["ss_basic_naive_pass"],"old":"节点管理","full":true},
        {"p":"config","n":"tuic client json","raw":"ss_node_table_tuic_json","alias":["ss_basic_tuic_json"],"old":"节点管理","full":true},
        {"p":"config","n":"服务器","raw":"ss_node_table_anytls_server","alias":["ss_basic_anytls_server"],"old":"节点管理","full":true},
        {"p":"config","n":"端口","raw":"ss_node_table_anytls_port","alias":["ss_basic_anytls_port"],"old":"节点管理","full":true},
        {"p":"config","n":"认证密码","raw":"ss_node_table_anytls_pass","alias":["ss_basic_anytls_pass"],"old":"节点管理","full":true},
        {"p":"config","n":"SNI（域名）","raw":"ss_node_table_anytls_sni","alias":["ss_basic_anytls_sni"],"old":"节点管理","full":true},
        {"p":"config","n":"允许不安全","raw":"ss_node_table_anytls_ai","alias":["ss_basic_anytls_ai"],"old":"节点管理","full":true},
        {"p":"config","n":"服务器","raw":"ss_node_table_hy2_server","alias":["ss_basic_hy2_server"],"old":"节点管理"},
        {"p":"config","n":"端口","raw":"ss_node_table_hy2_port","alias":["ss_basic_hy2_port"],"old":"节点管理"},
        {"p":"config","n":"认证密码","raw":"ss_node_table_hy2_pass","alias":["ss_basic_hy2_pass"],"old":"节点管理"},
        {"p":"config","n":"最大上行（mbps）","raw":"ss_node_table_hy2_up","alias":["ss_basic_hy2_up"],"old":"节点管理"},
        {"p":"config","n":"最大下行（mbps）","raw":"ss_node_table_hy2_dl","alias":["ss_basic_hy2_dl"],"old":"节点管理"},
        {"p":"config","n":"tcp fast open","raw":"ss_node_table_hy2_tfo","alias":["ss_basic_hy2_tfo"],"old":"节点管理"},
        {"p":"config","n":"混淆类型","raw":"ss_node_table_hy2_obfs","alias":["ss_basic_hy2_obfs"],"old":"节点管理"},
        {"p":"config","n":"混淆密码","raw":"ss_node_table_hy2_obfs_pass","alias":["ss_basic_hy2_obfs_pass"],"old":"节点管理"},
        {"p":"config","n":"SNI（域名）","raw":"ss_node_table_hy2_sni","alias":["ss_basic_hy2_sni"],"old":"节点管理"},
        {"p":"config","n":"允许不安全","raw":"ss_node_table_hy2_ai","alias":["ss_basic_hy2_ai"],"old":"节点管理"},
        {"p":"config","n":"pinnedPeerCertSha256","raw":"ss_node_table_hy2_pcs","alias":["ss_basic_hy2_pcs"],"old":"节点管理"},
        {"p":"config","n":"verifyPeerCertByName","raw":"ss_node_table_hy2_vcn","alias":["ss_basic_hy2_vcn"],"old":"节点管理"},
        {"p":"config","n":"congestion","raw":"ss_node_table_hy2_cg","alias":["ss_basic_hy2_cg"],"old":"节点管理"},
        {"p":"config","n":"前置代理（链式代理）","raw":"ss_node_table_dialer_proxy","alias":["ss_basic_dialer_proxy"],"old":"节点管理"},
        {"p":"rules","n":"节点选择","raw":"ssconf_basic_node","old":"帐号设置"},
        {"p":"rules","n":"使用方式与入口模式","raw":"ss_basic_mode","old":"帐号设置"},
        {"p":"fail","n":"启用故障转移","raw":"ss_failover_enable","old":"故障转移","k":"ss_failover_enable","t":"checkbox","g":"检测与留存","v":"0"},
        {"p":"fail","n":"连续失败","raw":"ss_failover_c1","old":"故障转移","k":"ss_failover_c1","t":"checkbox","g":"连续失败","v":"0"},
        {"p":"fail","n":"连续失败次数","raw":"ss_failover_s1","old":"故障转移","k":"ss_failover_s1","t":"select","g":"连续失败","o":[["2","2"],["3","3"],["4","4"],["5","5"]],"v":"3"},
        {"p":"fail","n":"失败频次","raw":"ss_failover_c2","old":"故障转移","k":"ss_failover_c2","t":"checkbox","g":"窗口内失败","v":"0"},
        {"p":"fail","n":"最近检测次数","raw":"ss_failover_s2_1","old":"故障转移","k":"ss_failover_s2_1","t":"select","g":"窗口内失败","o":[["10","10"],["15","15"],["20","20"]],"v":"15"},
        {"p":"fail","n":"失败超过（次）","raw":"ss_failover_s2_2","old":"故障转移","k":"ss_failover_s2_2","t":"select","g":"窗口内失败","o":[["2","2"],["3","3"],["4","4"],["5","5"],["6","6"],["7","7"],["8","8"]],"v":"4"},
        {"p":"fail","n":"平均延迟","raw":"ss_failover_c3","old":"故障转移","k":"ss_failover_c3","t":"checkbox","g":"窗口内延迟","v":"0"},
        {"p":"fail","n":"最近检测次数","raw":"ss_failover_s3_1","old":"故障转移","k":"ss_failover_s3_1","t":"select","g":"窗口内延迟","o":[["10","10"],["15","15"],["20","20"]],"v":"20"},
        {"p":"fail","n":"平均延迟超过（ms）","raw":"ss_failover_s3_2","old":"故障转移","k":"ss_failover_s3_2","t":"select","g":"窗口内延迟","o":[["100","100"],["150","150"],["200","200"],["250","250"],["300","300"],["350","350"],["400","400"],["450","450"],["500","500"],["1000","1000"]],"v":"500"},
        {"p":"fail","n":"达到任意条件后","raw":"ss_failover_s4_1","old":"故障转移","k":"ss_failover_s4_1","t":"select","g":"恢复动作","o":[["0","关闭插件"],["1","重启插件"],["2","切换到"]],"v":"2"},
        {"p":"fail","n":"切换对象","raw":"ss_failover_s4_2","old":"故障转移","k":"ss_failover_s4_2","t":"select","g":"恢复动作","o":[["1","备用节点"],["2","下个节点"],["3","web延迟最低的节点"]],"v":"1"},
        {"p":"fail","n":"备用节点","raw":"ss_failover_s4_3","old":"故障转移","k":"ss_failover_s4_3","t":"select","g":"恢复动作","v":""},
        {"p":"fail","n":"状态检测时间间隔","raw":"ss_basic_interval","old":"故障转移","k":"interval","t":"select","g":"检测与留存","o":[["1","2s - 3s"],["2","4s - 7s"],["3","8s - 15s"],["4","16s - 31s"],["5","32s - 63s"]],"v":"2"},
        {"p":"fail","n":"历史日志上限（行）","raw":"ss_failover_s5","old":"故障转移","k":"ss_failover_s5","t":"select","g":"检测与留存","o":[["1000","1000"],["2000","2000"],["3000","3000"],["4000","4000"]],"v":"2000"},
        {"p":"dns","n":"选择DNS主方案","raw":"ss_basic_dns_plan","old":"DNS设定","k":"dns_plan","t":"select","o":[["1","chinadns-ng"],["2","smartdns"]],"v":"1"},
        {"p":"dns","n":"节点域名仅解析 IPv4","raw":"ss_basic_node_ipv4_only","old":"附加功能","k":"node_ipv4_only","t":"checkbox","v":"0"},
        {"p":"china","n":"选择chinadns-ng策略","raw":"ss_basic_chng","old":"DNS设定","k":"chng","t":"select","o":[["1","1：【国内优先】"],["2","2：【国外优先】"],["3","3：【智能判断】"]],"v":"3"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_china_dns_1_chk","old":"DNS设定","k":"chng_china_dns_1_chk","t":"checkbox","g":"中国 DNS · 直连 1","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_china_net_1_typ","old":"DNS设定","k":"chng_china_net_1_typ","t":"select","g":"中国 DNS · 直连 1","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"udp"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_china_udp_1_opt","old":"DNS设定","k":"chng_china_udp_1_opt","t":"select","g":"中国 DNS · 直连 1","o":choices3,"v":"223.5.5.5"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_china_udp_1_usr","old":"DNS设定","k":"chng_china_udp_1_usr","t":"text","g":"中国 DNS · 直连 1","v":"114.114.114.114"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_china_tcp_1_opt","old":"DNS设定","k":"chng_china_tcp_1_opt","t":"select","g":"中国 DNS · 直连 1","o":choices4,"v":"119.28.28.28"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_china_tcp_1_usr","old":"DNS设定","k":"chng_china_tcp_1_usr","t":"text","g":"中国 DNS · 直连 1","v":"114.114.114.114"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_china_dot_1_opt","old":"DNS设定","k":"chng_china_dot_1_opt","t":"select","g":"中国 DNS · 直连 1","o":choices5,"v":"dns.alidns.com@223.5.5.5"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_china_dot_1_usr","old":"DNS设定","k":"chng_china_dot_1_usr","t":"text","g":"中国 DNS · 直连 1","v":"dot.pub@1.12.12.21"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_china_dns_2_chk","old":"DNS设定","k":"chng_china_dns_2_chk","t":"checkbox","g":"中国 DNS · 直连 2","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_china_net_2_typ","old":"DNS设定","k":"chng_china_net_2_typ","t":"select","g":"中国 DNS · 直连 2","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"tcp"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_china_udp_2_opt","old":"DNS设定","k":"chng_china_udp_2_opt","t":"select","g":"中国 DNS · 直连 2","o":choices3,"v":"223.5.5.5"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_china_udp_2_usr","old":"DNS设定","k":"chng_china_udp_2_usr","t":"text","g":"中国 DNS · 直连 2","v":"114.114.115.115"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_china_tcp_2_opt","old":"DNS设定","k":"chng_china_tcp_2_opt","t":"select","g":"中国 DNS · 直连 2","o":choices4,"v":"119.28.28.28"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_china_tcp_2_usr","old":"DNS设定","k":"chng_china_tcp_2_usr","t":"text","g":"中国 DNS · 直连 2","v":"114.114.115.115"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_china_dot_2_opt","old":"DNS设定","k":"chng_china_dot_2_opt","t":"select","g":"中国 DNS · 直连 2","o":choices5,"v":"dns.alidns.com@223.5.5.5"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_china_dot_2_usr","old":"DNS设定","k":"chng_china_dot_2_usr","t":"text","g":"中国 DNS · 直连 2","v":"dot.pub@1.12.12.21"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_china_dns_3_chk","old":"DNS设定","k":"chng_china_dns_3_chk","t":"checkbox","g":"中国 DNS · 直连 3","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_china_net_3_typ","old":"DNS设定","k":"chng_china_net_3_typ","t":"select","g":"中国 DNS · 直连 3","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"dot"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_china_udp_3_opt","old":"DNS设定","k":"chng_china_udp_3_opt","t":"select","g":"中国 DNS · 直连 3","o":choices3,"v":"223.5.5.5"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_china_udp_3_usr","old":"DNS设定","k":"chng_china_udp_3_usr","t":"text","g":"中国 DNS · 直连 3","v":"114.114.115.115"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_china_tcp_3_opt","old":"DNS设定","k":"chng_china_tcp_3_opt","t":"select","g":"中国 DNS · 直连 3","o":choices4,"v":"119.28.28.28"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_china_tcp_3_usr","old":"DNS设定","k":"chng_china_tcp_3_usr","t":"text","g":"中国 DNS · 直连 3","v":"114.114.115.115"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_china_dot_3_opt","old":"DNS设定","k":"chng_china_dot_3_opt","t":"select","g":"中国 DNS · 直连 3","o":choices5,"v":"dns.alidns.com@223.5.5.5"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_china_dot_3_usr","old":"DNS设定","k":"chng_china_dot_3_usr","t":"text","g":"中国 DNS · 直连 3","v":"dot.pub@1.12.12.21"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_trust_dns_1_chk","old":"DNS设定","k":"chng_trust_dns_1_chk","t":"checkbox","g":"可信 DNS · 代理 1","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_trust_net_1_typ","old":"DNS设定","k":"chng_trust_net_1_typ","t":"select","g":"可信 DNS · 代理 1","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"tcp"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_trust_udp_1_opt","old":"DNS设定","k":"chng_trust_udp_1_opt","t":"select","g":"可信 DNS · 代理 1","o":choices2,"v":"1.1.1.1"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_trust_udp_1_usr","old":"DNS设定","k":"chng_trust_udp_1_usr","t":"text","g":"可信 DNS · 代理 1","v":"8.8.8.8:53"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_trust_tcp_1_opt","old":"DNS设定","k":"chng_trust_tcp_1_opt","t":"select","g":"可信 DNS · 代理 1","o":choices2,"v":"8.8.8.8"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_trust_tcp_1_usr","old":"DNS设定","k":"chng_trust_tcp_1_usr","t":"text","g":"可信 DNS · 代理 1","v":"8.8.8.8:53"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_trust_dot_1_opt","old":"DNS设定","k":"chng_trust_dot_1_opt","t":"select","g":"可信 DNS · 代理 1","o":choices6,"v":"dns.google.com@8.8.4.4"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_trust_dot_1_usr","old":"DNS设定","k":"chng_trust_dot_1_usr","t":"text","g":"可信 DNS · 代理 1","v":"one.one.one.one@1.1.1.1"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_trust_dns_2_chk","old":"DNS设定","k":"chng_trust_dns_2_chk","t":"checkbox","g":"可信 DNS · 代理 2","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_trust_net_2_typ","old":"DNS设定","k":"chng_trust_net_2_typ","t":"select","g":"可信 DNS · 代理 2","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"tcp"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_trust_udp_2_opt","old":"DNS设定","k":"chng_trust_udp_2_opt","t":"select","g":"可信 DNS · 代理 2","o":choices2,"v":"1.1.1.1"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_trust_udp_2_usr","old":"DNS设定","k":"chng_trust_udp_2_usr","t":"text","g":"可信 DNS · 代理 2","v":"8.8.8.8:53"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_trust_tcp_2_opt","old":"DNS设定","k":"chng_trust_tcp_2_opt","t":"select","g":"可信 DNS · 代理 2","o":choices2,"v":"1.1.1.1"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_trust_tcp_2_usr","old":"DNS设定","k":"chng_trust_tcp_2_usr","t":"text","g":"可信 DNS · 代理 2","v":"8.8.8.8:53"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_trust_dot_2_opt","old":"DNS设定","k":"chng_trust_dot_2_opt","t":"select","g":"可信 DNS · 代理 2","o":choices6,"v":"dns.google.com@8.8.4.4"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_trust_dot_2_usr","old":"DNS设定","k":"chng_trust_dot_2_usr","t":"text","g":"可信 DNS · 代理 2","v":"one.one.one.one@1.1.1.1"},
        {"p":"china","n":"启用该上游","raw":"ss_basic_chng_trust_dns_3_chk","old":"DNS设定","k":"chng_trust_dns_3_chk","t":"checkbox","g":"可信 DNS · 代理 3","v":"1"},
        {"p":"china","n":"传输协议","raw":"ss_basic_chng_trust_net_3_typ","old":"DNS设定","k":"chng_trust_net_3_typ","t":"select","g":"可信 DNS · 代理 3","o":[["udp","udp"],["tcp","tcp"],["dot","dot"]],"v":"dot"},
        {"p":"china","n":"UDP 服务器","raw":"ss_basic_chng_trust_udp_3_opt","old":"DNS设定","k":"chng_trust_udp_3_opt","t":"select","g":"可信 DNS · 代理 3","o":choices2,"v":"1.1.1.1"},
        {"p":"china","n":"UDP 自定义地址","raw":"ss_basic_chng_trust_udp_3_usr","old":"DNS设定","k":"chng_trust_udp_3_usr","t":"text","g":"可信 DNS · 代理 3","v":"8.8.8.8:53"},
        {"p":"china","n":"TCP 服务器","raw":"ss_basic_chng_trust_tcp_3_opt","old":"DNS设定","k":"chng_trust_tcp_3_opt","t":"select","g":"可信 DNS · 代理 3","o":choices2,"v":"8.8.8.8"},
        {"p":"china","n":"TCP 自定义地址","raw":"ss_basic_chng_trust_tcp_3_usr","old":"DNS设定","k":"chng_trust_tcp_3_usr","t":"text","g":"可信 DNS · 代理 3","v":"8.8.8.8:53"},
        {"p":"china","n":"DOT 服务器","raw":"ss_basic_chng_trust_dot_3_opt","old":"DNS设定","k":"chng_trust_dot_3_opt","t":"select","g":"可信 DNS · 代理 3","o":choices6,"v":"dns.google.com@8.8.4.4"},
        {"p":"china","n":"DOT 自定义地址","raw":"ss_basic_chng_trust_dot_3_usr","old":"DNS设定","k":"chng_trust_dot_3_usr","t":"text","g":"可信 DNS · 代理 3","v":"one.one.one.one@1.1.1.1"},
        {"p":"china","n":"过滤直连 AAAA","raw":"ss_basic_chng_ipv6_drop_direc","old":"DNS设定","k":"chng_ipv6_drop_direc","t":"checkbox","v":"0"},
        {"p":"china","n":"过滤代理 AAAA","raw":"ss_basic_chng_ipv6_drop_proxy","old":"DNS设定","k":"chng_ipv6_drop_proxy","t":"checkbox","v":"1"},
        {"p":"smart","n":"选择smartdns策略","raw":"ss_basic_smrt","old":"DNS设定","k":"smrt","t":"select","o":[["1","1：【国内优先】"],["2","2：【国外优先】"],["3","3：【智能判断】"]],"v":"1"},
        {"p":"dns","n":"屏蔽BlockList域名解析","raw":"ss_basic_block_resov","old":"DNS设定","k":"block_resov","t":"checkbox","v":"0"},
        {"p":"dns","n":"替换dnsmasq(实验特性)","raw":"ss_basic_dns_serverx","old":"DNS设定","k":"dns_serverx","t":"checkbox","v":"0"},
        {"p":"dns","n":"DNS重定向","raw":"ss_basic_dns_hijack","old":"DNS设定","k":"dns_hijack","t":"checkbox","v":"1"},
        {"p":"dig","n":"测试域名","raw":"ss_basic_dig_opt","old":"DNS设定","k":"dig_opt","t":"select","o":[["group","国内域名"],["www.baidu.com","www.baidu.com"],["www.sina.com.cn","www.sina.com.cn"],["www.sohu.com","www.sohu.com"],["www.163.com","www.163.com"],["www.qq.com","www.qq.com"],["www.taobao.com","www.taobao.com"],["www.jd.com","www.jd.com"],["www.bilibili.com","www.bilibili.com"],["www.bing.com","www.bing.com"],["group","国外域名"],["www.google.com","www.google.com"],["www.google.com.hk","www.google.com.hk"],["www.youtube.com","www.youtube.com"],["www.facebook.com","www.facebook.com"],["www.twitter.com","www.twitter.com"],["www.wikipedia.org","www.wikipedia.org"],["www.instagram.com","www.instagram.com"],["www.netflix.com","www.netflix.com"],["www.reddit.com","www.reddit.com"],["www.github.com","www.github.com"],["group","自定义域名"],["99","自定义域名"]],"v":"www.baidu.com"},
        {"p":"dig","n":"自定义域名","raw":"ss_basic_dig_opt_usr","old":"DNS设定","k":"dig_opt_usr","t":"text","v":""},
        {"p":"dns","n":"自定义dnsmasq","raw":"ss_dnsmasq","old":"DNS设定","k":"ss_dnsmasq","t":"textarea","v":""},
        {"p":"wan","n":"直连 IP / CIDR","raw":"ss_wan_white_ip","old":"黑白名单"},
        {"p":"wan","n":"直连域名","raw":"ss_wan_white_domain","old":"黑白名单"},
        {"p":"wan","n":"强制代理 IP / CIDR","raw":"ss_wan_black_ip","old":"黑白名单"},
        {"p":"wan","n":"强制代理域名","raw":"ss_wan_black_domain","old":"黑白名单"},
        {"p":"update","n":"规则定时更新任务","raw":"ss_basic_rule_update","old":"更新管理","k":"rule_update","t":"select","o":[["0","禁用"],["1","开启"]],"v":"0"},
        {"p":"update","n":"更新时刻","raw":"ss_basic_rule_update_time","old":"更新管理","k":"rule_update_time","t":"select","o":[["0","00:00时"],["1","01:00时"],["2","02:00时"],["3","03:00时"],["4","04:00时"],["5","05:00时"],["6","06:00时"],["7","07:00时"],["8","08:00时"],["9","09:00时"],["10","10:00时"],["11","11:00时"],["12","12:00时"],["13","13:00时"],["14","14:00时"],["15","15:00时"],["16","16:00时"],["17","17:00时"],["18","18:00时"],["19","19:00时"],["20","20:00时"],["21","21:00时"],["22","22:00时"],["23","23:00时"]],"v":"4"},
        {"p":"update","n":"自动更新 · gfwlist","raw":"ss_basic_gfwlist_update","old":"更新管理","k":"gfwlist_update","t":"checkbox","v":"1"},
        {"p":"update","n":"自动更新 · chnroute","raw":"ss_basic_chnroute_update","old":"更新管理","k":"chnroute_update","t":"checkbox","v":"1"},
        {"p":"update","n":"自动更新 · chnlist","raw":"ss_basic_chnlist_update","old":"更新管理","k":"chnlist_update","t":"checkbox","v":"1"},
        {"p":"defaults","n":"订阅地址","raw":"ss_online_links","old":"更新管理 · 节点订阅","k":"ss_online_links","t":"textarea","g":"下载与过滤","v":""},
        {"p":"defaults","n":"订阅节点模式设定","raw":"ssr_subscribe_mode","old":"更新管理 · 节点订阅","k":"ssr_subscribe_mode","t":"select","g":"下载与过滤","o":[["1","gfw黑名单模式"],["2","大陆白名单模式"],["3","游戏模式"],["5","全局代理模式"]],"v":"2"},
        {"p":"defaults","n":"Hy2 上行（Mbps）","raw":"ss_basic_hy2_up_speed","old":"更新管理 · 节点订阅","k":"hy2_up_speed","t":"text","g":"Hy2 参数","v":""},
        {"p":"defaults","n":"Hy2 下行（Mbps）","raw":"ss_basic_hy2_dl_speed","old":"更新管理 · 节点订阅","k":"hy2_dl_speed","t":"text","g":"Hy2 参数","v":""},
        {"p":"defaults","n":"Hy2 TCP Fast Open","raw":"ss_basic_hy2_tfo_switch","old":"更新管理 · 节点订阅","k":"hy2_tfo_switch","t":"select","g":"Hy2 参数","o":[["0","强制关闭"],["1","强制开启"],["2","根据订阅"]],"v":"2"},
        {"p":"defaults","n":"Hy2 拥塞控制","raw":"ss_basic_hy2_cg_opt","old":"更新管理 · 节点订阅","k":"hy2_cg_opt","t":"select","g":"Hy2 参数","o":[["reno","reno"],["bbr","bbr"],["brutal","brutal"],["force-brutal","force-brutal"]],"v":"brutal"},
        {"p":"defaults","n":"订阅节点允许不安全","raw":"ss_basic_sub_ai","old":"更新管理 · 节点订阅","k":"sub_ai","t":"checkbox","g":"下载与过滤","v":"0"},
        {"p":"defaults","n":"订阅逐节点日志","raw":"ss_basic_sub_node_log","old":"更新管理 · 节点订阅","k":"sub_node_log","t":"checkbox","g":"下载与过滤","v":"0"},
        {"p":"defaults","n":"保留订阅信息节点","raw":"ss_basic_sub_keep_info_node","old":"更新管理 · 节点订阅","k":"sub_keep_info_node","t":"checkbox","g":"下载与过滤","v":"0"},
        {"p":"defaults","n":"下载订阅时走代理网络","raw":"ss_basic_online_links_proxy","old":"更新管理 · 节点订阅","k":"online_links_proxy","t":"select","g":"下载与过滤","o":[["0","自动判断"],["1","走代理"],["2","不走代理"]],"v":"0"},
        {"p":"defaults","n":"自定义UserAgent","raw":"ss_basic_online_ua","old":"更新管理 · 节点订阅","k":"online_ua","t":"select","g":"下载与过滤","o":[["0","fancyss默认（≥3.3.9）"],["1","curl/wget（≤3.3.8）"],["2","V2rayN"],["3","V2rayNG"],["4","Shadowrocket"]],"v":"0"},
        {"p":"defaults","n":"订阅计划任务","raw":"ss_basic_node_update","old":"更新管理 · 节点订阅","k":"node_update","t":"select","g":"定时更新","o":[["0","禁用"],["1","开启"]],"v":"0"},
        {"p":"defaults","n":"更新日期","raw":"ss_basic_node_update_day","old":"更新管理 · 节点订阅","k":"node_update_day","t":"select","g":"定时更新","o":[["0","每天"],["1","周一"],["2","周二"],["3","周三"],["4","周四"],["5","周五"],["6","周六"],["7","周日"]],"v":"6"},
        {"p":"defaults","n":"更新时间","raw":"ss_basic_node_update_hr","old":"更新管理 · 节点订阅","k":"node_update_hr","t":"select","g":"定时更新","o":[["0","0点"],["1","1点"],["2","2点"],["3","3点"],["4","4点"],["5","5点"],["6","6点"],["7","7点"],["8","8点"],["9","9点"],["10","10点"],["11","11点"],["12","12点"],["13","13点"],["14","14点"],["15","15点"],["16","16点"],["17","17点"],["18","18点"],["19","19点"],["20","20点"],["21","21点"],["22","22点"],["23","23点"]],"v":"3"},
        {"p":"defaults","n":"[排除]关键词（含关键词的节点不会添加）","raw":"ss_basic_exclude","old":"更新管理 · 节点订阅","k":"exclude","t":"text","g":"下载与过滤","v":""},
        {"p":"defaults","n":"[包括]关键词（含关键词的节点才会添加）","raw":"ss_basic_include","old":"更新管理 · 节点订阅","k":"include","t":"text","g":"下载与过滤","v":""},
        {"p":"defaults","n":"高级订阅设置","raw":"ss_adv_sub","old":"更新管理 · 节点订阅","k":"ss_adv_sub","t":"checkbox","g":"显示选项","v":"0"},
        {"p":"cron","n":"重启频率","raw":"ss_reboot_check","old":"附加功能","k":"ss_reboot_check","t":"select","o":[["0","关闭"],["1","每天"],["2","每周"],["3","每月"],["4","每隔"],["5","自定义"]],"v":"0"},
        {"p":"cron","n":"星期","raw":"ss_basic_week","old":"附加功能","k":"week","t":"select","o":[["1","一"],["2","二"],["3","三"],["4","四"],["5","五"],["6","六"],["7","日"]],"v":"1"},
        {"p":"cron","n":"日期","raw":"ss_basic_day","old":"附加功能","k":"day","t":"select","o":[["1","1日"],["2","2日"],["3","3日"],["4","4日"],["5","5日"],["6","6日"],["7","7日"],["8","8日"],["9","9日"],["10","10日"],["11","11日"],["12","12日"],["13","13日"],["14","14日"],["15","15日"],["16","16日"],["17","17日"],["18","18日"],["19","19日"],["20","20日"],["21","21日"],["22","22日"],["23","23日"],["24","24日"],["25","25日"],["26","26日"],["27","27日"],["28","28日"],["29","29日"],["30","30日"],["31","31日"]],"v":"1"},
        {"p":"cron","n":"间隔分钟数","raw":"ss_basic_inter_min","old":"附加功能","k":"inter_min","t":"select","o":[["1","1"],["5","5"],["10","10"],["15","15"],["20","20"],["25","25"],["30","30"]],"v":"1"},
        {"p":"cron","n":"间隔小时数","raw":"ss_basic_inter_hour","old":"附加功能","k":"inter_hour","t":"select","o":[["1","1"],["2","2"],["3","3"],["4","4"],["5","5"],["6","6"],["7","7"],["8","8"],["9","9"],["10","10"],["11","11"],["12","12"]],"v":"1"},
        {"p":"cron","n":"间隔天数","raw":"ss_basic_inter_day","old":"附加功能","k":"inter_day","t":"select","o":[["1","1"],["2","2"],["3","3"],["4","4"],["5","5"],["6","6"],["7","7"],["8","8"],["9","9"],["10","10"],["11","11"],["12","12"],["13","13"],["14","14"],["15","15"],["16","16"],["17","17"],["18","18"],["19","19"],["20","20"],["21","21"],["22","22"],["23","23"],["24","24"],["25","25"],["26","26"],["27","27"],["28","28"],["29","29"],["30","30"]],"v":"1"},
        {"p":"cron","n":"间隔单位","raw":"ss_basic_inter_pre","old":"附加功能","k":"inter_pre","t":"select","o":[["1","分钟"],["2","小时"],["3","天"]],"v":"1"},
        {"p":"cron","n":"指定小时（逗号分隔）","raw":"ss_basic_custom","old":"附加功能","k":"custom","t":"text","v":""},
        {"p":"cron","n":"小时","raw":"ss_basic_time_hour","old":"附加功能","k":"time_hour","t":"select","o":[["0","0时"],["1","1时"],["2","2时"],["3","3时"],["4","4时"],["5","5时"],["6","6时"],["7","7时"],["8","8时"],["9","9时"],["10","10时"],["11","11时"],["12","12时"],["13","13时"],["14","14时"],["15","15时"],["16","16时"],["17","17时"],["18","18时"],["19","19时"],["20","20时"],["21","21时"],["22","22时"],["23","23时"]],"v":"0"},
        {"p":"cron","n":"分钟","raw":"ss_basic_time_min","old":"附加功能","k":"time_min","t":"select","o":[["0","0分"],["1","1分"],["2","2分"],["3","3分"],["4","4分"],["5","5分"],["6","6分"],["7","7分"],["8","8分"],["9","9分"],["10","10分"],["11","11分"],["12","12分"],["13","13分"],["14","14分"],["15","15分"],["16","16分"],["17","17分"],["18","18分"],["19","19分"],["20","20分"],["21","21分"],["22","22分"],["23","23分"],["24","24分"],["25","25分"],["26","26分"],["27","27分"],["28","28分"],["29","29分"],["30","30分"],["31","31分"],["32","32分"],["33","33分"],["34","34分"],["35","35分"],["36","36分"],["37","37分"],["38","38分"],["39","39分"],["40","40分"],["41","41分"],["42","42分"],["43","43分"],["44","44分"],["45","45分"],["46","46分"],["47","47分"],["48","48分"],["49","49分"],["50","50分"],["51","51分"],["52","52分"],["53","53分"],["54","54分"],["55","55分"],["56","56分"],["57","57分"],["58","58分"],["59","59分"],["60","60分"]],"v":"0"},
        {"p":"prefs","n":"节点列表最大显示行数","raw":"ss_basic_row","old":"附加功能","k":"row","t":"select","o":[["10","10"],["11","11"],["12","12"],["13","13"],["14","14"],["15","15"],["16","16"],["17","17"],["18","18"],["19","19"],["20","20"],["21","21"],["22","22"],["23","23"],["24","24"],["25","25"],["26","26"],["27","27"]],"v":"15"},
        {"p":"prefs","n":"开启生成二维码功能","raw":"ss_basic_qrcode","old":"附加功能","k":"qrcode","t":"checkbox","v":"1"},
        {"p":"prefs","n":"开启节点排序功能","raw":"ss_basic_dragable","old":"附加功能","k":"dragable","t":"checkbox","v":"1"},
        {"p":"prefs","n":"节点管理使用卡片视图","raw":"ss_basic_node_cards","old":"附加功能","k":"node_cards","t":"checkbox","v":"1"},
        {"p":"prefs","n":"节点管理页面设为默认标签页","raw":"ss_basic_tablet","old":"附加功能","k":"tablet","t":"checkbox","v":"0"},
        {"p":"prefs","n":"节点管理页面隐藏服务器地址","raw":"ss_basic_noserver","old":"附加功能","k":"noserver","t":"checkbox","v":"0"},
        {"p":"dual","n":"开启ipv6代理","raw":"ss_basic_proxy_ipv6","old":"附加功能"},
        {"p":"dual","n":"全局 IPv6 出口","raw":"ss_basic_proxy_ipv6_outbound","old":"附加功能"},
        {"p":"dual","n":"IPv6出口节点","raw":"ss_basic_proxy_ipv6_node","old":"附加功能"},
        {"p":"dual","n":"继承分支的 IPv6 优先级","raw":"ss_basic_proxy_ipv6_priority","old":"附加功能"},
        {"p":"dns","n":"New Bing模式","raw":"ss_basic_proxy_newb","old":"附加功能","k":"proxy_newb","t":"checkbox","v":"1"},
        {"p":"rtc","n":"开启WebRTC防泄漏","raw":"ss_basic_block_webrtc","old":"附加功能","k":"block_webrtc","t":"checkbox","v":"0"},
        {"p":"rtc","n":"WebRTC处理行为","raw":"ss_basic_block_webrtc_action","old":"附加功能","k":"block_webrtc_action","t":"select","o":[["reject","直接拦截（彻底防泄漏，可能影响语音/视频）"],["proxy","通过节点转发（保持语音/视频可用）"]],"v":"reject"},
        {"p":"rtc","n":"WebRTC转发节点","raw":"ss_basic_block_webrtc_node","old":"附加功能","k":"block_webrtc_node","t":"select","o":[["","跟随当前主节点"]],"v":""},
        {"p":"rtc","n":"WebRTC拦截端口范围","raw":"ss_basic_block_webrtc_ports","old":"附加功能","k":"block_webrtc_ports","t":"select","o":[["common","常见端口（3478-3481,5349,19302-19309）"],["all","所有端口（保留DNS/DHCP/NTP）"]],"v":"common"},
        {"p":"rtc","n":"WebRTC防泄漏同时处理IPv6","raw":"ss_basic_block_webrtc_ipv6","old":"附加功能","k":"block_webrtc_ipv6","t":"checkbox","v":"1"},
        {"p":"core","n":"ssr开启多核心支持","raw":"ss_basic_mcore","old":"附加功能","k":"mcore","t":"checkbox","g":"性能选项","v":"1"},
        {"p":"core","n":"ss/v2ray/xray开启tcp fast open","raw":"ss_basic_tfo","old":"附加功能","k":"tfo","t":"checkbox","g":"性能选项","v":"0"},
        {"p":"core","n":"Xray 热重载","raw":"ss_basic_shunt_hot_reload","old":"附加功能","k":"shunt_hot_reload","t":"checkbox","g":"性能选项","v":"0"},
        {"p":"checks","n":"运行状态检测模式","raw":"ss_basic_status_mode","old":"附加功能","k":"status_mode","t":"select","o":[["serve","serve 常驻低开销（推荐）"],["once","once 按次启动"],["","兼容模式"]],"v":"serve"},
        {"p":"core","n":"插件开启时 - 跳过网络可用性检测","raw":"ss_basic_nonetcheck","old":"附加功能","k":"nonetcheck","t":"checkbox","g":"启动检查","v":"0"},
        {"p":"core","n":"插件开启时 - 跳过国内出口ip检测","raw":"ss_basic_nochnipcheck","old":"附加功能","k":"nochnipcheck","t":"checkbox","g":"启动检查","v":"0"},
        {"p":"core","n":"插件开启时 - 跳过代理出口ip检测","raw":"ss_basic_nofrnipcheck","old":"附加功能","k":"nofrnipcheck","t":"checkbox","g":"启动检查","v":"0"},
        {"p":"core","n":"插件开启时 - 跳过程序启动检测","raw":"ss_basic_noruncheck","old":"附加功能","k":"noruncheck","t":"checkbox","g":"启动检查","v":"0"},
        {"p":"profiles","n":"订阅别名","raw":"submgr_profile_name","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"订阅链接","raw":"submgr_profile_url","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"启用订阅","raw":"submgr_profile_enabled","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"节点模式","raw":"submgr_profile_subscribe_mode","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"下载策略","raw":"submgr_profile_download_policy","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"UA 模式","raw":"submgr_profile_ua_mode","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"UA 预设","raw":"submgr_profile_ua_preset","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"UA 自定义","raw":"submgr_profile_ua_custom","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"排除关键词","raw":"submgr_profile_exclude","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"包含关键词","raw":"submgr_profile_include","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"允许不安全","raw":"submgr_profile_allow_insecure","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"上行 Mbps","raw":"submgr_profile_hy2_up","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"下行 Mbps","raw":"submgr_profile_hy2_dl","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"TCP Fast Open","raw":"submgr_profile_hy2_tfo_switch","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"拥塞控制","raw":"submgr_profile_hy2_cg_opt","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"启用定时更新","raw":"submgr_profile_schedule_enabled","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"更新频率","raw":"submgr_profile_schedule_type","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"星期","raw":"submgr_profile_schedule_week","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"每月日期","raw":"submgr_profile_schedule_day","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"间隔数量","raw":"submgr_profile_schedule_interval_value","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"间隔单位","raw":"submgr_profile_schedule_interval_unit","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"指定小时","raw":"submgr_profile_schedule_custom_hours","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"小时","raw":"submgr_profile_schedule_hour","old":"节点管理 · 订阅管理"},
        {"p":"profiles","n":"分钟","raw":"submgr_profile_schedule_minute","old":"节点管理 · 订阅管理"},
        {"p":"custom","n":"集合名称","raw":"shunt_custom_name","old":"节点分流"},
        {"p":"custom","n":"集合描述","raw":"shunt_custom_desc","old":"节点分流"},
        {"p":"custom","n":"推荐用于","raw":"shunt_custom_policy","old":"节点分流"},
        {"p":"custom","n":"域名规则","raw":"shunt_custom_domain","old":"节点分流"},
        {"p":"custom","n":"IP 与 CIDR 规则","raw":"shunt_custom_ip","old":"节点分流"},
        {"p":"acl","n":"匹配方式","raw":"ss_acl_match","old":"访问控制"},
        {"p":"acl","n":"客户端 IP / CIDR","raw":"ss_acl_ip","old":"访问控制"},
        {"p":"acl","n":"MAC 地址","raw":"ss_acl_mac","old":"访问控制"},
        {"p":"acl","n":"主机别名","raw":"ss_acl_name","old":"访问控制"},
        {"p":"acl","n":"访问控制模式","raw":"ss_acl_mode","old":"访问控制"},
        {"p":"acl","n":"UDP 代理","raw":"ss_acl_udp","old":"访问控制"},
        {"p":"acl","n":"屏蔽 QUIC","raw":"ss_acl_quic","old":"访问控制"},
        {"p":"acl","n":"代理端口","raw":"ss_acl_port","old":"访问控制"},
        {"p":"acl","n":"访问控制模式","raw":"ss_acl_default_mode","old":"访问控制"},
        {"p":"acl","n":"UDP 代理","raw":"ss_acl_default_udp","old":"访问控制"},
        {"p":"acl","n":"屏蔽 QUIC","raw":"ss_acl_default_quic","old":"访问控制"},
        {"p":"acl","n":"代理端口","raw":"ss_acl_default_port","old":"访问控制"},
        {"p":"smart","n":"chn 组 DNS","raw":"smartdns_chn_selector","alias":["ss_basic_smrt_chn_dns"],"old":"DNS设定","k":"smrt_chn","t":"select","o":[["运营商 DNS 1","运营商 DNS 1 · UDP"],["运营商 DNS 2","运营商 DNS 2 · UDP"],["UDP · 223.5.5.5","阿里公共DNS · UDP · 223.5.5.5"],["TCP · 223.5.5.5","阿里公共DNS · TCP · 223.5.5.5"],["UDP · 223.6.6.6","阿里公共DNS · UDP · 223.6.6.6"],["TCP · 223.6.6.6","阿里公共DNS · TCP · 223.6.6.6"],["UDP · 2400:3200::1","阿里公共DNS · UDP · 2400:3200::1"],["TCP · 2400:3200::1","阿里公共DNS · TCP · 2400:3200::1"],["UDP · 2400:3200:baba::1","阿里公共DNS · UDP · 2400:3200:baba::1"],["TCP · 2400:3200:baba::1","阿里公共DNS · TCP · 2400:3200:baba::1"],["TLS · dns.alidns.com@223.5.5.5","阿里公共DNS · TLS · dns.alidns.com@223.5.5.5"],["TLS · dns.alidns.com@223.6.6.6","阿里公共DNS · TLS · dns.alidns.com@223.6.6.6"],["TLS · dns.alidns.com@2400:3200::1","阿里公共DNS · TLS · dns.alidns.com@2400:3200::1"],["TLS · dns.alidns.com@2400:3200:baba::1","阿里公共DNS · TLS · dns.alidns.com@2400:3200:baba::1"],["UDP · 119.29.29.29","DNSPod DNS · UDP · 119.29.29.29"],["UDP · 119.28.28.28","DNSPod DNS · UDP · 119.28.28.28"],["TCP · 119.28.28.28","DNSPod DNS · TCP · 119.28.28.28"],["UDP · 2402:4e00::","DNSPod DNS · UDP · 2402:4e00::"],["TCP · 2402:4e00::","DNSPod DNS · TCP · 2402:4e00::"],["UDP · 2402:4e00:1::","DNSPod DNS · UDP · 2402:4e00:1::"],["TCP · 2402:4e00:1::","DNSPod DNS · TCP · 2402:4e00:1::"],["TLS · dot.pub@120.53.53.53","DNSPod DNS · TLS · dot.pub@120.53.53.53"],["TLS · dot.pub@1.12.12.21","DNSPod DNS · TLS · dot.pub@1.12.12.21"],["UDP · 114.114.114.114","114 DNS · UDP · 114.114.114.114"],["TCP · 114.114.114.114","114 DNS · TCP · 114.114.114.114"],["UDP · 114.114.114.115","114 DNS · UDP · 114.114.114.115"],["TCP · 114.114.114.115","114 DNS · TCP · 114.114.114.115"],["UDP · 114.114.114.119","114 DNS · UDP · 114.114.114.119"],["TCP · 114.114.114.119","114 DNS · TCP · 114.114.114.119"],["UDP · 114.114.115.119","114 DNS · UDP · 114.114.115.119"],["TCP · 114.114.115.119","114 DNS · TCP · 114.114.115.119"],["UDP · 114.114.114.110","114 DNS · UDP · 114.114.114.110"],["TCP · 114.114.114.110","114 DNS · TCP · 114.114.114.110"],["UDP · 114.114.115.110","114 DNS · UDP · 114.114.115.110"],["TCP · 114.114.115.110","114 DNS · TCP · 114.114.115.110"],["TLS · dot.360.cn@180.163.249.75","360安全DNS · TLS · dot.360.cn@180.163.249.75"],["TLS · dot.360.cn@106.63.24.74","360安全DNS · TLS · dot.360.cn@106.63.24.74"],["TLS · dot.360.cn@36.99.170.86","360安全DNS · TLS · dot.360.cn@36.99.170.86"],["UDP · 52.80.66.66","OneDNS · UDP · 52.80.66.66"],["TCP · 52.80.66.66","OneDNS · TCP · 52.80.66.66"],["UDP · 117.50.22.22","OneDNS · UDP · 117.50.22.22"],["TCP · 117.50.22.22","OneDNS · TCP · 117.50.22.22"],["UDP · 2400:7fc0:849e:200::4","OneDNS · UDP · 2400:7fc0:849e:200::4"],["TCP · 2400:7fc0:849e:200::4","OneDNS · TCP · 2400:7fc0:849e:200::4"],["UDP · 2400:7fc0:849e:200::4","OneDNS · UDP · 2400:7fc0:849e:200::4"],["TCP · 2400:7fc0:849e:200::4","OneDNS · TCP · 2400:7fc0:849e:200::4"],["UDP · 117.50.10.10","OneDNS · UDP · 117.50.10.10"],["TCP · 117.50.10.10","OneDNS · TCP · 117.50.10.10"],["UDP · 52.80.52.52","OneDNS · UDP · 52.80.52.52"],["TCP · 52.80.52.52","OneDNS · TCP · 52.80.52.52"],["UDP · 2400:7fc0:849e:200::8","OneDNS · UDP · 2400:7fc0:849e:200::8"],["TCP · 2400:7fc0:849e:200::8","OneDNS · TCP · 2400:7fc0:849e:200::8"],["UDP · 2404:c2c0:85d8:901::8","OneDNS · UDP · 2404:c2c0:85d8:901::8"],["TCP · 2404:c2c0:85d8:901::8","OneDNS · TCP · 2404:c2c0:85d8:901::8"],["UDP · 117.50.60.30","OneDNS · UDP · 117.50.60.30"],["TCP · 117.50.60.30","OneDNS · TCP · 117.50.60.30"],["UDP · 52.80.60.30","OneDNS · UDP · 52.80.60.30"],["TCP · 52.80.60.30","OneDNS · TCP · 52.80.60.30"],["TLS · dot.onedns.net@106.75.177.177","OneDNS · TLS · dot.onedns.net@106.75.177.177"],["TLS · dot.onedns.net@106.75.165.71","OneDNS · TLS · dot.onedns.net@106.75.165.71"],["UDP · 1.2.4.8","CNNIC DNS · UDP · 1.2.4.8"],["TCP · 1.2.4.8","CNNIC DNS · TCP · 1.2.4.8"],["UDP · 210.2.4.8","CNNIC DNS · UDP · 210.2.4.8"],["TCP · 210.2.4.8","CNNIC DNS · TCP · 210.2.4.8"],["UDP · 180.76.76.76","百度DNS · UDP · 180.76.76.76"],["TCP · 180.76.76.76","百度DNS · TCP · 180.76.76.76"],["UDP · 180.184.1.1","字节跳动DNS · UDP · 180.184.1.1"],["TCP · 180.184.1.1","字节跳动DNS · TCP · 180.184.1.1"],["UDP · 180.184.2.2","字节跳动DNS · UDP · 180.184.2.2"],["TCP · 180.184.2.2","字节跳动DNS · TCP · 180.184.2.2"],["UDP · 159.226.8.6","教育网DNS · UDP · 159.226.8.6"],["TCP · 159.226.8.6","教育网DNS · TCP · 159.226.8.6"],["UDP · 159.226.8.7","教育网DNS · UDP · 159.226.8.7"],["TCP · 159.226.8.7","教育网DNS · TCP · 159.226.8.7"],["UDP · 2001:cc0::1","教育网DNS · UDP · 2001:cc0::1"],["TCP · 2001:cc0::1","教育网DNS · TCP · 2001:cc0::1"],["UDP · 101.6.6.6","教育网DNS · UDP · 101.6.6.6"],["TCP · 101.6.6.6","教育网DNS · TCP · 101.6.6.6"],["UDP · 2402:f000:1:416:101:6:6:6","教育网DNS · UDP · 2402:f000:1:416:101:6:6:6"],["TCP · 2402:f000:1:416:101:6:6:6","教育网DNS · TCP · 2402:f000:1:416:101:6:6:6"],["UDP · 58.132.8.1","教育网DNS · UDP · 58.132.8.1"],["UDP · 101.7.8.9","教育网DNS · UDP · 101.7.8.9"],["TCP · 101.7.8.9","教育网DNS · TCP · 101.7.8.9"]],"v":"运营商 DNS 1"},
        {"p":"smart","n":"gfw 组 DNS","raw":"smartdns_gfw_selector","alias":["ss_basic_smrt_gfw_dns"],"old":"DNS设定","k":"smrt_gfw","t":"select","o":[["UDP · 8.8.8.8","Google DNS · UDP · 8.8.8.8"],["TCP · 8.8.8.8","Google DNS · TCP · 8.8.8.8"],["UDP · 8.8.4.4","Google DNS · UDP · 8.8.4.4"],["TCP · 8.8.4.4","Google DNS · TCP · 8.8.4.4"],["UDP · 2001:4860:4860::8888","Google DNS · UDP · 2001:4860:4860::8888"],["TCP · 2001:4860:4860::8888","Google DNS · TCP · 2001:4860:4860::8888"],["UDP · 2001:4860:4860::8844","Google DNS · UDP · 2001:4860:4860::8844"],["TCP · 2001:4860:4860::8844","Google DNS · TCP · 2001:4860:4860::8844"],["TLS · dns.google.com@8.8.8.8","Google DNS · TLS · dns.google.com@8.8.8.8"],["TLS · dns.google.com@8.8.4.4","Google DNS · TLS · dns.google.com@8.8.4.4"],["UDP · 1.1.1.1","Cloudflare DNS · UDP · 1.1.1.1"],["TCP · 1.1.1.1","Cloudflare DNS · TCP · 1.1.1.1"],["UDP · 1.0.0.1","Cloudflare DNS · UDP · 1.0.0.1"],["TCP · 1.0.0.1","Cloudflare DNS · TCP · 1.0.0.1"],["UDP · 1.1.1.2","Cloudflare DNS · UDP · 1.1.1.2"],["TCP · 1.1.1.2","Cloudflare DNS · TCP · 1.1.1.2"],["UDP · 1.0.0.2","Cloudflare DNS · UDP · 1.0.0.2"],["TCP · 1.0.0.2","Cloudflare DNS · TCP · 1.0.0.2"],["UDP · 1.1.1.3","Cloudflare DNS · UDP · 1.1.1.3"],["TCP · 1.1.1.3","Cloudflare DNS · TCP · 1.1.1.3"],["UDP · 1.0.0.3","Cloudflare DNS · UDP · 1.0.0.3"],["TCP · 1.0.0.3","Cloudflare DNS · TCP · 1.0.0.3"],["UDP · 2606:4700:4700::1111","Cloudflare DNS · UDP · 2606:4700:4700::1111"],["TCP · 2606:4700:4700::1111","Cloudflare DNS · TCP · 2606:4700:4700::1111"],["UDP · 2606:4700:4700::1001","Cloudflare DNS · UDP · 2606:4700:4700::1001"],["TCP · 2606:4700:4700::1001","Cloudflare DNS · TCP · 2606:4700:4700::1001"],["UDP · 2606:4700:4700::1112","Cloudflare DNS · UDP · 2606:4700:4700::1112"],["TCP · 2606:4700:4700::1112","Cloudflare DNS · TCP · 2606:4700:4700::1112"],["UDP · 2606:4700:4700::1002","Cloudflare DNS · UDP · 2606:4700:4700::1002"],["TCP · 2606:4700:4700::1002","Cloudflare DNS · TCP · 2606:4700:4700::1002"],["UDP · 2606:4700:4700::1113","Cloudflare DNS · UDP · 2606:4700:4700::1113"],["TCP · 2606:4700:4700::1113","Cloudflare DNS · TCP · 2606:4700:4700::1113"],["UDP · 2606:4700:4700::1003","Cloudflare DNS · UDP · 2606:4700:4700::1003"],["TCP · 2606:4700:4700::1003","Cloudflare DNS · TCP · 2606:4700:4700::1003"],["UDP · 2606:4700:4700::1003","Cloudflare DNS · UDP · 2606:4700:4700::1003"],["TCP · 2606:4700:4700::1003","Cloudflare DNS · TCP · 2606:4700:4700::1003"],["UDP · 2606:4700:4700::1003","Cloudflare DNS · UDP · 2606:4700:4700::1003"],["TCP · 2606:4700:4700::1003","Cloudflare DNS · TCP · 2606:4700:4700::1003"],["TLS · 1dot1dot1dot1.cloudflare-dns.com@1.1.1.1","Cloudflare DNS · TLS · 1dot1dot1dot1.cloudflare-dns.com@1.1.1.1"],["TLS · 1dot1dot1dot1.cloudflare-dns.com@1.0.0.1","Cloudflare DNS · TLS · 1dot1dot1dot1.cloudflare-dns.com@1.0.0.1"],["TLS · one.one.one.one@1.1.1.1","Cloudflare DNS · TLS · one.one.one.one@1.1.1.1"],["TLS · one.one.one.one@1.0.0.1","Cloudflare DNS · TLS · one.one.one.one@1.0.0.1"],["TLS · dns.cloudflare.com@104.16.132.229","Cloudflare DNS · TLS · dns.cloudflare.com@104.16.132.229"],["TLS · dns.cloudflare.com@104.16.133.229","Cloudflare DNS · TLS · dns.cloudflare.com@104.16.133.229"],["TLS · security.cloudflare-dns.com@1.1.1.2","Cloudflare DNS · TLS · security.cloudflare-dns.com@1.1.1.2"],["TLS · security.cloudflare-dns.com@1.0.0.2","Cloudflare DNS · TLS · security.cloudflare-dns.com@1.0.0.2"],["TLS · family.cloudflare-dns.com@1.1.1.3","Cloudflare DNS · TLS · family.cloudflare-dns.com@1.1.1.3"],["TLS · family.cloudflare-dns.com@1.0.0.3","Cloudflare DNS · TLS · family.cloudflare-dns.com@1.0.0.3"],["UDP · 9.9.9.9","Quad9 · UDP · 9.9.9.9"],["TCP · 9.9.9.9","Quad9 · TCP · 9.9.9.9"],["UDP · 149.112.112.112","Quad9 · UDP · 149.112.112.112"],["TCP · 149.112.112.112","Quad9 · TCP · 149.112.112.112"],["UDP · 9.9.9.10","Quad9 · UDP · 9.9.9.10"],["TCP · 9.9.9.10","Quad9 · TCP · 9.9.9.10"],["UDP · 149.112.112.10","Quad9 · UDP · 149.112.112.10"],["TCP · 149.112.112.10","Quad9 · TCP · 149.112.112.10"],["UDP · 9.9.9.11","Quad9 · UDP · 9.9.9.11"],["TCP · 9.9.9.11","Quad9 · TCP · 9.9.9.11"],["UDP · 149.112.112.11","Quad9 · UDP · 149.112.112.11"],["TCP · 149.112.112.11","Quad9 · TCP · 149.112.112.11"],["TLS · dns.quad9.net@149.112.112.112","Quad9 · TLS · dns.quad9.net@149.112.112.112"],["TLS · dns.quad9.net@9.9.9.9","Quad9 · TLS · dns.quad9.net@9.9.9.9"],["TLS · dns9.quad9.net@149.112.112.9","Quad9 · TLS · dns9.quad9.net@149.112.112.9"],["TLS · dns9.quad9.net@9.9.9.9","Quad9 · TLS · dns9.quad9.net@9.9.9.9"],["UDP · 208.67.222.222","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.222.222"],["TCP · 208.67.222.222","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.222.222"],["UDP · 208.67.220.220","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.220.220"],["TCP · 208.67.220.220","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.220.220"],["UDP · 208.67.222.220","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.222.220"],["TCP · 208.67.222.220","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.222.220"],["UDP · 208.67.220.222","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.220.222"],["TCP · 208.67.220.222","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.220.222"],["UDP · 208.67.222.123","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.222.123"],["TCP · 208.67.222.123","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.222.123"],["UDP · 208.67.220.123","Cisco OpenDNS/Cisco Umbrella · UDP · 208.67.220.123"],["TCP · 208.67.220.123","Cisco OpenDNS/Cisco Umbrella · TCP · 208.67.220.123"],["UDP · 2620:119:35::35","Cisco OpenDNS/Cisco Umbrella · UDP · 2620:119:35::35"],["TCP · 2620:119:35::35","Cisco OpenDNS/Cisco Umbrella · TCP · 2620:119:35::35"],["UDP · 2620:119:53::53","Cisco OpenDNS/Cisco Umbrella · UDP · 2620:119:53::53"],["TCP · 2620:119:53::53","Cisco OpenDNS/Cisco Umbrella · TCP · 2620:119:53::53"],["UDP · 2620:119:35::123","Cisco OpenDNS/Cisco Umbrella · UDP · 2620:119:35::123"],["TCP · 2620:119:35::123","Cisco OpenDNS/Cisco Umbrella · TCP · 2620:119:35::123"],["UDP · 2620:119:53::123","Cisco OpenDNS/Cisco Umbrella · UDP · 2620:119:53::123"],["TCP · 2620:119:53::123","Cisco OpenDNS/Cisco Umbrella · TCP · 2620:119:53::123"],["TLS · dns.opendns.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · TLS · dns.opendns.com@208.67.220.220"],["TLS · dns.opendns.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · TLS · dns.opendns.com@208.67.222.222"],["TLS · dns.umbrella.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · TLS · dns.umbrella.com@208.67.220.220"],["TLS · dns.umbrella.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · TLS · dns.umbrella.com@208.67.222.222"],["TLS · dns.sse.cisco.com@208.67.220.220","Cisco OpenDNS/Cisco Umbrella · TLS · dns.sse.cisco.com@208.67.220.220"],["TLS · dns.sse.cisco.com@208.67.222.222","Cisco OpenDNS/Cisco Umbrella · TLS · dns.sse.cisco.com@208.67.222.222"],["TLS · familyshield.opendns.com@208.67.222.123","Cisco OpenDNS/Cisco Umbrella · TLS · familyshield.opendns.com@208.67.222.123"],["TLS · familyshield.opendns.com@208.67.222.123","Cisco OpenDNS/Cisco Umbrella · TLS · familyshield.opendns.com@208.67.222.123"],["UDP · 185.222.222.222","DNS.SB · UDP · 185.222.222.222"],["TCP · 185.222.222.222","DNS.SB · TCP · 185.222.222.222"],["UDP · 45.11.45.11","DNS.SB · UDP · 45.11.45.11"],["TCP · 45.11.45.11","DNS.SB · TCP · 45.11.45.11"],["UDP · 2a09::","DNS.SB · UDP · 2a09::"],["TCP · 2a09::","DNS.SB · TCP · 2a09::"],["UDP · 2a11::","DNS.SB · UDP · 2a11::"],["TCP · 2a11::","DNS.SB · TCP · 2a11::"],["TLS · dot.sb@185.222.222.222","DNS.SB · TLS · dot.sb@185.222.222.222"],["TLS · dns.sb@185.222.222.222","DNS.SB · TLS · dns.sb@185.222.222.222"],["UDP · 94.140.14.14","AdGuard · UDP · 94.140.14.14"],["TCP · 94.140.14.14","AdGuard · TCP · 94.140.14.14"],["UDP · 94.140.15.15","AdGuard · UDP · 94.140.15.15"],["TCP · 94.140.15.15","AdGuard · TCP · 94.140.15.15"],["UDP · 94.140.14.140","AdGuard · UDP · 94.140.14.140"],["TCP · 94.140.14.140","AdGuard · TCP · 94.140.14.140"],["UDP · 94.140.14.141","AdGuard · UDP · 94.140.14.141"],["TCP · 94.140.14.141","AdGuard · TCP · 94.140.14.141"],["UDP · 94.140.14.15","AdGuard · UDP · 94.140.14.15"],["TCP · 94.140.14.15","AdGuard · TCP · 94.140.14.15"],["UDP · 94.140.15.16","AdGuard · UDP · 94.140.15.16"],["TCP · 94.140.15.16","AdGuard · TCP · 94.140.15.16"],["UDP · 2a10:50c0::ad1:ff","AdGuard · UDP · 2a10:50c0::ad1:ff"],["TCP · 2a10:50c0::ad1:ff","AdGuard · TCP · 2a10:50c0::ad1:ff"],["UDP · 2a10:50c0::ad2:ff","AdGuard · UDP · 2a10:50c0::ad2:ff"],["TCP · 2a10:50c0::ad2:ff","AdGuard · TCP · 2a10:50c0::ad2:ff"],["UDP · 2a10:50c0::1:ff","AdGuard · UDP · 2a10:50c0::1:ff"],["TCP · 2a10:50c0::1:ff","AdGuard · TCP · 2a10:50c0::1:ff"],["UDP · 2a10:50c0::2:ff","AdGuard · UDP · 2a10:50c0::2:ff"],["TCP · 2a10:50c0::2:ff","AdGuard · TCP · 2a10:50c0::2:ff"],["UDP · 2a10:50c0::bad1:ff","AdGuard · UDP · 2a10:50c0::bad1:ff"],["TCP · 2a10:50c0::bad1:ff","AdGuard · TCP · 2a10:50c0::bad1:ff"],["UDP · 2a10:50c0::bad2:ff","AdGuard · UDP · 2a10:50c0::bad2:ff"],["TCP · 2a10:50c0::bad2:ff","AdGuard · TCP · 2a10:50c0::bad2:ff"],["TLS · dns.adguard-dns.com@94.140.15.1","AdGuard · TLS · dns.adguard-dns.com@94.140.15.1"],["TLS · dns.adguard-dns.com@94.140.14.14","AdGuard · TLS · dns.adguard-dns.com@94.140.14.14"],["TLS · unfiltered.adguard-dns.com@94.140.14.141","AdGuard · TLS · unfiltered.adguard-dns.com@94.140.14.141"],["TLS · unfiltered.adguard-dns.com@94.140.14.140","AdGuard · TLS · unfiltered.adguard-dns.com@94.140.14.140"],["TLS · family.adguard-dns.com@94.140.14.15","AdGuard · TLS · family.adguard-dns.com@94.140.14.15"],["TLS · family.adguard-dns.com@94.140.15.16","AdGuard · TLS · family.adguard-dns.com@94.140.15.16"],["UDP · 4.2.2.1","Level 3 Parent DNS · UDP · 4.2.2.1"],["TCP · 4.2.2.1","Level 3 Parent DNS · TCP · 4.2.2.1"],["UDP · 4.2.2.2","Level 3 Parent DNS · UDP · 4.2.2.2"],["TCP · 4.2.2.2","Level 3 Parent DNS · TCP · 4.2.2.2"],["UDP · 4.2.2.3","Level 3 Parent DNS · UDP · 4.2.2.3"],["TCP · 4.2.2.3","Level 3 Parent DNS · TCP · 4.2.2.3"],["UDP · 4.2.2.4","Level 3 Parent DNS · UDP · 4.2.2.4"],["TCP · 4.2.2.4","Level 3 Parent DNS · TCP · 4.2.2.4"],["UDP · 4.2.2.5","Level 3 Parent DNS · UDP · 4.2.2.5"],["TCP · 4.2.2.5","Level 3 Parent DNS · TCP · 4.2.2.5"],["UDP · 4.2.2.6","Level 3 Parent DNS · UDP · 4.2.2.6"],["TCP · 4.2.2.6","Level 3 Parent DNS · TCP · 4.2.2.6"],["UDP · 80.80.80.80","Freenom World DNS · UDP · 80.80.80.80"],["TCP · 80.80.80.80","Freenom World DNS · TCP · 80.80.80.80"],["UDP · 80.80.81.81","Freenom World DNS · UDP · 80.80.81.81"],["TCP · 80.80.81.81","Freenom World DNS · TCP · 80.80.81.81"],["UDP · 101.101.101.101","TWNIC DNS Quad 101 · UDP · 101.101.101.101"],["TCP · 101.101.101.101","TWNIC DNS Quad 101 · TCP · 101.101.101.101"],["UDP · 101.102.103.104","TWNIC DNS Quad 101 · UDP · 101.102.103.104"],["TCP · 101.102.103.104","TWNIC DNS Quad 101 · TCP · 101.102.103.104"],["UDP · 2001:de4::101","TWNIC DNS Quad 101 · UDP · 2001:de4::101"],["TCP · 2001:de4::101","TWNIC DNS Quad 101 · TCP · 2001:de4::101"],["UDP · 2001:de4::102","TWNIC DNS Quad 101 · UDP · 2001:de4::102"],["TCP · 2001:de4::102","TWNIC DNS Quad 101 · TCP · 2001:de4::102"],["UDP · dns.twnic.tw@101.101.101.101","TWNIC DNS Quad 101 · UDP · dns.twnic.tw@101.101.101.101"],["TCP · dns.twnic.tw@101.101.101.101","TWNIC DNS Quad 101 · TCP · dns.twnic.tw@101.101.101.101"],["UDP · 168.95.1.1","HiNet 中华电信 DNS · UDP · 168.95.1.1"],["TCP · 168.95.1.1","HiNet 中华电信 DNS · TCP · 168.95.1.1"],["UDP · 168.95.192.1","HiNet 中华电信 DNS · UDP · 168.95.192.1"],["TCP · 168.95.192.1","HiNet 中华电信 DNS · TCP · 168.95.192.1"],["UDP · 2001:b000:168::1","HiNet 中华电信 DNS · UDP · 2001:b000:168::1"],["TCP · 2001:b000:168::1","HiNet 中华电信 DNS · TCP · 2001:b000:168::1"],["UDP · 2001:b000:168::2","HiNet 中华电信 DNS · UDP · 2001:b000:168::2"],["TCP · 2001:b000:168::2","HiNet 中华电信 DNS · TCP · 2001:b000:168::2"]],"v":"UDP · 8.8.8.8"},
        {"p":"home","n":"插件开关","raw":"ss_basic_enable","old":"顶部状态"},
        {"p":"rules","n":"未命中出口","raw":"shunt_default_target","alias":["ss_basic_shunt_default_node"],"old":"节点分流"},
        {"p":"rules","n":"兜底前置","raw":"shunt_default_dialer","alias":["ss_basic_shunt_default_dialer_node"],"old":"节点分流"},
        {"p":"rules","n":"规则合集","raw":"shunt_rule_source","old":"节点分流"},
        {"p":"rules","n":"IPv4动作","raw":"shunt_rule_action","old":"节点分流"},
        {"p":"rules","n":"IPv4节点","raw":"shunt_rule_target","old":"节点分流"},
        {"p":"rules","n":"IPv4前置","raw":"shunt_rule_dialer","old":"节点分流"},
        {"p":"rules","n":"IPv6出站","raw":"shunt_rule_ipv6_mode","old":"节点分流"},
        {"p":"rules","n":"IPv6节点","raw":"shunt_rule_ipv6_node","old":"节点分流"},
        {"p":"rules","n":"IPv6前置","raw":"shunt_rule_ipv6_dialer","old":"节点分流"},
        {"p":"devices","n":"入口策略","raw":"ss_basic_shunt_ingress_mode","old":"节点分流"},
        {"p":"config","n":"连续添加","raw":"continue_add_box","old":"节点管理"},
        {"p":"config","n":"节点协议","raw":"tabclickhandler","old":"节点管理"},
        {"p":"custom","n":"已有规则","raw":"shunt_custom_pick","old":"节点分流"},
        {"p":"imports","n":"URI链接导入","raw":"submgr_uri_input","old":"节点管理"},
        {"p":"imports","n":"本地YAML文件","raw":"submgr_yaml_file","old":"节点管理"},
        {"p":"imports","n":"ssLinks账号","raw":"sslinks_login_email","old":"节点管理"},
        {"p":"imports","n":"ssLinks密码","raw":"sslinks_login_password","old":"节点管理"},
        {"p":"backup","n":"恢复配置文件","raw":"ss_file","old":"附加功能"},
        {"p":"logs","n":"暂停国外日志刷新","raw":"ss_failover_c4","old":"故障转移"},
        {"p":"logs","n":"暂停国内日志刷新","raw":"ss_failover_c5","old":"故障转移"},
        {"p":"speed","n":"批量延迟测试","raw":"ss_basic_latency_val","old":"节点管理"},
        {"p":"home","n":"保存与应用","raw":"save()","old":"顶部状态"},
        {"p":"home","n":"国内外状态与出口","raw":"ss_state","old":"顶部状态"},
        {"p":"status","n":"详细状态与进程","raw":"get_proc_status","alias":["proc_status"],"old":"顶部状态"},
        {"p":"status","n":"分流检测","raw":"ip.skk.moe","old":"顶部状态"},
        {"p":"help","n":"插件帮助","raw":"pop_help","old":"顶部状态"},
        {"p":"help","n":"返回软件中心","raw":"reload_Soft_Center","old":"顶部状态"},
        {"p":"help","n":"版本说明与提示","raw":"openssHint","old":"顶部状态"},
        {"p":"help","n":"更新日志","raw":"Changelog.txt","old":"顶部状态"},
        {"p":"nodes","n":"选中与查看节点","raw":"select_node_card","old":"节点管理"},
        {"p":"nodes","n":"应用节点与指定用途","raw":"apply_this_ss_node","old":"节点管理"},
        {"p":"nodes","n":"移除节点与引用保护","raw":"remove_conf_table","old":"节点管理"},
        {"p":"nodes","n":"节点二维码","raw":"makeQRcode","old":"节点管理"},
        {"p":"nodes","n":"复制分享链接","raw":"copy_qrcode_share_uri","alias":["qr_copy_btn"],"old":"节点管理"},
        {"p":"nodes","n":"展开收起节点分组","raw":"toggle_node_card_section","old":"节点管理"},
        {"p":"nodes","n":"隐藏节点名","raw":"hide_name","old":"节点管理"},
        {"p":"nodes","n":"隐藏服务器地址","raw":"hide_server","old":"节点管理"},
        {"p":"nodes","n":"拖动排序","raw":"init_node_card_drag_sort","old":"节点管理"},
        {"p":"config","n":"新增节点","raw":"add_ss_node_conf","alias":["add_node","add_ss_node"],"old":"节点管理"},
        {"p":"config","n":"编辑节点","raw":"edit_conf_table","old":"节点管理"},
        {"p":"config","n":"保存节点","raw":"edit_ss_node_conf","alias":["edit_node"],"old":"节点管理"},
        {"p":"config","n":"取消新增","raw":"cancel_add_node","alias":["cancel_Btn"],"old":"节点管理"},
        {"p":"speed","n":"单节点测速","raw":"test_latency_single","old":"节点管理"},
        {"p":"speed","n":"批量测试","raw":"test_latency_now","alias":["dropdownbtn"],"old":"节点管理"},
        {"p":"speed","n":"停止测试","raw":"stop_latency_batch","old":"节点管理"},
        {"p":"speed","n":"清空延迟结果","raw":"clear_latency_cache","old":"节点管理"},
        {"p":"speed","n":"保存延迟设置","raw":"save_latency_sett","alias":["leav_test_sett"],"old":"节点管理"},
        {"p":"rules","n":"新增规则","raw":"open_new_shunt_rule_editor","old":"节点分流"},
        {"p":"rules","n":"编辑与预览规则","raw":"open_shunt_rule_editor","alias":["shunt_rule_save"],"old":"节点分流"},
        {"p":"rules","n":"删除规则","raw":"delete_shunt_rule","old":"节点分流"},
        {"p":"rules","n":"规则排序与冲突提醒","raw":"shuntRulesState","old":"节点分流"},
        {"p":"rules","n":"分流说明","raw":"show_shunt_add_help","old":"节点分流"},
        {"p":"flow","n":"内存、上下行流量、运行时长与延迟","raw":"render_shunt_info_band","old":"节点分流"},
        {"p":"custom","n":"定制合集管理","raw":"open_shunt_custom_presets_manager","alias":["shunt_custom_save"],"old":"节点分流"},
        {"p":"custom","n":"删除定制合集","raw":"shunt_custom_delete","old":"节点分流"},
        {"p":"profiles","n":"全部同步","raw":"sync_subscription_profiles","old":"节点管理"},
        {"p":"imports","n":"ssLinks同步订阅","raw":"sslinks_sync_profile","old":"节点管理"},
        {"p":"nodes","n":"取消选择节点","raw":"select_default_node","alias":["reset_select"],"old":"节点管理"},
        {"p":"custom","n":"定制规则编码容量","raw":"get_shunt_custom_presets_payload_len","old":"节点分流"},
        {"p":"logs","n":"操作输出与关闭","raw":"hideSSLoadingBar","alias":["log_content3","ok_button1"],"old":"查看日志"},
        {"p":"profiles","n":"订阅管理","raw":"open_subscription_manager","old":"节点管理"},
        {"p":"profiles","n":"新增与编辑订阅","raw":"open_subscription_profile_editor","old":"节点管理"},
        {"p":"profiles","n":"删除订阅","raw":"delete_subscription_profile","old":"节点管理"},
        {"p":"profiles","n":"单独同步与变更预览","raw":"sync_subscription_profile","old":"节点管理"},
        {"p":"profiles","n":"订阅实时输出","raw":"open_subscription_log_layer","alias":["submgr_log_textarea"],"old":"节点管理"},
        {"p":"imports","n":"批量链接导入","raw":"submit_subscription_uri_from_manager","old":"节点管理"},
        {"p":"imports","n":"拖放导入","raw":"submit_subscription_yaml_from_manager","old":"节点管理"},
        {"p":"imports","n":"登录与自动订阅","raw":"submit_sslinks_login","alias":["sslinks_login_submit"],"old":"节点管理"},
        {"p":"imports","n":"切换账号","raw":"show_sslinks_login_form","old":"节点管理"},
        {"p":"defaults","n":"删除全部节点","raw":"get_online_nodes(0)","old":"更新管理"},
        {"p":"defaults","n":"删除全部订阅节点","raw":"get_online_nodes(1)","old":"更新管理"},
        {"p":"defaults","n":"仅保存订阅设置","raw":"get_online_nodes(2)","old":"更新管理"},
        {"p":"defaults","n":"保存并订阅","raw":"get_online_nodes(3)","old":"更新管理"},
        {"p":"acl","n":"选择局域网客户端","raw":"pullLANIPList","old":"访问控制"},
        {"p":"acl","n":"新增设备","raw":"addTr","old":"访问控制"},
        {"p":"acl","n":"删除例外","raw":"delTr","old":"访问控制"},
        {"p":"fail","n":"保存故障转移策略","raw":"save_failover","alias":["ss_failover_save"],"old":"故障转移"},
        {"p":"logs","n":"插件与订阅日志","raw":"switch_log_view","alias":["log_content1"],"old":"查看日志"},
        {"p":"logs","n":"国外历史状态","raw":"lookup_status_log(1)","alias":["log_content_f"],"old":"查看日志"},
        {"p":"logs","n":"国内历史状态","raw":"lookup_status_log(2)","alias":["log_content_c"],"old":"查看日志"},
        {"p":"logs","n":"下载国外日志","raw":"download_route_file(6)","old":"查看日志"},
        {"p":"logs","n":"下载国内日志","raw":"download_route_file(7)","old":"查看日志"},
        {"p":"logs","n":"下载dig日志","raw":"download_route_file(10)","alias":["log_dig"],"old":"查看日志"},
        {"p":"logs","n":"下载解析日志","raw":"download_route_file(11)","alias":["log_resv"],"old":"查看日志"},
        {"p":"dig","n":"测试CDN","raw":"dns_test(1)","old":"DNS设定"},
        {"p":"dig","n":"测试Apple中国","raw":"dns_test(2)","old":"DNS设定"},
        {"p":"dig","n":"测试Google中国","raw":"dns_test(3)","old":"DNS设定"},
        {"p":"dig","n":"测试GFWList","raw":"dns_test(4)","old":"DNS设定"},
        {"p":"dig","n":"测试CHNList","raw":"dns_test(5)","old":"DNS设定"},
        {"p":"dig","n":"DIG查询","raw":"dns_test(6)","alias":["log_content_dns"],"old":"DNS设定"},
        {"p":"dig","n":"重启dnsmasq","raw":"restart_dnsmaq","old":"DNS设定"},
        {"p":"update","n":"更新插件","raw":"update_ss()","old":"更新管理"},
        {"p":"update","n":"更新Xray程序","raw":"xray_binary_update","old":"更新管理"},
        {"p":"update","n":"保存规则更新计划","raw":"updatelist(1)","old":"更新管理"},
        {"p":"update","n":"手动更新规则","raw":"updatelist(2)","old":"更新管理"},
        {"p":"update","n":"规则版本与条目统计","raw":"ss_basic_gfwlist_update","old":"更新管理"},
        {"p":"cron","n":"保存定时重启任务","raw":"set_cron(1)","old":"附加功能"},
        {"p":"backup","n":"导出旧版兼容配置","raw":"download_route_file(1)","old":"附加功能"},
        {"p":"backup","n":"导出新版JSON配置","raw":"download_route_file(12)","old":"附加功能"},
        {"p":"backup","n":"清空配置","raw":"remove_SS_node","old":"附加功能"},
        {"p":"backup","n":"打包插件","raw":"download_route_file(2)","old":"附加功能"},
        {"p":"backup","n":"恢复配置","raw":"upload_ss_backup","old":"附加功能"}
    ];

    window.Fss4UX.register(function (u) {
        var expansion = {}, byKey = Object.create(null);
        fields.forEach(function(f){ if (f.k) byKey[f.k] = f; });
        function val(k) {
            var f = byKey[k];
            return f ? String(u.get(f.raw,u.saved(f.raw,f.v))) : '';
        }
        function condition(f) {
            var k=f.k, p=f.p, m = /^chng_(china|trust)_(\w+)_(\d)_(\w+)$/.exec(k);
            if (m && m[4] !== 'chk') {
                if (val('chng_'+m[1]+'_dns_'+m[3]+'_chk') !== '1') return '先启用本组 DNS';
                if (m[4] !== 'typ' && val('chng_'+m[1]+'_net_'+m[3]+'_typ') !== m[2]) return '先选择相应的上游协议';
                if (m[4]==='usr' && val(k.slice(0,-3)+'opt')!=='custom') return '先选择自定义地址';
            }
            if (p==='cron' && k!=='ss_reboot_check') {
                var interval = {1:['inter_min'],2:['inter_hour'],3:['inter_day','time_hour','time_min']};
                var shown = {0:[],1:['time_hour','time_min'],2:['week','time_hour','time_min'],3:['day','time_hour','time_min'],
                    4:['inter_pre'].concat(interval[val('inter_pre')] || []),5:['custom','time_min']};
                if ((shown[val('ss_reboot_check')] || []).indexOf(k)<0) return '当前计划不使用此时间项';
            }
            if (p==='rtc' && k!=='block_webrtc') {
                if (val('block_webrtc')!=='1') return '开启 WebRTC 保护后设置';
                if (k==='block_webrtc_node' && val('block_webrtc_action')!=='proxy') return '仅转发时选择节点';
            }
            if (p==='defaults' && ['ss_online_links','ss_adv_sub'].indexOf(k)<0) {
                if (/^node_update_(day|hr)$/.test(k) && val('node_update')!=='1') return '先开启自动订阅';
            }
            if (p==='fail') {
                if (/^ss_failover_s[123]/.test(k) && val('ss_failover_c'+k.charAt(13))!=='1') return '先启用对应触发条件';
                if (/^ss_failover_s4_[23]$/.test(k) && val('ss_failover_s4_1')!=='2') return '仅切换节点时可用';
                if (k==='ss_failover_s4_3' && val('ss_failover_s4_2')!=='1') return '仅使用固定备用时可选';
            }
            if ((k==='lt_web_time' && val('lt_cru_opts')!=='0') || (k==='lt_cru_time' && val('lt_cru_opts')==='0')) return '由定时测试模式决定';
            if (p==='update' && k!=='rule_update' && val('rule_update')!=='1') return '开启自动更新后设置';
            if (k==='dig_opt_usr' && val('dig_opt')!=='99') return '先选择自定义域名';
            return '';
        }
        function field(f) {
            var k=f.raw, v=val(f.k), base=String(u.saved(k,f.v)), reason=condition(f), secret=k==='ss_online_links';
            var attrs={id:'ux-'+k,'data-ux-field':k,disabled:!!reason,'aria-label':f.n};
            var options=(f.o || []).filter(function(o){return o[0]!=='group';});
            if ((k==='ss_basic_furl' || k==='ss_basic_curl') && /^\d+$/.test(v) && options[Number(v)]) {
                v=String(options[Number(v)][0]);
                if (/^\d+$/.test(base) && options[Number(base)]) base=String(options[Number(base)][0]);
            }
            if (k==='ss_basic_block_webrtc_node' || k==='ss_failover_s4_3') {
                options = [[ '',k==='ss_basic_block_webrtc_node' ? '跟随默认出口' : '请选择备用节点' ]];
                (u.state.nodes ? u.state.nodes() : []).forEach(function(n){
                    options.push([String(n.id),n.name, n.shunt===false && String(u.saved('ss_basic_mode'))==='7']);
                });
            }
            if (k==='ss_failover_s4_1' && String(u.saved('ss_basic_mode'))==='7') {
                options=options.map(function(o){return [o[0],o[1],o[0]!=='2'];});
            }
            function describe(x) {
                if (f.t==='checkbox') return x==='1'?'开启':'关闭';
                var op=options.filter(function(o){return String(o[0])===String(x);})[0];
                return op ? op[1] : String(x || '未设置');
            }
            function change(next) {
                u.set(k,String(next),{base:base,label:f.n,page:f.p,secret:secret,describe:describe});
                if (f.t==='select' || f.t==='checkbox' || f.p==='defaults') { u.render(); u.focus('ux-'+k); }
            }
            var c;
            if (f.t==='checkbox') {
                c=u.toggle(f.n,v==='1',function(on){change(on?'1':'0');},attrs);
                return reason ? u.stack(c,u.note(reason)) : c;
            }
            if (f.t==='select') {
                if (!options.some(function(o){return String(o[0])===v;})) options.unshift([v,'保留现有设置 · 待核对',true]);
                c=u.select(options,v,change,attrs);
            } else if (f.t==='textarea') {
                c=u.el('textarea',Object.assign(attrs,{rows:3,value:secret?'':v,placeholder:secret && v ? '已设置，留空保留原内容' : '',
                    onchange:function(e){if (!secret || e.target.value) change(e.target.value);}}));
            } else c=u.input(v,change,attrs);
            return u.field(f.n,c,reason);
        }
        function describeReadonly(f) {
            var k=f.raw, v=String(u.saved(k,f.v));
            if (k==='ss_online_links') return v ? '已设置（隐藏）' : '未设置';
            if (f.t==='checkbox') return v==='1' ? '已开启' : '已关闭';
            var options=(f.o || []).filter(function(o){return o[0]!=='group';});
            if ((k==='ss_basic_furl' || k==='ss_basic_curl') && /^\d+$/.test(v) && options[Number(v)]) {
                return String(options[Number(v)][1]);
            }
            if (k==='ss_basic_block_webrtc_node') {
                if (!v) return '跟随默认出口';
                var hit=(u.state.nodes ? u.state.nodes(true) : []).filter(function(n){return String(n.id)===v;})[0];
                return hit ? hit.name : '节点 ' + v + '（引用待确认）';
            }
            var op=options.filter(function(o){return String(o[0])===v;})[0];
            return op ? op[1] : (v || '未设置');
        }
        u.readonlyForm=function(route,opts){
            opts=opts || {};
            function has(list,f){return list && (list.indexOf(f.raw)>=0 || list.indexOf(f.k)>=0);}
            var all=fields.filter(function(f){
                return f.p===route && f.k && (!u.lite || !f.full) && !has(opts.omit,f) && (!opts.only || has(opts.only,f));
            });
            var applicable=all.filter(function(f){return !condition(f);});
            if (!applicable.length) return null;
            var groups=Object.create(null);
            applicable.forEach(function(f){
                var key=f.g || '';
                (groups[key] || (groups[key]=[])).push(
                    u.el('div',{class:'line','data-ux-field':f.raw,id:'ux-'+f.raw,tabindex:'-1'},
                        u.el('span',{class:'sub'},f.n),u.el('div',{},describeReadonly(f))));
            });
            return u.stack(Object.keys(groups).map(function(k){
                return u.box(u.stack(k?u.el('h3',{},k):null,groups[k]));
            }));
        };
        u.form=function(route,opts){
            opts=opts || {};
            function has(list,f){return list && (list.indexOf(f.raw)>=0 || list.indexOf(f.k)>=0);}
            var all=fields.filter(function(f){
                return f.p===route && f.k && (!u.lite || !f.full) && !has(opts.omit,f) && (!opts.only || has(opts.only,f));
            });
            if (!all.length) return null;
            var focus=u.params().field;
            var shown=all.filter(function(f){return !condition(f) || (focus && f.raw===focus);});
            var groups=Object.create(null);
            shown.forEach(function(f){
                var key=f.g || '';
                (groups[key] || (groups[key]=[])).push(field(f));
            });
            return u.stack(Object.keys(groups).map(function(k){
                return u.box(u.stack(k?u.el('h3',{},k):null,groups[k]));
            }));
        };
        u.state.catalog=fields;
        // Per-page edits stay local until the workspace has verified the
        // selected engine's write set. dns.plan remains a separate operation.
        var upstreamDrafts = {};
        u.state.upstreams = function(route) {
            var D=u.win.Fss4DnsConfig, host=u.el('div',{}), catalog;
            if (!D || !D.FIELD_KEYS || ['dns','china','smart'].indexOf(route)<0) return u.note('未加载 DNS 编辑组件。','warn');
            catalog=D.buildCatalog();
            var context=['ss_basic_mode','ss_basic_shunt_unified','ss_basic_shunt_default_node',
                'ss_basic_shunt_default_node_identity','ss_basic_proxy_ipv6','ss_basic_proxy_ipv6_outbound'];
            function snapshot(){
                return JSON.stringify(D.FIELD_KEYS.concat(context).map(function(k){return String(u.saved(k,''));}));
            }
            var base=snapshot(), draft=upstreamDrafts[route];
            if (!draft) draft={base:base,values:{},groups:{},error:''};
            function saved(k) { return String(u.saved(k,'')); }
            function val(k) {
                if (Object.prototype.hasOwnProperty.call(draft.values,k)) return draft.values[k];
                return saved(k) || D.FIELD_META[k].defaultValue;
            }
            function change(k,v,draw) {
                draft.values[k]=v;
                upstreamDrafts[route]=draft;
                draft.error='';
                if (draw) paint();
            }
            function attrs(key) { return {id:'ux-'+key,'data-ux-field':key}; }
            function toggle(k,label) {
                return u.toggle(label,val(k)==='1',function(v){change(k,v?'1':'0',true);},attrs(k));
            }
            function select(k,name,options) {
                if (!options.some(function(o){return o[0]===val(k);})) options=options.concat([[val(k),'原配置 · 请核对',true]]);
                return u.field(name,u.select(options,val(k),function(v){change(k,v,true);},attrs(k)));
            }
            function error(text) { draft.error=text; paint(); }
            function publicAddress(net,address) {
                var result=D.validateChinaUpstreamAddress(net,address);
                if (!result.ok || !result.ip || result.normalized!==address) return null;
                if (result.net==='ipv6') return /^[23][a-f0-9]{3}:/i.test(result.ip) && result.ip.indexOf('.')<0 ? result : null;
                var oct=result.ip.split('.').map(Number);
                if (!oct[0] || oct[0]>=224 || oct[0]===10 || oct[0]===127 || (oct[0]===169 && oct[1]===254) ||
                    (oct[0]===192 && oct[1]===168) || (oct[0]===172 && oct[1]>=16 && oct[1]<=31)) return null;
                return result;
            }
            function dnsmasqValid(text) {
                return !text || (text.length<=3072 && text.split('\n').length<=32 && text.split('\n').every(function(line){
                    return /^(domain-needed|bogus-priv|no-negcache|strict-order|(cache-size|min-cache-ttl|max-cache-ttl)=(0|[1-9][0-9]{0,3}))$/.test(line);
                }));
            }
            function common() {
                var key='ss_dnsmasq', raw=val(key), decoded=raw ? D.base64DecodeUtf8Strict(raw) : {ok:true,text:''};
                var initial=saved(key) ? D.base64DecodeUtf8Strict(saved(key)) : {ok:true,text:''};
                var custom=null;
                if (val('ss_basic_dns_serverx')!=='1') {
                    if (!initial.ok || !dnsmasqValid(initial.text)) custom=u.note('现有 dnsmasq 含高级指令，原样保留。');
                    else custom=u.field('dnsmasq 自定义配置',u.el('textarea',Object.assign(attrs(key),{
                        rows:4,value:decoded.text,placeholder:'cache-size=1000',
                        oninput:function(evt){change(key,D.base64EncodeUtf8(evt.target.value),false);}
                    })),'每行一项，可设缓存大小、TTL、domain-needed、bogus-priv、no-negcache 或 strict-order。');
                }
                return u.box(u.stack(toggle('ss_basic_node_ipv4_only','节点域名仅解析 IPv4'),
                    toggle('ss_basic_block_resov','屏蔽 BlockList 域名'),toggle('ss_basic_dns_hijack','DNS 重定向'),
                    toggle('ss_basic_proxy_newb','New Bing 模式'),toggle('ss_basic_dns_serverx','替换 dnsmasq（实验）'),custom));
            }
            function slot(group,i) {
                var prefix='ss_basic_chng_'+group+'_', check=prefix+'dns_'+i+'_chk', type=prefix+'net_'+i+'_typ';
                var net=val(type), option=prefix+net+'_'+i+'_opt', custom=prefix+net+'_'+i+'_usr';
                var active=val(check)==='1', valid=['udp','tcp','dot'].indexOf(net)>=0;
                var keys=[check], name=(group==='china'?'直连 ':'代理 ')+i, address='';
                if (active) {
                    keys.push(type);
                    if (valid) {
                        keys.push(option);
                        if (val(option)==='99') keys.push(custom);
                        address=val(option)==='99' ? val(custom) : val(option);
                    }
                }
                return {keys:keys,active:active,net:net,address:address,name:name,render:function(){
                    var options=valid ? catalog[group][net].map(function(x){return [x.value,x.label];}) : [];
                    if (valid && !options.some(function(x){return x[0]===val(option);}) && publicAddress(net,val(option)))
                        options.unshift([val(option),val(option)]);
                    return u.box(u.stack(toggle(check,name),active ? select(type,'传输',[['udp','UDP'],['tcp','TCP'],['dot','DoT']]) : null,
                        active && valid ? select(option,'上游',options) : null,
                        active && valid && val(option)==='99' ? u.field(net==='dot'?'域名@引导 IP':'IP 与可选端口',
                            u.input(val(custom),function(v){change(custom,v,false);},Object.assign(attrs(custom),{
                                maxlength:320,oninput:function(evt){change(custom,evt.target.value,false);}
                            }))) : null));
                }};
            }
            function strategy(k) { return select(k,'解析策略',[['1','国内优先'],['2','国外优先'],['3','智能判断']]); }
            var lock=D.computeIpv6DropProxyLock({enabled:saved('ss_basic_proxy_ipv6'),mode:saved('ss_basic_mode'),
                outbound:saved('ss_basic_proxy_ipv6_outbound')});
            function china() {
                return u.stack(u.box(strategy('ss_basic_chng')),['china','trust'].map(function(group){
                    return u.grid([1,2,3].map(function(i){return slot(group,i).render();}));
                }),u.box(toggle('ss_basic_chng_ipv6_drop_direc','过滤直连 AAAA'),lock.locked ?
                    u.line('过滤代理 AAAA', (lock.forcedValue==='1'?'开启':'关闭')+' · 跟随 IPv6 策略') :
                    toggle('ss_basic_chng_ipv6_drop_proxy','过滤代理 AAAA')));
            }
            function smartText(item) {
                var address=item.kind==='isp'?'运营商 '+item.slot:item.proto==='dot'?item.host+'@'+item.host_ip:item.addr;
                return item.proto.toUpperCase()+' · '+address+(item.port && item.port!==(item.proto==='dot'?853:53)?' · '+item.port:'');
            }
            function smart(group) {
                var k='ss_basic_smrt_'+group+'_dns', id='smartdns_'+group+'_selector';
                var parsed=D.parseSmartdnsGroup(val(k),group,catalog), items=parsed.items || [];
                var label=group==='chn'?'直连组 · chn':'代理组 · gfw';
                var opts=catalog.smartdns[group].slice();
                if (group==='chn') ['1','2'].forEach(function(n){opts.unshift(D.normalizeSmartdnsItem({proto:'udp',kind:'isp',slot:n}));});
                function update(next) {
                    if (next.length<1 || next.length>D.SMARTDNS_GROUP_LIMIT) return error('每组需要 1–16 个上游。');
                    var encoded=D.encodeSmartdnsGroup(next), check=D.parseSmartdnsGroup(encoded,group,catalog);
                    if (!check.ok || check.items.length!==next.length) return error('上游重复或无效。');
                    change(k,encoded,true);
                }
                if (!parsed.ok || items.some(function(item){return !item.enabled;})) {
                    return u.box(u.line(label,'原配置待核对'),u.btn('使用推荐列表',function(){
                        update(D.parseSmartdnsGroup('',group,catalog).items);
                    }));
                }
                var choices=opts.map(function(item,i){return [String(i),smartText(item)];});
                choices.push(['custom','自定义']);
                var edit=draft.groups[group] || (draft.groups[group]={pick:'0',net:'udp',address:''});
                function add() {
                    var item=opts[Number(edit.pick)];
                    if (edit.pick==='custom') {
                        var addr=publicAddress(edit.net,edit.address);
                        if (!addr) return error('请输入公网 IP，DoT 需填写域名和引导 IP。');
                        item=D.normalizeSmartdnsItem({proto:edit.net,addr:addr.ip,host:addr.host,host_ip:addr.ip,port:addr.port});
                    }
                    if (!item) return error('请选择有效的上游。');
                    update(items.concat([item]));
                }
                return u.box(u.stack(u.el('h3',{},label),items.map(function(item,i){
                    return u.row(u.el('span',{},smartText(item)),u.btn('移除',function(){
                        update(items.filter(function(_,index){return index!==i;}));
                    },'sm link',{disabled:items.length<=1,'aria-label':'移除 '+smartText(item)}));
                }),u.field('添加上游',u.select(choices,edit.pick,function(v){edit.pick=v;paint();},attrs(id))),
                edit.pick==='custom'?u.grid(u.field('传输',u.select([['udp','UDP'],['tcp','TCP'],['dot','DoT']],edit.net,function(v){edit.net=v;paint();})),
                    u.field(edit.net==='dot'?'域名@引导 IP':'IP 与可选端口',u.input(edit.address,function(v){edit.address=v;},attrs(id+'-addr')))):null,
                u.tools(u.btn('添加到 '+group,add,'ghost',{disabled:items.length>=D.SMARTDNS_GROUP_LIMIT}))));
            }
            function canApply() {
                return (route==='china' || route==='smart') && saved('ss_basic_enable')==='1' &&
                    (u.win.FSS4_REAL_DNS_TRANSPORT_ENABLED===undefined || u.win.FSS4_REAL_DNS_TRANSPORT_ENABLED===true) &&
                    saved('ss_basic_dns_plan')===(route==='china'?'1':'2') &&
                    !(route==='china' && saved('ss_basic_airport_dns_active')==='1') &&
                    !(saved('ss_basic_mode')==='7' && saved('ss_basic_shunt_unified')==='1' &&
                        saved('ss_basic_shunt_default_node')==='DIRECT');
            }
            function save(apply) {
                if (apply && !canApply()) return error('当前引擎未运行，请重新核对 DNS 主方案。');
                if (snapshot()!==draft.base) return error('设备配置已变化，请取消后重新编辑。');
                if (!Object.keys(draft.values).length) return error('没有需要保存的修改。');
                var keys=[], changes={}, names=[], mode=saved('ss_basic_mode');
                var invalid='', strategyKey=route==='china'?'ss_basic_chng':'ss_basic_smrt';
                if (route==='dns') {
                    keys=D.FIELD_INVENTORY.filter(function(f){
                        return f.route==='dns' && f.key!=='ss_basic_dns_plan' && !(f.key==='ss_dnsmasq' && val('ss_basic_dns_serverx')==='1');
                    }).map(function(f){return f.key;});
                    if (draft.values.ss_dnsmasq && val('ss_basic_dns_serverx')!=='1') {
                        var lines=D.base64DecodeUtf8Strict(draft.values.ss_dnsmasq).text.replace(/\r\n/g,'\n').replace(/\n+$/,'');
                        if (!dnsmasqValid(lines)) return error('dnsmasq 指令或参数超出可保存范围。');
                        draft.values.ss_dnsmasq=D.base64EncodeUtf8(lines);
                    }
                } else {
                    if ((mode==='1' && val(strategyKey)==='2') || ((mode==='2' || mode==='3') && val(strategyKey)==='1'))
                        return error('解析策略与当前代理模式冲突，请选择智能判断。');
                    keys.push(strategyKey);
                }
                if (route==='china') {
                    keys.push('ss_basic_chng_ipv6_drop_direc');
                    if (!lock.locked) keys.push('ss_basic_chng_ipv6_drop_proxy');
                    ['china','trust'].forEach(function(group){
                        var enabled=0;
                        [1,2,3].forEach(function(i){
                            var s=slot(group,i);
                            keys=keys.concat(s.keys);
                            if (!s.active) return;
                            enabled++;
                            if (!publicAddress(s.net,s.address)) invalid=s.name+' 地址无效，请填写公网 IP，DoT 需明确引导 IP。';
                            if (group==='trust' && s.net==='udp' && mode==='7' && saved('ss_basic_shunt_unified')==='1' &&
                                (!/^[1-9][0-9]*$/.test(saved('ss_basic_shunt_default_node')) || !saved('ss_basic_shunt_default_node_identity')))
                                invalid='代理 UDP 中继需要有效的未命中代理出口。';
                        });
                        if (!enabled) invalid='直连与代理组都需至少启用一个上游。';
                    });
                    if (invalid) return error(invalid);
                } else if (route==='smart') keys.push('ss_basic_smrt_chn_dns','ss_basic_smrt_gfw_dns');
                keys.forEach(function(k){
                    if (saved(k)===val(k)) return;
                    if (!Object.prototype.hasOwnProperty.call(draft.values,k) &&
                        (saved(k) || route==='dns' || (route==='smart' && k!==strategyKey))) return;
                    changes[k]=val(k);
                    names.push(D.FIELD_META[k].label);
                });
                if (!names.length) return error('没有需要保存的修改。');
                if (!u.state.nativeAction) return error('操作组件未加载，请刷新。');
                var params={route:route,fields:changes};
                if (apply) params.apply=true;
                u.state.nativeAction({action:'upstreams',params:params,title:'保存 DNS 设置',label:apply?applyButtonLabel():'仅保存',confirm:false,
                    details:u.stack(u.box(names.map(function(name){return u.el('div',{},name);})),
                        apply ? u.impactLine('upstreams', params) : u.note('仅保存，未重载服务。')),
                    onSuccess:function(){delete upstreamDrafts[route];}});
            }
            function applyButtonLabel() {
                if (typeof u.state.impactOf === 'function' && u.state.impactOf('upstreams', {apply: true}) === 'restart') return '保存并生效';
                return saved('ss_basic_enable', '1') === '1' ? '保存并生效' : '保存';
            }
            function paint() {
                host.textContent='';
                host.appendChild(u.stack(route==='dns'?common():route==='china'?china():
                    u.stack(u.box(strategy('ss_basic_smrt')),smart('chn'),smart('gfw')),
                    draft.error?u.note(draft.error,'warn'):null,
                    canApply() ? u.impactLine('upstreams', {apply: true}) : null,
                    u.tools(u.btn('取消修改',function(){delete upstreamDrafts[route];u.render();},'ghost'),
                        u.btn('保存 DNS 设置',function(){save(false);},canApply()?'ghost':'primary'),
                        canApply()?u.btn(applyButtonLabel(),function(){save(true);},'primary'):null)));
            }
            paint();
            return host;
        };
        // Pure DNS field builders shared by the merged DNS page. All outputs are plain strings.
        var dnsBuilders=(function(){
            function D() { return u.win.Fss4DnsConfig; }
            function has(o,k) { return Object.prototype.hasOwnProperty.call(o,k); }
            function savedText(k) { return String(u.saved(k,'')); }
            function metaDefault(k) { var m=D().FIELD_META[k]; return m && m.defaultValue!=null ? String(m.defaultValue) : ''; }
            function valOrBase(values,k) {
                if (values && has(values,k) && values[k]!=null) return String(values[k]);
                return savedText(k) || metaDefault(k);
            }
            function publicAddr(net,address) {
                var api=D(), result=api.validateChinaUpstreamAddress(net,address);
                if (!result.ok || !result.ip || result.normalized!==address) return null;
                if (result.net==='ipv6') return /^[23][a-f0-9]{3}:/i.test(result.ip) && result.ip.indexOf('.')<0 ? result : null;
                var oct=result.ip.split('.').map(Number);
                if (!oct[0] || oct[0]>=224 || oct[0]===10 || oct[0]===127 || (oct[0]===169 && oct[1]===254) ||
                    (oct[0]===192 && oct[1]===168) || (oct[0]===172 && oct[1]>=16 && oct[1]<=31)) return null;
                return result;
            }
            function dnsmasqOk(text) {
                return !text || (text.length<=3072 && text.split('\n').length<=32 && text.split('\n').every(function(line){
                    return /^(domain-needed|bogus-priv|no-negcache|strict-order|(cache-size|min-cache-ttl|max-cache-ttl)=(0|[1-9][0-9]{0,3}))$/.test(line);
                }));
            }
            function cleanDnsmasq(text) { return String(text==null?'':text).replace(/\r\n/g,'\n').replace(/\n+$/,''); }
            function initialDnsmasq() {
                var raw=savedText('ss_dnsmasq');
                if (!raw) return {ok:true,text:''};
                try {
                    var dec=D().base64DecodeUtf8Strict(raw);
                    if (!dec.ok) return {ok:false,text:''};
                    return {ok:dnsmasqOk(cleanDnsmasq(dec.text)),text:cleanDnsmasq(dec.text)};
                } catch (e) { return {ok:false,text:''}; }
            }
            function chinaDraftValues() {
                var out={}, drop=['ss_basic_chng','ss_basic_chng_ipv6_drop_direc','ss_basic_chng_ipv6_drop_proxy'];
                drop.forEach(function(k){ out[k]=valOrBase(null,k); });
                ['china','trust'].forEach(function(group){
                    [1,2,3].forEach(function(i){
                        var p='ss_basic_chng_'+group+'_';
                        [p+'dns_'+i+'_chk',p+'net_'+i+'_typ'].forEach(function(k){ out[k]=valOrBase(null,k); });
                        ['udp','tcp','dot'].forEach(function(net){
                            out[p+net+'_'+i+'_opt']=valOrBase(null,p+net+'_'+i+'_opt');
                            out[p+net+'_'+i+'_usr']=valOrBase(null,p+net+'_'+i+'_usr');
                        });
                    });
                });
                return out;
            }
            function chinaSlotSpec(values,group,i) {
                var prefix='ss_basic_chng_'+group+'_', check=prefix+'dns_'+i+'_chk', type=prefix+'net_'+i+'_typ';
                var net=valOrBase(values,type), option=prefix+net+'_'+i+'_opt', custom=prefix+net+'_'+i+'_usr';
                var active=valOrBase(values,check)==='1', validNet=['udp','tcp','dot'].indexOf(net)>=0;
                var keys=[check], address='';
                if (active) {
                    keys.push(type);
                    if (validNet) {
                        keys.push(option);
                        if (valOrBase(values,option)==='99') keys.push(custom);
                        address=valOrBase(values,option)==='99' ? valOrBase(values,custom) : valOrBase(values,option);
                    }
                }
                return {check:check,type:type,net:net,option:option,custom:custom,keys:keys,active:active,
                    validNet:validNet,address:address,name:(group==='china'?'直连 ':'代理 ')+i};
            }
            function chinaLock() {
                return D().computeIpv6DropProxyLock({enabled:savedText('ss_basic_proxy_ipv6'),
                    mode:savedText('ss_basic_mode'),outbound:savedText('ss_basic_proxy_ipv6_outbound')});
            }
            function strategyConflict(value) {
                var mode=savedText('ss_basic_mode');
                return (mode==='1' && value==='2') || ((mode==='2' || mode==='3') && value==='1');
            }
            function buildChina(values) {
                var api=D(), fields={}, names=[], seen=Object.create(null), keys=[];
                var strategyKey='ss_basic_chng', strategyVal=valOrBase(values,strategyKey);
                if (strategyConflict(strategyVal)) return {ok:false,error:'解析策略与当前代理模式冲突，请选择智能判断。'};
                var lock=chinaLock();
                keys.push(strategyKey,'ss_basic_chng_ipv6_drop_direc');
                if (!lock.locked) keys.push('ss_basic_chng_ipv6_drop_proxy');
                var invalid='', endpoints=[], groupSpecs={china:[],trust:[]};
                ['china','trust'].forEach(function(group){
                    var enabled=0;
                    [1,2,3].forEach(function(i){
                        var s=chinaSlotSpec(values,group,i);
                        groupSpecs[group].push(s);
                        keys=keys.concat(s.keys);
                        if (!s.active) return;
                        enabled++;
                        if (!s.validNet || !publicAddr(s.net,s.address)) invalid=s.name+' 地址无效，请填写公网 IP，DoT 需明确引导 IP。';
                        var ep=s.net+' '+s.address;
                        if (endpoints.indexOf(ep)>=0) invalid=s.name+' 与其他已启用上游地址重复。';
                        endpoints.push(ep);
                        if (group==='trust' && s.net==='udp' && savedText('ss_basic_mode')==='7' && savedText('ss_basic_shunt_unified')==='1' &&
                            (!/^[1-9][0-9]*$/.test(savedText('ss_basic_shunt_default_node')) || !savedText('ss_basic_shunt_default_node_identity')))
                            invalid='代理 UDP 中继需要有效的默认分流出口。';
                    });
                    if (!enabled) invalid=(group==='china'?'直连组':'代理组')+'需至少启用一个上游。';
                });
                if (invalid) return {ok:false,error:invalid};
                keys.forEach(function(k){
                    if (seen[k]) return;
                    seen[k]=true;
                    var v=valOrBase(values,k);
                    if (savedText(k)!=='' && savedText(k)===v) return;
                    if (k==='ss_basic_chng_ipv6_drop_proxy' && lock.locked) return;
                    fields[k]=v;
                    names.push(api.FIELD_META[k] ? api.FIELD_META[k].label : k);
                });
                return {ok:true,fields:fields,names:names,empty:Object.keys(fields).length===0};
            }
            function smartDefaultGroup(group) {
                var api=D(), parsed=api.parseSmartdnsGroup('',group,api.buildCatalog());
                return api.encodeSmartdnsGroup(parsed.items || []);
            }
            function smartDraftValues() {
                var out={ss_basic_smrt:valOrBase(null,'ss_basic_smrt')};
                out.ss_basic_smrt_chn_dns=savedText('ss_basic_smrt_chn_dns') || smartDefaultGroup('chn');
                out.ss_basic_smrt_gfw_dns=savedText('ss_basic_smrt_gfw_dns') || smartDefaultGroup('gfw');
                return out;
            }
            function buildSmart(values) {
                var api=D(), base=smartDraftValues(), fields={}, names=[], strategyVal=valOrBase(values,'ss_basic_smrt');
                if (['1','2','3'].indexOf(strategyVal)<0 || strategyConflict(strategyVal))
                    return {ok:false,error:'解析策略与当前代理模式冲突，请选择智能判断。'};
                var keys=['ss_basic_smrt','ss_basic_smrt_chn_dns','ss_basic_smrt_gfw_dns'];
                keys.forEach(function(k){
                    var v=values && has(values,k) ? String(values[k]) : base[k];
                    if (v===base[k] && !(savedText(k)==='' && k==='ss_basic_smrt' && base[k]!=='')) return;
                    if (k!=='ss_basic_smrt') {
                        var group=k==='ss_basic_smrt_chn_dns'?'chn':'gfw';
                        var check=api.parseSmartdnsGroup(v,group,api.buildCatalog());
                        if (!check.ok || !check.items.length || check.items.length>api.SMARTDNS_GROUP_LIMIT)
                            fields.__invalid=true;
                    }
                    fields[k]=v;
                    names.push(api.FIELD_META[k] ? api.FIELD_META[k].label : k);
                });
                if (fields.__invalid) return {ok:false,error:'解析组上游配置无效，请调整后重试。'};
                delete fields.__invalid;
                return {ok:true,fields:fields,names:names,empty:Object.keys(fields).length===0};
            }
            function commonDraftValues() {
                var out={};
                ['ss_basic_node_ipv4_only','ss_basic_block_resov','ss_basic_dns_serverx','ss_basic_dns_hijack','ss_basic_proxy_newb'].forEach(function(k){
                    out[k]=valOrBase(null,k)==='1'?'1':'0';
                });
                out.ss_dnsmasq_text=initialDnsmasq().text;
                return out;
            }
            function buildCommon(values) {
                var api=D(), fields={}, names=[];
                var bits=['ss_basic_node_ipv4_only','ss_basic_block_resov','ss_basic_dns_serverx','ss_basic_dns_hijack','ss_basic_proxy_newb'];
                bits.forEach(function(k){
                    var v=values && has(values,k) ? String(values[k]) : (savedText(k)||metaDefault(k));
                    if (!/^[01]$/.test(v)) return;
                    var base=savedText(k)?savedText(k):metaDefault(k);
                    if (savedText(k)!=='' && v===savedText(k)) return;
                    if (savedText(k)==='' && v===base) return;
                    fields[k]=v;
                    names.push(api.FIELD_META[k] ? api.FIELD_META[k].label : k);
                });
                var serverx=values && has(values,'ss_basic_dns_serverx') ? String(values.ss_basic_dns_serverx) : valOrBase(null,'ss_basic_dns_serverx');
                if (serverx!=='1') {
                    var init=initialDnsmasq();
                    var text=cleanDnsmasq(values ? values.ss_dnsmasq_text : init.text);
                    if (init.ok && text!==init.text) {
                        if (!dnsmasqOk(text)) return {ok:false,error:'dnsmasq 指令或参数超出可保存范围。'};
                        fields.ss_dnsmasq=api.base64EncodeUtf8(text);
                        names.push(api.FIELD_META.ss_dnsmasq ? api.FIELD_META.ss_dnsmasq.label : '自定义 dnsmasq');
                    }
                }
                return {ok:true,fields:fields,names:names,empty:Object.keys(fields).length===0};
            }
            function canApply(route) {
                return (route==='china' || route==='smart') && savedText('ss_basic_enable')==='1' &&
                    (u.win.FSS4_REAL_DNS_TRANSPORT_ENABLED===undefined || u.win.FSS4_REAL_DNS_TRANSPORT_ENABLED===true) &&
                    savedText('ss_basic_dns_plan')===(route==='china'?'1':'2') &&
                    savedText('ss_basic_status')!=='0' &&
                    !(route==='china' && savedText('ss_basic_airport_dns_active')==='1') &&
                    !(savedText('ss_basic_mode')==='7' && savedText('ss_basic_shunt_unified')==='1' &&
                        savedText('ss_basic_shunt_default_node')==='DIRECT');
            }
            return {
                publicAddress:publicAddr,dnsmasqValid:dnsmasqOk,initialDnsmasq:initialDnsmasq,
                chinaDraftValues:chinaDraftValues,chinaSlotSpec:chinaSlotSpec,chinaLock:chinaLock,buildChina:buildChina,
                smartDraftValues:smartDraftValues,buildSmart:buildSmart,
                commonDraftValues:commonDraftValues,buildCommon:buildCommon,canApply:canApply
            };
        })();
        u.state.dnsBuilders=dnsBuilders;

        u.state.locateField=function(key,body){
            try {
                var root=body && body.querySelectorAll ? body : u.win.document;
                if (!root || !root.querySelectorAll) return;
                var list=root.querySelectorAll('[data-ux-field]'), target=null;
                for (var j=0;j<list.length;j++) {
                    if (list[j].getAttribute('data-ux-field')===key) { target=list[j]; break; }
                }
                if (!target && root.getElementById) target=root.getElementById('ux-'+key);
                if (target) u.focus(target);
            } catch (ignore) {}
        };
    });
})();
