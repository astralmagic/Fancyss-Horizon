"""Build the offline #93 evidence index. A test link is not a passing result."""
import ast
import hashlib
import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
DOC = ROOT / 'doc/implementation'
SOURCE = DOC / 'fss4-m0-requirements.jsonl'
SNAPSHOT = 'ad99bd699560dcf17de3ee93ade2491235763ef21e97cb9c6b905fe80a74e134'
LAYERS = ('source', 'packaged', 'runtime_loaded', 'hardware')
PACKAGES = ['hnd_full','hnd_lite','hnd_v8_full','hnd_v8_lite']
# Closest related requirements. Only the stated offline observation is exercised.
OBSERVATIONS = {
    'rules-control': ('I88-01','只换 Netflix 目标，保留前置和另一地址族'),
    'rules-order': ('I87-11','调序后往返编辑保留顺序'),
    'rules-delete': ('I88-05','删除末条的草稿保护'),
    'acl-control': ('I100-06','设备操作与无关草稿隔离'),
    'acl-live': ('I90-07','设备例外与 WebRTC 草稿联动'),
    'acl-reset': ('I90-10','重置例外后核对 WebRTC 差异'),
    'uid-missing': ('I89-03','身份缺失时停止编辑'),
    'uid-reuse': ('I86-08','同号复用不得沿用旧身份'),
    'node-reopen': ('I96-06','再次打开核对编辑状态'),
    'shunt-hot': ('I124-01','热切候选与未改动链'),
    'shunt-rollback': ('I124-02','替换失败恢复预演'),
    'shunt-reconnect': ('I82-05','断线后按任务查询'),
    'dns-plan': ('I82-03','DNS 独立差异与草稿隔离'),
    'dns-tcp-loss': ('I125-04','TCP 探测缺失的降级分支'),
    'dns-wan6': ('I125-03','WAN6 等待与过期结果'),
    'backup-reference': ('I104-07','恢复前核对身份引用'),
    'backup-lite': ('I104-04','Lite 不兼容引用阻断'),
    'backup-protected': ('I104-05','失败时保持保护'),
    'cron-collision': ('I105-05','计划冲突与待应用草稿隔离'),
    'cron-downgrade': ('I105-06','性能开关的降级解释'),
    'cron-stopped': ('I105-03','停用状态下的计划预览'),
    'b32-overview': ('I85-01','版本差异与业务 IPv6 未知'),
    'b32-setup': ('I85-03','空节点和可用节点的引导'),
    'b32-flow': ('I85-08','出站去重与停用状态'),
    'b32-failover': ('I83-07','候选预演未保存'),
    'b32-shared': ('I83-03','各页面共享同一备用身份'),
    'b32-diag': ('I91-06','按设备检查预测路径'),
    'b32-dns': ('I103-03','域名组与解析结果'),
    'b32-history': ('I103-04','日志按来源独立暂停'),
    'b32-update': ('I126-02','中断后仅按原任务查询'),
    'b33-component': ('I85-05','组件状态证据不足的显示'),
    'b33-probe': ('I91-05','单次探测结果隔离'),
    'b33-logs': ('I103-05','切换日志与迟到响应'),
    'b34-install': ('I126-02','按原号查询安装任务'),
    'b34-runtime': ('I85-02','运行规则顺序与出站去重回读'),
    'b34-control': ('I91-09','诊断条件变化后失效'),
    'b34-dig': ('I103-08','旧解析任务不能覆盖新结果'),
    'b35-reboot': ('I126-03','跨重启的历史回执'),
    'b35-traffic': ('I85-08','区分共享流量和未知'),
    'b35-terminal': ('I91-06','导入脱敏终端证据，切换目标即失效'),
    'b35-browser': ('I91-06','当前浏览器请求与所选终端证据隔离'),
    'b35-custom': ('I103-03','自定义查询不自动重放'),
    'b36-install': ('I126-03','原启停与当前监听分开'),
    'b36-fresh': ('I83-09','样本时效和重载隔离'),
    'b36-metrics': ('I85-08','共享计数和进程资源'),
    'b36-dual': ('I91-07','地址族或端口变化后不沿用旧证据'),
    'b36-alias': ('I103-08','过期 CNAME 回调丢弃'),
}
# Capture recipes apply to each requirement's original stimulus and expected result.
RECIPES = {
    'identity': ([106,81,86,89,96,98,99], '对照前后 UID、来源、引用和字段差异，记录重排、取消与隐藏项写次数及恢复后的身份'),
    'transaction': ([107,82,92,104,105,126], '截取脱敏预览和原任务回执，核对锁内摘要、写入键、任务数、保存与加载版本及补偿记录'),
    'network': ([108,87,88,90,91,100,101,102,124,125], '按设备和地址族对照有序规则、DNS、入口、实际目标及旧链恢复，保留独立客户端观测'),
    'observation': ([109,83,85,97,103], '关联采样起止、代次、授权范围和去重记录，核对未知、迟到与重复执行次数'),
    'navigation': ([84], '四包核对字段归属、焦点、弹窗和 760px 布局，附切页和取消的写入差异'),
    'acceptance': ([80,93], '按关联任务收集原始输入、逐项断言、包摘要和恢复证据，分层核对零越界计数'),
}


def requirements():
    data = SOURCE.read_bytes()
    if hashlib.sha256(data).hexdigest() != SNAPSHOT:
        raise ValueError('Frozen issue text or identifiers changed. Review the source diff.')
    rows = [json.loads(line) for line in data.splitlines()]
    if len(rows) != 255 or len({r['id'] for r in rows}) != 255:
        raise ValueError('Incomplete requirement inventory')
    for row in rows:
        if hashlib.sha256(row['requirement'].encode()).hexdigest() != row['sha256']:
            raise ValueError(row['id'])
    return rows


def index():
    matrix = json.loads((DOC/'fss4-acceptance-matrix.json').read_text())
    issues = {x['issue']:x for x in matrix['subIssues']}
    xp = {x['id']:x for x in matrix['epicCrossPageChecks']}
    rows = requirements()
    if set(issues) != {x['issue'] for x in rows} - {80} or len(xp) != 10:
        raise ValueError('Issue set drift')
    scripts = {}
    for name,var in [('cross_page','scenarios'),('phase3_cross_page','phase3'),('stage3_browser','stage3')]:
        path = 'tests/fss4_'+name+'.js'
        text = (ROOT/path).read_text()
        for key in ast.literal_eval(re.search(r'const '+var+r' = (\[.*?\]);', text, re.S)[1]):
            if key in scripts:
                raise ValueError(key)
            scripts[key] = path
    if len(scripts) != 47 or scripts.keys() != OBSERVATIONS.keys():
        raise ValueError('Browser case drift')
    for r in rows:
        n = r['issue']
        linked = xp[r['id']]['linkedIssues'] if n == 80 else [n]
        owner,recipe = next((k,v) for k,(group,v) in RECIPES.items() if n in group)
        tests = sorted({p for j in linked for key in ('partialEvidence','evidenceTests')
                        for p in issues[j].get(key,[])})
        if not tests or not all((ROOT/t).is_file() and t.startswith('tests/') for t in tests):
            raise ValueError(r['id']+' test mapping')
        r.update(source='https://github.com/astralmagic/Fancyss-Horizon/issues/'+str(n),
                 owner=owner, modules=[issues[j]['title'] for j in linked],
                 packages=PACKAGES, schemas=[1,2], applicability='按原条款逐包逐存储核对，裁剪或不适用须记录原因',
                 capture=recipe, tests=tests, layers=dict.fromkeys(LAYERS,'untested'),
                 browser=[dict(case=k,scope=v[1],test=scripts[k]) for k,v in OBSERVATIONS.items() if v[0]==r['id']])
    if sum(len(r['browser']) for r in rows)!=47:
        raise ValueError('Orphan browser cases')
    views = {k:matrix[k] for k in ['canvasScenarios','decisions','epicCrossPageChecks']}
    return dict(requirements=rows,views=views)


if __name__ == '__main__':
    report=index()
    if '--json' in sys.argv:
        print(json.dumps(report,ensure_ascii=False,indent=2))
    else:
        print('245 issue clauses + 10 cross-page checks. 47 offline observations, no automatic sign-off.')
