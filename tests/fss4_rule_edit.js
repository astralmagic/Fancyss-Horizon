'use strict';
// Exercise the candidate builder and post-restart verifier without a DBus writer.
// The shared workspace tests cover locks, idempotency, readback and rollback.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const crypto = require('node:crypto');
const os = require('node:os');
const path = require('node:path');
const {spawnSync} = require('node:child_process');

if (process.platform !== 'linux') {
    console.log('SKIP #285/#286 shell fixture requires Linux sh and jq');
    process.exit(0);
}

const root = fs.mkdtempSync(path.join(os.tmpdir(),'fss4-rule-'));
const encode = v => Buffer.from(JSON.stringify(v)).toString('base64');
const json = (name, obj) => fs.writeFileSync(path.join(root,name),JSON.stringify(obj));
const read = file => JSON.parse(fs.readFileSync(path.join(root,file),'utf8'));
for (const d of ['koolshare/ss','koolshare/res']) fs.mkdirSync(path.join(root,d),{recursive:true});
fs.copyFileSync('fancyss/res/shunt_manifest.json.js',path.join(root,'koolshare/res/shunt_manifest.json.js'));
const row = 'u' + 'a'.repeat(24), group = 'custom_' + 'b'.repeat(24);
const context = `
. ./fancyss/scripts/ss_fss4_common.sh
. ./fancyss/scripts/ss_fss4_retarget.sh
. ./fancyss/scripts/ss_fss4_rule_edit.sh
jq=jq
w="$root"; input="$w/req"
action="$(jq -r .action "$input")"
schema="$(jq -r .schema "$input")"
mode=7; reload=yes
FSS4_BR_SHA="$(which sha256sum)"
rt_value() { jq -r --arg k "$1" '.[$k] // ""' "$w/db"; }
ux_stage() { printf '%s\n' "$1" >> "$w/staged"; printf '%s' "$2" > "$w/$1"; }
ux_rule_prepare || exit 17
if [ "$check" = 1 ]; then ux_rule_verify || exit 19; fi
`;

try {
    for (const schema of [1,2]) {
        const db={ss_basic_shunt_unified:'1',ss_basic_shunt_default_node:'1',ss_basic_shunt_rule_ts:'18',
            ss_basic_shunt_custom_presets:encode([]),ss_basic_shunt_rules:encode([]),fss_node_order:'1,2'};
        const node = id => {
            const identity='fixture'+id;
            const raw = encode({_schema:2,_id:id,_identity:identity,type:'4'});
            if (schema===2) db['fss_node_'+id]=raw;
            else {db['ssconf_basic_type_'+id]='4';db['ssconf_basic__identity_'+id]=identity;}
            return {id,uid:'local:'+identity,identity,source:'local',blob:schema===2?crypto.createHash('sha256').update(raw).digest('hex'):''};
        };
        const a=node('1'), b=node('2');
        const run = (action, params, status=0, config=null) => {
            json('db',db);
            json('req',{schema,action,params});
            if (config) json('koolshare/ss/xray.json',config);
            fs.writeFileSync(path.join(root,'staged'),'');
            const out = spawnSync('sh',['-c',context],{env:{...process.env,root,check:config?'1':'0'},encoding:'utf8'});
            assert.equal(out.status,status,action+' '+params.op+' '+out.stderr);
            const staged = fs.readFileSync(path.join(root,'staged'),'utf8').trim();
            if (status===17) return assert.equal(staged,'');
            const key = action==='rule' ? 'ss_basic_shunt_rules' : 'ss_basic_shunt_custom_presets';
            assert.equal(staged,key+'\nss_basic_shunt_rule_ts');
            assert.equal(fs.readFileSync(path.join(root,'ss_basic_shunt_rule_ts'),'utf8'),'19');
            return fs.readFileSync(path.join(root,key),'utf8');
        };
        const preset={op:'new',id:group,label:'Group',description:'',policy:'proxy',
            domains:['domain:sample.invalid'],ips:['192.0.2.0/24','2001:db8::/32']};
        run('preset',{...preset,ips:['999.0.0.0/32']},17);
        run('preset',{...preset,ips:['2001:::ff/48']},17);
        run('preset',{...preset,domains:['domain:sample.invalid','domain:sample.invalid']},17);
        db.ss_basic_shunt_custom_presets=run('preset',preset);
        const add={op:'new',id:row,preset:group,ipv4:{target:a,front:b},ipv6:{mode:'inherit',target:'',front:''}};
        run('rule',{...add,ss_basic_enable:'1'},17);
        run('rule',{...add,ipv4:{target:a,front:a}},17);
        run('rule',{...add,ipv4:{target:{...a,identity:'stale'},front:b}},17);
        run('rule',{...add,preset:'missing'},17);
        const route={outbounds:[{tag:'proxy1_d2'}],routing:{rules:[
            {ruleTag:'fss_'+row+'_domain',outboundTag:'proxy1_d2',domain:preset.domains},
            {ruleTag:'fss_'+row+'_ip',outboundTag:'proxy1_d2',ip:preset.ips}
        ]}};
        db.ss_basic_shunt_rules=run('rule',add,0,route);
        assert.equal(read('next-rules')[0].target_node_identity,a.identity);
        run('preset',{op:'delete',id:group},17);
        run('preset',{...preset,op:'edit',label:'After'},19,{...route,routing:{rules:route.routing.rules.slice().reverse()}});
        run('preset',{...preset,op:'edit',domains:['domain:changed.invalid']},19,route);
        db.ss_basic_shunt_custom_presets=run('preset',{...preset,op:'edit',label:'After'},0,route);
        const another='u'+'c'.repeat(24);
        db.ss_basic_shunt_rules=run('rule',{...add,id:another,preset:'netflix',ipv4:{target:'REJECT',front:''}});
        db.ss_basic_shunt_rules=run('rule',{op:'up',id:another});
        assert.deepEqual(read('next-rules').map(r=>r.id),[another,row]);
        db.ss_basic_shunt_rules=run('rule',{op:'edit',id:row,ipv4:null,ipv6:{mode:'node',target:b,front:'NONE'}});
        assert.equal(read('next-rules')[1].dialer_node_id,'2');
        db.ss_basic_shunt_default_node='DIRECT';
        // The other active rule rejects traffic. Neither that nor the
        // explicit IPv6 node on this row can boot a DIRECT fallback.
        for(const target of ['DIRECT','REJECT'])
            run('rule',{op:'edit',id:row,ipv4:{target,front:''},ipv6:null},17);
        for(const op of ['disable','delete']) run('rule',{op,id:row},17);
        db.ss_basic_shunt_rules=run('rule',{op:'disable',id:another});
        run('rule',{op:'delete',id:row},17);
        db.ss_basic_shunt_default_node='1';
        db.ss_basic_shunt_rules=run('rule',{op:'delete',id:row});
        run('preset',{op:'delete',id:group});
        assert.deepEqual(read('next-custom'),[]);
    }
    console.log('PASS native rules and collections, both schemas, typed inputs, chain guards and loaded-tag proof');
} finally {
    fs.rmSync(root,{recursive:true,force:true});
}
