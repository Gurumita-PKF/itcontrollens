
/* IT ControlLens SAP Landscape adapter. Only ABAP and AS Java; HANA remains under Database.
   This module is appended after the existing OS/Windows/DB modules. No existing parser is edited. */
(function () {
'use strict';
const SAP = {active:false,engine:null,legacy:null,workspaces:Object.create(null),blocks:[],warnings:[],busy:false};
const MAX_FILE=8*1024*1024, MAX_TOTAL=24*1024*1024, MAX_LINES=12000, MAX_ROWS=5000, MAX_FILES=50;
const catalog={
 abap:{name:'SAP ABAP (ECC & S/4HANA)',label:'SAP system / client',applicable:'SAP NetWeaver AS ABAP supporting ECC and SAP S/4HANA. Review effective instance/profile parameters, target SAP client and active application servers separately when required.',keys:{PARAMETERS:'RSPFPAR or RSPARAM parameter name and current value',DEFAULT_USERS:'RSUSR003 output or filtered USR02 (MANDT, BNAME, UFLAG; password assessment)',PRIVILEGED_PROFILES:'UST04 (MANDT, BNAME, PROFILE)',CLIENTS:'T000 (MANDT, CCCATEGORY, CCNOCLIIND)'},policy:[['passwordMin','Minimum password length',8,1,128],['passwordAge','Maximum password expiration (days)',90,1,3650],['failedLogons','Maximum failed attempts before user lock',5,1,100],['historyMin','Minimum password history count',5,0,100]]},
 java:{name:'SAP AS Java',label:'SAP AS Java system / UME',applicable:'SAP NetWeaver AS Java with User Management Engine (UME). Actual property names, data source and administrative screens may vary by NetWeaver version and authentication provider.',keys:{UME_POLICY:'UME security-policy property names and effective values',ADMINISTRATORS:'UME Administrators group member listing'},policy:[['passwordMin','Minimum password length',8,1,128],['passwordAge','Maximum password expiration (days)',90,1,3650],['failedLogons','Maximum failed login attempts before lock',5,1,100]]}
};
const typeAlias={
 PARAMETERS:['PARAMETERS','SAP_ABAP_PARAMETERS','RSPFPAR','RSPARAM','PROFILE_PARAMETERS'],
 DEFAULT_USERS:['DEFAULT_USERS','SAP_ABAP_DEFAULT_USERS','RSUSR003','USR02'],
 PRIVILEGED_PROFILES:['PRIVILEGED_PROFILES','SAP_ABAP_PRIVILEGED_PROFILES','UST04'],
 CLIENTS:['CLIENTS','SAP_ABAP_CLIENTS','T000'],
 UME_POLICY:['UME_POLICY','SAP_JAVA_UME_POLICY','UME_PROPERTIES','JAVA_SECURITY_POLICY'],
 ADMINISTRATORS:['ADMINISTRATORS','SAP_JAVA_ADMINISTRATORS','JAVA_ADMINISTRATORS','UME_ADMINISTRATORS']
};
const allowed={abap:new Set(Object.keys(catalog.abap.keys)),java:new Set(Object.keys(catalog.java.keys))};
const rules={abap:[],java:[]};
const norm=x=>String(x??'').trim().toUpperCase().replace(/[^A-Z0-9]/g,'');
const val=(obj,...keys)=>{if(!obj)return '';const map=Object.keys(obj);for(const k of keys){const found=map.find(name=>norm(name)===norm(k));if(found!==undefined)return String(obj[found]??'').trim();}return '';};
const nval=x=>{const t=String(x??'').trim();return /^-?\d+$/.test(t)?Number(t):null;};
const safe=x=>esc(String(x??''));
const result=(status,observation,expected,exceptions=[])=>({status,observed:String(observation),expected:String(expected),exceptions:exceptions.slice(0,100)});
const review=(obs,expected,exceptions=[])=>result('REVIEW',obs,expected,exceptions);
function ws(engine){if(!SAP.workspaces[engine])SAP.workspaces[engine]={name:'',files:[],policy:Object.fromEntries(catalog[engine].policy.map(([k,,d])=>[k,d])),remarks:Object.create(null),na:Object.create(null),results:[],dirty:true};return SAP.workspaces[engine];}
const current=()=>ws(SAP.engine);
function canonical(name){const k=norm(name);for(const [key,aliases] of Object.entries(typeAlias))if(aliases.some(x=>norm(x)===k))return key;return null;}
function lineClean(s){return String(s).replace(/^\uFEFF/,'').replace(/\r\n?/g,'\n');}
function isRule(s){return /^\s*[|+\-=\s]{3,}\s*$/.test(s)||/^\s*\+[-+]+\+\s*$/.test(s);}
function csvSplit(s){const out=[];let q=false,token='';for(let i=0;i<s.length;i++){const ch=s[i];if(ch==='"'){if(q&&s[i+1]==='"'){token+='"';i++;}else q=!q;}else if(ch===','&&!q){out.push(token.trim());token='';}else token+=ch;}if(q)throw Error('Unclosed CSV quoted field');out.push(token.trim());return out;}
function splitCells(s,mode){const t=s.trim();let a;
 if(mode==='pipe'){a=t.split('|').map(x=>x.trim());if(t.startsWith('|'))a.shift();if(t.endsWith('|'))a.pop();}
 else if(mode==='tab')a=t.split('\t').map(x=>x.trim());
 else if(mode==='comma')a=csvSplit(t);
 else a=t.split(/\s{2,}/).map(x=>x.trim());
 return a.map(x=>x.replace(/^"|"$/g,'').trim());}
function tableParse(raw,requiredAny){
 try{
  const lines=lineClean(raw).split('\n');if(lines.length>MAX_LINES)throw Error('Exceeds '+MAX_LINES+' lines; export a smaller, filtered table.');
  let ix=-1,mode='',headers=[];
  for(let i=0;i<lines.length;i++){
   const l=lines[i].trim();if(!l||isRule(l)||/^(?:#|--|\*\*)/.test(l))continue;
   const m=l.includes('|')?'pipe':l.includes('\t')?'tab':l.includes(',')?'comma':/\s{2,}/.test(l)?'spaces':'';
   if(!m)continue;const cells=splitCells(l,m);if(cells.length<2||cells.length>60)continue;
   if(cells.some(c=>requiredAny.some(k=>norm(k)===norm(c)))){ix=i;mode=m;headers=cells;break;}
  }
  if(ix<0)return {rows:[],warnings:['Required SAP GUI table header not found. Supply untruncated column names in the first row.']};
  const rows=[];let malformed=0;
  for(const rawLine of lines.slice(ix+1)){
   const l=rawLine.trim();if(!l||isRule(l)||/^\s*(?:#|--|\*\*|\d+\s+(?:entries|rows)|no entries found)/i.test(l))continue;
   if(rows.length>=MAX_ROWS)throw Error('More than '+MAX_ROWS+' rows; export a filtered population.');
   if(mode==='pipe'&&!l.includes('|')){malformed++;continue;}
   const cells=splitCells(l,mode);
   if(cells.length!==headers.length){malformed++;continue;}
   if(cells.every((c,j)=>norm(c)===norm(headers[j]))||cells.every(c=>/^[-=]+$/.test(c)))continue;
   const row=Object.create(null);headers.forEach((k,j)=>{row[k]=cells[j];});rows.push(row);
  }
  const warnings=[];if(malformed)warnings.push(malformed+' row(s) had missing/misaligned pipe or table delimiters. Re-export complete evidence.');
  if(!rows.length)warnings.push('No verifiable data rows beneath the table header.');
  return {rows,warnings};
 }catch(e){return {rows:[],warnings:['SAP GUI table parsing failed: '+e.message]};}
}
function kvParse(raw,expectedPrefix){
 try{
  const lines=lineClean(raw).split('\n');if(lines.length>MAX_LINES)throw Error('Too many lines for a policy export.');
  const props=Object.create(null);let matches=0;
  for(const line of lines){const l=line.trim();if(!l||l.startsWith('#')||l.startsWith(';')||isRule(l))continue;
   const m=l.match(/^([A-Za-z][\w./-]+)\s*(?:=|:)\s*(.*?)\s*$/);
   if(!m)continue;
   if(expectedPrefix&&!m[1].toLowerCase().startsWith(expectedPrefix))continue;
   props[m[1].trim()]=m[2].trim().replace(/^"|"$/g,'');matches++;
  }
  return {props,warnings:matches?[]:['No recognized key=value entries in policy export.']};
 }catch(e){return {props:Object.create(null),warnings:[e.message]};}
}
function parseSection(key,text){
 if(key==='PARAMETERS'){
  const kv=kvParse(text);const t=tableParse(text,['Parameter','Parameter Name','ParameterName','Name','Param Name','Param']);
  const props={...kv.props};for(const r of t.rows){const k=val(r,'Parameter','Parameter Name','ParameterName','Name','Param Name','Param');const v=val(r,'Current Value','CurrentValue','Value','Effective Value','Value in profile');if(k)props[k]=v;}
  return {rows:t.rows,props,warnings:Object.keys(props).length?(t.rows.length?t.warnings:[]):[...new Set([...kv.warnings,...t.warnings])]};
 }
 if(key==='UME_POLICY'){
  const kv=kvParse(text,'ume.');const t=tableParse(text,['Property','Property Name','Name','Key']);
  const props={...kv.props};for(const r of t.rows){const k=val(r,'Property','Property Name','Name','Key');if(k.toLowerCase().startsWith('ume.'))props[k]=val(r,'Value','Effective Value','Current Value');}
  return {rows:t.rows,props,warnings:Object.keys(props).length?(t.rows.length?t.warnings:[]):[...new Set([...kv.warnings,...t.warnings])]};
 }
 if(key==='DEFAULT_USERS')return {...tableParse(text,['BNAME','User Name','User','User ID','Username','Mandt','Client']),props:{}};
 if(key==='PRIVILEGED_PROFILES')return {...tableParse(text,['BNAME','Profile','User','Username']),props:{}};
 if(key==='CLIENTS')return {...tableParse(text,['MANDT','CCNOCLIIND','CCCATEGORY','Client']),props:{}};
 if(key==='ADMINISTRATORS'){
  const t=tableParse(text,['Member','Member Name','MemberName','User','Username','Name','Group']);
  if(t.rows.length)return {...t,props:{}};
  // Allow simple line lists only when their scope is explicitly declared as Administrators.
  const lines=lineClean(text).split('\n').map(x=>x.trim());
  const scoped=/\bAdministrators\b/i.test(text.slice(0,600));
  if(!scoped)return {...t,props:{}};
  const memberLines=lines.filter(x=>x&&!isRule(x)&&!/^(?:Administrators|Group\s*[:=]|Members\s*[:=]?|User\s*Name|Name\s*[:=]?|---|#|--|Total\s*:)/i.test(x)&&!/[|=]/.test(x));
  if(memberLines.length>MAX_ROWS)return {rows:[],props:{},warnings:['Administrator group export exceeds row limit.']};
  return {rows:memberLines.map(x=>({Group:'Administrators',Member:x})),props:{},warnings:memberLines.length?[]:t.warnings};
 }
 return {rows:[],props:{},warnings:['Unsupported evidence type']};
}
function sectionParts(file){const text=lineClean(file.content),lines=text.split('\n');if(lines.length>MAX_LINES)throw Error('TXT/CSV contains more than '+MAX_LINES+' lines.');const marks=[];
 for(let i=0;i<lines.length;i++){const m=lines[i].match(/^\s*(?:={3,}\s*([\w -]{3,70})\s*={3,}|--\s*BEGIN\s+([\w -]{3,70})\s*--|\[([\w -]{3,70})\])\s*$/i);if(m)marks.push({index:i,label:(m[1]||m[2]||m[3]).trim()});}
 if(!marks.length)return [{label:file.name,text,type:null}];
 const parts=[];if(marks[0].index>0&&lines.slice(0,marks[0].index).join('').trim())parts.push({label:'Preamble',text:lines.slice(0,marks[0].index).join('\n'),type:null});
 for(let i=0;i<marks.length;i++)parts.push({label:marks[i].label,text:lines.slice(marks[i].index+1,marks[i+1]?.index??lines.length).join('\n'),type:canonical(marks[i].label),rawTag:marks[i].label});
 return parts;
}
function detect(file,part){if(file.manualOverride&&allowed[SAP.engine].has(file.manualOverride))return file.manualOverride;
 if(part.rawTag)return canonical(part.rawTag); // explicit unsupported labels are never silently guessed
 const fromName=canonical(file.name.replace(/\.(txt|csv)$/i,'').replace(/[- ]/g,'_'));if(fromName)return fromName;
 const name=file.name.toUpperCase(),h=part.text.slice(0,3000).toUpperCase();
 for(const [key,aliases] of Object.entries(typeAlias))if(aliases.some(x=>name.includes(x)))return key;
 if(/UME\.LOGON\.SECURITY_POLICY\./i.test(h))return 'UME_POLICY';
 if(/CCNOCLIIND|CCCATEGORY/.test(h))return 'CLIENTS';
 if(/PROFILE/.test(h)&&/BNAME|USERNAME/.test(h))return 'PRIVILEGED_PROFILES';
 if(/UFLAG|RSUSR003/.test(h)&&/BNAME|USER/.test(h))return 'DEFAULT_USERS';
 if(/LOGIN\/MIN_PASSWORD_LNG|LOGIN\/FAILS_TO_USER_LOCK|RSAU\/ENABLE/.test(h))return 'PARAMETERS';
 if(/\bADMINISTRATORS\b/.test(h)&&/\bGROUP|MEMBERS|MEMBER_NAME/.test(h))return 'ADMINISTRATORS';
 return null;
}
function redact(text){return String(text).split('\n').map(l=>/^\s*(?:password|password_hash|passwordhash|passwd|secret|api_key|private_key|credential)\s*(?:[:=]|\|)/i.test(l)?l.replace(/([:=|]).*$/,'$1 [REDACTED]'):l).join('\n');}
function parseEvidence(){SAP.blocks=[];SAP.warnings=[];
 for(const file of State.files){let types=[],warnings=[];try{
   for(const part of sectionParts(file)){if(!part.text.trim())continue;const type=detect(file,part);if(!type){warnings.push(part.label+': Unrecognized SAP evidence; use a supported section marker or matching file name.');continue;}
    if(!allowed[SAP.engine].has(type)){warnings.push(part.label+': Evidence belongs to a different SAP system; excluded.');continue;}
    const out=parseSection(type,part.text);
    if(/(?:authorization failed|not authorized|permission denied|error while executing|truncated|\.\.\.$)/im.test(part.text))out.warnings.push('Possible collection error or truncated output.');
    SAP.blocks.push({file,type,section:part.label,...out});types.push(type);warnings.push(...out.warnings.map(x=>part.label+': '+x));
   }
  }catch(e){warnings.push('Could not parse file: '+e.message);}
  file.type=types.length?[...new Set(types)].join(', '):'Unrecognized SAP evidence';file.status=warnings.length?'Manual review':types.length?'Parsed':'Unrecognized';file.sapWarnings=warnings;
  SAP.warnings.push(...warnings.map(w=>file.name+': '+w));
 }
 UI.renderFileTable();renderWarnings();
}
function blocks(key){return SAP.blocks.filter(x=>x.type===key&&!x.file.excluded&&!x.file.collectorFailed);}
function getRows(key){return blocks(key).flatMap(b=>b.rows);}
function getProps(key){return Object.assign(Object.create(null),...blocks(key).map(b=>b.props||{}));}
function prop(props,key){return val(props,key);}
function policyCheck(properties,configs,extra){
 const fails=[],unknown=[],measure=[];
 for(const [name,expected,baseline,mode]of configs){
  const raw=prop(properties,name),actual=nval(raw);
  if(actual===null){unknown.push({item:name,reason:'Parameter missing or non-numeric: '+(raw||'(missing)')});continue;}
  const good=mode==='min'?actual>=baseline:mode==='exact'?actual===baseline:(actual>0&&actual<=baseline);
  measure.push(name+'='+raw);
  if(!good)fails.push({item:name,reason:'Observed '+raw+'; expected '+expected});
 }
 if(extra)extra(properties,fails,unknown,measure);
 return result(fails.length?'FAIL':unknown.length?'REVIEW':'PASS',measure.join('; ')||'No recognized policy values',configs.map(c=>c[0]+' '+c[1]).join('; '),[...fails,...unknown]);
}
function checkABAPParams(){const p=getProps('PARAMETERS'),v=current().policy;return policyCheck(p,[
 ['login/min_password_lng','>= '+v.passwordMin,v.passwordMin,'min'],
 ['login/password_expiration_time','1–'+v.passwordAge+' days',v.passwordAge,'max'],
 ['login/fails_to_user_lock','1–'+v.failedLogons,v.failedLogons,'max'],
 ['login/password_history_size','>= '+v.historyMin,v.historyMin,'min'],
 ['rsau/enable','= 1',1,'exact']]);}
function checkDefaultUsers(){const list=getRows('DEFAULT_USERS'),names=new Set(['SAP*','DDIC','EARLYWATCH','TMSADM']);if(!list.length)return review('No standard-user records detected','Export RSUSR003 or filtered USR02 for all relevant clients.');
 const relevant=list.filter(r=>names.has(val(r,'BNAME','User','User Name','User ID','Username').toUpperCase()));
 if(!relevant.length)return review('No expected standard IDs found','Provide standard-user coverage across relevant clients, including SAP*, DDIC, EARLYWATCH and TMSADM.');
 const fails=[],unknown=[],summary=[];
 for(const r of relevant){const name=val(r,'BNAME','User','User Name','User ID','Username'),mandt=val(r,'MANDT','Client'),id=(mandt?mandt+'/':'')+name;
  const u=val(r,'UFLAG','Lock Status','Lock Flag');const defaultFlag=val(r,'Default Password','Initial Password');const status=val(r,'Password Status','Password Check','Password State')||defaultFlag;
  if(u!==''&&nval(u)===0)fails.push({item:id,reason:'UFLAG = 0; default user unlocked'});
  const insecure=/^(?:yes|true|1|x|y)$/i.test(defaultFlag)||/^(?:default|initial|trivial|standard)$/i.test(status)||/(?:default password|initial password|trivial password|password not changed|standard password|unchanged)/i.test(status)&&!/^(?:no|false|not default|changed|secure)/i.test(status);
  if(insecure)fails.push({item:id,reason:'Password report indicates insecure/default password: '+status});
  if(u==='')unknown.push({item:id,reason:'No user lock flag; unlocked status cannot be confirmed'});
  if(!status)unknown.push({item:id,reason:'No password-status information; default-password risk not verified'});
  if(u!==''&&nval(u)===null&&!/locked|disabled|not active/i.test(u))unknown.push({item:id,reason:'Unrecognized UFLAG/lock value '+u});
  summary.push(id+' (UFLAG='+ (u||'not provided')+', password='+ (status||'not provided')+')');
 }
 // A filtered export can be incomplete: never report full PASS without all target IDs represented.
 const covered=new Set(relevant.map(r=>val(r,'BNAME','User','User Name','User ID','Username').toUpperCase()));const missing=[...names].filter(n=>!covered.has(n));
 if(missing.length)unknown.push({item:'Coverage',reason:'Missing standard IDs in supplied extract: '+missing.join(', ')});
 return result(fails.length?'FAIL':unknown.length?'REVIEW':'PASS',relevant.length+' standard account record(s): '+summary.slice(0,20).join('; '),'All critical standard users locked and without default passwords; complete client coverage',[...fails,...unknown]);
}
function checkProfiles(){const list=getRows('PRIVILEGED_PROFILES');if(!list.length)return review('No UST04 records found','Complete UST04 population with BNAME, PROFILE and MANDT for relevant clients.');
 const bad=[],unknown=[];for(const r of list){const prof=val(r,'PROFILE','Profile'),name=val(r,'BNAME','User','Username'),mandt=val(r,'MANDT','Client');if(!prof||!name){unknown.push({item:'Incomplete record',reason:'Missing BNAME or PROFILE'});continue;}if(['SAP_ALL','SAP_NEW'].includes(prof.toUpperCase()))bad.push({item:(mandt?mandt+'/':'')+name,reason:'High-privilege profile '+prof+'; validate authorization and necessity'});}
 return review('Identified '+bad.length+' SAP_ALL / SAP_NEW assignment(s) from '+list.length+' UST04 record(s). Auditor must validate entitlement, scope and completeness.','Privileged assignments are documented, approved and periodically reviewed',[...bad,...unknown]);
}
function checkClients(){const list=getRows('CLIENTS');if(!list.length)return review('No T000 client records found','Complete T000 client list with CCCATEGORY and CCNOCLIIND.');
 const prod=list.filter(r=>val(r,'CCCATEGORY','Client Category','Category').toUpperCase()==='P');
 if(!prod.length)return review('No production clients identified in T000 extract','Provide production clients with CCCATEGORY=P and CCNOCLIIND=3');
 const fails=[],unknown=[];for(const r of prod){const id=val(r,'MANDT','Client')||'Unidentified client';const raw=val(r,'CCNOCLIIND','Cross-Client Changes');if(raw==='')unknown.push({item:id,reason:'Missing CCNOCLIIND'});else if(raw!=='3')fails.push({item:id,reason:'CCNOCLIIND='+raw+'; expected 3'});}
 return result(fails.length?'FAIL':unknown.length?'REVIEW':'PASS',prod.length+' production client(s) evaluated; '+fails.length+' exception(s)','Production CCCATEGORY=P; CCNOCLIIND=3',[...fails,...unknown]);
}
function checkJavaPolicy(){const p=getProps('UME_POLICY'),v=current().policy;return policyCheck(p,[
 ['ume.logon.security_policy.password_min_length','>= '+v.passwordMin,v.passwordMin,'min'],
 ['ume.logon.security_policy.password_expire_days','1–'+v.passwordAge+' days',v.passwordAge,'max'],
 ['ume.logon.security_policy.lock_after_invalid_attempts','1–'+v.failedLogons,v.failedLogons,'max']]);}
function checkJavaAdmins(){const r=getRows('ADMINISTRATORS');if(!r.length)return review('Administrator group members not established from supplied export','Complete UME Administrators group member list');
 const people=[],unknown=[];for(const x of r){const group=val(x,'Group','Group Name','GroupName');if(group&&!/^administrators$/i.test(group))continue;const member=val(x,'Member','Member Name','MemberName','User','Username','Name');if(member)people.push(member);else unknown.push({item:'Unidentified',reason:'Member name missing'});}
 const unique=[...new Set(people)];return review(unique.length+' Administrators group member(s) extracted. Auditor authorization review required.','Complete Administrators group membership with authorization evidence',[...unique.slice(0,100).map(x=>({item:x,reason:'Validate administrator approval, business need and periodic review'})),...unknown]);}
function makeRule(engine,id,title,area,need,objective,risk,command,check){rules[engine].push({id,title,area,needs:[need],platform:catalog[engine].name,frameworkId:'SAP.'+engine.toUpperCase(),description:objective,testPerformed:objective,targetEvidence:need+' — '+catalog[engine].keys[need],risk,rec:'Verify the actual configuration and obtain supporting approval/review records where needed.',command,check});}
makeRule('abap','SAP-ABAP-01','ABAP password policy and security audit log','Authentication','PARAMETERS','Compare password and audit log parameters with configured thresholds.','Weak user authentication or disabled security logging','Run transaction RSPFPAR or report RSPARAM. Export Parameter Name / Current Value as TXT or CSV (label section SAP_ABAP_PARAMETERS).',checkABAPParams);
makeRule('abap','SAP-ABAP-02','Protection of standard SAP users','Privileged Access','DEFAULT_USERS','Inspect critical standard accounts for unlocked status or default credentials.','Default accounts may enable unauthorized access','Run report RSUSR003, or SE16/SE16N → table USR02; filter BNAME to SAP*, DDIC, EARLYWATCH, TMSADM in each relevant client; export MANDT, BNAME, UFLAG and any password-status columns.',checkDefaultUsers);
makeRule('abap','SAP-ABAP-03','SAP_ALL / SAP_NEW profile membership','Privileged Access','PRIVILEGED_PROFILES','Extract privileged profile holders from UST04; auditor validates business authorization.','Excessive SAP privileged access','SE16/SE16N → UST04; export MANDT, BNAME, PROFILE. Filter PROFILE for SAP_ALL / SAP_NEW, or supply the complete UST04 export. No authorization-object joins or SoD checks.',checkProfiles);
makeRule('abap','SAP-ABAP-04','Production cross-client change protection','Change Management','CLIENTS','Validate cross-client modification configuration of production clients.','Production client changes could bypass change controls','SE16/SE16N → T000; export MANDT, CCCATEGORY, CCNOCLIIND and identify CCCATEGORY=P production clients.',checkClients);
makeRule('java','SAP-JAVA-01','UME password and account lockout policy','Authentication','UME_POLICY','Check effective UME password policy parameters against configured thresholds.','Weak Java application authentication','In NetWeaver Administrator, navigate to Configuration → Security → Authentication and Single Sign-On / User Management Engine configuration (menu varies by version). Export the effective UME security-policy properties as key=value TXT.',checkJavaPolicy);
makeRule('java','SAP-JAVA-02','UME Administrators group members','Privileged Access','ADMINISTRATORS','List Administrators group members for approval and least-privilege review.','Excessive SAP AS Java administration access','In NetWeaver Administrator, open Identity Management / User Management, locate group Administrators and export its member listing as TXT or CSV with Group and Member columns.',checkJavaAdmins);
function persist(){if(!SAP.active)return;const w=current();w.files=State.files;w.name=document.getElementById('server-name').value.trim();w.remarks=Lens.remarks;w.na=Lens.na;w.results=Lens.results;w.dirty=Lens.dirty;}
function leave(){if(!SAP.active)return;persist();const l=SAP.legacy;SAP.active=false;SAP.engine=null;SAP.blocks=[];SAP.warnings=[];State.files=l.files;Win.selected=l.windowsSelected;Lens.remarks=l.remarks;Lens.na=l.na;Lens.results=l.results;Lens.dirty=l.dirty;Lens.context=l.context;document.getElementById('server-name').value=l.name;document.getElementById('ws-server').textContent=l.name||'Not entered';}
function openSAP(engine){if(!catalog[engine])return;
 if(!SAP.active){const d=window.ITControlLens.Database.DB;if(d.active){const previous=d.legacy?.windowsSelected?'windows':undefined;original.openWorkspace(previous);}SAP.legacy={files:State.files,name:document.getElementById('server-name').value,windowsSelected:Win.selected,remarks:Lens.remarks,na:Lens.na,results:Lens.results,dirty:Lens.dirty,context:Lens.context};}else persist();
 SAP.active=true;SAP.engine=engine;const w=current();State.files=w.files;Lens.remarks=w.remarks;Lens.na=w.na;Lens.results=w.results;Lens.dirty=w.dirty;document.getElementById('server-name').value=w.name;Lens.context={server:w.name,sapEngine:engine};document.getElementById('ws-server').textContent=w.name||'Not entered';navigateTo('analyzer-workspace');switchTab('tab-upload');present();parseEvidence();renderResults();
}
function present(){const s=catalog[SAP.engine];document.getElementById('windows-scope-row').classList.add('hidden');document.getElementById('assessment-target-heading').textContent='SAP System Details';document.getElementById('assessment-name-label').textContent=s.label+' *';document.getElementById('ws-scope-label').textContent='SAP System';document.getElementById('server-name').placeholder=SAP.engine==='abap'?'e.g. ECC PRD / Client 100':'e.g. Java PRD';document.getElementById('assessment-name-hint').textContent='Assess one SAP system/landscape scope at a time. Label multiple TXT sections clearly to prevent mixed evidence.';document.getElementById('upload-formats').textContent='Supported formats: TXT and CSV · SAP GUI pipe-delimited exports accepted';document.getElementById('file-input').accept='.txt,.csv';document.querySelector('#tab-policy > .grid').classList.add('hidden');document.getElementById('windows-policy').classList.add('hidden');document.getElementById('db-policy').classList.add('hidden');document.getElementById('sap-policy').classList.remove('hidden');for(const id of ['guide-unix-title','guide-controls','guide-aix-title','guide-aix-desc','guide-templates'])document.getElementById(id).classList.add('hidden');document.getElementById('windows-guide').classList.add('hidden');document.getElementById('database-guide').classList.add('hidden');document.getElementById('sap-guide').classList.remove('hidden');document.getElementById('ws-os').textContent=s.name;renderPolicy();renderGuide();}
function renderPolicy(){const s=catalog[SAP.engine];document.getElementById('sap-policy').innerHTML='<div class="premium-card"><h3>SAP Policy Baselines</h3><p class="mb-4">Configure thresholds for '+safe(s.name)+'. Missing parameters cannot be assumed compliant.</p>'+s.policy.map(([key,label,,min,max])=>'<div class="form-group flex justify-between items-center" style="gap:1rem"><label class="form-label" for="sappol_'+key+'" style="margin:0">'+safe(label)+'</label><input class="form-input" style="width:120px" id="sappol_'+key+'" type="number" step="1" min="'+min+'" max="'+max+'" value="'+current().policy[key]+'"></div>').join('')+'</div><div class="premium-card"><h3>SAP Applicability</h3><p>'+safe(s.applicable)+'</p><p class="mt-4">Use low-volume, scoped TXT / CSV evidence. No SoD processing, multi-table joins, or authorization-object matrix analysis.</p></div>';}
function renderGuide(){const s=catalog[SAP.engine],rs=rules[SAP.engine];document.getElementById('sap-guide').innerHTML='<h3 class="mb-4">'+safe(s.name)+' — '+rs.length+' ITGC controls</h3><p class="mb-4"><b>Applicable systems:</b> '+safe(s.applicable)+'</p><p class="mb-4">Upload TXT or CSV exports with visible headers. SAP GUI pipe-delimited tables may include dashed separator rows. Individual files can be named RSPARAM.txt, RSUSR003.txt, UST04.txt, T000.txt, UME_POLICY.txt, or ADMINISTRATORS.txt. Consolidated TXT uses markers such as <code>=== SAP_ABAP_PARAMETERS ===</code>. Maximum 8 MB per file and 5,000 records per section. No SoD analysis.</p>'+rs.map(r=>'<details class="premium-card guide-control mb-4"><summary><span class="badge">'+safe(r.id)+'</span><strong>'+safe(r.title)+'</strong><span class="guide-domain">'+safe(r.area)+'</span></summary><div class="guide-body"><p><b>Evidence:</b> '+safe(r.targetEvidence)+'</p><p><b>Extraction guidance:</b> '+safe(r.command)+'</p><p><b>Test performed:</b> '+safe(r.testPerformed)+'</p><p><b>Risk:</b> '+safe(r.risk)+'</p><p><b>Result logic:</b> FAIL for established policy exceptions, REVIEW for incomplete scope or privileged-access populations, NOT TESTED when evidence is absent.</p></div></details>').join('');}
function readSAPPolicy(){const next={...current().policy};for(const [key,label,,min,max]of catalog[SAP.engine].policy){const input=document.getElementById('sappol_'+key);if(!input)throw Error('SAP policy field missing: '+key);const value=Number(input.value);if(!input.value.trim()||!Number.isInteger(value)||value<min||value>max)throw Error('Enter a valid '+label+' ('+min+'–'+max+').');next[key]=value;}current().policy=next;}
function runRules(){const w=current();Lens.results=[];for(const r of rules[SAP.engine]){const evidence=blocks(r.needs[0]);let out;
  if(Lens.na[r.id])out=result('N/A','Auditor set not applicable: '+Lens.na[r.id],r.testPerformed);
  else if(!evidence.length)out=result('NT','Required SAP evidence not uploaded',r.targetEvidence);
  else try{
    out=r.check();
    const warnings=evidence.flatMap(e=>e.warnings.map(w=>({item:e.file.name,reason:w})));
    if(warnings.length){out.exceptions.push(...warnings);if(out.status!=='FAIL')out.status='REVIEW';out.observed+='; evidence has parsing/completeness warnings';}
  }catch(e){out=review('Unable to evaluate: '+e.message,r.testPerformed);}
  const details=out.exceptions.length?'\nExceptions / population:\n'+out.exceptions.map(x=>x.item+': '+x.reason).join('\n'):'';
  Lens.results.push({...r,...out,observation:out.observed+'. Expected: '+out.expected,val:out.observed+details,src:evidence.map(e=>e.file.name+' ['+e.type+']').join('; ')||'Evidence missing',line:'SAP source: '+r.needs[0]});
 }
 Lens.dirty=false;Upgrade.dirty=false;w.results=Lens.results;w.dirty=false;State.stats={pass:Lens.results.filter(x=>x.status==='PASS').length,fail:Lens.results.filter(x=>x.status==='FAIL').length,warn:Lens.results.filter(x=>x.status==='REVIEW').length,tested:Lens.results.filter(x=>['PASS','FAIL','REVIEW'].includes(x.status)).length};renderResults();notify('SAP analysis complete: '+Lens.results.length+' checks for '+catalog[SAP.engine].name+'.');switchTab('tab-findings');}
async function uploadSAP(files){if(SAP.busy)return;SAP.busy=true;const errors=[];try{for(const f of Array.from(files))try{
   if(!/\.(txt|csv)$/i.test(f.name))throw Error('SAP evidence accepts TXT or CSV only.');if(f.size>MAX_FILE)throw Error('File exceeds 8 MB. Export a smaller table.');if(State.files.length>=MAX_FILES)throw Error('Maximum 50 evidence files per system.');
   const bytes=new Uint8Array(await f.arrayBuffer());if(bytes.length>=2&&bytes[0]===0x50&&bytes[1]===0x4B)throw Error('Compressed archives are unsupported.');
   const content=redact(decodeEvidenceBytes(bytes));if(content.split('\n').length>MAX_LINES)throw Error('More than 12,000 lines. Re-export with filters.');
   if(State.files.reduce((n,x)=>n+x.content.length,0)+content.length>MAX_TOTAL)throw Error('SAP assessment exceeds 24 MB.');
   if(State.files.some(x=>x.name===f.name&&x.content===content)){errors.push(f.name+': duplicate skipped');continue;}
   State.files.push({name:f.name,origin:f.name,content,manualOverride:null,type:'',status:'Unprocessed',segmented:true});
  }catch(e){errors.push(f.name+': '+e.message);}
  parseEvidence();invalidate();notify(errors.length?errors.join(' | '):State.files.length+' SAP evidence file(s) loaded.');
 }finally{SAP.busy=false;document.getElementById('file-input').value='';}}
const original={openWorkspace,activeControlRules,sources,refreshEvidence,refreshScopePresentation,readPolicy,runAnalysisEngine,processUpload,saveAssessment,loadAssessment,exportReport,exportOriginal,syncServer,renderFileTable:UI.renderFileTable,renderWarnings};
openWorkspace=function(platform){if(SAP.active)leave();return original.openWorkspace(platform);};
activeControlRules=function(){return SAP.active?rules[SAP.engine]:original.activeControlRules();};
sources=function(r){return SAP.active?[...new Set(SAP.blocks.filter(b=>r.needs?.includes(b.type)).map(b=>b.file))]:original.sources(r);};
refreshEvidence=function(){return SAP.active?parseEvidence():original.refreshEvidence();};
refreshScopePresentation=function(){if(SAP.active)return present();const ans=original.refreshScopePresentation();document.getElementById('sap-policy').classList.add('hidden');document.getElementById('sap-guide').classList.add('hidden');return ans;};
readPolicy=function(){return SAP.active?readSAPPolicy():original.readPolicy();};
runAnalysisEngine=function(){if(!SAP.active)return original.runAnalysisEngine();syncServer();if(!Lens.context.server){notify('Enter SAP system / client name before analysis.');switchTab('tab-upload');document.getElementById('server-name').focus();return;}try{readSAPPolicy();parseEvidence();runRules();}catch(e){invalidate();notify('SAP analysis failed: '+e.message);console.error(e);}};
processUpload=function(files){return SAP.active?uploadSAP(files):original.processUpload(files);};
syncServer=function(){if(!SAP.active)return original.syncServer();const s=document.getElementById('server-name').value.trim();current().name=s;Lens.context={server:s,sapEngine:SAP.engine};document.getElementById('ws-server').textContent=s||'Not entered';};
UI.renderFileTable=function(){if(!SAP.active)return original.renderFileTable();const types=Object.keys(catalog[SAP.engine].keys);document.getElementById('file-list-body').innerHTML=State.files.map((f,i)=>'<tr><td><strong>'+safe(f.name)+'</strong><details><summary>Preview</summary><pre style="white-space:pre-wrap;max-height:220px;overflow:auto">'+safe(f.content.slice(0,8000))+'</pre></details></td><td><select class="form-input" aria-label="SAP evidence classification override" onchange="sapReclassify('+i+',this.value)"><option value="">Auto-detect</option>'+types.map(k=>'<option value="'+k+'" '+(f.manualOverride===k?'selected':'')+'>'+k+'</option>').join('')+'</select><p>'+safe(f.type||'Not classified')+'</p></td><td>'+safe(f.status)+'</td><td style="text-align:right"><button class="btn btn-danger" onclick="removeEvidence('+i+')">Remove</button></td></tr>').join('')||'<tr><td colspan="4">No SAP evidence uploaded.</td></tr>';};
renderWarnings=function(){if(!SAP.active)return original.renderWarnings();document.getElementById('evidence-warnings').innerHTML=[...new Set(SAP.warnings)].map(w=>'<p class="toast-banner">'+safe(w)+'</p>').join('');};
window.sapReclassify=function(i,type){if(!SAP.active)return;State.files[i].manualOverride=type||null;parseEvidence();invalidate();};
// SAP save format is entirely separate; existing DB and Unix/Windows formats remain unchanged.
saveAssessment=function(){if(!SAP.active)return original.saveAssessment();try{syncServer();readSAPPolicy();persist();const payload={format:'it-controllens-sap',version:1,engine:SAP.engine,workspaces:Object.fromEntries(Object.entries(SAP.workspaces).map(([k,w])=>[k,{name:w.name,policy:w.policy,remarks:w.remarks,na:w.na,files:w.files.map(f=>({name:f.name,content:redact(f.content),manualOverride:f.manualOverride||null}))}]))};download('IT_ControlLens_SAP_Assessment.json',JSON.stringify(payload,null,2),'application/json');}catch(e){alert(e.message);}};
loadAssessment=async function(file){if(file.size>60*1024*1024){alert('Assessment JSON exceeds 60 MB.');return;}let obj;try{obj=JSON.parse(await file.text());}catch(e){alert('Invalid JSON: '+e.message);return;}
 if(obj.format!=='it-controllens-sap'){if(SAP.active)leave();return original.loadAssessment(file);}
 try{if(obj.version!==1||!catalog[obj.engine]||!obj.workspaces||typeof obj.workspaces!=='object')throw Error('Unsupported SAP assessment.');const replacement=Object.create(null);for(const [engine,w]of Object.entries(obj.workspaces)){
   if(!catalog[engine]||!w||typeof w.name!=='string'||w.name.length>255||!Array.isArray(w.files)||w.files.length>MAX_FILES)throw Error('Invalid SAP workspace');
   const p={};for(const [key,,d,min,max]of catalog[engine].policy){const n=w.policy?.[key]??d;if(!Number.isInteger(n)||n<min||n>max)throw Error('Invalid SAP policy '+key);p[key]=n;}
   let size=0;const files=w.files.map(f=>{if(typeof f.name!=='string'||!/^.{1,255}\.(?:txt|csv)$/i.test(f.name)||typeof f.content!=='string'||f.content.length>MAX_FILE||f.content.split('\n').length>MAX_LINES)throw Error('Invalid SAP TXT/CSV evidence');size+=f.content.length;return {name:f.name,origin:f.name,content:redact(f.content),manualOverride:allowed[engine].has(f.manualOverride)?f.manualOverride:null,segmented:true,status:'Unprocessed',type:''};});if(size>MAX_TOTAL)throw Error('SAP evidence exceeds 24 MB');
   replacement[engine]={name:w.name,files,policy:p,remarks:Object.assign(Object.create(null),w.remarks||{}),na:Object.assign(Object.create(null),w.na||{}),results:[],dirty:true};
  }if(SAP.active)leave();SAP.workspaces=replacement;openSAP(obj.engine);notify('SAP assessment loaded. Run analysis to refresh results.');}catch(e){alert('SAP assessment could not be loaded: '+e.message);}};
exportReport=function(){if(!SAP.active)return original.exportReport();if(Lens.dirty){alert('Run SAP analysis before exporting.');return;}const s=catalog[SAP.engine];const html='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>SAP Assessment</title><style>body{font:14px system-ui;max-width:1080px;margin:32px auto;color:#1e293b}section{border-top:1px solid #ddd;padding:14px 0}pre{white-space:pre-wrap}</style></head><body><h1>'+safe(s.name)+' — ITGC Assessment</h1><p>System: '+safe(Lens.context.server)+'</p><p>Scope: '+safe(s.applicable)+'</p>'+Lens.results.map(r=>'<section><h2>'+safe(r.id+' '+r.title+' — '+r.status)+'</h2><p><b>Evidence:</b> '+safe(r.src)+'</p><p><b>Expected:</b> '+safe(r.targetEvidence)+'</p><pre>'+safe(r.val)+'</pre><p><b>Auditor remark:</b> '+safe(Lens.remarks[r.id]||'')+'</p></section>').join('')+'</body></html>';download('IT_ControlLens_SAP_'+SAP.engine.toUpperCase()+'_Report.html',html,'text/html');};
exportOriginal=function(method){if(!SAP.active)return original.exportOriginal(method);if(Lens.dirty){alert('Run SAP analysis before exporting.');return;}const oldFindings=State.findings,oldOS=State.os;const framework={id:'SAP.'+SAP.engine.toUpperCase(),name:catalog[SAP.engine].name,desc:'SAP ITGC assessment'};ControlFramework.push(framework);State.findings=Lens.results.map(r=>({...r,status:r.status==='REVIEW'?'WARNING':r.status,observation:r.observation+(Lens.remarks[r.id]?' Auditor remarks: '+Lens.remarks[r.id]:'')}));State.os={...State.os,family:catalog[SAP.engine].name};try{Exporters[method]();}finally{State.findings=oldFindings;State.os=oldOS;ControlFramework.pop();}};
function install(){const card=document.getElementById('sap-target-card'),selector=document.getElementById('sap-sub-selector');if(!card||!selector)throw Error('SAP target selection DOM is missing.');card.addEventListener('click',()=>{const show=selector.classList.contains('hidden');selector.classList.toggle('hidden',!show);card.classList.toggle('db-selected',show);document.getElementById('db-sub-selector').classList.add('hidden');document.getElementById('db-target-card').classList.remove('db-selected');if(show)selector.scrollIntoView({behavior:'smooth',block:'nearest'});});
 card.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();card.click();}});
 document.getElementById('db-target-card').addEventListener('click',()=>{selector.classList.add('hidden');card.classList.remove('db-selected');},true);
 document.querySelectorAll('[data-sap-engine]').forEach(b=>b.addEventListener('click',()=>{document.querySelectorAll('[data-sap-engine]').forEach(x=>x.classList.toggle('selected',b===x));openSAP(b.dataset.sapEngine);}));
 document.querySelectorAll('[data-db-engine]').forEach(b=>b.addEventListener('click',()=>{if(SAP.active)leave();},true));
 const p=document.createElement('div');p.id='sap-policy';p.className='grid grid-cols-2 gap-8 hidden';document.getElementById('tab-policy').append(p);
 const g=document.createElement('div');g.id='sap-guide';g.className='hidden';document.getElementById('tab-matrix').append(g);
 document.getElementById('tab-policy').addEventListener('input',e=>{if(SAP.active&&e.target.id.startsWith('sappol_'))invalidate();});
 window.ITControlLens=window.ITControlLens||{};window.ITControlLens.SAP={SAP,catalog,rules,tableParse,parseSection,parseEvidence,openSAP};
}
install();
})();
