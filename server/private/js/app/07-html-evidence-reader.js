
/* IT ControlLens Universal HTML Evidence Reader, v1.
 * Append-only adapter. Never calls or alters system rules; TXT/CSV uses the exact prior handler.
 * HTML is parsed as untrusted data, section IDs are verified per active environment,
 * and only validated evidence is handed to the existing parser as ordinary TXT Files.
 */
(function () {
  'use strict';
  const legacyUpload = processUpload;
  const LIMIT = Object.freeze({file: 12 * 1024 * 1024, sections: 80, rows: 4000, columns: 60, cell: 8192, output: 20 * 1024 * 1024});
  const APP = window.ITControlLens = window.ITControlLens || {};
  const DB = APP.Database.DB;
  const SAP = APP.SAP.SAP;
  const WINDOWS = APP.Windows.Win;
  const DB_KEYS = Object.fromEntries(Object.entries(APP.Database.catalog).map(([engine, c]) => [engine, Object.keys(c.fields)]));
  const SAP_KEYS = Object.fromEntries(Object.entries(APP.SAP.catalog).map(([engine, c]) => [engine, Object.keys(c.keys)]));
  const WIN_KEYS = Object.keys(APP.Windows.WIN_TYPES);
  const ID_ALIASES = Object.freeze({
    ORA_USERS:['ORACLE_DBA_USERS','DBA_USERS','ORACLE_USERS','DATABASE_USERS'],
    ORA_PROFILES:['ORACLE_DBA_PROFILES','DBA_PROFILES','DATABASE_PROFILES'],
    ORA_ROLE_GRANTS:['DBA_ROLE_PRIVS','ORACLE_DBA_ROLE_PRIVS','ORACLE_ROLE_GRANTS'],
    ORA_SYS_PRIVS:['DBA_SYS_PRIVS','ORACLE_DBA_SYS_PRIVS'],
    ORA_PWFILE:['V_PWFILE_USERS','V$PWFILE_USERS','PASSWORD_FILE_USERS'],
    ORA_AUDIT_CONFIG:['ORACLE_AUDIT_CONFIG','AUDIT_CONFIGURATION'],
    ORA_AUDIT_POLICIES:['AUDIT_UNIFIED_ENABLED_POLICIES','UNIFIED_ENABLED_POLICIES'],
    ORA_RMAN_BACKUPS:['V_RMAN_BACKUP_JOB_DETAILS','RMAN_BACKUP_HISTORY'],
    ORA_DB_LINKS:['DBA_DB_LINKS','ORACLE_DATABASE_LINKS'],
    ORA_PARAMETERS:['ORACLE_PARAMETERS','V_PARAMETER','V$PARAMETER','SELECTED_PARAMETERS','DATABASE_PARAMETERS'],
    ORA_TAB_PRIVS:['DBA_TAB_PRIVS'],
    ORA_VERSION:['ORACLE_VERSION','V_VERSION','V$VERSION','DATABASE_VERSION'],
    ORA_CONTAINERS:['V_CONTAINERS','V$CONTAINERS','CONTAINERS'],
    ORA_AUDIT_EVENTS:['UNIFIED_AUDIT_TRAIL'],
    SQL_LOGINS:['MSSQL_LOGINS','SYS_SQL_LOGINS'],
    SQL_SERVER_ROLES:['MSSQL_SERVER_ROLES','SERVER_ROLE_MEMBERS'],
    SQL_BACKUPS:['MSSQL_BACKUPS','BACKUP_HISTORY'],
    SQL_VERSION:['MSSQL_VERSION','SERVER_VERSION'],
    HANA_PASSWORD_POLICY:['SYS_PASSWORD_POLICY','M_PASSWORD_POLICY'],
    HANA_USERS:['SYS_USERS','M_USERS'],
    HANA_ROLES:['SYS_GRANTED_ROLES','GRANTED_ROLES'],
    PARAMETERS:['SAP_ABAP_PARAMETERS','RSPFPAR','RSPARAM','ABAP_SECURITY_PARAMETERS'],
    DEFAULT_USERS:['SAP_ABAP_DEFAULT_USERS','RSUSR003','USR02','STANDARD_USERS'],
    PRIVILEGED_PROFILES:['SAP_ABAP_PRIVILEGED_PROFILES','UST04','SAP_ALL_MEMBERS'],
    CLIENTS:['SAP_ABAP_CLIENTS','T000','PRODUCTION_CLIENTS'],
    UME_POLICY:['SAP_JAVA_UME_POLICY','UME_PROPERTIES','JAVA_SECURITY_POLICY'],
    ADMINISTRATORS:['SAP_JAVA_ADMINISTRATORS','JAVA_ADMINISTRATORS','UME_ADMINISTRATORS'],
    adusers:['AD_USERS','ACTIVE_DIRECTORY_USERS','GET_ADUSER'],
    adgroupmembers:['AD_GROUP_MEMBERS','AD_PRIVILEGED_GROUPS','GET_ADGROUPMEMBER'],
    adpwdpolicy:['AD_DEFAULT_PASSWORD_POLICY','GET_ADDEFAULTDOMAINPASSWORDPOLICY'],
    adfgpp:['AD_FINE_GRAINED_PASSWORD_POLICIES','AD_PSO'],
    adcomputers:['AD_COMPUTERS'],
    adtrust:['AD_TRUSTS'],
    adcontrollers:['AD_DOMAIN_CONTROLLERS'],
    secpol:['WINDOWS_SECURITY_POLICY','SECEDIT','SECPOL'],
    auditpol:['WINDOWS_AUDIT_POLICY','AUDITPOL'],
    hotfix:['WINDOWS_HOTFIX','WINDOWS_PATCHES'],
    screensaver:['WINDOWS_SCREEN_LOCK','SCREEN_SAVER'],
    systeminfo:['WINDOWS_SYSTEMINFO','SYSTEM_INFO'],
    localusers:['WINDOWS_LOCAL_USERS'],
    localgroup:['WINDOWS_LOCAL_ADMINS','WINDOWS_LOCAL_GROUP'],
    netaccounts:['WINDOWS_NET_ACCOUNTS'],
    passwd:['LINUX_PASSWD','ETC_PASSWD','UNIX_PASSWD'],
    shadow:['LINUX_SHADOW','ETC_SHADOW','UNIX_SHADOW'],
    group:['LINUX_GROUP','ETC_GROUP','UNIX_GROUP'],
    sshd_config:['LINUX_SSHD_CONFIG','ETC_SSH_SSHD_CONFIG','SSH_CONFIG'],
    login_defs:['LINUX_LOGIN_DEFS','ETC_LOGIN_DEFS','LOGIN_DEFS'],
    sudoers:['LINUX_SUDOERS','ETC_SUDOERS'],
    pam_conf:['UNIX_PAM_CONF','ETC_PAM_CONF'],
    aix_security_user:['AIX_SECURITY_USER','ETC_SECURITY_USER'],
    aix_security_passwd:['AIX_SECURITY_PASSWD','ETC_SECURITY_PASSWD'],
    solaris_default_passwd:['SOLARIS_DEFAULT_PASSWD'],
    hpux_default_security:['HPUX_DEFAULT_SECURITY'],
    pwquality:['PWQUALITY','LINUX_PWQUALITY','PWQUALITY_CONF'],
    faillock:['FAILLOCK','LINUX_FAILLOCK','FAILLOCK_CONF'],
    sssd:['SSSD','SSSD_CONF'],
    solaris_login:['SOLARIS_LOGIN','SOLARIS_DEFAULT_LOGIN'],
    solaris_policy:['SOLARIS_POLICY','SOLARIS_POLICY_CONF'],
    aix_effective:['AIX_EFFECTIVE_USERS'],
    secure:['AUTH_LOG','SECURE_LOG','LINUX_AUTH_LOG'],
    messages:['SYSTEM_LOG','SYSLOG','LINUX_MESSAGES'],
    sulog:['SU_LOG','AIX_SULOG'],
    securetty:['SECURETTY','ETC_SECURETTY'],
    hosts_equiv:['HOSTS_EQUIV','ETC_HOSTS_EQUIV'],
    rhosts:['RHOSTS','USER_RHOSTS'],
    pam_d:['PAM_D','PAM_SYSTEM_AUTH','PAM_PASSWORD_AUTH'],
    cron_allow_deny:['CRON_ALLOW_DENY','CRON_ACCESS_CONTROL'],
    at_allow_deny:['AT_ALLOW_DENY','AT_ACCESS_CONTROL'],
    cron_log:['CRON_LOG','CRON_EVENTS']
  });
  const UNIX_NAMES={passwd:'passwd.txt',shadow:'shadow.txt',group:'group.txt',sshd_config:'sshd_config.txt',login_defs:'login.defs.txt',sudoers:'sudoers.txt',pam_conf:'pam.conf.txt',aix_security_user:'aix_security_user.txt',aix_security_passwd:'aix_security_passwd.txt',solaris_default_passwd:'solaris_default_passwd.txt',hpux_default_security:'hpux_default_security.txt',pwquality:'pwquality.conf.txt',faillock:'faillock.conf.txt',sssd:'sssd.conf.txt',solaris_login:'solaris_login.txt',solaris_policy:'solaris_policy.conf.txt',aix_effective:'aix_effective_users.txt',secure:'secure.log.txt',messages:'messages.log.txt',sulog:'sulog.txt',securetty:'securetty.txt',hosts_equiv:'hosts.equiv.txt',rhosts:'.rhosts.txt',pam_d:'pam_system-auth.txt',cron_allow_deny:'cron_allow_deny.txt',at_allow_deny:'at_allow_deny.txt',cron_log:'cron_log.txt'};
  const canon = x => String(x || '').replace(/\$|\./g,'_').toUpperCase().replace(/[^A-Z0-9]+/g,'_').replace(/^_+|_+$/g,'');
  const map = new Map();
  for (const [key, aliases] of Object.entries(ID_ALIASES)) for (const a of [key, ...aliases]) map.set(canon(a), key);
  const display = x => String(x || '').replace(/\s+/g, ' ').trim();
  const htmlFormat = f => /\.(?:html?|xhtml)$/i.test(f.name || '') || (/html/i.test(f.type || '') && !/\.(?:txt|csv)$/i.test(f.name || ''));
  const issueLog = [];
  const cleanName = x => String(x || 'evidence').replace(/[<>:"/\\|?*\x00-\x1F]/g,'_').slice(0,100);
  const dangerous = /^(?:password|passwordhash|password_hash|passwd_hash|privatekey|private_key|secret|access_token|accesstoken|credential|apikey|api_key|connectionstring)$/i;
  function normalCell(v, key) {return dangerous.test(key.replace(/[^a-z0-9_]/gi,'')) ? '[REDACTED]' : display(String(v).replace(/[\t\r\n\u00a0]+/g,' ')).slice(0, LIMIT.cell);}
  function context(){if(SAP.active)return {kind:'sap',engine:SAP.engine,allowed:SAP_KEYS[SAP.engine]};if(DB.active)return {kind:'db',engine:DB.engine,allowed:DB_KEYS[DB.engine]};if(WINDOWS.selected)return {kind:'windows',engine:WINDOWS.scope,allowed:WIN_KEYS};return {kind:'unix',engine:'unix',allowed:Object.keys(UNIX_NAMES)};}
  function resolve(raw,ctx){if(!raw)return null;const id=map.get(canon(raw)) || (ctx.allowed.includes(raw) ? raw : null);return ctx.allowed.includes(id) ? id : null;}
  function scrubExternalResources(markup){
    // Remove active/embedded elements and URL-bearing attributes BEFORE DOMParser,
    // preventing resource discovery from using uploaded URL attributes.
    // This does not render the input, and the application's CSP blocks network access.
    return markup
      .replace(/<\s*(script|style|iframe|frame|object|embed|link|img|picture|video|audio|source|track|svg|math|form|base|meta)\b[^>]*>(?:[\s\S]*?<\/\s*\1\s*>)?/gi,'')
      .replace(/\s+(?:src|srcset|href|xlink:href|poster|background|ping|formaction|action|style|data|codebase|archive)\s*=\s*(?:"[^"]*"|'[^']*'|[^\s>]+)/gi, '');
  }
  function rowsFromTable(table, identifier){
    const trs=Array.from(table.querySelectorAll('tr')).filter(tr=>tr.closest('table')===table);
    if(!trs.length)return {error:'Table has no rows'};
    if(trs.length>LIMIT.rows+3)return {error:'Table exceeds '+LIMIT.rows+' rows'};
    const firstHeader = trs.findIndex(tr=>tr.querySelector('th'));
    const headerRow=trs[firstHeader>=0?firstHeader:0];
    const heads=Array.from(headerRow.children).filter(c=>/^(TH|TD)$/.test(c.tagName)).map(x=>display(x.textContent));
    if(heads.length<1||heads.length>LIMIT.columns)return {error:'Missing or oversized table header'};
    if(heads.length===1 && identifier!=='ORA_VERSION')return {error:'Single-column table cannot be evaluated by this control'};
    if(heads.some(x=>!x||x.length>90)||new Set(heads.map(canon)).size!==heads.length)return {error:'Empty, duplicate or ambiguous column headings'};
    const rows=[];const after=trs.slice(trs.indexOf(headerRow)+1);
    for(const tr of after){
      if(tr.querySelector('th') && tr.querySelectorAll('td').length===0)continue;
      const cells=Array.from(tr.children).filter(c=>/^(TD|TH)$/.test(c.tagName));
      if(cells.length!==heads.length)return {error:'Table row / header mismatch'};
      if(cells.some(c=>c.colSpan>1||c.rowSpan>1))return {error:'Merged HTML cells are not supported'};
      const values=cells.map((v,i)=>normalCell(v.textContent,heads[i]));
      if(values.every(x=>!x))continue;
      const r=Object.create(null); heads.forEach((k,i)=>r[k]=values[i]);rows.push(r);
    }
    if(!rows.length)return {error:'Table has no data rows; collection completeness cannot be verified'};
    return {headers:heads,rows};
  }
  function kvFromTable(data,key){
    // Require stable names before passing to the legacy parser. A table must
    // satisfy at least a pair of meaningful fields; unknown headings do not count.
    const normHeads=data.headers.map(canon);
    if(key==='ORA_VERSION')return normHeads.includes('BANNER')||normHeads.includes('VERSION')||normHeads.includes('VERSION_FULL');
    if(key==='ORA_PARAMETERS')return normHeads.includes('NAME')&&normHeads.includes('VALUE') || normHeads.includes('PARAMETER')&&normHeads.includes('VALUE');
    if(key==='HANA_PASSWORD_POLICY')return normHeads.includes('PROPERTY')&&normHeads.includes('VALUE');
    if(key==='UME_POLICY')return normHeads.includes('PROPERTY')&&normHeads.includes('VALUE') || normHeads.includes('NAME')&&normHeads.includes('VALUE');
    const critical={ORA_USERS:['USERNAME','ACCOUNT_STATUS'],ORA_PROFILES:['PROFILE','RESOURCE_NAME','LIMIT'],ORA_ROLE_GRANTS:['GRANTEE','GRANTED_ROLE'],ORA_SYS_PRIVS:['GRANTEE','PRIVILEGE'],ORA_PWFILE:['USERNAME','SYSDBA'],ORA_AUDIT_CONFIG:['NAME','VALUE'],ORA_RMAN_BACKUPS:['INPUT_TYPE','STATUS','END_TIME'],ORA_DB_LINKS:['DB_LINK','USERNAME'],ORA_AUDIT_POLICIES:['POLICY_NAME'],ORA_CONTAINERS:['CON_ID','OPEN_MODE'],SQL_LOGINS:['NAME','IS_DISABLED','IS_POLICY_CHECKED','IS_EXPIRATION_CHECKED'],SQL_SERVER_ROLES:['PRINCIPAL_NAME','ROLE_NAME'],SQL_BACKUPS:['DATABASE_NAME','BACKUP_FINISH_DATE'],HANA_USERS:['USER_NAME','USER_DEACTIVATED'],HANA_ROLES:['GRANTEE','ROLE_NAME'],PRIVILEGED_PROFILES:['BNAME','PROFILE'],DEFAULT_USERS:['BNAME','UFLAG'],CLIENTS:['MANDT','CCCATEGORY','CCNOCLIIND'],ADMINISTRATORS:['MEMBER'],adusers:['SAMACCOUNTNAME','ENABLED'],adgroupmembers:['SAMACCOUNTNAME'],auditpol:['SUBCATEGORY','SETTING']};
    const mandatory=critical[key];if(mandatory&&!mandatory.every(x=>normHeads.includes(x)))return false;
    return true;
  }
  function nameFor(id, source, idx, ctx){const tag=ctx.kind==='unix'?(UNIX_NAMES[id] || (id+'.txt')):id+'.txt';return cleanName(source.replace(/\.(?:html?|xhtml)$/i,''))+'__'+String(idx).padStart(2,'0')+'__'+tag;}
  function toWindows(rows, key){
    if(key==='auditpol')return 'System audit policy\n'+rows.map(r=>(r.Subcategory||r.subcategory||'')+'     '+(r.Setting||r.setting||'')).join('\n');
    if(key==='secpol')return '[System Access]\n'+rows.map(r=>{const values=Object.values(r);return values[0]+' = '+values[1];}).join('\n');
    if(key==='localgroup')return 'Alias name Administrators\nMembers\n--------------------\n'+rows.map(r=>r.Name||r.Member||Object.values(r)[0]).join('\n')+'\nThe command completed successfully.';
    return rows.map(row=>Object.entries(row).map(([k,v])=>k+' : '+v).join('\n')).join('\n\n');
  }
  function toUnix(data, id, rawPre){if(rawPre!==null)return rawPre;
    const cols=Object.keys(data.rows[0]);const normal=x=>canon(x);
    const get=(row, keys)=>{for(const k of keys){const col=cols.find(h=>normal(h)===normal(k));if(col!==undefined)return row[col];}return '';};
    if(id==='passwd'||id==='shadow'||id==='group'){
      const header={passwd:[['username','user','name'],['password','passwd'],['uid'],['gid'],['gecos'],['home','homedirectory'],['shell']],shadow:[['username','user'],['password','passwd'],['lastchg','last_change'],['min'],['max'],['warn'],['inactive'],['expire'],['reserved']],group:[['name','groupname'],['password'],['gid'],['members','users']]}[id];
      if(!header.every((k,i)=>i>2||cols.some(h=>k.some(x=>normal(x)===normal(h)))))return null;
      return data.rows.map(row=>header.map(k=>get(row,k)).join(':')).join('\n');
    }
    return null; // Other Unix controls need their actual command stdout in <pre>.
  }
  function renderSection(id, data, pre, ctx, date){
    const headerDate=date&&/^\d{4}-\d{2}-\d{2}/.test(date)?date:'';
    if(ctx.kind==='unix')return toUnix(data,id,pre);
    if(pre!==null){
      if(ctx.kind==='db')return '=== '+id+' ===\n'+(headerDate?'CollectionDate: '+headerDate+'\n':'')+pre;
      if(ctx.kind==='sap')return '=== '+id+' ===\n'+pre;
      return pre;
    }
    if(!kvFromTable(data,id))return null;
    if(ctx.kind==='windows')return toWindows(data.rows,id);
    const outHeaders=data.headers.length===1?[...data.headers,'__ROW_INDEX']:data.headers;
    const body=outHeaders.join('\t')+'\n'+data.rows.map((row,i)=>outHeaders.map(h=>h==='__ROW_INDEX'?String(i+1):row[h]).join('\t')).join('\n');
    return '=== '+id+' ===\n'+(headerDate&&ctx.kind==='db'?'CollectionDate: '+headerDate+'\n':'')+body;
  }
  function readTree(doc,ctx,origin){
    const warnings=[];const entries=[];const done=new Set();
    let currentHeading='', lastQuery='';const body=doc.body;
    if(!body)throw Error('HTML document has no body');
    const stamp=body.getAttribute('data-collected-at')||doc.documentElement.getAttribute('data-collected-at')||'';
    const iterator=doc.createTreeWalker(body,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);
    let node;
    while((node=iterator.nextNode())){
      if(node.nodeType===Node.TEXT_NODE){
        const p=node.parentElement;if(p?.closest('table,pre,script,style'))continue;
        const text=node.textContent||'';
        const heads=[...text.matchAll(/<h[1-4](?:\s[^>]*)?>([\s\S]*?)<\/h[1-4]>/gi)];
        if(heads.length)currentHeading=display(heads[heads.length-1][1]);
        const query=text.match(/(?:SQL>|hdbsql>|sqlcmd>)\s*(?:select|with|show)\s+([\s\S]{0,240}?)(?:\r?\n|$)/i);
        if(query)lastQuery=display(query[0]);
        continue;
      }
      if(node.nodeType!==Node.ELEMENT_NODE)continue;
      const tag=node.tagName;
      if(/^H[1-4]$/.test(tag)) {currentHeading=display(node.textContent);continue;}
      if(tag!=='TABLE'&&tag!=='PRE')continue;
      if(node.closest('table')!==null && tag==='TABLE' && node.closest('table')!==node)continue;
      if(done.has(node))continue;done.add(node);
      const scope=node.closest('[data-evidence-id]');
      const rawId=node.getAttribute('data-evidence-id') || scope?.getAttribute('data-evidence-id') || node.closest('section[data-name]')?.getAttribute('data-name') || currentHeading;
      let resolved=resolve(rawId,ctx);
      if(!resolved){
        const keyFromCommand=resolve(node.getAttribute('data-command')||scope?.getAttribute('data-command')||lastQuery,ctx);
        resolved=keyFromCommand;
      }
      // Conservative: unknown/unrelated sections are not injected into another system.
      if(!resolved){if(rawId)warnings.push('Skipped unsupported section: '+display(rawId).slice(0,75));continue;}
      const status=String(node.getAttribute('data-status')||scope?.getAttribute('data-status')||'success').toLowerCase();
      const exit=String(node.getAttribute('data-exit')||scope?.getAttribute('data-exit')||'0');
      if(/failed|error|denied|skipped|not[_ -]?collected/.test(status)||exit!=='0'){
        warnings.push(resolved+': collector reported '+status+' (exit '+exit+'); omitted from automated assessment');continue;
      }
      const date=node.getAttribute('data-collected-at')||scope?.getAttribute('data-collected-at')||stamp;
      const data=tag==='TABLE'?rowsFromTable(node,resolved):null;
      if(data?.error){warnings.push(resolved+': '+data.error+'; evidence not assessed');continue;}
      const pre=tag==='PRE'?String(node.textContent||'').replace(/\r\n?/g,'\n').slice(0,LIMIT.output):null;
      if(pre!==null && (!pre.trim()||pre.length>=LIMIT.output)){
        warnings.push(resolved+': command output is empty or exceeds its limit; evidence not assessed');continue;
      }
      if(entries.length>=LIMIT.sections)throw Error('HTML report exceeds '+LIMIT.sections+' sections');
      const content=renderSection(resolved,data,pre,ctx,date);
      if(content===null||!content.trim()){
        warnings.push(resolved+': unrecognized/insufficient columns or unsupported Unix table; require source stdout or corrected headers');continue;
      }
      const name=nameFor(resolved,origin,entries.length+1,ctx);
      entries.push({name,content,section:resolved,rows:data?.rows?.length??null});
    }
    const counts=new Map();for(const e of entries)counts.set(e.section,(counts.get(e.section)||0)+1);
    for(const [id,n] of counts)if(n>1)warnings.push(id+': multiple evidence sections share this ID; all were withheld to avoid mixing populations');
    return {entries:entries.filter(e=>counts.get(e.section)===1),warnings};
  }
  class UniversalHtmlReader {
    read(name, raw, ctx=context()) {
      if(typeof raw!=='string'||raw.length>LIMIT.file)throw Error('HTML evidence exceeds 12 MB limit');
      const cleaned=scrubExternalResources(raw);
      const doc=new DOMParser().parseFromString(cleaned,'text/html');
      if(!doc||!doc.body)throw Error('Could not parse the supplied HTML');
      return readTree(doc,ctx,name);
    }
  }
  const reader=new UniversalHtmlReader();
  function warningPanel(messages){
    let el=document.getElementById('universal-html-warnings');
    if(!el)return;
    el.replaceChildren();
    if(!messages.length){el.classList.add('hidden');return;}
    el.classList.remove('hidden');
    const h=document.createElement('p');h.textContent='HTML evidence import notes ('+messages.length+')';h.style.fontWeight='700';el.appendChild(h);
    const list=document.createElement('ul');list.style.cssText='list-style:disc;margin:.5rem 0 0 1.25rem;';
    messages.slice(0,22).forEach(w=>{const li=document.createElement('li');li.textContent=w;list.appendChild(li);});
    if(messages.length>22){const li=document.createElement('li');li.textContent=(messages.length-22)+' more notes omitted.';list.appendChild(li);}
    el.appendChild(list);
  }
  async function routedUpload(files){
    const given=Array.from(files||[]);if(!given.some(htmlFormat))return legacyUpload(files);
    const converted=[];const notes=[];const ctx=context();
    for(const f of given){
      if(!htmlFormat(f)){converted.push(f);continue;}
      try{
        if(f.size>LIMIT.file)throw Error('Maximum HTML file size is 12 MB');
        const bytes=new Uint8Array(await f.arrayBuffer());
        if(bytes[0]===0x50&&bytes[1]===0x4b)throw Error('ZIP or binary files are not HTML evidence');
        const content=APP.Windows.decodeEvidenceBytes(bytes);
        const output=reader.read(f.name,content,ctx);
        notes.push(...output.warnings.map(w=>f.name+': '+w));
        if(!output.entries.length){notes.push(f.name+': No supported, complete evidence sections found for '+ctx.kind+'/'+ctx.engine);continue;}
        let total=0;for(const record of output.entries){
          total+=record.content.length;
          if(total>LIMIT.output)throw Error('Converted report exceeds 20 MB; split into smaller evidence exports');
          converted.push(new File([record.content],record.name,{type:'text/plain'}));
        }
        notes.push(f.name+': converted '+output.entries.length+' validated sections into TXT parser-compatible inputs');
      }catch(err){notes.push(f.name+': '+(err?.message||String(err)));}
    }
    issueLog.splice(0,issueLog.length,...notes);
    if(converted.length)await legacyUpload(converted);
    warningPanel(notes);
    if(!converted.length&&typeof notify==='function')notify('No usable evidence sections found. See HTML import notes below.');
  }
  // Pure presentation changes: accepted formats and guidance. No parser or rule edits.
  function updateDisplay(){
    const ctx=context();
    const input=document.getElementById('file-input');
    const hint=document.getElementById('upload-formats');
    if(input)input.accept=ctx.kind==='sap'?'.html,.htm,.txt,.csv':ctx.kind==='db'||ctx.kind==='windows'?'.html,.htm,.txt':'.html,.htm,.txt,.csv';
    if(hint)hint.textContent=ctx.kind==='sap'?'HTML preferred; TXT/CSV supported · SAP GUI pipe exports remain supported':ctx.kind==='db'||ctx.kind==='windows'?'HTML preferred; TXT supported · no live connections':'HTML preferred; TXT/CSV supported · collector stdout reports';
    const ids=document.getElementById('html-supported-identifiers');
    if(ids)ids.textContent='Recognized evidence IDs for this workspace: '+ctx.allowed.join(', ');
  }
  // Scope transitions happen via existing UI; observe the view for a simple scope-only refresh.
  const workspace=document.getElementById('view-analyzer-workspace');
  if(workspace){const observer=new MutationObserver(()=>{if(!workspace.classList.contains('hidden'))updateDisplay();});observer.observe(workspace,{attributes:true,attributeFilter:['class']});}
  const scopeLabel=document.getElementById('ws-scope-label');
  if(scopeLabel)new MutationObserver(updateDisplay).observe(scopeLabel,{childList:true,characterData:true,subtree:true});
  document.getElementById('file-input')?.addEventListener('click',updateDisplay);
  document.getElementById('upload-zone')?.addEventListener('dragenter',updateDisplay);
  // Local mutation of the global function reference is the only integration point.
  // The previous upload function (including every TXT/CSV branch) remains intact.
  processUpload=routedUpload;
  APP.UniversalHtmlReader={reader,read:(name,raw)=>reader.read(name,raw),context,limits:LIMIT,issues:issueLog};
  updateDisplay();
})();

