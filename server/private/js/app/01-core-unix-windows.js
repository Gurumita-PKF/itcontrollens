
        const toggleBtn = document.getElementById('theme-toggle');
        const htmlNode = document.documentElement;
        
        function applyTheme(isDark) {
            htmlNode.setAttribute('data-theme', isDark ? 'dark' : 'light');
            document.getElementById('icon-sun').classList.toggle('hidden', !isDark);
            document.getElementById('icon-moon').classList.toggle('hidden', isDark);
        }
        let isDark = false; try { isDark = localStorage.getItem('it-control-lens-theme') === 'dark'; } catch {}
        applyTheme(isDark);
        
        toggleBtn.addEventListener('click', () => {
            isDark = !isDark;
            try { localStorage.setItem('it-control-lens-theme', isDark ? 'dark' : 'light'); } catch {}
            applyTheme(isDark);
        });

        function navigateTo(viewId) {
            document.querySelectorAll('.view-section, .workspace-container').forEach(el => el.classList.add('hidden'));
            const target = document.getElementById('view-' + viewId);
            if(target) target.classList.remove('hidden');
        }

        function switchTab(tabId, el) {
            document.querySelectorAll('.tab-pane').forEach(e => e.classList.add('hidden'));
            document.querySelectorAll('.nav-item').forEach(e => e.classList.remove('active'));
            document.getElementById(tabId).classList.remove('hidden');
            const nav=el||document.querySelector('.nav-item[onclick*="'+tabId+'"]');if(nav) nav.classList.add('active');
        }


        const State = {
            manualOS: null,
            files: [],
            os: { family: "Unknown", distro: "Unknown", confidence: "Low", evidence: [] },
            parsedData: { 
                pam: [], rhosts: [], hosts_equiv: [], securetty: [], patches: { packages: [], file: null }, 
                cron_allow_deny: [], at_allow_deny: [], cron_log: [], passwd: [], group: [], sudoers: [],
                aix_user: {stanzas:{}}, aix_passwd: {stanzas:{}}, hpux_security: {data:{}}, solaris_passwd: {data:{}}, solaris_login: {data:{}}, solaris_policy: {data:{}},
                logindefs: {data:{}}, sshd: {}, pwquality: {data:{}}, sssd: {data:{}}, faillock: {data:{}}
            }, 
            findings: [],
            untested: [],
            policy: { 
                min_len: 12, max_age: 90, root_ssh: "no", empty_pw: "no", 
                pam_hist: 5, pam_comp: "yes", pam_minlen: 12, pam_dcredit: 1, 
                pam_ucredit: 1, pam_lcredit: 1, pam_ocredit: 1, pam_minclass: 3, pam_maxrepeat: 3, pam_retry: 3,
                pam_deny: 5
            },
            stats: { pass: 0, fail: 0, warn: 0, tested: 0 }
        };

        // --- 2. OS DETECTION ENGINE ---
        const OSDetector = {
            detect: function() {
                try {
                    let a = { family: "Unknown", distro: "Unknown", confidence: "Low", evidence: [] };
                    let fileNames = State.files.map(f => (f.name || "").toLowerCase());
                    
                    if (fileNames.find(n => n.includes('security') && n.includes('user'))) {
                        a.family = "AIX"; a.confidence = "High"; a.evidence.push("/etc/security/user");
                    } else if (fileNames.find(n => n.includes('lslpp'))) {
                        a.family = "AIX"; a.confidence = "Medium"; a.evidence.push("lslpp output");
                    } else if (fileNames.find(n => n.includes('showrev') || n.includes('policy.conf') || n.includes('policy_conf') || (n.includes('default') && n.includes('passwd')))) {
                        a.family = "Solaris"; a.confidence = "High"; a.evidence.push("Solaris specific files");
                    } else if (fileNames.find(n => n.includes('swlist') || (n.includes('default') && n.includes('security')))) {
                        a.family = "HP-UX"; a.confidence = "High"; a.evidence.push("HP-UX specific files");
                    } else if (fileNames.find(n => n.includes('login.defs') || n.includes('system-auth') || n.includes('pwquality'))) {
                        a.family = "Linux"; a.confidence = "High"; a.evidence.push("Linux specific files");
                    } else if (fileNames.find(n => n.includes('shadow'))) {
                        a.family = "Linux/Solaris/HP-UX"; a.confidence = "Low"; a.evidence.push("shadow");
                    }
                    State.os = a;
                    UI.updateOSDisplay();
                } catch (err) { console.error("OS Detect Error:", err); }
            }
        };

        // --- 3. PARSERS ---
        const Parsers = {
            // Split shell transcripts only when a complete, recognizable prompt + command is present.
            // Ordinary config/log lines such as "#includedir /etc/sudoers.d" never match this regex.
            splitTranscript: function(file) {
                const content = file.content || '';
                const lines = content.split('\n');
                const promptRe = /^\s*(?:\[([^\]\r\n]+)\]|([^\s#:$@]+)@([^\s:#$]+)(?::([^\s#$]+))?)\s*([#$])\s+(.+?)\s*$/;
                const markers = [];
                lines.forEach((line, idx) => {
                    const m = line.match(promptRe);
                    if (m) markers.push({ index: idx, match: m });
                });
                if (markers.length === 0) return [file];

                const known = new Set(['secure','sudoers','passwd','shadow','group','messages','syslog','securetty','sshd_config','login.defs','pwquality.conf','faillock.conf','sssd.conf','hosts.equiv','sulog','cron.allow','cron.deny','at.allow','at.deny','cron.log','policy.conf','default','security','user','showrev','swlist','lslpp','logins']);
                const basename = p => (p || '').replace(/[\"'`]/g,'').replace(/[;,]$/,'').split('/').filter(Boolean).pop().toLowerCase();
                const hintFromCommand = (command, cwd) => {
                    const tokens = command.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) || [];
                    let candidate = '';
                    for (const tok of tokens) {
                        const b = basename(tok);
                        if (known.has(b)) candidate = b;
                    }
                    if (!candidate) return null;
                    const effectivePath = cwd && cwd !== '~' ? `${cwd.replace(/\/$/,'')}/${candidate}` : candidate;
                    return { candidate, effectivePath };
                };

                const segments = [];
                markers.forEach((marker, i) => {
                    const end = i + 1 < markers.length ? markers[i + 1].index : lines.length;
                    // Only the OUTPUT lines belong in the segment's parseable content.
                    // The prompt/command line itself (lines.slice would otherwise include
                    // marker.index) must be excluded, or it pollutes every downstream
                    // parser: it corrupts colon-format ratio checks (isColonFormat),
                    // gets ingested as a bogus KEY=VALUE row by parseAssignmentFile/parseSSHD,
                    // etc. This is what silently broke parsing for multi-command evidence
                    // .txt files (many command outputs concatenated behind shell prompts).
                    const raw = lines.slice(marker.index + 1, end).join('\n').trim();
                    const m = marker.match;
                    let bracketInner = m[1] || '';
                    let user = '', host = '', cwd = '';
                    if (bracketInner) {
                        const at = bracketInner.indexOf('@');
                        if (at >= 0) {
                            user = bracketInner.slice(0, at);
                            const rest = bracketInner.slice(at + 1);
                            const ws = rest.search(/\s/);
                            if (ws >= 0) { host = rest.slice(0, ws); cwd = rest.slice(ws + 1).trim(); }
                            else { host = rest; cwd = ''; }
                        }
                    } else { user = m[2] || ''; host = m[3] || ''; cwd = m[4] || ''; }
                    const command = m[6] || '';
                    const hint = hintFromCommand(command, cwd);
                    segments.push({ name: `${file.name} [${hint?.candidate || 'transcript-segment-' + (i+1)}]`, content: raw, type: '', status: 'Unprocessed', manualOverride: file.manualOverride || null, transcript: true, host, command, cwd, effectivePath: hint?.effectivePath || '', commandHint: hint?.candidate || '' });
                });
                return segments;
            },

            classifySegment: function(name, content, commandHint) {
                const n = (name || '').toLowerCase();
                const hint = (commandHint || '').toLowerCase();
                const base = hint || n.split('/').pop().split(' ').pop();
                if (base === 'sshd_config' || n.includes('sshd')) return 'SSH Config';
                if (base === 'pam.conf' || n.includes('pam.conf') || n.includes('pam_conf')) return 'PAM Config (pam.conf)';
                if (base === 'login.defs' || n.includes('login.defs') || n.includes('logindefs') || n.includes('login_defs')) return 'Login Defs';
                if (base === 'pwquality.conf' || n.includes('pwquality')) return 'PWQuality Config';
                if (base === 'faillock.conf' || n.includes('faillock')) return 'Faillock Config';
                if (base === 'sssd.conf' || n.includes('sssd')) return 'SSSD Config';
                if (base === 'hosts.equiv' || n.includes('hosts.equiv') || n.includes('hosts_equiv')) return 'Host Trust (Global)';
                if (base === 'rhosts' || n.includes('rhosts')) return 'Host Trust (User)';
                if (base === 'sudoers' || n.includes('sudoers')) return 'Privileged Access';
                if (base === 'passwd' && this._isColonFormat(content, 6)) return 'User Accounts';
                if (base === 'shadow' && this._isColonFormat(content, 8)) return 'Shadow / Passwords';
                if (base === 'group' && this._isColonFormat(content, 3)) return 'Groups';
                if (base === 'securetty') return 'Securetty';
                if (base === 'secure' || base === 'auth.log') return 'Auth Log';
                if (base === 'messages' || base === 'syslog') return 'System Log';
                if (base === 'sulog') return 'SU Log';
                if (base === 'cron.allow' || base === 'cron.deny') return 'Cron Access Control';
                if (base === 'at.allow' || base === 'at.deny') return 'At Access Control';
                if (base === 'cron.log' || base === 'cron') return 'Cron Log';
                return null;
            },

            _isColonFormat: function(content, expectedFields) {
                const lines = content.split('\n').filter(l => l.trim() && !l.trim().startsWith('#'));
                if (!lines.length) return false;
                const limit = Math.min(lines.length, 20);
                let matches = 0;
                for (let i=0; i<limit; i++) if (lines[i].split(':').length >= expectedFields) matches++;
                return (matches / limit) > .75;
            },

            identifyAndParse: function() {
                // Wipe state cleanly before re-parsing
                State.parsedData = { 
                    pam: [], rhosts: [], hosts_equiv: [], securetty: [], patches: { packages: [], file: null }, 
                    cron_allow_deny: [], at_allow_deny: [], cron_log: [], passwd: [], group: [], sudoers: [],
                    aix_user: {stanzas:{}}, aix_passwd: {stanzas:{}}, hpux_security: {data:{}}, solaris_passwd: {data:{}}, solaris_login: {data:{}}, solaris_policy: {data:{}},
                    logindefs: {data:{}}, sshd: {}, pwquality: {data:{}}, sssd: {data:{}}, faillock: {data:{}}
                }; 
                
                const processingFiles = [];
                State.files.forEach(f => {
                    const segments = this.splitTranscript(f);
                    segments.forEach(seg => processingFiles.push(seg));
                });
                processingFiles.forEach(f => {
                    try {
                        let name = (f.name || "").toLowerCase();
                        // Strip a leading UTF-8 BOM (common in evidence exported via Windows/PowerShell
                        // collection tools) so it doesn't corrupt the first KEY=VALUE match below.
                        let content = f.content.replace(/^\uFEFF/, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
                        let dataLines = content.split('\n').filter(l => l.trim() !== '' && !l.trim().startsWith('#'));
                        let contentSample = content.toLowerCase(); 

                        const isColonFormat = (expectedFields) => {
                            if (dataLines.length === 0) return false;
                            let matchCount = 0, checkLimit = Math.min(dataLines.length, 20);
                            for (let i = 0; i < checkLimit; i++) if (dataLines[i].split(':').length >= expectedFields) matchCount++;
                            return (matchCount / checkLimit) > 0.75; 
                        };
                        const isPAMFormat = () => {
                            if (dataLines.length === 0) return false;
                            let matchCount = 0, checkLimit = Math.min(dataLines.length, 20);
                            for (let i = 0; i < checkLimit; i++) {
                                let firstWord = dataLines[i].split(/\s+/)[0];
                                if (['auth', 'account', 'password', 'session'].includes(firstWord)) matchCount++;
                            }
                            return (matchCount / checkLimit) > 0.5; 
                        };

                        let dt = f.manualOverride || null;

                        if (!dt) {
                            dt = this.classifySegment(name, content, f.commandHint);
                        }
                        if (!dt) {
                            if (name.includes('sshd')) dt = 'SSH Config';
                            else if (name.includes('pam.conf') || name.includes('pam_conf')) dt = 'PAM Config (pam.conf)';
                            else if (isPAMFormat()) dt = 'PAM Config (pam.d)';
                            else if (name.includes('login.defs') || name.includes('logindefs') || name.includes('login_defs')) dt = 'Login Defs';
                            else if (name.includes('pwquality')) dt = 'PWQuality Config';
                            else if (name.includes('faillock')) dt = 'Faillock Config';
                            else if (name.includes('sssd')) dt = 'SSSD Config';
                            else if (name.includes('hosts.equiv') || name.includes('hosts_equiv')) dt = 'Host Trust (Global)';
                            else if (name.includes('rhosts')) dt = 'Host Trust (User)';
                            else if (name.includes('security') && name.includes('user')) dt = 'AIX Security User';
                            else if (name.includes('security') && name.includes('passwd')) dt = 'AIX Security Passwd';
                            else if (name.includes('default') && name.includes('security')) dt = 'HP-UX Security Defaults';
                            else if (name.includes('default') && name.includes('passwd')) dt = 'Solaris Passwd Defaults';
                            else if (name.includes('default') && name.includes('login')) dt = 'Solaris Login Defaults';
                            else if (name.includes('policy.conf') || name.includes('policy_conf')) dt = 'Solaris Policy Conf';
                            else if (name.includes('sulog')) dt = 'SU Log';
                            else if (name.includes('securetty')) dt = 'Securetty';
                            else if (name.includes('secure') || name.includes('auth.log')) dt = 'Auth Log';
                            else if (name.includes('messages') || name.includes('syslog')) dt = 'System Log';
                            else if (name.includes('cron.allow') || name.includes('cron_allow') || name.includes('cron.deny') || name.includes('cron_deny')) dt = 'Cron Access Control';
                            else if (name.includes('at.allow') || name.includes('at_allow') || name.includes('at.deny') || name.includes('at_deny')) dt = 'At Access Control';
                            else if ((name.includes('cron') && name.includes('log')) || name === 'cron') dt = 'Cron Log';
                            else if (name.includes('rpm_qa') || name.includes('rpm -qa') || name.includes('rpm_qai')) dt = 'Software Patches (rpm)';
                            else if (name.includes('lslpp')) dt = 'Software Patches (lslpp)';
                            else if (name.includes('showrev')) dt = 'Software Patches (showrev)';
                            else if (name.includes('swlist')) dt = 'Software Patches (swlist)';
                            else if (name.includes('logins') && name.includes('axo')) dt = 'AIX Logins Output';
                            else if (name.includes('shadow') && isColonFormat(8)) dt = 'Shadow / Passwords';
                            else if (isColonFormat(6) && (name.includes('passwd') || name === 'etc_passwd.txt')) dt = 'User Accounts';
                            else if (isColonFormat(3) && (name.includes('group') || name === 'etc_group.txt')) dt = 'Groups';
                            else if (dataLines.some(l => /^[\w%.\-]+\s+\S+\s*=\s*\(/.test(l) || /\bNOPASSWD\s*:/.test(l))) dt = 'Privileged Access';
                            else if (contentSample.trim() === '+' || contentSample.trim() === '+ +') dt = 'Host Trust (User)';
                            else dt = 'Unknown/Unparsed';
                        }

                        f.type = dt;

                        if (dt === 'SSH Config') { f.status = 'Parsed'; State.parsedData.sshd = this.parseSSHD(content); }
                        else if (dt === 'PAM Config (pam.d)') { f.status = 'Parsed'; State.parsedData.pam = State.parsedData.pam.concat(this.parseLinuxPAM(content, f.name)); }
                        else if (dt === 'PAM Config (pam.conf)') { f.status = 'Parsed'; State.parsedData.pam = State.parsedData.pam.concat(this.parseSystemPAMConf(content, f.name)); }
                        else if (dt === 'Login Defs') { f.status = 'Parsed'; State.parsedData.logindefs = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'PWQuality Config') { f.status = 'Parsed'; State.parsedData.pwquality = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'Faillock Config') { f.status = 'Parsed'; State.parsedData.faillock = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'SSSD Config') { f.status = 'Parsed'; State.parsedData.sssd = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'HP-UX Security Defaults') { f.status = 'Parsed'; State.parsedData.hpux_security = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'Solaris Passwd Defaults') { f.status = 'Parsed'; State.parsedData.solaris_passwd = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'Solaris Login Defaults') { f.status = 'Parsed'; State.parsedData.solaris_login = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'Solaris Policy Conf') { f.status = 'Parsed'; State.parsedData.solaris_policy = this.parseAssignmentFile(content, f.name); }
                        else if (dt === 'Host Trust (Global)') { f.status = 'Parsed'; State.parsedData.hosts_equiv = State.parsedData.hosts_equiv.concat(this.parseHostTrust(content, f.name)); }
                        else if (dt === 'Host Trust (User)') { f.status = 'Parsed'; State.parsedData.rhosts = State.parsedData.rhosts.concat(this.parseHostTrust(content, f.name)); }
                        else if (dt === 'Shadow / Passwords') { f.status = 'Parsed'; State.parsedData.shadow = this.parseShadow(content); }
                        else if (dt === 'User Accounts') { f.status = 'Parsed'; State.parsedData.passwd = State.parsedData.passwd.concat(this.parsePasswd(content)); }
                        else if (dt === 'AIX Logins Output') { f.status = 'Parsed'; State.parsedData.passwd = State.parsedData.passwd.concat(this.parseLoginsAxo(content)); }
                        else if (dt === 'Groups') { f.status = 'Parsed'; State.parsedData.group = this.parseGroup(content); }
                        else if (dt === 'Privileged Access') { f.status = 'Parsed'; State.parsedData.sudoers = State.parsedData.sudoers.concat(this.parseSudoers(content)); }
                        else if (dt === 'SU Log') { f.status = 'Parsed'; State.parsedData.sulog = this.parseSuLog(content, f.name); }
                        else if (dt === 'Auth Log') { f.status = 'Parsed'; State.parsedData.secure = this.parseSecureLog(content, f.name); }
                        else if (dt === 'System Log') { f.status = 'Parsed'; State.parsedData.messages = this.parseMessagesLog(content, f.name); }
                        else if (dt === 'Securetty') { f.status = 'Parsed'; State.parsedData.securetty = this.parseSecuretty(content, f.name); }
                        else if (dt === 'Software Patches (rpm)') { f.status = 'Parsed'; State.parsedData.patches = this.parseRpmQa(content, f.name); }
                        else if (dt === 'Software Patches (lslpp)') { f.status = 'Parsed'; State.parsedData.patches = this.parseLslpp(content, f.name); }
                        else if (dt === 'Software Patches (showrev)') { f.status = 'Parsed'; State.parsedData.patches = this.parseShowrev(content, f.name); }
                        else if (dt === 'Software Patches (swlist)') { f.status = 'Parsed'; State.parsedData.patches = this.parseSwlist(content, f.name); }
                        else if (dt === 'Cron Access Control') { f.status = 'Parsed'; State.parsedData.cron_allow_deny.push(this.parseAccessList(content, f.name)); }
                        else if (dt === 'At Access Control') { f.status = 'Parsed'; State.parsedData.at_allow_deny.push(this.parseAccessList(content, f.name)); }
                        else if (dt === 'Cron Log') { f.status = 'Parsed'; State.parsedData.cron_log.push(this.parseMessagesLog(content, f.name)); }
                        else if (dt === 'AIX Security User') { f.status = 'Parsed'; State.parsedData.aix_user = this.parseAIXStanza(content, f.name); }
                        else if (dt === 'AIX Security Passwd') { f.status = 'Parsed'; State.parsedData.aix_passwd = this.parseAIXStanza(content, f.name); }
                        else { f.status = 'Ignored'; }

                    } catch (err) {
                        f.status = 'Error'; f.type = 'Failed to Parse';
                        console.error("Parse error on file: " + f.name, err);
                    }
                });
                // CRITICAL: reflect the flattened, per-segment list back into State.files.
                // Without this, a multi-command transcript .txt file gets internally split
                // and parsed correctly into State.parsedData, but the File Table (and the
                // idx-based reclassify/remove handlers, which index into State.files) keep
                // showing the single original upload stuck at "Unprocessed" — making the
                // whole engine look dead even though it actually ran.
                State.files = processingFiles;
                UI.renderFileTable();
            },
            parseAssignmentFile: function(content, filename) {
                let dataObj = Object.create(null);
                content.split('\n').forEach((line) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#') && !t.startsWith('[')) {
                        // Matches KEY=VALUE or KEY VALUE
                        let match = t.match(/^([A-Za-z0-9_]+)\s*[=]\s*(.*)$/) || t.match(/^([A-Za-z0-9_]+)\s+(.*)$/);
                        if (match) {
                            dataObj[match[1].toUpperCase()] = { value: match[2], line: t };
                        }
                    }
                });
                return { data: dataObj, file: filename };
            },
            parseSSHD: function(content) {
                let data = {};
                content.split('\n').forEach((line, index) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let parts = t.split(/\s+/);
                        if(parts.length >= 2) data[parts[0]] = { value: parts[1], line: index + 1 };
                    }
                });
                return data;
            },
            parseShadow: function(content) {
                let users = Object.create(null);
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let p = t.split(':');
                        if(p.length >= 8) users[p[0]] = { hash: p[1], max: p[4], warn: p[5], line: idx + 1 };
                    }
                });
                return users;
            },
            parsePasswd: function(content) {
                let users = [];
                const nonInteractive = ['/bin/false', '/usr/sbin/nologin', '/sbin/nologin', '/bin/sync', '/sbin/halt', '/sbin/shutdown'];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let p = t.split(':');
                        if(p.length >= 6) {
                            let shell = p[p.length-1].trim();
                            // NOTE: a blank shell field traditionally defaults to /bin/sh (interactive),
                            // not to "no shell" - do not let it fall out of the interactive population.
                            users.push({ 
                                username: p[0], uid: p[2], gid: p[3], shell: shell, 
                                interactive: (shell === '' || !nonInteractive.includes(shell)),
                                line: idx + 1 
                            });
                        }
                    }
                });
                return users;
            },
            parseLoginsAxo: function(content) {
                let users = [];
                const nonInteractive = ['/bin/false', '/usr/sbin/nologin', '/sbin/nologin', '/bin/sync', '/sbin/halt', '/sbin/shutdown'];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let p = t.split(':');
                        if(p.length >= 7) {
                            let shell = p[6].trim();
                            users.push({ 
                                username: p[0], uid: p[1], gid: p[3], shell: shell, 
                                interactive: shell && !nonInteractive.includes(shell),
                                line: idx + 1 
                            });
                        }
                    }
                });
                return users;
            },
            parseGroup: function(content) {
                let groups = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let p = t.split(':');
                        if(p.length >= 3) {
                            groups.push({ 
                                name: p[0], gid: p[2], 
                                members: p[3] ? p[3].split(',').filter(m => m.trim() !== '') : [], 
                                line: idx + 1 
                            });
                        }
                    }
                });
                return groups;
            },
            parseSudoers: function(content) {
                let rules = [];
                const aliasDirective = /^(User_Alias|Runas_Alias|Host_Alias|Cmnd_Alias)\b/i;
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    // #includedir / #include mean additional sudo rules live in files this tool
                    // never received - flag it explicitly instead of silently under-reporting.
                    if (/^#\s*include(dir)?\b/i.test(t)) {
                        rules.push({ rule: t, line: idx + 1, hasNoPass: false, isIncludeDirective: true });
                        return;
                    }
                    if(t && !t.startsWith('#') && !t.startsWith('Defaults') && !aliasDirective.test(t)) {
                        if(t.includes('=')) {
                            rules.push({ rule: t, line: idx + 1, hasNoPass: /\bNOPASSWD\s*:/.test(t) });
                        }
                    }
                });
                return rules;
            },
            parseLinuxPAM: function(content, filename) {
                let config = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let parts = t.split(/\s+/);
                        if(parts.length >= 3) {
                            config.push({ type: parts[0], control: parts[1], module: parts[2], args: parts.slice(3).join(' '), rule: t, line: idx + 1, file: filename });
                        }
                    }
                });
                return config;
            },
            parseSystemPAMConf: function(content, filename) {
                let config = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        let parts = t.split(/\s+/);
                        // Solaris/AIX/HP-UX pam.conf format: service type control module args
                        if(parts.length >= 4) {
                            config.push({ type: parts[1], control: parts[2], module: parts[3], args: parts.slice(4).join(' '), rule: t, line: idx + 1, file: filename });
                        }
                    }
                });
                return config;
            },
            parseHostTrust: function(content, filename) {
                let entries = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        entries.push({ entry: t, line: idx + 1, file: filename });
                    }
                });
                return entries;
            },
            parseAccessList: function(content, filename) {
                let users = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        users.push(t);
                    }
                });
                return { users: users, file: filename };
            },
            parseSuLog: function(content, filename) {
                // Uses an indexed for-loop with an early break (instead of Array.forEach, which has
                // no way to stop) so a multi-hundred-MB log doesn't get fully scanned after the cap
                // is already reached.
                let events = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && events.length < 5000; i++) {
                    let t = lines[i].trim();
                    if(t && t.includes('SU')) {
                        let parts = t.split(/\s+/);
                        if(parts.length > 5) events.push(`Date: ${parts[1] || '?'}   Time: ${parts[2] || '?'}   Status: ${parts[3] || '?'}   Action: ${parts.slice(4).join(' ')}`);
                        else events.push(t);
                    }
                }
                return { present: true, events: events, file: filename };
            },
            parseSecureLog: function(content, filename) {
                let events = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && events.length < 5000; i++) {
                    let t = lines[i].trim();
                    if(t && /Accepted password|Failed password|session opened|session closed/.test(t)) {
                        let parts = t.split(/\s+/);
                        let date = parts.slice(0,3).join(' ');
                        let action = parts.slice(4).join(' ');
                        events.push(`Timestamp: ${date}   Action: ${action}`);
                    }
                }
                return { present: true, events: events, file: filename };
            },
            parseMessagesLog: function(content, filename) {
                let events = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && events.length < 5000; i++) {
                    let t = lines[i].trim();
                    if(t) {
                        let parts = t.split(/\s+/);
                        events.push(`Timestamp: ${parts.slice(0,3).join(' ')}   Data: ${parts.slice(4).join(' ')}`);
                    }
                }
                return { present: true, events: events, file: filename };
            },
            parseSecuretty: function(content, filename) {
                let entries = [];
                content.split('\n').forEach((line, idx) => {
                    let t = line.trim();
                    if(t && !t.startsWith('#')) {
                        entries.push({ entry: t, line: idx + 1, file: filename });
                    }
                });
                return entries;
            },
            parseRpmQa: function(content, filename) {
                let pkgs = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && pkgs.length < 15000; i++) {
                    let t = lines[i].trim();
                    if(t && !t.includes('======')) pkgs.push(`Package: ${t}`);
                }
                return { packages: pkgs, file: filename };
            },
            parseLslpp: function(content, filename) {
                let pkgs = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && pkgs.length < 15000; i++) {
                    let t = lines[i].trim();
                    // Basic heuristic for lslpp -a -h output (skipping headers/paths)
                    if(t && !t.includes('Path:') && !t.startsWith('#')) {
                        let parts = t.split(/\s+/);
                        if(parts.length >= 4) {
                            let pkg = parts[0];
                            let version = parts[1];
                            let dt = parts.slice(parts.length-2).join(' ');
                            if (dt.includes(':') || dt.includes('/')) {
                                pkgs.push(`Package: ${pkg}   Version: ${version}   Updated: ${dt}`);
                            } else {
                                pkgs.push(`Package: ${pkg}   Version: ${version}`);
                            }
                        } else {
                            pkgs.push(`Package: ${t}`);
                        }
                    }
                }
                return { packages: pkgs, file: filename };
            },
            parseShowrev: function(content, filename) {
                let pkgs = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && pkgs.length < 15000; i++) {
                    let t = lines[i].trim();
                    if(t && t.includes('Patch:')) pkgs.push(t);
                }
                return { packages: pkgs, file: filename };
            },
            parseSwlist: function(content, filename) {
                let pkgs = [];
                let lines = content.split('\n');
                for (let i = 0; i < lines.length && pkgs.length < 15000; i++) {
                    let t = lines[i].trim();
                    if(t && !t.startsWith('#')) pkgs.push(`Patch: ${t}`);
                }
                return { packages: pkgs, file: filename };
            },
            parseAIXStanza: function(content, filename) {
                let stanzas = Object.create(null);
                let currentUser = null;
                content.split('\n').forEach(line => {
                    let t = line.trim();
                    if(t && !t.startsWith('*')) {
                        if (t.endsWith(':')) {
                            currentUser = t.replace(':', '');
                            stanzas[currentUser] = Object.create(null);
                        } else if (currentUser && t.includes('=')) {
                            let parts = t.split('=');
                            if(parts.length === 2) {
                                stanzas[currentUser][parts[0].trim()] = parts[1].trim();
                            }
                        }
                    }
                });
                return { stanzas: stanzas, file: filename };
            }
        };

        // --- 4. AUDIT ENGINE & CONTROL FRAMEWORK ---
        const ControlFramework = [
            {
                id: "UNIX.05",
                name: "Authentication & Password Parameters",
                desc: "Access is authenticated through unique user IDs and passwords or other methods as a mechanism for validating that users are authorized to gain access to the system. Password parameters meet company and/or industry standards (e.g., password minimum length and complexity, expiration, account lockout).",
                risk: "Weak authentication mechanisms allow unauthorized users or automated scripts to guess credentials, bypass security layers, and gain access to the system and financial data."
            },
            {
                id: "UNIX.06",
                name: "Privileged-Level Access",
                desc: "Privileged-level access (e.g., configuration and security administrators) is authorized and appropriately restricted.",
                risk: "Excessive or unapproved administrative privileges can be abused to perform unauthorized system modifications, bypass security controls, or improperly access sensitive data."
            },
            {
                id: "UNIX.09",
                name: "Security Configuration Attributes",
                desc: "The key attributes of the security configuration are appropriately implemented.",
                risk: "Misconfigured security baselines, unprotected default accounts, or inactive critical services expose the system to compromise."
            },
            {
                id: "UNIX.10",
                name: "Operating System Changes",
                desc: "Operating system changes are appropriately tested and approved before being moved into the production environment.",
                risk: "Introduction of untested or unauthorized OS patches can cause system instability, introduce exploitable vulnerabilities, or disrupt financial processes."
            },
            {
                id: "UNIX.15",
                name: "Job Process Access",
                desc: "Access to job processes that process key financial data is restricted to authorized personnel.",
                risk: "Unrestricted access to job schedulers allows unauthorized personnel to execute, modify, or halt critical automated financial scripts and batch jobs."
            },
            {
                id: "UNIX.16",
                name: "System, Program & Job Monitoring",
                desc: "Critical systems, programs, and/or jobs are monitored, and processing errors are corrected to ensure successful completion.",
                risk: "If logging is inactive, security incidents, privilege escalations, failed jobs, and system errors go undetected and unaddressed."
            }
        ];

        const AuditEngine = {
            rules: [
                // --- UNIX.05 ---
                {
                    frameworkId: "UNIX.05",
                    id: "AUTH-AD-001", title: "Centralized Directory Authentication (SSSD)", area: "Authentication",
                    description: "Checks if the server relies on a centralized directory (like Active Directory) instead of local files.",
                    testPerformed: "Verifies id_provider in sssd.conf.", 
                    targetEvidence: "sssd.conf",
                    risk: "If local controls are evaluated instead of AD, auditors may raise false positives.", rec: "Review Domain Controller for AD policies.",
                    check: function() {
                        let sssd = State.parsedData.sssd?.data;
                        if (!sssd || Object.keys(sssd).length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let idProvObj = sssd['ID_PROVIDER'] || sssd['AUTH_PROVIDER'];
                        if (idProvObj) {
                            let prov = idProvObj.value.toLowerCase();
                            if (prov === 'ad' || prov === 'ldap' || prov === 'ipa') {
                                return { status: 'PASS', obs: `System utilizes centralized authentication (${prov}). Local password aging and complexity controls are likely overridden by Active Directory. Auditor must evaluate the Domain Controller policy.`, line: idProvObj.line, src: State.parsedData.sssd.file, val: `id_provider = ${prov}` };
                            }
                        }
                        return { status: 'WARNING', obs: "SSSD config uploaded, but no active AD/LDAP provider was detected.", line: "N/A", src: State.parsedData.sssd.file, val: "N/A" };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "SSH-PWD-002", title: "SSH Empty Passwords Permitted", area: "Authentication",
                    description: "SSH supports multiple authentication mechanisms. Allowing empty passwords permits users with unset credentials to bypass authentication.",
                    testPerformed: "Checks if the SSH daemon allows authentication with an empty password.", 
                    targetEvidence: "sshd_config",
                    risk: "Empty passwords allow trivial account compromise.", rec: "Set PermitEmptyPasswords to 'no'.",
                    check: function() {
                        let ssh = State.parsedData.sshd;
                        if(!ssh || Object.keys(ssh).length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let valObj = ssh["PermitEmptyPasswords"];
                        if(!valObj) return { status: 'PASS', obs: "PermitEmptyPasswords not defined (defaults to no).", line: "N/A", src: 'sshd_config', val: "Not Configured" };
                        let isFail = valObj.value.toLowerCase() !== State.policy.empty_pw.toLowerCase();
                        return { status: isFail ? 'FAIL' : 'PASS', obs: `PermitEmptyPasswords is set to '${valObj.value}' (Policy requires: ${State.policy.empty_pw})`, line: valObj.line, src: 'sshd_config', val: valObj.value };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PWD-AGE-001", title: "Maximum Password Age Limit", area: "Password Policy",
                    description: "Password aging mechanisms limit the useful lifespan of a compromised password by forcing periodic rotation.",
                    testPerformed: "Compares the PASS_MAX_DAYS (or OS-equivalent maxage) configuration against corporate policy.", 
                    targetEvidence: "login.defs / security/user / default/passwd / default/security",
                    risk: "Passwords that do not expire increase the window for compromise.", rec: "Configure Maximum Password Age to meet policy requirements.",
                    check: function() {
                        let os = State.manualOS || State.os.family;

                        // AIX Priority
                        if(os.includes("AIX") && State.parsedData.aix_user && State.parsedData.aix_user.stanzas && State.parsedData.aix_user.stanzas['default']) {
                            let maxage = State.parsedData.aix_user.stanzas['default']['maxage'];
                            if(maxage) {
                                let actVal = parseInt(maxage) * 7; 
                                let isFail = actVal > State.policy.max_age || actVal === 0;
                                return { status: isFail ? 'FAIL' : 'PASS', obs: `AIX maxage is configured as ${maxage} weeks [${actVal} days] (Policy requires: <= ${State.policy.max_age} days)`, line: 'N/A', src: State.parsedData.aix_user.file, val: `maxage=${maxage}` };
                            }
                        }
                        // Solaris Priority
                        if(os.includes("Solaris") && State.parsedData.solaris_passwd && State.parsedData.solaris_passwd.data && State.parsedData.solaris_passwd.data['MAXWEEKS']) {
                            let maxage = State.parsedData.solaris_passwd.data['MAXWEEKS'].value;
                            let actVal = parseInt(maxage) * 7; 
                            let isFail = actVal > State.policy.max_age || actVal === 0;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `Solaris MAXWEEKS is configured as ${maxage} weeks [${actVal} days] (Policy requires: <= ${State.policy.max_age} days)`, line: State.parsedData.solaris_passwd.data['MAXWEEKS'].line, src: State.parsedData.solaris_passwd.file, val: `MAXWEEKS=${maxage}` };
                        }
                        // HP-UX Priority
                        if(os.includes("HP-UX") && State.parsedData.hpux_security && State.parsedData.hpux_security.data && State.parsedData.hpux_security.data['PASSWORD_MAXDAYS']) {
                            let actVal = parseInt(State.parsedData.hpux_security.data['PASSWORD_MAXDAYS'].value);
                            let isFail = actVal > State.policy.max_age || actVal === 0;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `HP-UX PASSWORD_MAXDAYS is configured as ${actVal} (Policy requires: <= ${State.policy.max_age} days)`, line: State.parsedData.hpux_security.data['PASSWORD_MAXDAYS'].line, src: State.parsedData.hpux_security.file, val: `PASSWORD_MAXDAYS=${actVal}` };
                        }

                        // Linux Default
                        let ld = State.parsedData.logindefs;
                        if(ld && ld.data && ld.data["PASS_MAX_DAYS"]) {
                            let actVal = parseInt(ld.data["PASS_MAX_DAYS"].value);
                            let isFail = actVal > State.policy.max_age || actVal === 99999;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `PASS_MAX_DAYS is configured as ${actVal} (Policy requires: <= ${State.policy.max_age} days)`, line: ld.data["PASS_MAX_DAYS"].line, src: ld.file, val: `PASS_MAX_DAYS=${actVal}` };
                        }

                        // Evidence for this OS WAS uploaded but the parameter is not set = no expiry enforced = FAIL (not a skip)
                        let evidenceFile = null;
                        if (os.includes("AIX")) evidenceFile = State.parsedData.aix_user && State.parsedData.aix_user.stanzas && State.parsedData.aix_user.stanzas['default'] ? State.parsedData.aix_user.file : null;
                        else if (os.includes("Solaris")) evidenceFile = State.parsedData.solaris_passwd ? State.parsedData.solaris_passwd.file : null;
                        else if (os.includes("HP-UX")) evidenceFile = State.parsedData.hpux_security ? State.parsedData.hpux_security.file : null;
                        else evidenceFile = (ld && ld.file) || null;
                        if (evidenceFile) {
                            return { status: 'FAIL', obs: `Maximum password age is not configured in the uploaded evidence (${evidenceFile}). Policy requires: <= ${State.policy.max_age} days. A parameter that is not set means passwords do not expire.`, line: 'N/A', src: evidenceFile, val: 'Not Set' };
                        }

                        return { status: 'UNABLE TO DETERMINE' };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PWD-LEN-001", title: "Minimum Password Length", area: "Password Policy",
                    description: "Minimum password lengths defend against brute-force and dictionary attacks.",
                    testPerformed: "Compares the PASS_MIN_LEN (or OS-equivalent minlen) configuration against corporate policy.", 
                    targetEvidence: "login.defs / security/user / default/passwd / default/security",
                    risk: "Short passwords are susceptible to brute-force.", rec: "Configure Minimum Password Length to meet or exceed policy.",
                    check: function() {
                        let os = State.manualOS || State.os.family;

                        // AIX Priority
                        if(os.includes("AIX") && State.parsedData.aix_user && State.parsedData.aix_user.stanzas && State.parsedData.aix_user.stanzas['default']) {
                            let minlen = State.parsedData.aix_user.stanzas['default']['minlen'];
                            if(minlen) {
                                let actVal = parseInt(minlen);
                                let isFail = actVal < State.policy.min_len;
                                return { status: isFail ? 'FAIL' : 'PASS', obs: `AIX minlen is configured as ${actVal} (Policy requires: >= ${State.policy.min_len})`, line: 'N/A', src: State.parsedData.aix_user.file, val: `minlen=${actVal}` };
                            }
                        }
                        // Solaris Priority
                        if(os.includes("Solaris") && State.parsedData.solaris_passwd && State.parsedData.solaris_passwd.data && State.parsedData.solaris_passwd.data['PASSLENGTH']) {
                            let actVal = parseInt(State.parsedData.solaris_passwd.data['PASSLENGTH'].value);
                            let isFail = actVal < State.policy.min_len;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `Solaris PASSLENGTH is configured as ${actVal} (Policy requires: >= ${State.policy.min_len})`, line: State.parsedData.solaris_passwd.data['PASSLENGTH'].line, src: State.parsedData.solaris_passwd.file, val: `PASSLENGTH=${actVal}` };
                        }
                        // HP-UX Priority
                        if(os.includes("HP-UX") && State.parsedData.hpux_security && State.parsedData.hpux_security.data && State.parsedData.hpux_security.data['MIN_PASSWORD_LENGTH']) {
                            let actVal = parseInt(State.parsedData.hpux_security.data['MIN_PASSWORD_LENGTH'].value);
                            let isFail = actVal < State.policy.min_len;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `HP-UX MIN_PASSWORD_LENGTH is configured as ${actVal} (Policy requires: >= ${State.policy.min_len})`, line: State.parsedData.hpux_security.data['MIN_PASSWORD_LENGTH'].line, src: State.parsedData.hpux_security.file, val: `MIN_PASSWORD_LENGTH=${actVal}` };
                        }

                        // Linux Default
                        let ld = State.parsedData.logindefs;
                        if(ld && ld.data && ld.data["PASS_MIN_LEN"]) {
                            let actVal = parseInt(ld.data["PASS_MIN_LEN"].value);
                            let isFail = actVal < State.policy.min_len;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `PASS_MIN_LEN is configured as ${actVal} (Policy requires: >= ${State.policy.min_len})`, line: ld.data["PASS_MIN_LEN"].line, src: ld.file, val: `PASS_MIN_LEN=${actVal}` };
                        }

                        // Linux: PASS_MIN_LEN absent from login.defs - length may instead be enforced by pwquality.conf or inline PAM minlen=
                        if (!os.includes("AIX") && !os.includes("Solaris") && !os.includes("HP-UX")) {
                            let pwq = State.parsedData.pwquality;
                            if (pwq && pwq.data && pwq.data['MINLEN'] && !isNaN(parseInt(pwq.data['MINLEN'].value))) {
                                let v = parseInt(pwq.data['MINLEN'].value);
                                return { status: v < State.policy.min_len ? 'FAIL' : 'PASS', obs: `pwquality minlen is configured as ${v} (Policy requires: >= ${State.policy.min_len})`, line: pwq.data['MINLEN'].line, src: pwq.file, val: `minlen=${v}` };
                            }
                            let pamArr = State.parsedData.pam || [];
                            let pm = pamArr.find(x => /minlen=(\d+)/.test(x.args || ''));
                            if (pm) {
                                let v = parseInt(pm.args.match(/minlen=(\d+)/)[1]);
                                return { status: v < State.policy.min_len ? 'FAIL' : 'PASS', obs: `PAM minlen is configured as ${v} (Policy requires: >= ${State.policy.min_len})`, line: pm.line, src: pm.file, val: `minlen=${v}` };
                            }
                        }

                        // Evidence for this OS WAS uploaded but the parameter is not set anywhere = not configured = FAIL (not a skip)
                        let evidenceFile = null;
                        if (os.includes("AIX")) evidenceFile = State.parsedData.aix_user && State.parsedData.aix_user.stanzas && State.parsedData.aix_user.stanzas['default'] ? State.parsedData.aix_user.file : null;
                        else if (os.includes("Solaris")) evidenceFile = State.parsedData.solaris_passwd ? State.parsedData.solaris_passwd.file : null;
                        else if (os.includes("HP-UX")) evidenceFile = State.parsedData.hpux_security ? State.parsedData.hpux_security.file : null;
                        else evidenceFile = (ld && ld.file) || (State.parsedData.pwquality && State.parsedData.pwquality.file) || null;
                        if (evidenceFile) {
                            return { status: 'FAIL', obs: `Minimum password length is not configured in the uploaded evidence (${evidenceFile}). Policy requires: >= ${State.policy.min_len}. A parameter that is not set means no enforced minimum.`, line: 'N/A', src: evidenceFile, val: 'Not Set' };
                        }

                        return { status: 'UNABLE TO DETERMINE' };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PAM-AUTH-001", title: "PAM 'Auth' Modules Enabled", area: "Authentication",
                    description: "Pluggable Authentication Modules (PAM) provide dynamic authorization. The 'auth' stack specifically verifies user identity.",
                    testPerformed: "Checks if standard user authentication modules are enabled in the PAM auth stack.", 
                    targetEvidence: "PAM (system-auth / common-auth / pam.conf)",
                    risk: "Missing auth modules permit users to bypass authentication checks.", rec: "Ensure standard auth modules are configured.",
                    check: function() {
                        let pam = State.parsedData.pam;
                        if(!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let os = State.manualOS || State.os.family;
                        
                        let matches = [];
                        if (os.includes("AIX")) {
                            matches = pam.filter(p => p.type === 'auth' && p.module.includes('pam_aix'));
                        } else {
                            matches = pam.filter(p => p.type === 'auth' && (p.module.includes('pam_unix.so') || p.module.includes('pam_sss.so') || p.module.includes('pam_unix_auth.so.1') || p.module.includes('pam_authtok_get.so.1') || p.module.includes('pam_succeed_if.so')));
                        }

                        if(matches.length === 0) return { status: 'FAIL', obs: `No active user authentication enforcement found in the 'auth' stack for OS ${os}.`, line: "N/A", src: "PAM Configs", val: "Missing" };
                        return { status: 'PASS', obs: `Auth modules are successfully enforcing user authentication for OS ${os}.`, line: matches[0].line, src: matches[0].file, val: matches.map(m => m.rule).join('\n') };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PAM-ACCT-001", title: "PAM 'Account' Modules Enabled", area: "Account Management",
                    description: "The PAM 'account' stack manages account validity conditions, such as password expiration or administrative lockouts.",
                    testPerformed: "Checks if standard account validation modules are enabled in the PAM account stack.", 
                    targetEvidence: "PAM (system-auth / common-account / pam.conf)",
                    risk: "Without account modules, locked/expired accounts may bypass restrictions.", rec: "Ensure 'account' modules are configured to verify status.",
                    check: function() {
                        let pam = State.parsedData.pam;
                        if(!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let matches = pam.filter(p => p.type === 'account');
                        if(matches.length === 0) return { status: 'FAIL', obs: "No active 'account' modules found.", line: "N/A", src: "PAM Configs", val: "Missing" };
                        return { status: 'PASS', obs: "Account restriction modules are enabled.", line: matches[0].line, src: matches[0].file, val: matches.map(m => m.rule).join('\n') };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "AUTH-LOCK-001", title: "Account Lockout After Failed Login Attempts", area: "Authentication",
                    description: "Locking an account after a defined number of consecutive failed login attempts prevents online password-guessing/brute-force attacks. This is distinct from password-change retry limits (see PWD-CMP-001), which only govern how many times a NEW password can be re-entered during a password change.",
                    testPerformed: "Compares the OS-specific failed-login lockout threshold against the organizational policy.",
                    targetEvidence: "Linux: faillock.conf or inline PAM (pam_faillock/pam_tally2) | AIX: security/user (loginretries) | HP-UX: default/security (AUTH_MAXTRIES) | Solaris: default/login (RETRIES) + policy.conf (LOCK_AFTER_RETRIES)",
                    risk: "Without lockout after repeated failed logins, an attacker can attempt unlimited password guesses against an account.", rec: "Configure OS-native lockout (pam_faillock/pam_tally2, loginretries, AUTH_MAXTRIES, or RETRIES+LOCK_AFTER_RETRIES) to match policy.",
                    check: function() {
                        let os = State.manualOS || State.os.family;
                        let params = [];
                        let failures = [];
                        let srcFile = "";
                        let requiredDeny = State.policy.pam_deny;

                        if (os.includes("AIX")) {
                            let secUser = State.parsedData.aix_user;
                            if (!secUser || !secUser.stanzas || !secUser.stanzas['default']) return { status: 'UNABLE TO DETERMINE' };
                            let def = secUser.stanzas['default'];
                            srcFile = secUser.file;
                            let hasVal = def['loginretries'] !== undefined;
                            let val = hasVal ? parseInt(def['loginretries']) : null;
                            let pass = hasVal && !isNaN(val) && val > 0 && val <= requiredDeny;
                            if (!pass) failures.push(hasVal ? `loginretries weak (${val} > ${requiredDeny})` : `loginretries missing (req: <= ${requiredDeny})`);
                            params.push({ label: "Max Failed Login Attempts Allowed", key: "loginretries", actual: hasVal ? val : "Not Set", required: `<= ${requiredDeny}`, pass });
                        }
                        else if (os.includes("Solaris")) {
                            let login = State.parsedData.solaris_login?.data;
                            if (!login) return { status: 'UNABLE TO DETERMINE' };
                            srcFile = State.parsedData.solaris_login.file;
                            let hasVal = login['RETRIES']?.value !== undefined;
                            let val = hasVal ? parseInt(login['RETRIES'].value) : null;
                            let pass = hasVal && !isNaN(val) && val > 0 && val <= requiredDeny;
                            if (!pass) failures.push(hasVal ? `RETRIES weak (${val} > ${requiredDeny})` : `RETRIES missing (req: <= ${requiredDeny})`);
                            params.push({ label: "Max Failed Login Attempts Allowed", key: "RETRIES", actual: hasVal ? val : "Not Set", required: `<= ${requiredDeny}`, pass });

                            // RETRIES alone only triggers a delay on Solaris; the account is only
                            // actually LOCKED if LOCK_AFTER_RETRIES=YES is also set in policy.conf.
                            let policyConf = State.parsedData.solaris_policy?.data;
                            let lockEnabled = policyConf && String(policyConf['LOCK_AFTER_RETRIES']?.value).toUpperCase() === 'YES';
                            if (!lockEnabled) failures.push("LOCK_AFTER_RETRIES is not set to YES in policy.conf - RETRIES alone does not lock the account");
                            params.push({ label: "Lockout Actually Enforced (LOCK_AFTER_RETRIES)", key: "LOCK_AFTER_RETRIES", actual: policyConf ? (policyConf['LOCK_AFTER_RETRIES']?.value || "Not Set") : "policy.conf not provided", required: "YES", pass: !!lockEnabled });
                        }
                        else if (os.includes("HP-UX")) {
                            let sec = State.parsedData.hpux_security?.data;
                            if (!sec) return { status: 'UNABLE TO DETERMINE' };
                            srcFile = State.parsedData.hpux_security.file;
                            let hasVal = sec['AUTH_MAXTRIES']?.value !== undefined;
                            let val = hasVal ? parseInt(sec['AUTH_MAXTRIES'].value) : null;
                            let pass = hasVal && !isNaN(val) && val > 0 && val <= requiredDeny;
                            if (!pass) failures.push(hasVal ? `AUTH_MAXTRIES weak (${val} > ${requiredDeny})` : `AUTH_MAXTRIES missing (req: <= ${requiredDeny})`);
                            params.push({ label: "Max Failed Login Attempts Allowed", key: "AUTH_MAXTRIES", actual: hasVal ? val : "Not Set", required: `<= ${requiredDeny}`, pass });
                        }
                        else {
                            // Linux: prefer /etc/security/faillock.conf when it actually has a DENY
                            // key (modern RHEL8+/pam_faillock style); otherwise fall back to reading
                            // deny= directly off an inline pam_faillock.so/pam_tally2.so PAM line
                            // (older RHEL7/Debian style pam_tally2, or inline faillock args).
                            let fl = State.parsedData.faillock?.data;
                            let hasVal = false, val = null;
                            if (fl && fl['DENY']?.value !== undefined) {
                                srcFile = State.parsedData.faillock.file;
                                hasVal = true;
                                val = parseInt(fl['DENY'].value);
                            } else {
                                let pam = State.parsedData.pam;
                                if (!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                                let matches = pam.filter(p => p.module.includes('pam_faillock.so') || p.module.includes('pam_tally2.so'));
                                if (matches.length === 0) return { status: 'FAIL', obs: `PAM configuration was uploaded but no account lockout module (pam_faillock.so / pam_tally2.so) and no faillock.conf were found. Policy requires lockout after <= ${requiredDeny} failed attempts.`, line: 'N/A', src: 'PAM Configs', val: 'Not Set' };
                                srcFile = matches[0].file;
                                let denyMatch = matches.map(m => m.args || "").join(' ').match(/deny=(\d+)/);
                                if (denyMatch) { hasVal = true; val = parseInt(denyMatch[1]); }
                            }
                            let pass = hasVal && !isNaN(val) && val > 0 && val <= requiredDeny;
                            if (!pass) failures.push(hasVal ? `deny weak (${val} > ${requiredDeny})` : `deny missing (req: <= ${requiredDeny})`);
                            params.push({ label: "Max Failed Login Attempts Allowed", key: "deny", actual: hasVal ? val : "Not Set", required: `<= ${requiredDeny}`, pass });
                        }

                        let valText = params.map(p => `${p.key}=${p.actual}`).join('\n');
                        if (failures.length > 0) return { status: 'FAIL', obs: `Account lockout after failed login attempts does not meet policy.\nFailures found: [ ${failures.join(' | ')} ]`, line: 'N/A', src: srcFile, val: valText, params };
                        return { status: 'PASS', obs: "Account lockout after failed login attempts meets or exceeds configured policy.", line: 'N/A', src: srcFile, val: valText, params };
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PWD-CMP-001", title: "Password Complexity Enforced", area: "Password Policy",
                    description: "Password complexity enforces strict character class requirements (uppercase, numbers, symbols) to resist guessing attacks.",
                    testPerformed: "Compares OS-specific password complexity directives against the organizational policy.", 
                    targetEvidence: "Linux: pwquality/PAM | AIX: security/user | HP-UX: default/security | Solaris: default/passwd",
                    risk: "Weak password complexity allows for trivial brute force attacks.", rec: "Update complexity arguments to match policy requirements.",
                    check: function() {
                        let os = State.manualOS || State.os.family;
                        let failures = [];
                        let srcFile = "";
                        let params = []; // structured {label, key, actual, required, pass} rows for the UI

                        // Policy mapping flags based on inputs
                        let requireUpper = State.policy.pam_ucredit > 0;
                        let requireLower = State.policy.pam_lcredit > 0;
                        let requireDigit = State.policy.pam_dcredit > 0;
                        let requireSpecial = State.policy.pam_ocredit > 0;

                        if (os.includes("AIX")) {
                            let secUser = State.parsedData.aix_user;
                            if (!secUser || !secUser.stanzas || !secUser.stanzas['default']) return { status: 'UNABLE TO DETERMINE' };
                            let def = secUser.stanzas['default'];
                            srcFile = secUser.file;
                            
                            let minalpha = parseInt(def['minalpha'] || 0);
                            let minother = parseInt(def['minother'] || 0);
                            // maxrepeats: AIX's /etc/security/user equivalent of Linux's pwquality
                            // maxrepeat - was previously not evaluated at all for this OS.
                            let hasMaxrepeats = def['maxrepeats'] !== undefined;
                            let maxrepeats = hasMaxrepeats ? parseInt(def['maxrepeats']) : null;
                            
                            if (requireUpper || requireLower) {
                                let pass = minalpha > 0;
                                if (!pass) failures.push("minalpha is 0 (Policy requires alpha characters)");
                                params.push({ label: "Minimum Alphabetic Characters", key: "minalpha", actual: minalpha, required: ">= 1", pass });
                            }
                            if (requireDigit || requireSpecial) {
                                let pass = minother > 0;
                                if (!pass) failures.push("minother is 0 (Policy requires non-alpha characters)");
                                params.push({ label: "Minimum Non-Alphabetic Characters", key: "minother", actual: minother, required: ">= 1", pass });
                            }
                            if (State.policy.pam_maxrepeat > 0) {
                                let pass = hasMaxrepeats && !isNaN(maxrepeats) && maxrepeats > 0 && maxrepeats <= State.policy.pam_maxrepeat;
                                if (!pass) failures.push(hasMaxrepeats ? `maxrepeats weak (${maxrepeats} > ${State.policy.pam_maxrepeat})` : `maxrepeats missing (req: <= ${State.policy.pam_maxrepeat})`);
                                params.push({ label: "Maximum Consecutive Repeated Characters", key: "maxrepeats", actual: hasMaxrepeats ? maxrepeats : "Not Set", required: `<= ${State.policy.pam_maxrepeat}`, pass });
                            }
                            let valText = params.map(p => `${p.key}=${p.actual}`).join('\n');
                            if(failures.length > 0) return { status: 'FAIL', obs: `AIX password complexity lacks required settings.\nFailures found: [ ${failures.join(' | ')} ]`, line: 'N/A', src: srcFile, val: valText, params };
                            return { status: 'PASS', obs: "AIX password complexity meets or exceeds configured policy.", line: 'N/A', src: srcFile, val: valText, params };
                        }
                        else if (os.includes("Solaris")) {
                            let pam = State.parsedData.pam;
                            let hasModule = pam.some(p => p.module.includes('pam_authtok_check'));
                            if (!hasModule) failures.push("pam_authtok_check module missing from PAM");
                            
                            let pw = State.parsedData.solaris_passwd?.data;
                            if (!pw) return { status: 'UNABLE TO DETERMINE' };
                            srcFile = State.parsedData.solaris_passwd.file;

                            let minalpha = parseInt(pw['MINALPHA']?.value || 0);
                            let minnonalpha = parseInt(pw['MINNONALPHA']?.value || 0);
                            // MAXREPEATS: Solaris's /etc/default/passwd equivalent of Linux's pwquality
                            // maxrepeat - was previously not evaluated at all for this OS.
                            let hasMaxrepeats = pw['MAXREPEATS']?.value !== undefined;
                            let maxrepeats = hasMaxrepeats ? parseInt(pw['MAXREPEATS'].value) : null;
                            
                            if (requireUpper || requireLower) {
                                let pass = minalpha > 0;
                                if (!pass) failures.push("MINALPHA is 0 (Policy requires alpha characters)");
                                params.push({ label: "Minimum Alphabetic Characters", key: "MINALPHA", actual: minalpha, required: ">= 1", pass });
                            }
                            if (requireDigit || requireSpecial) {
                                let pass = minnonalpha > 0;
                                if (!pass) failures.push("MINNONALPHA is 0 (Policy requires non-alpha characters)");
                                params.push({ label: "Minimum Non-Alphabetic Characters", key: "MINNONALPHA", actual: minnonalpha, required: ">= 1", pass });
                            }
                            if (State.policy.pam_maxrepeat > 0) {
                                let pass = hasMaxrepeats && !isNaN(maxrepeats) && maxrepeats > 0 && maxrepeats <= State.policy.pam_maxrepeat;
                                if (!pass) failures.push(hasMaxrepeats ? `MAXREPEATS weak (${maxrepeats} > ${State.policy.pam_maxrepeat})` : `MAXREPEATS missing (req: <= ${State.policy.pam_maxrepeat})`);
                                params.push({ label: "Maximum Consecutive Repeated Characters", key: "MAXREPEATS", actual: hasMaxrepeats ? maxrepeats : "Not Set", required: `<= ${State.policy.pam_maxrepeat}`, pass });
                            }
                            let valText = params.map(p => `${p.key}=${p.actual}`).join('\n');
                            if (failures.length > 0) return { status: 'FAIL', obs: `Solaris password complexity lacks required settings.\nFailures found: [ ${failures.join(' | ')} ]`, line: 'Multiple', src: srcFile, val: valText, params };
                            return { status: 'PASS', obs: "Solaris password complexity meets or exceeds configured policy.", line: 'Multiple', src: srcFile, val: valText, params };
                        }
                        else if (os.includes("HP-UX")) {
                            let sec = State.parsedData.hpux_security?.data;
                            if (!sec) return { status: 'UNABLE TO DETERMINE' };
                            srcFile = State.parsedData.hpux_security.file;
                            
                            let minU = parseInt(sec['PASSWORD_MIN_UPPER_CASE_CHARS']?.value || 0);
                            let minL = parseInt(sec['PASSWORD_MIN_LOWER_CASE_CHARS']?.value || 0);
                            let minD = parseInt(sec['PASSWORD_MIN_DIGIT_CHARS']?.value || 0);
                            let minS = parseInt(sec['PASSWORD_MIN_SPECIAL_CHARS']?.value || 0);

                            if (requireUpper) { let pass = minU > 0; if(!pass) failures.push("PASSWORD_MIN_UPPER_CASE_CHARS is 0"); params.push({ label: "Minimum Uppercase Characters", key: "PASSWORD_MIN_UPPER_CASE_CHARS", actual: minU, required: ">= 1", pass }); }
                            if (requireLower) { let pass = minL > 0; if(!pass) failures.push("PASSWORD_MIN_LOWER_CASE_CHARS is 0"); params.push({ label: "Minimum Lowercase Characters", key: "PASSWORD_MIN_LOWER_CASE_CHARS", actual: minL, required: ">= 1", pass }); }
                            if (requireDigit) { let pass = minD > 0; if(!pass) failures.push("PASSWORD_MIN_DIGIT_CHARS is 0"); params.push({ label: "Minimum Digit Characters", key: "PASSWORD_MIN_DIGIT_CHARS", actual: minD, required: ">= 1", pass }); }
                            if (requireSpecial) { let pass = minS > 0; if(!pass) failures.push("PASSWORD_MIN_SPECIAL_CHARS is 0"); params.push({ label: "Minimum Special Characters", key: "PASSWORD_MIN_SPECIAL_CHARS", actual: minS, required: ">= 1", pass }); }

                            let valText = params.map(p => `${p.key}=${p.actual}`).join('\n');
                            if (failures.length > 0) return { status: 'FAIL', obs: `HP-UX password complexity lacks required settings.\nFailures found: [ ${failures.join(' | ')} ]`, line: 'Multiple', src: srcFile, val: valText, params };
                            return { status: 'PASS', obs: "HP-UX password complexity meets or exceeds configured policy.", line: 'Multiple', src: srcFile, val: valText, params };
                        }
                        else {
                            // Default Linux Logic (pwquality.conf OR PAM)
                            let actualDcredit = null, actualUcredit = null, actualLcredit = null, actualOcredit = null, actualMinlen = null, actualMinclass = null, actualMaxrepeat = null, actualRetry = null;
                            let ruleText = "Missing";

                            let pwq = State.parsedData.pwquality?.data;
                            const pwqRelevantKeys = ['MINLEN','DCREDIT','UCREDIT','LCREDIT','OCREDIT','MINCLASS','MAXREPEAT','RETRY'];
                            // Only prefer pwquality.conf when it actually contains a recognized complexity
                            // key - otherwise an uploaded pwquality.conf with unrelated settings (e.g. only
                            // "audit=1") would mask an active pam_cracklib/pam_pwquality module and cause a
                            // false FAIL below instead of falling through to the PAM evidence.
                            if (pwq && pwqRelevantKeys.some(k => pwq[k] !== undefined)) {
                                srcFile = State.parsedData.pwquality.file;
                                actualMinlen = parseInt(pwq['MINLEN']?.value);
                                actualDcredit = parseInt(pwq['DCREDIT']?.value);
                                actualUcredit = parseInt(pwq['UCREDIT']?.value);
                                actualLcredit = parseInt(pwq['LCREDIT']?.value);
                                actualOcredit = parseInt(pwq['OCREDIT']?.value);
                                actualMinclass = parseInt(pwq['MINCLASS']?.value);
                                actualMaxrepeat = parseInt(pwq['MAXREPEAT']?.value);
                                actualRetry = parseInt(pwq['RETRY']?.value);
                                
                                let extList = [];
                                if(!isNaN(actualMinlen)) extList.push(`minlen=${actualMinlen}`);
                                if(!isNaN(actualDcredit)) extList.push(`dcredit=${actualDcredit}`);
                                if(!isNaN(actualUcredit)) extList.push(`ucredit=${actualUcredit}`);
                                if(!isNaN(actualLcredit)) extList.push(`lcredit=${actualLcredit}`);
                                if(!isNaN(actualOcredit)) extList.push(`ocredit=${actualOcredit}`);
                                if(!isNaN(actualMinclass)) extList.push(`minclass=${actualMinclass}`);
                                if(!isNaN(actualMaxrepeat)) extList.push(`maxrepeat=${actualMaxrepeat}`);
                                if(!isNaN(actualRetry)) extList.push(`retry=${actualRetry}`);
                                
                                ruleText = extList.length > 0 ? extList.join('\n') : "No relevant complexity settings found in pwquality.conf";
                            } else {
                                let pam = State.parsedData.pam;
                                if(!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                                let matches = pam.filter(p => p.type === 'password' && (p.module.includes('pam_cracklib.so') || p.module.includes('pam_pwquality.so')));
                                
                                if(matches.length === 0) {
                                    if (State.policy.pam_comp === 'yes') return { status: 'FAIL', obs: "Policy requires Complexity, but pwquality.conf is missing and no inline PAM rules found.", line: "N/A", src: "PAM/PWQuality", val: "Missing" };
                                    return { status: 'PASS', obs: "No complexity modules found, but policy does not mandate them.", line: "N/A", src: "PAM", val: "N/A" };
                                }
                                
                                let rule = matches[0];
                                let args = rule.args || "";
                                srcFile = rule.file;
                                ruleText = rule.rule;
                                
                                const getArgVal = (key) => {
                                    let match = args.match(new RegExp(key + '=(-?\\d+)'));
                                    return match ? parseInt(match[1]) : null;
                                };
                                actualMinlen = getArgVal('minlen'); 
                                actualDcredit = getArgVal('dcredit'); 
                                actualUcredit = getArgVal('ucredit'); 
                                actualLcredit = getArgVal('lcredit'); 
                                actualOcredit = getArgVal('ocredit'); 
                                actualMinclass = getArgVal('minclass'); 
                                actualMaxrepeat = getArgVal('maxrepeat');
                                actualRetry = getArgVal('retry');
                            }

                            // Math Evaluation
                            let reqU = State.policy.pam_ucredit > 0 ? -Math.abs(State.policy.pam_ucredit) : null;
                            let reqL = State.policy.pam_lcredit > 0 ? -Math.abs(State.policy.pam_lcredit) : null;
                            let reqD = State.policy.pam_dcredit > 0 ? -Math.abs(State.policy.pam_dcredit) : null;
                            let reqO = State.policy.pam_ocredit > 0 ? -Math.abs(State.policy.pam_ocredit) : null;

                            // Minimum Length is always evaluated
                            {
                                let pass = actualMinlen !== null && !isNaN(actualMinlen) && actualMinlen >= State.policy.pam_minlen;
                                if (!pass) failures.push(actualMinlen === null || isNaN(actualMinlen) ? `Minimum Length missing (req: >= ${State.policy.pam_minlen})` : `Minimum Length weak (${actualMinlen} < ${State.policy.pam_minlen})`);
                                params.push({ label: "Minimum Length", key: "minlen", actual: (actualMinlen === null || isNaN(actualMinlen)) ? "Not Set" : actualMinlen, required: `>= ${State.policy.pam_minlen}`, pass });
                            }

                            if (reqD !== null) {
                                let pass = actualDcredit !== null && !isNaN(actualDcredit) && actualDcredit <= reqD;
                                if (!pass) failures.push(actualDcredit === null || isNaN(actualDcredit) ? `Digits missing (req: <= ${reqD})` : `Digits weak (${actualDcredit} > ${reqD})`);
                                params.push({ label: "Number of Digits Required", key: "dcredit", actual: (actualDcredit === null || isNaN(actualDcredit)) ? "Not Set" : actualDcredit, required: `<= ${reqD}`, pass });
                            }
                            if (reqU !== null) {
                                let pass = actualUcredit !== null && !isNaN(actualUcredit) && actualUcredit <= reqU;
                                if (!pass) failures.push(actualUcredit === null || isNaN(actualUcredit) ? `Uppercase missing (req: <= ${reqU})` : `Uppercase weak (${actualUcredit} > ${reqU})`);
                                params.push({ label: "Number of Uppercase Characters Required", key: "ucredit", actual: (actualUcredit === null || isNaN(actualUcredit)) ? "Not Set" : actualUcredit, required: `<= ${reqU}`, pass });
                            }
                            if (reqL !== null) {
                                let pass = actualLcredit !== null && !isNaN(actualLcredit) && actualLcredit <= reqL;
                                if (!pass) failures.push(actualLcredit === null || isNaN(actualLcredit) ? `Lowercase missing (req: <= ${reqL})` : `Lowercase weak (${actualLcredit} > ${reqL})`);
                                params.push({ label: "Number of Lowercase Characters Required", key: "lcredit", actual: (actualLcredit === null || isNaN(actualLcredit)) ? "Not Set" : actualLcredit, required: `<= ${reqL}`, pass });
                            }
                            if (reqO !== null) {
                                let pass = actualOcredit !== null && !isNaN(actualOcredit) && actualOcredit <= reqO;
                                if (!pass) failures.push(actualOcredit === null || isNaN(actualOcredit) ? `Special Chars missing (req: <= ${reqO})` : `Special Chars weak (${actualOcredit} > ${reqO})`);
                                params.push({ label: "Number of Special Characters Required", key: "ocredit", actual: (actualOcredit === null || isNaN(actualOcredit)) ? "Not Set" : actualOcredit, required: `<= ${reqO}`, pass });
                            }
                            
                            if (State.policy.pam_minclass > 0) {
                                let pass = actualMinclass !== null && !isNaN(actualMinclass) && actualMinclass >= State.policy.pam_minclass;
                                if (!pass) failures.push(actualMinclass === null || isNaN(actualMinclass) ? `Minimum Classes missing (req: >= ${State.policy.pam_minclass})` : `Minimum Classes weak (${actualMinclass} < ${State.policy.pam_minclass})`);
                                params.push({ label: "Minimum Character Classes", key: "minclass", actual: (actualMinclass === null || isNaN(actualMinclass)) ? "Not Set" : actualMinclass, required: `>= ${State.policy.pam_minclass}`, pass });
                            }
                            if (State.policy.pam_maxrepeat > 0) {
                                let pass = actualMaxrepeat !== null && !isNaN(actualMaxrepeat) && actualMaxrepeat > 0 && actualMaxrepeat <= State.policy.pam_maxrepeat;
                                if (!pass) failures.push(actualMaxrepeat === null || isNaN(actualMaxrepeat) ? `Max Repeat missing (req: <= ${State.policy.pam_maxrepeat})` : `Max Repeat weak (${actualMaxrepeat} > ${State.policy.pam_maxrepeat})`);
                                params.push({ label: "Maximum Consecutive Repeated Characters", key: "maxrepeat", actual: (actualMaxrepeat === null || isNaN(actualMaxrepeat)) ? "Not Set" : actualMaxrepeat, required: `<= ${State.policy.pam_maxrepeat}`, pass });
                            }
                            if (State.policy.pam_retry > 0) {
                                let pass = actualRetry !== null && !isNaN(actualRetry) && actualRetry <= State.policy.pam_retry;
                                if (!pass) failures.push(actualRetry === null || isNaN(actualRetry) ? `Retry limit missing (req: <= ${State.policy.pam_retry})` : `Retry limit weak (${actualRetry} > ${State.policy.pam_retry})`);
                                params.push({ label: "Password-Change Retry Limit (not login lockout)", key: "retry", actual: (actualRetry === null || isNaN(actualRetry)) ? "Not Set" : actualRetry, required: `<= ${State.policy.pam_retry}`, pass });
                            }
                            
                            if (failures.length > 0) {
                                return { status: 'FAIL', obs: `Linux password complexity parameters do not meet policy.\nFailures found: [ ${failures.join(' | ')} ]`, line: 'N/A', src: srcFile, val: ruleText, params };
                            }
                            return { status: 'PASS', obs: `Linux password complexity meets or exceeds configured policy.`, line: 'N/A', src: srcFile, val: ruleText, params };
                        }
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PWD-HIS-001", title: "Password History Controls", area: "Password Policy",
                    description: "Password history controls prevent users from alternating between a small set of previously used passwords.",
                    testPerformed: "Compares OS-specific password history (remember) values against policy.", 
                    targetEvidence: "Linux: PAM | AIX: security/user | HP-UX: default/security | Solaris: default/passwd",
                    risk: "Users reusing old passwords defeat rotation requirements.", rec: "Implement history tracking to prevent reuse.",
                    check: function() {
                        let os = State.manualOS || State.os.family;
                        
                        if (os.includes("AIX")) {
                            let secUser = State.parsedData.aix_user;
                            if (!secUser || !secUser.stanzas || !secUser.stanzas['default']) return { status: 'UNABLE TO DETERMINE' };
                            let histsize = parseInt(secUser.stanzas['default']['histsize'] || 0);
                            let isFail = histsize < State.policy.pam_hist;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `AIX histsize is set to ${histsize} (Policy requires: >= ${State.policy.pam_hist}).`, line: 'N/A', src: secUser.file, val: `histsize=${histsize}` };
                        }
                        else if (os.includes("Solaris")) {
                            let pw = State.parsedData.solaris_passwd?.data;
                            if (!pw) return { status: 'UNABLE TO DETERMINE' };
                            let history = parseInt(pw['HISTORY']?.value || 0);
                            let isFail = history < State.policy.pam_hist;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `Solaris HISTORY is set to ${history} (Policy requires: >= ${State.policy.pam_hist}).`, line: pw['HISTORY']?.line || 'N/A', src: State.parsedData.solaris_passwd.file, val: `HISTORY=${history}` };
                        }
                        else if (os.includes("HP-UX")) {
                            let sec = State.parsedData.hpux_security?.data;
                            if (!sec) return { status: 'UNABLE TO DETERMINE' };
                            let hist = parseInt(sec['PASSWORD_HISTORY_DEPTH']?.value || 0);
                            let isFail = hist < State.policy.pam_hist;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `HP-UX PASSWORD_HISTORY_DEPTH is set to ${hist} (Policy requires: >= ${State.policy.pam_hist}).`, line: sec['PASSWORD_HISTORY_DEPTH']?.line || 'N/A', src: State.parsedData.hpux_security.file, val: `PASSWORD_HISTORY_DEPTH=${hist}` };
                        }
                        else {
                            // Default Linux PAM Logic
                            let pam = State.parsedData.pam;
                            if(!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                            let histMatches = pam.filter(p => p.type === 'password' && (p.module.includes('pam_pwhistory.so') || p.module.includes('pam_unix.so') || p.module.includes('pam_authtok_store.so.1') || p.module.includes('pam_unix_auth.so.1')) && (p.args.includes('remember=') || p.args.includes('history=')));
                            if(histMatches.length === 0) return { status: 'FAIL', obs: "No PAM password history module with 'remember=N' or 'history=N' was found to prevent reuse.", line: "N/A", src: "PAM Configs", val: "Missing" };
                            
                            let match = histMatches[0].args.match(/(?:remember|history)=(\d+)/);
                            let rememberVal = match ? parseInt(match[1]) : 0;
                            let isFail = rememberVal < State.policy.pam_hist;
                            return { status: isFail ? 'FAIL' : 'PASS', obs: `Linux PAM history is set to ${rememberVal} (Policy requires: >= ${State.policy.pam_hist}).`, line: histMatches[0].line, src: histMatches[0].file, val: histMatches[0].rule };
                        }
                    }
                },
                {
                    frameworkId: "UNIX.05",
                    id: "PWD-SHD-001", title: "Accounts with Empty Passwords", area: "Authentication",
                    description: "The shadow file securely stores password hashes. An empty hash field may permit passwordless authentication depending on the effective authentication stack.",
                    testPerformed: "Scans the shadow file for accounts with completely empty password hashes.", 
                    targetEvidence: "shadow",
                    risk: "Accounts without passwords can be accessed without authentication.", rec: "Ensure all accounts have passwords or are locked.",
                    check: function() {
                        let shd = State.parsedData.shadow;
                        if(!shd || Object.keys(shd).length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let emptyPwAccounts = [];
                        for(let user in shd) if(shd[user].hash === '') emptyPwAccounts.push(user);
                        if(emptyPwAccounts.length > 0) return { status: 'FAIL', obs: `Found accounts with empty password hashes.`, line: 'Multiple', src: 'shadow', val: emptyPwAccounts.join('\n') };
                        return { status: 'PASS', obs: `No accounts with empty passwords found.`, line: 'N/A', src: 'shadow', val: 'None' };
                    }
                },

                // --- UNIX.06 ---
                {
                    frameworkId: "UNIX.06",
                    id: "SSH-ROOT-001", title: "Direct Root SSH Login", area: "Privileged Access",
                    description: "The SSH daemon (sshd) manages remote administrative access. Allowing direct root login permits attackers to brute-force the root password directly.",
                    testPerformed: "Checks if the SSH daemon configuration permits direct interactive login using the root account.", 
                    targetEvidence: "sshd_config",
                    risk: "Direct root access increases risk of unauthorized privileged access.", rec: "Set PermitRootLogin to 'no'.",
                    check: function() {
                        let ssh = State.parsedData.sshd;
                        if(!ssh || Object.keys(ssh).length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let valObj = ssh["PermitRootLogin"];
                        if(!valObj) return { status: 'WARNING', obs: "PermitRootLogin not explicitly defined.", line: "N/A", src: 'sshd_config', val: "Not Configured" };
                        let isFail = valObj.value.toLowerCase() !== State.policy.root_ssh.toLowerCase();
                        return { status: isFail ? 'FAIL' : 'PASS', obs: `PermitRootLogin is set to '${valObj.value}' (Policy requires: ${State.policy.root_ssh})`, line: valObj.line, src: 'sshd_config', val: valObj.value };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "PRIV-SUDO-001", title: "Unrestricted NOPASSWD Sudo Access", area: "Privileged Access",
                    description: "The sudo utility allows users to execute commands as root. The NOPASSWD directive bypasses the requirement for users to re-authenticate.",
                    testPerformed: "Checks sudoers for grants that allow privilege escalation without re-authentication.", 
                    targetEvidence: "sudoers",
                    risk: "NOPASSWD bypasses authentication requirement.", rec: "Remove NOPASSWD directives.",
                    check: function() {
                        let s = State.parsedData.sudoers;
                        if(!s || s.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let includes = s.filter(r => r.isIncludeDirective);
                        let grants = s.filter(r => !r.isIncludeDirective);
                        let badLines = grants.filter(r => r.hasNoPass);
                        if(badLines.length > 0) return { status: 'FAIL', obs: `Found ${badLines.length} NOPASSWD directive(s).`, line: badLines[0].line, src: 'sudoers', val: badLines.map(b => b.rule).join('\n') };
                        return { status: 'PASS', obs: "No NOPASSWD directives found.", src: 'sudoers', val: "None" };
                        return { status: 'PASS', obs: "No NOPASSWD directives found.", src: 'sudoers', val: "None" };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "PRIV-SUDO-002", title: "Sudo Access Grants Review", area: "Privileged Access",
                    description: "The sudoers file dictates exactly which users and groups can elevate privileges. This control extracts all sudo grants for comprehensive auditor review.",
                    testPerformed: "Extracts and lists all users and groups explicitly granted sudo privileges.", 
                    targetEvidence: "sudoers",
                    risk: "Excessive or inappropriate sudo access can lead to unauthorized system compromise.", rec: "Review the list of sudo users to ensure access is authorized and follows the principle of least privilege.",
                    check: function() {
                        let s = State.parsedData.sudoers;
                        if(!s || s.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let includes = s.filter(r => r.isIncludeDirective);
                        let grants = s.filter(r => !r.isIncludeDirective);
                        if (grants.length === 0) return { status: 'UNABLE TO DETERMINE', obs: `No explicit sudo grant lines found.` };
                        return { status: 'WARNING', obs: `Found ${grants.length} sudo access directives. Auditor must manually verify business need.`, line: "Multiple", src: 'sudoers', val: grants.map(b => `Rule: ${b.rule}`).join('\n') };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "PRIV-SUDO-003", title: "Sudoers Evidence Completeness", area: "Privileged Access", findingType: "evidence-scope",
                    description: "Identifies #include/#includedir directives that reference additional sudoers evidence not supplied to the analyzer.",
                    testPerformed: "Checks the uploaded sudoers content for #include and #includedir directives and flags referenced evidence that was not provided.",
                    targetEvidence: "sudoers and referenced sudoers.d files",
                    risk: "Included sudo rules are outside the uploaded evidence and may materially affect the completeness of privileged-access testing.", rec: "Request the contents of /etc/sudoers.d or each referenced include path and re-run the analysis.",
                    check: function() {
                        let s = State.parsedData.sudoers;
                        if(!s || s.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let includes = s.filter(r => r.isIncludeDirective);
                        if(includes.length === 0) return { status: 'PASS', obs: 'No #include or #includedir directives were identified in the uploaded sudoers evidence.', src: 'sudoers', val: 'None' };
                        const directives = includes.map(i => i.rule);
                        return { status: 'WARNING', obs: `This sudoers file references ${includes.length} #include/#includedir directive(s) (${directives.join('; ')}). Rules defined in those included files/directories were NOT provided as evidence and are NOT reflected in any of the sudo-related findings above. Request the contents of /etc/sudoers.d (or whichever path is referenced) to complete this control's testing.`, line: includes[0].line, src: 'sudoers', val: directives.join('\n') };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "ACC-UID0-001", title: "UID 0 (Root) Account Restriction", area: "Account Management",
                    description: "User ID 0 is reserved for the root account. Assigning UID 0 to other accounts grants them absolute system control while bypassing standard root auditing.",
                    testPerformed: "Checks if the 'root' account has UID 0 and ensures no other account shares UID 0.", 
                    targetEvidence: "passwd",
                    risk: "Multiple root accounts bypass accountability.", rec: "Remove unauthorized UID 0 accounts.",
                    check: function() {
                        let pwd = State.parsedData.passwd;
                        if(!pwd || pwd.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        
                        let rootAccounts = [];
                        let hasTrueRoot = false;
                        
                        pwd.forEach(user => {
                            if(user.uid === '0' || user.uid === 0) {
                                if (user.username === 'root') hasTrueRoot = true;
                                else rootAccounts.push(user.username);
                            }
                        });
                        
                        if (!hasTrueRoot) return { status: 'FAIL', obs: `The actual 'root' account is missing or does not have UID 0.`, line: 'N/A', src: 'passwd', val: 'Missing' };
                        if (rootAccounts.length > 0) return { status: 'FAIL', obs: `Found unauthorized non-root accounts sharing UID 0.`, line: 'Multiple', src: 'passwd', val: rootAccounts.join('\n') };
                        
                        return { status: 'PASS', obs: `Only the expected 'root' account is assigned UID 0.`, line: 'N/A', src: 'passwd', val: 'root' };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "ACC-GID-001", title: "Primary GID 0 (Root Group) Accounts", area: "Account Management",
                    description: "While UID 0 gives system control, GID 0 (the root group) gives a user broad read/write/execute permissions to files owned by the root group, facilitating privilege escalation.",
                    testPerformed: "Checks if any non-root accounts are assigned a primary Group ID (GID) of 0.", 
                    targetEvidence: "passwd",
                    risk: "Users with GID 0 can modify system binaries or configurations to escalate privileges to full root.", rec: "Remove GID 0 from non-root accounts.",
                    check: function() {
                        let pwd = State.parsedData.passwd;
                        if(!pwd || pwd.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let gid0Accounts = [];
                        pwd.forEach(user => {
                            if((user.gid === '0' || user.gid === 0) && user.username !== 'root') gid0Accounts.push(user.username);
                        });
                        if(gid0Accounts.length > 0) return { status: 'FAIL', obs: `Found non-root accounts with primary GID 0.`, line: 'Multiple', src: 'passwd', val: gid0Accounts.join('\n') };
                        return { status: 'PASS', obs: `No non-root accounts assigned to primary GID 0.`, line: 'N/A', src: 'passwd', val: 'None' };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "ACC-GRP-001", title: "Privileged Group Membership Review", area: "Privileged Access",
                    description: "Privileged groups (e.g., root, wheel, sudo) grant administrative rights. Direct assignment of users to these groups bypasses granular sudo controls.",
                    testPerformed: "Extracts and lists users directly mapped to privileged groups like root, wheel, or sudo.", 
                    targetEvidence: "group",
                    risk: "Users in privileged groups can execute administrative commands.", rec: "Review the list of users in privileged groups to ensure access is authorized.",
                    check: function() {
                        let grp = State.parsedData.group;
                        if(!grp || grp.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let privGroups = ['root', 'wheel', 'sudo', 'admin', 'sys'];
                        let flaggedGroups = [];
                        grp.forEach(g => {
                            if(privGroups.includes(g.name) && g.members && g.members.length > 0) {
                                flaggedGroups.push(`Group [${g.name}]: ${g.members.join(', ')}`);
                            }
                        });
                        if(flaggedGroups.length > 0) return { status: 'WARNING', obs: `Privileged groups have direct members assigned. Verify these users are authorized.`, line: 'Multiple', src: 'group', val: flaggedGroups.join('\n') };
                        return { status: 'PASS', obs: `No explicit user members found in standard privileged groups.`, line: 'N/A', src: 'group', val: 'None' };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "ACC-TTY-001", title: "Secure TTY Configuration (securetty)", area: "Privileged Access",
                    description: "The /etc/securetty file specifies which TTY devices the root user is allowed to login from. Allowing pseudo-terminals (pts) effectively permits direct remote root logins.",
                    testPerformed: "Checks if root is permitted to login on pseudo-terminals (pts) which indicates remote root login is allowed.", 
                    targetEvidence: "securetty",
                    risk: "Allowing root to login on remote pseudo-terminals bypasses individual accountability.", rec: "Remove 'pts/*' entries from /etc/securetty.",
                    check: function() {
                        let tty = State.parsedData.securetty;
                        if(!tty || tty.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let pts = tty.filter(t => t.entry.startsWith('pts/'));
                        if(pts.length > 0) return { status: 'FAIL', obs: "Root login is permitted on pseudo-terminals (pts), allowing direct remote root login.", line: pts[0].line, src: 'securetty', val: pts.map(p => p.entry).join('\n') };
                        return { status: 'PASS', obs: "No pseudo-terminals (pts) found in securetty.", line: "Multiple", src: 'securetty', val: tty.map(t => t.entry).join('\n') };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "TRUST-HOST-001", title: "Unrestricted Host Trust (hosts.equiv)", area: "Remote Trust",
                    description: "The hosts.equiv file is a legacy Unix mechanism for trusting remote hosts, allowing users to log in without passwords.",
                    testPerformed: "Checks hosts.equiv for wildcard (+) entries allowing unrestricted passwordless access.", 
                    targetEvidence: "hosts.equiv",
                    risk: "Host-based trust allows authentication bypass.", rec: "Remove hosts.equiv entirely and migrate to SSH keys.",
                    check: function() {
                        let hosts = State.parsedData.hosts_equiv;
                        if(!hosts || hosts.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        
                        let wildcards = hosts.filter(h => h.entry.includes('+'));
                        if (wildcards.length > 0) return { status: 'FAIL', obs: "Found wildcard (+) in hosts.equiv, allowing unrestricted passwordless trust.", line: wildcards[0].line, src: wildcards[0].file, val: wildcards.map(w => w.entry).join('\n') };
                        if (hosts.length > 0) return { status: 'WARNING', obs: "Host trust entries found in hosts.equiv. Verify business need.", line: "Multiple", src: hosts[0].file, val: hosts.map(h => h.entry).join('\n') };
                        return { status: 'PASS', obs: "File uploaded but no active trust entries found.", line: "N/A", src: "hosts.equiv", val: "None" };
                    }
                },
                {
                    frameworkId: "UNIX.06",
                    id: "TRUST-HOST-002", title: "Unrestricted User Trust (.rhosts)", area: "Remote Trust",
                    description: "Similar to hosts.equiv, the .rhosts file grants user-specific password-less access.",
                    testPerformed: "Checks .rhosts for wildcard (+) entries allowing unrestricted passwordless access.", 
                    targetEvidence: ".rhosts",
                    risk: "Legacy user-based trust allows authentication bypass.", rec: "Remove .rhosts files and migrate to SSH keys.",
                    check: function() {
                        let rhosts = State.parsedData.rhosts;
                        if(!rhosts || rhosts.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        
                        let wildcards = rhosts.filter(h => h.entry.includes('+'));
                        if (wildcards.length > 0) return { status: 'FAIL', obs: "Found wildcard (+) in .rhosts, allowing unrestricted passwordless trust.", line: wildcards[0].line, src: wildcards[0].file, val: wildcards.map(w => `${w.file}: ${w.entry}`).join('\n') };
                        return { status: 'WARNING', obs: "User trust entries found in .rhosts. Verify business need.", line: "Multiple", src: rhosts[0].file, val: rhosts.map(h => `${h.file}: ${h.entry}`).join('\n') };
                    }
                },

                // --- UNIX.09 ---
                {
                    frameworkId: "UNIX.09",
                    id: "ACC-SHELL-001", title: "Interactive Logon Accounts", area: "Access Management",
                    description: "Many system and service accounts exist in Unix/Linux, but they should be restricted from logging in interactively (via shells like /sbin/nologin or /bin/false).",
                    testPerformed: "Extracts and lists all accounts configured with a valid, interactive shell to form the active user population.", 
                    targetEvidence: "passwd",
                    risk: "Service accounts with interactive shells can be hijacked for unauthorized logins.", rec: "Review the list of interactive accounts to ensure only authorized human users have shell access.",
                    check: function() {
                        let pwd = State.parsedData.passwd;
                        if(!pwd || pwd.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let interactive = [];
                        pwd.forEach(user => {
                            if(user.interactive) interactive.push(`User: ${user.username}   UID: ${user.uid}   Shell: ${user.shell}`);
                        });
                        
                        if(interactive.length > 0) return { status: 'WARNING', obs: `Extracted ${interactive.length} interactive logon accounts. Auditor must manually verify business need.`, line: 'Multiple', src: 'passwd', val: interactive.join('\n') };
                        return { status: 'PASS', obs: `No interactive accounts found.`, line: 'N/A', src: 'passwd', val: 'None' };
                    }
                },
                {
                    frameworkId: "UNIX.09",
                    id: "ACC-SYS-001", title: "Default System Accounts Status", area: "Account Management",
                    description: "Default Unix/Linux system accounts (e.g., bin, daemon) are required for OS operations but should not be accessible for interactive logins.",
                    testPerformed: "Checks the shadow file to ensure standard system accounts (daemon, bin, etc.) are cryptographically locked.", 
                    targetEvidence: "shadow",
                    risk: "If system accounts are not locked, attackers may guess their credentials.", rec: "Lock default system accounts.",
                    check: function() {
                        let shd = State.parsedData.shadow;
                        if(!shd || Object.keys(shd).length === 0) return { status: 'UNABLE TO DETERMINE' };
                        const sysAccounts = ['bin', 'daemon', 'adm', 'lp', 'sync', 'shutdown', 'halt', 'mail', 'operator', 'games', 'ftp', 'nobody', 'systemd-network', 'dbus'];
                        let foundAccounts = [], unlockedAccounts = [];
                        sysAccounts.forEach(acc => {
                            if(shd[acc]) {
                                let hash = shd[acc].hash;
                                let isLocked = (hash === '*' || hash === '!' || hash === '!!' || hash.startsWith('!'));
                                foundAccounts.push(`${acc} (${isLocked ? 'Locked' : 'UNLOCKED'})`);
                                if(!isLocked && hash !== '') unlockedAccounts.push(acc);
                            }
                        });
                        if(unlockedAccounts.length > 0) return { status: 'FAIL', obs: `Found default system accounts with valid passwords (unlocked).`, line: 'Multiple', src: 'shadow', val: `UNLOCKED:\n[${unlockedAccounts.join(', ')}]\n\nAll Found:\n[${foundAccounts.join(', ')}]` };
                        return { status: 'PASS', obs: `All identified default system accounts are securely locked.`, line: 'Multiple', src: 'shadow', val: foundAccounts.length > 0 ? foundAccounts.join('\n') : 'None identified.' };
                    }
                },
                {
                    frameworkId: "UNIX.09",
                    id: "PAM-SESS-001", title: "PAM 'Session' Modules Enabled", area: "Authentication",
                    description: "The PAM 'session' stack initializes and terminates user sessions, handling tasks like mounting directories and logging logins.",
                    testPerformed: "Checks if standard session initialization modules are enabled in the PAM session stack.", 
                    targetEvidence: "PAM",
                    risk: "Without session modules, user limits and logging may not initialize correctly.", rec: "Ensure 'session' modules are configured.",
                    check: function() {
                        let pam = State.parsedData.pam;
                        if(!pam || pam.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let matches = pam.filter(p => p.type === 'session');
                        if(matches.length === 0) return { status: 'FAIL', obs: "No active 'session' modules found.", line: "N/A", src: "PAM Configs", val: "Missing" };
                        return { status: 'PASS', obs: "Session modules are enabled.", line: matches[0].line, src: matches[0].file, val: matches.map(m => m.rule).join('\n') };
                    }
                },

                // --- UNIX.10 ---
                {
                    frameworkId: "UNIX.10",
                    id: "PATCH-GEN-001", title: "Installed Software Packages", area: "Patch Management",
                    description: "Systems use package managers to manage software installations and patches. Maintaining an accurate inventory is critical for vulnerability management.",
                    testPerformed: "Extracts and lists installed packages to form a population for the auditor to trace to approved change tickets.", 
                    targetEvidence: "rpm_qa / lslpp / swlist / showrev",
                    risk: "Unpatched or unauthorized software introduces exploitable vulnerabilities.", rec: "Review installed packages against the approved baseline and vulnerability reports.",
                    check: function() {
                        let rpms = State.parsedData.patches;
                        if(!rpms || rpms.packages.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        if(rpms.packages.length > 0) return { status: 'PASS', obs: `Extracted ${rpms.packages.length} lines of package data.`, line: "Multiple", src: rpms.file, val: rpms.packages.join('\n') };
                        return { status: 'WARNING', obs: "Package evidence provided but no lines found.", line: "N/A", src: rpms.file, val: "0 Lines" };
                    }
                },

                // --- UNIX.15 ---
                {
                    frameworkId: "UNIX.15",
                    id: "CRON-ACC-001", title: "Cron Access Control (cron.allow/deny)", area: "Scheduled Task Access",
                    description: "Cron allows users to schedule background tasks. Restricting cron access via an explicit allow-list (cron.allow) enforces least privilege.",
                    testPerformed: "Checks if cron is restricted via an explicit allow-list (cron.allow) rather than a permissive deny-list (cron.deny).", 
                    targetEvidence: "cron.allow, cron.deny",
                    risk: "Using only a deny list or no restrictions allows any user to schedule tasks, potentially facilitating persistence for attackers.", rec: "Implement cron.allow to restrict access explicitly.",
                    check: function() {
                        let lists = State.parsedData.cron_allow_deny;
                        if(!lists || lists.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let hasAllow = lists.find(l => l.file.includes('allow'));
                        let hasDeny = lists.find(l => l.file.includes('deny'));
                        
                        if (hasAllow) return { status: 'PASS', obs: `Cron access is explicitly restricted via allow-list.`, line: "Multiple", src: hasAllow.file, val: hasAllow.users.join('\n') || 'Empty (Only Root)' };
                        if (hasDeny) return { status: 'WARNING', obs: `Cron access is controlled via a permissive deny-list (cron.deny) rather than an explicit allow-list.`, line: "Multiple", src: hasDeny.file, val: hasDeny.users.join('\n') || 'Empty (All allowed)' };
                        return { status: 'UNABLE TO DETERMINE' };
                    }
                },
                {
                    frameworkId: "UNIX.15",
                    id: "AT-ACC-001", title: "At Access Control (at.allow/deny)", area: "Scheduled Task Access",
                    description: "The 'at' daemon allows one-time task scheduling. Like cron, restricting this via at.allow enforces the principle of least privilege.",
                    testPerformed: "Checks if 'at' is restricted via an explicit allow-list (at.allow) rather than a permissive deny-list (at.deny).", 
                    targetEvidence: "at.allow, at.deny",
                    risk: "Unrestricted 'at' access allows users to schedule unauthorized background tasks.", rec: "Implement at.allow to restrict access explicitly.",
                    check: function() {
                        let lists = State.parsedData.at_allow_deny;
                        if(!lists || lists.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let hasAllow = lists.find(l => l.file.includes('allow'));
                        let hasDeny = lists.find(l => l.file.includes('deny'));
                        
                        if (hasAllow) return { status: 'PASS', obs: `At access is explicitly restricted via allow-list.`, line: "Multiple", src: hasAllow.file, val: hasAllow.users.join('\n') || 'Empty (Only Root)' };
                        if (hasDeny) return { status: 'WARNING', obs: `At access is controlled via a permissive deny-list (at.deny) rather than an explicit allow-list.`, line: "Multiple", src: hasDeny.file, val: hasDeny.users.join('\n') || 'Empty (All allowed)' };
                        return { status: 'UNABLE TO DETERMINE' };
                    }
                },

                // --- UNIX.16 ---
                {
                    frameworkId: "UNIX.16",
                    id: "LOG-CRON-001", title: "Cron Activity Logging", area: "Logging",
                    description: "Cron logs capture the execution of scheduled tasks, which is necessary for detecting unauthorized automated persistence mechanisms.",
                    testPerformed: "Checks if the log file exists and extracts/lists cron job executions for manual review.", 
                    targetEvidence: "cron log",
                    risk: "Without cron logs, unauthorized scheduled task execution cannot be detected.", rec: "Ensure cron logging is enabled via syslog.",
                    check: function() {
                        let logs = State.parsedData.cron_log;
                        if(!logs || logs.length === 0) return { status: 'UNABLE TO DETERMINE' };
                        let log = logs[0]; 
                        if(log.events.length > 0) return { status: 'PASS', obs: `Cron log provided and contains ${log.events.length} lines of activity.`, line: "Multiple", src: log.file, val: log.events.join('\n') };
                        return { status: 'WARNING', obs: `Cron log provided but appears empty.`, line: "N/A", src: log.file, val: "0 Lines" };
                    }
                },
                {
                    frameworkId: "UNIX.16",
                    id: "LOG-PRIV-001", title: "Privileged Activity Logging (SU Log)", area: "Logging",
                    description: "The sulog captures records of users switching identities (su), which is critical for tracking privilege escalation.",
                    testPerformed: "Checks if the log file exists and extracts/lists `su` identity switching events for manual review.", 
                    targetEvidence: "sulog",
                    risk: "Without SU logs, unauthorized privilege escalation cannot be detected.", rec: "Ensure /var/adm/sulog is configured and retained.",
                    check: function() {
                        let log = State.parsedData.sulog;
                        if(!log || !log.present) return { status: 'UNABLE TO DETERMINE' };
                        if(log.events.length > 0) return { status: 'PASS', obs: `SU log provided and contains ${log.events.length} events.`, line: "Multiple", src: log.file, val: log.events.join('\n') };
                        return { status: 'WARNING', obs: `SU log provided but appears empty or lacks SU events.`, line: "N/A", src: log.file, val: "0 Events" };
                    }
                },
                {
                    frameworkId: "UNIX.16",
                    id: "LOG-AUTH-001", title: "Authentication Logging (Secure/Auth Log)", area: "Logging",
                    description: "Authentication logs (secure or auth.log) record successful and failed login attempts. These are essential for detecting brute-force attacks.",
                    testPerformed: "Checks if the log file exists and extracts/lists authentication events (success/failure) for manual review.", 
                    targetEvidence: "secure / auth.log",
                    risk: "Without authentication logs, brute force attacks cannot be detected.", rec: "Ensure syslog is capturing authpriv events.",
                    check: function() {
                        let log = State.parsedData.secure;
                        if(!log || !log.present) return { status: 'UNABLE TO DETERMINE' };
                        if(log.events.length > 0) return { status: 'PASS', obs: `Auth log provided and contains ${log.events.length} authentication events.`, line: "Multiple", src: log.file, val: log.events.join('\n') };
                        return { status: 'WARNING', obs: `Auth log provided but lacks standard authentication events.`, line: "N/A", src: log.file, val: "0 Events" };
                    }
                },
                {
                    frameworkId: "UNIX.16",
                    id: "LOG-SYS-001", title: "System Logging (Messages/Syslog)", area: "Logging",
                    description: "System logs (messages or syslog) capture kernel, service, and application events necessary for broad security monitoring and incident response.",
                    testPerformed: "Checks if the log file exists and extracts/lists general OS events for manual review.", 
                    targetEvidence: "messages / syslog",
                    risk: "Without system logs, general anomalies cannot be investigated.", rec: "Ensure syslog daemon is running and retaining logs.",
                    check: function() {
                        let log = State.parsedData.messages;
                        if(!log || !log.present) return { status: 'UNABLE TO DETERMINE' };
                        if(log.events.length > 0) return { status: 'PASS', obs: `System log provided and contains ${log.events.length} lines.`, line: "Multiple", src: log.file, val: log.events.join('\n') };
                        return { status: 'WARNING', obs: `System log provided but appears empty.`, line: "N/A", src: log.file, val: "0 Lines" };
                    }
                }
            ],
            run: function() {
                State.findings = [];
                State.untested = [];
                State.stats = { pass: 0, fail: 0, warn: 0, tested: 0 };
                
                this.rules.forEach(rule => this.evaluateRule(rule));

                UI.renderFindings();
                UI.renderDashboard();
                UI.renderMatrix(); 
            },
            
            evaluateRule: function(ruleSpec) {
                try {
                    let res = ruleSpec.check();
                    if (res.status === 'UNABLE TO DETERMINE') {
                        // No relevant evidence was uploaded for this control - track it separately
                        // so the auditor can see, in one place, exactly what was NOT tested (rather
                        // than the control silently disappearing from every count and view).
                        State.untested.push({
                            id: ruleSpec.id, title: ruleSpec.title, area: ruleSpec.area,
                            frameworkId: ruleSpec.frameworkId, targetEvidence: ruleSpec.targetEvidence || ''
                        });
                        return;
                    }
                    
                    State.stats.tested++; 
                    State.findings.push({ 
                        id: ruleSpec.id, title: ruleSpec.title, area: ruleSpec.area, 
                        status: res.status, observation: res.obs, risk: ruleSpec.risk, 
                        rec: ruleSpec.rec, line: res.line || 'N/A', src: res.src || 'N/A', val: res.val || 'N/A',
                        params: res.params || null,
                        frameworkId: ruleSpec.frameworkId 
                    });
                    
                    if(res.status === 'PASS') State.stats.pass++;
                    else if(res.status === 'FAIL') State.stats.fail++;
                    else if(res.status === 'WARNING') State.stats.warn++;
                } catch (err) {
                    console.error("Rule Execution Error on: " + ruleSpec.id, err);
                }
            }
        };



const esc = v => String(v ?? "").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
const UI={renderFileTable(){},updateOSDisplay(){},renderFindings(){},renderDashboard(){},renderMatrix(){},switchTab(id){switchTab("tab-"+id);}};
        const Exporters = {
            generatePDF: function() {
                try {
                    const { jsPDF } = window.jspdf;
                    const doc = new jsPDF();
                    const pageW = doc.internal.pageSize.getWidth();
                    let appendixQueue = [];
                    
                    doc.setFontSize(22);
                    doc.setTextColor(31, 41, 55); 
                    doc.text(Lens.results.some(r=>r.platform)?"IT ControlLens Evidence Analysis Report":"Linux/Unix Evidence Analysis Report", 14, 25);
                    doc.setFontSize(11);
                    doc.setTextColor(100, 100, 100); 
                    
                    let osDispD = `${State.os.family} (Confidence: ${State.os.confidence})`;
                    let osDispA = State.manualOS || "Not Specified";
                    doc.text(`System Detected by Tool: ${osDispD} | Identified by Auditor: ${osDispA}`, 14, 35);
                    doc.text(`Generated On: ${new Date().toLocaleString()}`, 14, 42);
                    
                    doc.setFontSize(14);
                    doc.setTextColor(79, 70, 229); 
                    doc.setFont("helvetica", "bold");
                    doc.text("Report Context & Scope Limitations", 14, 60);
                    
                    doc.setFontSize(10);
                    doc.setTextColor(50, 50, 50);
                    doc.setFont("helvetica", "normal");
                    let introText = "This report was generated by an automated, offline IT General Controls (ITGC) Evidence Analyzer. It correlates extracted parameters from system configuration files directly to standard ITGC framework objectives.\n\nRequired Manual Audit Procedures:\n- Access Appropriateness Reviews: While the tool extracts complete access populations (e.g., sudo grants, privileged groups, and interactive accounts), the auditor must independently review these populations to verify business justification and adherence to the principle of least privilege.\n- Change Management Reconciliation: The extracted software and patch baselines represent the current system state. The auditor must manually trace a sample of these installations back to approved change management records.\n- Monitoring Verification: The analyzer verifies that logging mechanisms are configured and actively capturing events. However, the auditor must obtain independent evidence that management or authorized personnel are routinely reviewing these logs.";
                    let introLines = doc.splitTextToSize(introText, pageW - 28);
                    doc.text(introLines, 14, 70);
                    let y = 70 + (introLines.length * 5) + 15;

                    doc.setFontSize(14);
                    doc.setTextColor(79, 70, 229); 
                    doc.setFont("helvetica", "bold");
                    doc.text("Executive Summary", 14, y);
                    y += 10;

                    doc.setFontSize(11);
                    doc.setTextColor(0, 0, 0); 
                    doc.setFont("helvetica", "bold");
                    doc.text(`Total Parameters Tested: ${State.stats.tested}`, 14, y); y += 6;
                    doc.setFont("helvetica", "normal");
                    doc.text(`Passed: ${State.stats.pass}  |  Failed: ${State.stats.fail}  |  Warnings: ${State.stats.warn}`, 14, y); y += 15;

                    try {
                        const chart = document.getElementById('chartResults'); if (chart) { let chartImg = chart.toDataURL('image/png', 1.0);
                        doc.addImage(chartImg, 'PNG', 14, y, 70, 70);
                        y += 80; }
                    } catch(e) { console.error("Chart image capture failed", e); }

                    let grouped = {};
                    State.findings.forEach(f => {
                        if(!grouped[f.frameworkId]) {
                            let fw = ControlFramework.find(c => c.id === f.frameworkId);
                            grouped[f.frameworkId] = { name: fw ? fw.name : "Other", items: [] };
                        }
                        grouped[f.frameworkId].items.push(f);
                    });

                    for (const [fwId, data] of Object.entries(grouped)) {
                        doc.addPage();
                        y = 20;
                        
                        doc.setFillColor(30, 41, 59); 
                        doc.rect(14, y-8, pageW - 28, 12, 'F');
                        doc.setFontSize(14);
                        doc.setTextColor(255, 255, 255); 
                        doc.setFont("helvetica", "bold");
                        doc.text(`${fwId}: ${data.name}`, 16, y);
                        y += 15;

                        data.items.forEach(f => {
                            if (y > 230) { doc.addPage(); y = 20; }
                            
                            doc.setFontSize(12); doc.setFont("helvetica", "bold"); doc.setTextColor(79, 70, 229); doc.text(`${f.id}: ${f.title}`, 14, y); y += 7;
                            doc.setFontSize(10);
                            
                            doc.setFont("helvetica", "bold"); doc.setTextColor(0,0,0); doc.text("Status: ", 14, y); doc.setFont("helvetica", "normal");
                            if(f.status === 'FAIL') doc.setTextColor(153, 27, 27);
                            else if(f.status === 'PASS') doc.setTextColor(22, 101, 52);
                            else doc.setTextColor(133, 77, 14);
                            doc.text(`${f.status}`, 35, y); doc.setTextColor(0, 0, 0); y += 6;

                            doc.setFont("helvetica", "bold"); doc.text("Evidence Source: ", 14, y); doc.setFont("helvetica", "normal"); doc.text(`${f.src} (Line: ${f.line})`, 48, y); y += 8;

                            doc.setFont("helvetica", "bold"); doc.text("Observation:", 14, y); y += 5;
                            doc.setFont("helvetica", "normal"); doc.text(doc.splitTextToSize(f.observation, 180), 14, y);
                            y += (doc.splitTextToSize(f.observation, 180).length * 5) + 3;

                            doc.setFont("helvetica", "bold"); doc.text("Extracted Accounts / Values:", 14, y); y += 5;
                            doc.setFont("helvetica", "normal");
                            
                            let valStr = String(f.val || "N/A");
                            let valuesList = valStr.split("\n"); 
                            
                            // Send to Appendix if too long
                            if (valuesList.length > 10) {
                                appendixQueue.push({ id: f.id, title: f.title, data: valuesList });
                                valuesList = valuesList.slice(0, 10);
                                valuesList.push(`... (+ ${f.val.split('\n').length - 10} more rows. See Appendix at end of document.)`);
                            }

                            valuesList.forEach(valItem => {
                                if (y > 270) { doc.addPage(); y = 20; } 
                                let valLines = doc.splitTextToSize(`•  ${valItem}`, 175);
                                doc.text(valLines, 20, y);
                                y += (valLines.length * 5);
                            });
                            y += 5;

                            if (y > 250) { doc.addPage(); y = 20; }
                            doc.setFont("helvetica", "bold"); doc.text("Risk:", 14, y); y += 5;
                            doc.setFont("helvetica", "normal"); doc.text(doc.splitTextToSize(f.risk, 180), 14, y);
                            y += (doc.splitTextToSize(f.risk, 180).length * 5) + 4;

                            if (y > 250) { doc.addPage(); y = 20; }
                            doc.setFont("helvetica", "bold"); doc.text("Recommendation:", 14, y); y += 5;
                            doc.setFont("helvetica", "normal"); doc.text(doc.splitTextToSize(f.rec, 180), 14, y);
                            y += (doc.splitTextToSize(f.rec, 180).length * 5) + 8;

                            if (y > 240) { doc.addPage(); y = 20; }
                            doc.setFont("helvetica", "bold"); doc.setTextColor(100,100,100); 
                            doc.text("Auditor Notes:", 14, y); 
                            doc.line(42, y+1, 196, y+1); 
                            y += 10;
                            doc.text("Management Response:", 14, y);
                            doc.line(57, y+1, 196, y+1);
                            y += 15;
                            doc.setTextColor(0,0,0);
                        });
                    }

                    // Render Appendix Pages
                    if (appendixQueue.length > 0) {
                        doc.addPage();
                        y = 20;
                        doc.setFillColor(30, 41, 59); 
                        doc.rect(14, y-8, pageW - 28, 12, 'F');
                        doc.setFontSize(14);
                        doc.setTextColor(255, 255, 255); 
                        doc.setFont("helvetica", "bold");
                        doc.text("Appendix: Full Evidence Extracts", 16, y);
                        y += 15;

                        appendixQueue.forEach(app => {
                            if (y > 250) { doc.addPage(); y = 20; }
                            doc.setFontSize(12); doc.setFont("helvetica", "bold"); doc.setTextColor(79, 70, 229); 
                            doc.text(`${app.id}: ${app.title}`, 14, y); y += 8;
                            doc.setFontSize(8); doc.setTextColor(50, 50, 50); doc.setFont("helvetica", "normal");
                            
                            app.data.forEach(line => {
                                if (y > 280) { doc.addPage(); y = 20; }
                                let pLines = doc.splitTextToSize(line, 180);
                                doc.text(pLines, 14, y);
                                y += (pLines.length * 4);
                            });
                            y += 10;
                        });
                    }

                    // Footer with page numbers + generation timestamp on every page - standard
                    // expectation for an audit workpaper deliverable.
                    const pageCount = doc.internal.getNumberOfPages();
                    const pageH = doc.internal.pageSize.getHeight();
                    for (let p = 1; p <= pageCount; p++) {
                        doc.setPage(p);
                        doc.setFontSize(8);
                        doc.setTextColor(150, 150, 150);
                        doc.setFont("helvetica", "normal");
                        doc.text(`Generated ${new Date().toLocaleDateString()}  |  ${Lens.results.some(r=>r.platform)?'IT ControlLens':'Linux/Unix Evidence Analyzer'}`, 14, pageH - 8);
                        doc.text(`Page ${p} of ${pageCount}`, pageW - 30, pageH - 8);
                    }

                    doc.save('ITGC_Audit_Report.pdf');
                } catch(err) { alert("PDF Generation Failed: " + err.message); }
            },

            generateExcel: function() {
                try {
                    const wb = XLSX.utils.book_new();
                    let appendixQueue = [];
                    
                    const applyStyle = (ws, r, c, styleObj) => {
                        let cellRef = XLSX.utils.encode_cell({c: c, r: r});
                        if(!ws[cellRef]) ws[cellRef] = {t: 's', v: ''};
                        ws[cellRef].s = styleObj;
                    };

                    // CSV/Formula-Injection guard: any cell value that could originate from parsed
                    // evidence (usernames, GECOS fields, sudoers/log lines, filenames) is written
                    // verbatim into the workbook by aoa_to_sheet. If such a value starts with
                    // =, +, -, or @, Excel/Sheets will interpret it as a formula on open. Prefix
                    // with a leading apostrophe to force it to be treated as a literal string.
                    // Numbers are passed through untouched.
                    const sanitizeCell = (v) => {
                        if (typeof v !== 'string') return v;
                        return /^[\s\u0000-\u001f]*[=+\-@]/.test(v) ? "'" + v : v;
                    };
                    const sanitizeRow = (row) => row.map(sanitizeCell);

                    const styleHeader = { font: { bold: true, color: { rgb: "FFFFFF" } }, fill: { fgColor: { rgb: "1E2E52" } }, alignment: { vertical: "center", wrapText: true } };
                    const stylePass = { font: { bold: true, color: { rgb: "166534" } }, fill: { fgColor: { rgb: "DCFCE3" } } };
                    const styleFail = { font: { bold: true, color: { rgb: "991B1B" } }, fill: { fgColor: { rgb: "FEE2E2" } } };
                    const styleWarn = { font: { bold: true, color: { rgb: "854D0E" } }, fill: { fgColor: { rgb: "FEF9C3" } } };
                    const styleWrap = { alignment: { vertical: "top", wrapText: true } };

                    let instData = [
                        [Lens.results.some(r=>r.platform)?"IT ControlLens Evidence Analysis - Instructions & Context":"Linux/Unix Evidence Analysis - Instructions & Context"], [],
                        ["This report was generated by an automated, offline IT General Controls (ITGC) Evidence Analyzer."],
                        ["It correlates extracted parameters from system configuration files directly to standard ITGC framework objectives."],
                        [], ["IMPORTANT AUDITOR CAVEATS:"],
                        ["Access Appropriateness Reviews", "While the tool extracts complete access populations (e.g., sudo grants, privileged groups, and interactive accounts), the auditor must independently review these populations to verify business justification and adherence to the principle of least privilege."],
                        ["Change Management Reconciliation", "The extracted software and patch baselines represent the current system state. The auditor must manually trace a sample of these installations back to approved change management records."],
                        ["Monitoring Verification", "The analyzer verifies that logging mechanisms are configured and actively capturing events. However, the auditor must obtain independent evidence that management or authorized personnel are routinely reviewing these logs."]
                    ];
                    let wsInst = XLSX.utils.aoa_to_sheet(instData);
                    wsInst['!cols'] = [{wch: 35}, {wch: 100}];
                    applyStyle(wsInst, 0, 0, { font: { bold: true, sz: 16, color: { rgb: "1E2E52" } } });
                    applyStyle(wsInst, 4, 0, { font: { bold: true, color: { rgb: "991B1B" } } });
                    
                    for (let r=5; r<=7; r++) {
                        applyStyle(wsInst, r, 0, { font: { bold: true }, alignment: { vertical: "top", wrapText: true }});
                        applyStyle(wsInst, r, 1, styleWrap);
                    }
                    XLSX.utils.book_append_sheet(wb, wsInst, "Instructions");

                    let osDispD = `${State.os.family} (Confidence: ${State.os.confidence})`;
                    let osDispA = State.manualOS || "Not Specified";

                    let sumData = [
                        ["ITGC Audit Analysis Dashboard"], [],
                        ["System Detected by the Tool", osDispD], 
                        ["System Identified by the Auditor", osDispA], [],
                        ["Total Parameters Tested", State.stats.tested], 
                        ["Parameters Passed", State.stats.pass], 
                        ["Parameters Failed", State.stats.fail], 
                        ["Warnings / Review Required", State.stats.warn]
                    ];
                    let wsSum = XLSX.utils.aoa_to_sheet(sumData);
                    wsSum['!cols'] = [{wch: 35}, {wch: 40}];
                    applyStyle(wsSum, 0, 0, { font: { bold: true, sz: 16, color: { rgb: "FFFFFF" } }, fill: { fgColor: { rgb: "4F46E5" } } });
                    applyStyle(wsSum, 2, 0, { font: { bold: true } });
                    applyStyle(wsSum, 3, 0, { font: { bold: true } });
                    applyStyle(wsSum, 5, 0, { font: { bold: true } });
                    applyStyle(wsSum, 6, 0, { font: { bold: true } }); applyStyle(wsSum, 6, 1, { font: { bold: true, color: {rgb: "166534"} } });
                    applyStyle(wsSum, 7, 0, { font: { bold: true } }); applyStyle(wsSum, 7, 1, { font: { bold: true, color: {rgb: "991B1B"} } });
                    applyStyle(wsSum, 8, 0, { font: { bold: true } }); applyStyle(wsSum, 8, 1, { font: { bold: true, color: {rgb: "854D0E"} } });
                    XLSX.utils.book_append_sheet(wb, wsSum, "Dashboard Summary");

                    let groupedFindings = {};
                    State.findings.forEach(f => {
                        if(!groupedFindings[f.frameworkId]) {
                            let fw = ControlFramework.find(c => c.id === f.frameworkId);
                            groupedFindings[f.frameworkId] = { name: fw ? fw.name : "Other", desc: fw ? fw.desc : "", items: [] };
                        }
                        groupedFindings[f.frameworkId].items.push(f);
                    });

                    for (const [fwId, data] of Object.entries(groupedFindings)) {
                        let sheetData = [
                            [`Control ID: ${fwId}`], 
                            [`Control Name: ${data.name}`],
                            [`Description: ${data.desc}`],
                            [],
                            ["Test ID", "Test Performed", "Status", "Source File", "Observation", "Extracted Details", "Risk", "Recommendation", "Auditor Notes / WP Ref", "Management Response"]
                        ];

                        let startRow = 5; 
                        
                        data.items.forEach((f, idx) => {
                            let valStr = String(f.val || "N/A"); 
                            let valArr = valStr.split("\n");
                            let displayVal = valStr;
                            
                            if (valArr.length > 10) {
                                appendixQueue.push({ id: f.id, title: f.title, data: valStr });
                                displayVal = valArr.slice(0, 10).join("\n") + `\n... (+ ${valArr.length - 10} more rows. See Appendix sheet for full details.)`;
                            }
                            
                            sheetData.push(sanitizeRow([
                                f.id, f.title, f.status, `${f.src} (Line: ${f.line})`, f.observation, displayVal, f.risk, f.rec, "", ""
                            ]));
                        });

                        let ws = XLSX.utils.aoa_to_sheet(sheetData);
                        
                        ws['!cols'] = [
                            {wch: 15}, {wch: 25}, {wch: 12}, {wch: 25}, {wch: 40}, {wch: 50}, {wch: 40}, {wch: 40}, {wch: 30}, {wch: 30}
                        ];

                        applyStyle(ws, 0, 0, { font: { bold: true, sz: 14, color: {rgb: "FFFFFF"} }, fill: { fgColor: {rgb: "4F46E5"} } });
                        applyStyle(ws, 1, 0, { font: { bold: true } });
                        applyStyle(ws, 2, 0, { font: { italic: true }, alignment: { wrapText: true } }); 
                        ws['!rows'] = [];
                        ws['!rows'][2] = {hpt: 50}; 

                        for(let i=0; i<10; i++) {
                            applyStyle(ws, 4, i, styleHeader);
                        }

                        data.items.forEach((f, idx) => {
                            let r = startRow + idx;
                            for(let c=0; c<10; c++) applyStyle(ws, r, c, styleWrap); 
                            
                            if(f.status === 'PASS') applyStyle(ws, r, 2, stylePass);
                            else if(f.status === 'FAIL') applyStyle(ws, r, 2, styleFail);
                            else if(f.status === 'WARNING') applyStyle(ws, r, 2, styleWarn);
                        });

                        let safeSheetName = fwId.substring(0, 31).replace(/[\\\/\?\*\[\]\:]/g, '');
                        XLSX.utils.book_append_sheet(wb, ws, safeSheetName);
                    }

                    if (appendixQueue.length > 0) {
                        let appData = [["Test ID", "Test Title", "Full Evidence Extract"]];
                        appendixQueue.forEach(app => {
                            appData.push(sanitizeRow([app.id, app.title, app.data]));
                        });
                        let wsApp = XLSX.utils.aoa_to_sheet(appData);
                        wsApp['!cols'] = [{wch: 15}, {wch: 30}, {wch: 100}];
                        applyStyle(wsApp, 0, 0, styleHeader);
                        applyStyle(wsApp, 0, 1, styleHeader);
                        applyStyle(wsApp, 0, 2, styleHeader);
                        for(let i=1; i<appData.length; i++) {
                            applyStyle(wsApp, i, 0, styleWrap);
                            applyStyle(wsApp, i, 1, styleWrap);
                            applyStyle(wsApp, i, 2, styleWrap);
                        }
                        XLSX.utils.book_append_sheet(wb, wsApp, "Appendix");
                    }
                    
                    XLSX.writeFile(wb, "ITGC_Audit_Report.xlsx");
                } catch(err) { alert("Excel Generation Failed: " + err.message); }
            }
        };

        // Lightweight regression checks for the splitter. These do not alter uploaded evidence.

const CollectionCatalog={"Linux_RHEL": {"label": "Linux \u2014 RHEL / Rocky / Alma / Oracle Linux", "os": "Linux", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "os-release", "title": "Distribution", "type": "Supporting evidence", "command": "cat /etc/os-release", "note": ""}, {"key": "shadow", "title": "Password state and ageing (hashes removed)", "type": "Shadow / Passwords", "command": "awk -F: 'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}' /etc/shadow", "note": "Requires permission to read shadow. No password hashes are written; empty/locked states and ageing fields are retained."}, {"key": "login.defs", "title": "Default account ageing", "type": "Login Defs", "command": "cat /etc/login.defs", "note": ""}, {"key": "pwquality.conf", "title": "Password quality defaults", "type": "PWQuality Config", "command": "cat /etc/security/pwquality.conf", "note": ""}, {"key": "faillock.conf", "title": "Lockout defaults", "type": "Faillock Config", "command": "cat /etc/security/faillock.conf", "note": ""}, {"key": "pwhistory.conf", "title": "Password history defaults", "type": "Supporting evidence", "command": "cat /etc/security/pwhistory.conf", "note": ""}, {"key": "authselect", "title": "Authentication profile", "type": "Supporting evidence", "command": "authselect current", "note": ""}, {"key": "securetty", "title": "Root terminal restrictions", "type": "Securetty", "command": "cat /etc/securetty", "note": ""}, {"key": "cron.allow", "title": "Cron allow list", "type": "Cron Access Control", "command": "cat /etc/cron.allow", "note": ""}, {"key": "cron.deny", "title": "Cron deny list", "type": "Cron Access Control", "command": "cat /etc/cron.deny", "note": ""}, {"key": "at.allow", "title": "At allow list", "type": "At Access Control", "command": "cat /etc/at.allow", "note": ""}, {"key": "at.deny", "title": "At deny list", "type": "At Access Control", "command": "cat /etc/at.deny", "note": ""}, {"key": "secure", "title": "Authentication log sample", "type": "Auth Log", "command": "tail -n 2000 /var/log/secure", "note": ""}, {"key": "auth.log", "title": "Authentication log sample (Debian)", "type": "Auth Log", "command": "tail -n 2000 /var/log/auth.log", "note": ""}, {"key": "messages", "title": "System log sample", "type": "System Log", "command": "tail -n 2000 /var/log/messages", "note": ""}, {"key": "cron.log", "title": "Cron log sample", "type": "Cron Log", "command": "tail -n 2000 /var/log/cron", "note": ""}, {"key": "audit_rules", "title": "Kernel audit rules", "type": "Supporting evidence", "command": "auditctl -l", "note": ""}, {"key": "journal_auth", "title": "Journal SSH sample", "type": "Supporting evidence", "command": "journalctl -u sshd -n 2000 --no-pager", "note": ""}, {"key": "pam_system-auth", "title": "PAM system-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/system-auth", "note": ""}, {"key": "pam_password-auth", "title": "PAM password-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/password-auth", "note": ""}, {"key": "pam_common-auth", "title": "PAM common-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-auth", "note": ""}, {"key": "pam_common-account", "title": "PAM common-account", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-account", "note": ""}, {"key": "pam_common-password", "title": "PAM common-password", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-password", "note": ""}, {"key": "pam_common-session", "title": "PAM common-session", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-session", "note": ""}, {"key": "pam_sshd", "title": "PAM sshd", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sshd", "note": ""}, {"key": "pam_sudo", "title": "PAM sudo", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sudo", "note": ""}, {"key": "pam_login", "title": "PAM login", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/login", "note": ""}, {"key": "rpm_qa", "title": "RPM installed packages", "type": "Software Patches (rpm)", "command": "rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{INSTALLTIME:date}\\n'", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"Linux\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun os-release 'Supporting evidence' Distribution sh -c 'cat /etc/os-release'\nrun shadow 'Shadow / Passwords' 'Password state and ageing (hashes removed)' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}'\"'\"' /etc/shadow'\nrun login.defs 'Login Defs' 'Default account ageing' sh -c 'cat /etc/login.defs'\nrun pwquality.conf 'PWQuality Config' 'Password quality defaults' sh -c 'cat /etc/security/pwquality.conf'\nrun faillock.conf 'Faillock Config' 'Lockout defaults' sh -c 'cat /etc/security/faillock.conf'\nrun pwhistory.conf 'Supporting evidence' 'Password history defaults' sh -c 'cat /etc/security/pwhistory.conf'\nrun authselect 'Supporting evidence' 'Authentication profile' sh -c 'authselect current'\nrun securetty Securetty 'Root terminal restrictions' sh -c 'cat /etc/securetty'\nrun cron.allow 'Cron Access Control' 'Cron allow list' sh -c 'cat /etc/cron.allow'\nrun cron.deny 'Cron Access Control' 'Cron deny list' sh -c 'cat /etc/cron.deny'\nrun at.allow 'At Access Control' 'At allow list' sh -c 'cat /etc/at.allow'\nrun at.deny 'At Access Control' 'At deny list' sh -c 'cat /etc/at.deny'\nrun secure 'Auth Log' 'Authentication log sample' sh -c 'tail -n 2000 /var/log/secure'\nrun auth.log 'Auth Log' 'Authentication log sample (Debian)' sh -c 'tail -n 2000 /var/log/auth.log'\nrun messages 'System Log' 'System log sample' sh -c 'tail -n 2000 /var/log/messages'\nrun cron.log 'Cron Log' 'Cron log sample' sh -c 'tail -n 2000 /var/log/cron'\nrun audit_rules 'Supporting evidence' 'Kernel audit rules' sh -c 'auditctl -l'\nrun journal_auth 'Supporting evidence' 'Journal SSH sample' sh -c 'journalctl -u sshd -n 2000 --no-pager'\nrun pam_system-auth 'PAM Config (pam.d)' 'PAM system-auth' sh -c 'cat /etc/pam.d/system-auth'\nrun pam_password-auth 'PAM Config (pam.d)' 'PAM password-auth' sh -c 'cat /etc/pam.d/password-auth'\nrun pam_common-auth 'PAM Config (pam.d)' 'PAM common-auth' sh -c 'cat /etc/pam.d/common-auth'\nrun pam_common-account 'PAM Config (pam.d)' 'PAM common-account' sh -c 'cat /etc/pam.d/common-account'\nrun pam_common-password 'PAM Config (pam.d)' 'PAM common-password' sh -c 'cat /etc/pam.d/common-password'\nrun pam_common-session 'PAM Config (pam.d)' 'PAM common-session' sh -c 'cat /etc/pam.d/common-session'\nrun pam_sshd 'PAM Config (pam.d)' 'PAM sshd' sh -c 'cat /etc/pam.d/sshd'\nrun pam_sudo 'PAM Config (pam.d)' 'PAM sudo' sh -c 'cat /etc/pam.d/sudo'\nrun pam_login 'PAM Config (pam.d)' 'PAM login' sh -c 'cat /etc/pam.d/login'\nrun rpm_qa 'Software Patches (rpm)' 'RPM installed packages' sh -c 'rpm -qa --qf '\"'\"'%{NAME} %{VERSION}-%{RELEASE} %{INSTALLTIME:date}\\n'\"'\"''\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}, "Linux_Debian": {"label": "Linux \u2014 Ubuntu / Debian", "os": "Linux", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "os-release", "title": "Distribution", "type": "Supporting evidence", "command": "cat /etc/os-release", "note": ""}, {"key": "shadow", "title": "Password state and ageing (hashes removed)", "type": "Shadow / Passwords", "command": "awk -F: 'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}' /etc/shadow", "note": "Requires permission to read shadow. No password hashes are written; empty/locked states and ageing fields are retained."}, {"key": "login.defs", "title": "Default account ageing", "type": "Login Defs", "command": "cat /etc/login.defs", "note": ""}, {"key": "pwquality.conf", "title": "Password quality defaults", "type": "PWQuality Config", "command": "cat /etc/security/pwquality.conf", "note": ""}, {"key": "faillock.conf", "title": "Lockout defaults", "type": "Faillock Config", "command": "cat /etc/security/faillock.conf", "note": ""}, {"key": "pwhistory.conf", "title": "Password history defaults", "type": "Supporting evidence", "command": "cat /etc/security/pwhistory.conf", "note": ""}, {"key": "authselect", "title": "Authentication profile", "type": "Supporting evidence", "command": "authselect current", "note": ""}, {"key": "securetty", "title": "Root terminal restrictions", "type": "Securetty", "command": "cat /etc/securetty", "note": ""}, {"key": "cron.allow", "title": "Cron allow list", "type": "Cron Access Control", "command": "cat /etc/cron.allow", "note": ""}, {"key": "cron.deny", "title": "Cron deny list", "type": "Cron Access Control", "command": "cat /etc/cron.deny", "note": ""}, {"key": "at.allow", "title": "At allow list", "type": "At Access Control", "command": "cat /etc/at.allow", "note": ""}, {"key": "at.deny", "title": "At deny list", "type": "At Access Control", "command": "cat /etc/at.deny", "note": ""}, {"key": "secure", "title": "Authentication log sample", "type": "Auth Log", "command": "tail -n 2000 /var/log/secure", "note": ""}, {"key": "auth.log", "title": "Authentication log sample (Debian)", "type": "Auth Log", "command": "tail -n 2000 /var/log/auth.log", "note": ""}, {"key": "messages", "title": "System log sample", "type": "System Log", "command": "tail -n 2000 /var/log/messages", "note": ""}, {"key": "cron.log", "title": "Cron log sample", "type": "Cron Log", "command": "tail -n 2000 /var/log/cron", "note": ""}, {"key": "audit_rules", "title": "Kernel audit rules", "type": "Supporting evidence", "command": "auditctl -l", "note": ""}, {"key": "journal_auth", "title": "Journal SSH sample", "type": "Supporting evidence", "command": "journalctl -u sshd -n 2000 --no-pager", "note": ""}, {"key": "pam_system-auth", "title": "PAM system-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/system-auth", "note": ""}, {"key": "pam_password-auth", "title": "PAM password-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/password-auth", "note": ""}, {"key": "pam_common-auth", "title": "PAM common-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-auth", "note": ""}, {"key": "pam_common-account", "title": "PAM common-account", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-account", "note": ""}, {"key": "pam_common-password", "title": "PAM common-password", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-password", "note": ""}, {"key": "pam_common-session", "title": "PAM common-session", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-session", "note": ""}, {"key": "pam_sshd", "title": "PAM sshd", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sshd", "note": ""}, {"key": "pam_sudo", "title": "PAM sudo", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sudo", "note": ""}, {"key": "pam_login", "title": "PAM login", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/login", "note": ""}, {"key": "dpkg", "title": "Debian installed packages", "type": "Supporting evidence", "command": "dpkg-query -W -f='${Package} ${Version} ${Status}\\n'", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"Linux\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun os-release 'Supporting evidence' Distribution sh -c 'cat /etc/os-release'\nrun shadow 'Shadow / Passwords' 'Password state and ageing (hashes removed)' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}'\"'\"' /etc/shadow'\nrun login.defs 'Login Defs' 'Default account ageing' sh -c 'cat /etc/login.defs'\nrun pwquality.conf 'PWQuality Config' 'Password quality defaults' sh -c 'cat /etc/security/pwquality.conf'\nrun faillock.conf 'Faillock Config' 'Lockout defaults' sh -c 'cat /etc/security/faillock.conf'\nrun pwhistory.conf 'Supporting evidence' 'Password history defaults' sh -c 'cat /etc/security/pwhistory.conf'\nrun authselect 'Supporting evidence' 'Authentication profile' sh -c 'authselect current'\nrun securetty Securetty 'Root terminal restrictions' sh -c 'cat /etc/securetty'\nrun cron.allow 'Cron Access Control' 'Cron allow list' sh -c 'cat /etc/cron.allow'\nrun cron.deny 'Cron Access Control' 'Cron deny list' sh -c 'cat /etc/cron.deny'\nrun at.allow 'At Access Control' 'At allow list' sh -c 'cat /etc/at.allow'\nrun at.deny 'At Access Control' 'At deny list' sh -c 'cat /etc/at.deny'\nrun secure 'Auth Log' 'Authentication log sample' sh -c 'tail -n 2000 /var/log/secure'\nrun auth.log 'Auth Log' 'Authentication log sample (Debian)' sh -c 'tail -n 2000 /var/log/auth.log'\nrun messages 'System Log' 'System log sample' sh -c 'tail -n 2000 /var/log/messages'\nrun cron.log 'Cron Log' 'Cron log sample' sh -c 'tail -n 2000 /var/log/cron'\nrun audit_rules 'Supporting evidence' 'Kernel audit rules' sh -c 'auditctl -l'\nrun journal_auth 'Supporting evidence' 'Journal SSH sample' sh -c 'journalctl -u sshd -n 2000 --no-pager'\nrun pam_system-auth 'PAM Config (pam.d)' 'PAM system-auth' sh -c 'cat /etc/pam.d/system-auth'\nrun pam_password-auth 'PAM Config (pam.d)' 'PAM password-auth' sh -c 'cat /etc/pam.d/password-auth'\nrun pam_common-auth 'PAM Config (pam.d)' 'PAM common-auth' sh -c 'cat /etc/pam.d/common-auth'\nrun pam_common-account 'PAM Config (pam.d)' 'PAM common-account' sh -c 'cat /etc/pam.d/common-account'\nrun pam_common-password 'PAM Config (pam.d)' 'PAM common-password' sh -c 'cat /etc/pam.d/common-password'\nrun pam_common-session 'PAM Config (pam.d)' 'PAM common-session' sh -c 'cat /etc/pam.d/common-session'\nrun pam_sshd 'PAM Config (pam.d)' 'PAM sshd' sh -c 'cat /etc/pam.d/sshd'\nrun pam_sudo 'PAM Config (pam.d)' 'PAM sudo' sh -c 'cat /etc/pam.d/sudo'\nrun pam_login 'PAM Config (pam.d)' 'PAM login' sh -c 'cat /etc/pam.d/login'\nrun dpkg 'Supporting evidence' 'Debian installed packages' sh -c 'dpkg-query -W -f='\"'\"'${Package} ${Version} ${Status}\\n'\"'\"''\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}, "Linux_SUSE": {"label": "Linux \u2014 SUSE / openSUSE", "os": "Linux", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "os-release", "title": "Distribution", "type": "Supporting evidence", "command": "cat /etc/os-release", "note": ""}, {"key": "shadow", "title": "Password state and ageing (hashes removed)", "type": "Shadow / Passwords", "command": "awk -F: 'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}' /etc/shadow", "note": "Requires permission to read shadow. No password hashes are written; empty/locked states and ageing fields are retained."}, {"key": "login.defs", "title": "Default account ageing", "type": "Login Defs", "command": "cat /etc/login.defs", "note": ""}, {"key": "pwquality.conf", "title": "Password quality defaults", "type": "PWQuality Config", "command": "cat /etc/security/pwquality.conf", "note": ""}, {"key": "faillock.conf", "title": "Lockout defaults", "type": "Faillock Config", "command": "cat /etc/security/faillock.conf", "note": ""}, {"key": "pwhistory.conf", "title": "Password history defaults", "type": "Supporting evidence", "command": "cat /etc/security/pwhistory.conf", "note": ""}, {"key": "authselect", "title": "Authentication profile", "type": "Supporting evidence", "command": "authselect current", "note": ""}, {"key": "securetty", "title": "Root terminal restrictions", "type": "Securetty", "command": "cat /etc/securetty", "note": ""}, {"key": "cron.allow", "title": "Cron allow list", "type": "Cron Access Control", "command": "cat /etc/cron.allow", "note": ""}, {"key": "cron.deny", "title": "Cron deny list", "type": "Cron Access Control", "command": "cat /etc/cron.deny", "note": ""}, {"key": "at.allow", "title": "At allow list", "type": "At Access Control", "command": "cat /etc/at.allow", "note": ""}, {"key": "at.deny", "title": "At deny list", "type": "At Access Control", "command": "cat /etc/at.deny", "note": ""}, {"key": "secure", "title": "Authentication log sample", "type": "Auth Log", "command": "tail -n 2000 /var/log/secure", "note": ""}, {"key": "auth.log", "title": "Authentication log sample (Debian)", "type": "Auth Log", "command": "tail -n 2000 /var/log/auth.log", "note": ""}, {"key": "messages", "title": "System log sample", "type": "System Log", "command": "tail -n 2000 /var/log/messages", "note": ""}, {"key": "cron.log", "title": "Cron log sample", "type": "Cron Log", "command": "tail -n 2000 /var/log/cron", "note": ""}, {"key": "audit_rules", "title": "Kernel audit rules", "type": "Supporting evidence", "command": "auditctl -l", "note": ""}, {"key": "journal_auth", "title": "Journal SSH sample", "type": "Supporting evidence", "command": "journalctl -u sshd -n 2000 --no-pager", "note": ""}, {"key": "pam_system-auth", "title": "PAM system-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/system-auth", "note": ""}, {"key": "pam_password-auth", "title": "PAM password-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/password-auth", "note": ""}, {"key": "pam_common-auth", "title": "PAM common-auth", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-auth", "note": ""}, {"key": "pam_common-account", "title": "PAM common-account", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-account", "note": ""}, {"key": "pam_common-password", "title": "PAM common-password", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-password", "note": ""}, {"key": "pam_common-session", "title": "PAM common-session", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/common-session", "note": ""}, {"key": "pam_sshd", "title": "PAM sshd", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sshd", "note": ""}, {"key": "pam_sudo", "title": "PAM sudo", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/sudo", "note": ""}, {"key": "pam_login", "title": "PAM login", "type": "PAM Config (pam.d)", "command": "cat /etc/pam.d/login", "note": ""}, {"key": "rpm_qa", "title": "RPM installed packages", "type": "Software Patches (rpm)", "command": "rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE} %{INSTALLTIME:date}\\n'", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"Linux\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun os-release 'Supporting evidence' Distribution sh -c 'cat /etc/os-release'\nrun shadow 'Shadow / Passwords' 'Password state and ageing (hashes removed)' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}'\"'\"' /etc/shadow'\nrun login.defs 'Login Defs' 'Default account ageing' sh -c 'cat /etc/login.defs'\nrun pwquality.conf 'PWQuality Config' 'Password quality defaults' sh -c 'cat /etc/security/pwquality.conf'\nrun faillock.conf 'Faillock Config' 'Lockout defaults' sh -c 'cat /etc/security/faillock.conf'\nrun pwhistory.conf 'Supporting evidence' 'Password history defaults' sh -c 'cat /etc/security/pwhistory.conf'\nrun authselect 'Supporting evidence' 'Authentication profile' sh -c 'authselect current'\nrun securetty Securetty 'Root terminal restrictions' sh -c 'cat /etc/securetty'\nrun cron.allow 'Cron Access Control' 'Cron allow list' sh -c 'cat /etc/cron.allow'\nrun cron.deny 'Cron Access Control' 'Cron deny list' sh -c 'cat /etc/cron.deny'\nrun at.allow 'At Access Control' 'At allow list' sh -c 'cat /etc/at.allow'\nrun at.deny 'At Access Control' 'At deny list' sh -c 'cat /etc/at.deny'\nrun secure 'Auth Log' 'Authentication log sample' sh -c 'tail -n 2000 /var/log/secure'\nrun auth.log 'Auth Log' 'Authentication log sample (Debian)' sh -c 'tail -n 2000 /var/log/auth.log'\nrun messages 'System Log' 'System log sample' sh -c 'tail -n 2000 /var/log/messages'\nrun cron.log 'Cron Log' 'Cron log sample' sh -c 'tail -n 2000 /var/log/cron'\nrun audit_rules 'Supporting evidence' 'Kernel audit rules' sh -c 'auditctl -l'\nrun journal_auth 'Supporting evidence' 'Journal SSH sample' sh -c 'journalctl -u sshd -n 2000 --no-pager'\nrun pam_system-auth 'PAM Config (pam.d)' 'PAM system-auth' sh -c 'cat /etc/pam.d/system-auth'\nrun pam_password-auth 'PAM Config (pam.d)' 'PAM password-auth' sh -c 'cat /etc/pam.d/password-auth'\nrun pam_common-auth 'PAM Config (pam.d)' 'PAM common-auth' sh -c 'cat /etc/pam.d/common-auth'\nrun pam_common-account 'PAM Config (pam.d)' 'PAM common-account' sh -c 'cat /etc/pam.d/common-account'\nrun pam_common-password 'PAM Config (pam.d)' 'PAM common-password' sh -c 'cat /etc/pam.d/common-password'\nrun pam_common-session 'PAM Config (pam.d)' 'PAM common-session' sh -c 'cat /etc/pam.d/common-session'\nrun pam_sshd 'PAM Config (pam.d)' 'PAM sshd' sh -c 'cat /etc/pam.d/sshd'\nrun pam_sudo 'PAM Config (pam.d)' 'PAM sudo' sh -c 'cat /etc/pam.d/sudo'\nrun pam_login 'PAM Config (pam.d)' 'PAM login' sh -c 'cat /etc/pam.d/login'\nrun rpm_qa 'Software Patches (rpm)' 'RPM installed packages' sh -c 'rpm -qa --qf '\"'\"'%{NAME} %{VERSION}-%{RELEASE} %{INSTALLTIME:date}\\n'\"'\"''\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}, "AIX": {"label": "IBM AIX 7.x (legacy versions: verify command availability)", "os": "AIX", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "oslevel", "title": "AIX service level", "type": "Supporting evidence", "command": "oslevel -s", "note": ""}, {"key": "security_user", "title": "AIX default and user overrides", "type": "AIX Security User", "command": "cat /etc/security/user", "note": ""}, {"key": "aix_effective_users", "title": "AIX resolved account policy", "type": "AIX Effective Users", "command": "lsuser -f -a id pgrp groups home shell account_locked login su rlogin minlen maxage minage histsize loginretries ALL", "note": "Uses stanza output. Effective values are reviewed per account; includes directory users visible to lsuser."}, {"key": "security_passwd", "title": "AIX password state (hashes removed)", "type": "AIX Security Passwd", "command": "awk '/^[ \t]*password[ \t]*=/ {sub(/=.*/,\"= REDACTED\")} {print}' /etc/security/passwd", "note": ""}, {"key": "security_lastlog", "title": "AIX login activity", "type": "Supporting evidence", "command": "cat /etc/security/lastlog", "note": ""}, {"key": "security_login.cfg", "title": "AIX login defaults", "type": "Supporting evidence", "command": "cat /etc/security/login.cfg", "note": ""}, {"key": "lslpp", "title": "AIX installed filesets", "type": "Software Patches (lslpp)", "command": "lslpp -L all", "note": ""}, {"key": "emgr", "title": "AIX interim fixes", "type": "Supporting evidence", "command": "emgr -l", "note": ""}, {"key": "audit_config", "title": "AIX audit configuration", "type": "Supporting evidence", "command": "cat /etc/security/audit/config", "note": ""}, {"key": "cron.allow", "title": "Cron allow list", "type": "Cron Access Control", "command": "cat /var/adm/cron/cron.allow", "note": ""}, {"key": "cron.deny", "title": "Cron deny list", "type": "Cron Access Control", "command": "cat /var/adm/cron/cron.deny", "note": ""}, {"key": "at.allow", "title": "At allow list", "type": "At Access Control", "command": "cat /var/adm/cron/at.allow", "note": ""}, {"key": "at.deny", "title": "At deny list", "type": "At Access Control", "command": "cat /var/adm/cron/at.deny", "note": ""}, {"key": "sulog", "title": "SU activity sample", "type": "SU Log", "command": "tail -n 2000 /var/adm/sulog", "note": ""}, {"key": "cron.log", "title": "Cron activity sample", "type": "Cron Log", "command": "tail -n 2000 /var/adm/cron/log", "note": ""}, {"key": "syslog.conf", "title": "Logging destinations", "type": "Supporting evidence", "command": "cat /etc/syslog.conf", "note": ""}, {"key": "prtconf", "title": "Hardware inventory", "type": "Supporting evidence", "command": "prtconf", "note": ""}, {"key": "lparstat", "title": "LPAR inventory", "type": "Supporting evidence", "command": "lparstat -i", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"AIX\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun oslevel 'Supporting evidence' 'AIX service level' sh -c 'oslevel -s'\nrun security_user 'AIX Security User' 'AIX default and user overrides' sh -c 'cat /etc/security/user'\nrun aix_effective_users 'AIX Effective Users' 'AIX resolved account policy' sh -c 'lsuser -f -a id pgrp groups home shell account_locked login su rlogin minlen maxage minage histsize loginretries ALL'\nrun security_passwd 'AIX Security Passwd' 'AIX password state (hashes removed)' sh -c 'awk '\"'\"'/^[ \t]*password[ \t]*=/ {sub(/=.*/,\"= REDACTED\")} {print}'\"'\"' /etc/security/passwd'\nrun security_lastlog 'Supporting evidence' 'AIX login activity' sh -c 'cat /etc/security/lastlog'\nrun security_login.cfg 'Supporting evidence' 'AIX login defaults' sh -c 'cat /etc/security/login.cfg'\nrun lslpp 'Software Patches (lslpp)' 'AIX installed filesets' sh -c 'lslpp -L all'\nrun emgr 'Supporting evidence' 'AIX interim fixes' sh -c 'emgr -l'\nrun audit_config 'Supporting evidence' 'AIX audit configuration' sh -c 'cat /etc/security/audit/config'\nrun cron.allow 'Cron Access Control' 'Cron allow list' sh -c 'cat /var/adm/cron/cron.allow'\nrun cron.deny 'Cron Access Control' 'Cron deny list' sh -c 'cat /var/adm/cron/cron.deny'\nrun at.allow 'At Access Control' 'At allow list' sh -c 'cat /var/adm/cron/at.allow'\nrun at.deny 'At Access Control' 'At deny list' sh -c 'cat /var/adm/cron/at.deny'\nrun sulog 'SU Log' 'SU activity sample' sh -c 'tail -n 2000 /var/adm/sulog'\nrun cron.log 'Cron Log' 'Cron activity sample' sh -c 'tail -n 2000 /var/adm/cron/log'\nrun syslog.conf 'Supporting evidence' 'Logging destinations' sh -c 'cat /etc/syslog.conf'\nrun prtconf 'Supporting evidence' 'Hardware inventory' sh -c prtconf\nrun lparstat 'Supporting evidence' 'LPAR inventory' sh -c 'lparstat -i'\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}, "Solaris": {"label": "Oracle Solaris 10 / 11", "os": "Solaris", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "release", "title": "Solaris release", "type": "Supporting evidence", "command": "cat /etc/release", "note": ""}, {"key": "shadow", "title": "Password state and ageing (hashes removed)", "type": "Shadow / Passwords", "command": "awk -F: 'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}' /etc/shadow", "note": "Requires permission to read shadow. No password hashes are written; empty/locked states and ageing fields are retained."}, {"key": "default_passwd", "title": "Solaris password defaults", "type": "Solaris Passwd Defaults", "command": "cat /etc/default/passwd", "note": ""}, {"key": "default_login", "title": "Solaris login defaults", "type": "Solaris Login Defaults", "command": "cat /etc/default/login", "note": ""}, {"key": "policy.conf", "title": "Solaris security defaults", "type": "Solaris Policy Conf", "command": "cat /etc/security/policy.conf", "note": ""}, {"key": "account_policy", "title": "Solaris 11.4 account-policy service", "type": "Supporting evidence", "command": "svcprop svc:/system/account-policy:default", "note": "Solaris 11.4 may use SMF properties instead of legacy defaults. Review effective properties manually; absence is not compliance."}, {"key": "logins_axo", "title": "Solaris account state", "type": "AIX Logins Output", "command": "logins -axo", "note": ""}, {"key": "showrev", "title": "Solaris 10 patches", "type": "Software Patches (showrev)", "command": "showrev -p", "note": ""}, {"key": "pkg_list", "title": "Solaris 11 IPS packages", "type": "Supporting evidence", "command": "pkg list -Hv", "note": ""}, {"key": "pkg_entire", "title": "Solaris 11 SRU incorporation", "type": "Supporting evidence", "command": "pkg info entire", "note": ""}, {"key": "auditconfig", "title": "Audit policy", "type": "Supporting evidence", "command": "auditconfig -getpolicy", "note": ""}, {"key": "audit_flags", "title": "Audit flags", "type": "Supporting evidence", "command": "auditconfig -getflags", "note": ""}, {"key": "cron.allow", "title": "cron.allow", "type": "Cron Access Control", "command": "cat /etc/cron.d/cron.allow", "note": ""}, {"key": "cron.deny", "title": "cron.deny", "type": "Cron Access Control", "command": "cat /etc/cron.d/cron.deny", "note": ""}, {"key": "at.allow", "title": "at.allow", "type": "At Access Control", "command": "cat /etc/cron.d/at.allow", "note": ""}, {"key": "at.deny", "title": "at.deny", "type": "At Access Control", "command": "cat /etc/cron.d/at.deny", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"Solaris\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun release 'Supporting evidence' 'Solaris release' sh -c 'cat /etc/release'\nrun shadow 'Shadow / Passwords' 'Password state and ageing (hashes removed)' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {if($2!~ /^[!*]*$/ && $2!=\"\") {if(substr($2,1,1)==\"!\") $2=\"!REDACTED\"; else $2=\"REDACTED\"} print}'\"'\"' /etc/shadow'\nrun default_passwd 'Solaris Passwd Defaults' 'Solaris password defaults' sh -c 'cat /etc/default/passwd'\nrun default_login 'Solaris Login Defaults' 'Solaris login defaults' sh -c 'cat /etc/default/login'\nrun policy.conf 'Solaris Policy Conf' 'Solaris security defaults' sh -c 'cat /etc/security/policy.conf'\nrun account_policy 'Supporting evidence' 'Solaris 11.4 account-policy service' sh -c 'svcprop svc:/system/account-policy:default'\nrun logins_axo 'AIX Logins Output' 'Solaris account state' sh -c 'logins -axo'\nrun showrev 'Software Patches (showrev)' 'Solaris 10 patches' sh -c 'showrev -p'\nrun pkg_list 'Supporting evidence' 'Solaris 11 IPS packages' sh -c 'pkg list -Hv'\nrun pkg_entire 'Supporting evidence' 'Solaris 11 SRU incorporation' sh -c 'pkg info entire'\nrun auditconfig 'Supporting evidence' 'Audit policy' sh -c 'auditconfig -getpolicy'\nrun audit_flags 'Supporting evidence' 'Audit flags' sh -c 'auditconfig -getflags'\nrun cron.allow 'Cron Access Control' cron.allow sh -c 'cat /etc/cron.d/cron.allow'\nrun cron.deny 'Cron Access Control' cron.deny sh -c 'cat /etc/cron.d/cron.deny'\nrun at.allow 'At Access Control' at.allow sh -c 'cat /etc/cron.d/at.allow'\nrun at.deny 'At Access Control' at.deny sh -c 'cat /etc/cron.d/at.deny'\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}, "HPUX": {"label": "HP-UX 11i", "os": "HP-UX", "commands": [{"key": "uname", "title": "OS and kernel", "type": "Supporting evidence", "command": "uname -a", "note": ""}, {"key": "passwd", "title": "Local accounts", "type": "User Accounts", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/passwd", "note": "Local account population only. Directory identities require a separate completeness reconciliation."}, {"key": "group", "title": "Local groups", "type": "Groups", "command": "awk -F: 'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}' /etc/group", "note": ""}, {"key": "sshd_effective", "title": "Effective OpenSSH configuration", "type": "SSH Config", "command": "/usr/sbin/sshd -T", "note": "Global/default context. Match-specific settings require additional sshd -T -C user=USER,host=HOST,addr=ADDRESS evidence using real approved context values. Older vendor SSH may not support -T."}, {"key": "sudoers", "title": "Sudo policy", "type": "Privileged Access", "command": "cat /etc/sudoers", "note": "Includes in /etc/sudoers.d are collected separately. Alias expansion and policy precedence still require review."}, {"key": "hosts.equiv", "title": "Global host trust", "type": "Host Trust (Global)", "command": "cat /etc/hosts.equiv", "note": ""}, {"key": "pam.conf", "title": "System PAM stack", "type": "PAM Config (pam.conf)", "command": "cat /etc/pam.conf", "note": "Not present on all systems. Missing/failed reads do not count as compliant."}, {"key": "last", "title": "Recent login records", "type": "Supporting evidence", "command": "last -n 100", "note": "Supporting population only; not proof of complete historical activity."}, {"key": "default_security", "title": "HP-UX security defaults", "type": "HP-UX Security Defaults", "command": "cat /etc/default/security", "note": ""}, {"key": "getprpw", "title": "HP-UX trusted account attributes", "type": "Supporting evidence", "command": "getprpw -a", "note": "Trusted-system specific. Standard/security extensions require host-specific review; no protected password database is exported."}, {"key": "swlist", "title": "HP-UX patches", "type": "Software Patches (swlist)", "command": "swlist -l patch -a install_date", "note": ""}, {"key": "securetty", "title": "Root terminal restrictions", "type": "Securetty", "command": "cat /etc/securetty", "note": ""}, {"key": "sulog", "title": "SU activity sample", "type": "SU Log", "command": "tail -n 2000 /var/adm/sulog", "note": ""}, {"key": "cron.allow", "title": "cron.allow", "type": "Cron Access Control", "command": "cat /var/adm/cron/cron.allow", "note": ""}, {"key": "cron.deny", "title": "cron.deny", "type": "Cron Access Control", "command": "cat /var/adm/cron/cron.deny", "note": ""}, {"key": "at.allow", "title": "at.allow", "type": "At Access Control", "command": "cat /var/adm/cron/at.allow", "note": ""}, {"key": "at.deny", "title": "at.deny", "type": "At Access Control", "command": "cat /var/adm/cron/at.deny", "note": ""}], "script": "#!/bin/sh\n# ITGC read-only collector. Run locally using an approved account.\n# Writes private evidence files; does not modify account or security policy.\n# No sudo escalation. Missing commands / permissions are recorded as failures.\numask 077\nPATH=/usr/sbin:/usr/bin:/sbin:/bin:/usr/local/sbin:/usr/local/bin\nexport PATH\nLC_ALL=C; export LC_ALL\nHOST=$(uname -n) || exit 1\nSTAMP=$(date '+%Y%m%d_%H%M%S') || exit 1\nOUT=\"ITGC_${STAMP}_$$\"\nmkdir \"$OUT\" || exit 1\nREPORT=\"$OUT/report.html\"\nescape_html() { sed -e 's/&/\\&amp;/g' -e 's/</\\&lt;/g' -e 's/>/\\&gt;/g' -e 's/\"/\\&quot;/g' -e \"s/'/\\&#39;/g\"; }\n{\n printf '%s\\n' '<!doctype html><html><head><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" content=\"default-src '\\''none'\\''; style-src '\\''unsafe-inline'\\''\"><title>ITGC evidence report</title><style>body{font:15px Arial;margin:32px;color:#243247;background:#f2f2f7}section{background:white;padding:20px;margin:20px 0;border-radius:12px}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#f5f7fa;padding:16px}code{white-space:pre-wrap}.error{color:#a52318}</style></head><body>'\n printf '<h1>ITGC evidence report</h1><p data-host=\"'; printf '%s' \"$HOST\" | escape_html\n printf '\" data-os=\"HP-UX\">Host: '; printf '%s' \"$HOST\" | escape_html\n printf '</p><p>Collected: '; date '+%Y-%m-%dT%H:%M:%S%z'; printf '</p>\\n'\n} > \"$REPORT\"\nprintf 'key\\ttype\\texit_code\\tstarted\\tfinished\\n' > \"$OUT/manifest.tsv\"\nrun() {\n key=$1; typ=$2; title=$3; shift 3\n start=$(date '+%Y-%m-%dT%H:%M:%S%z')\n \"$@\" > \"$OUT/$key.txt\" 2> \"$OUT/$key.err\"\n rc=$?\n finish=$(date '+%Y-%m-%dT%H:%M:%S%z')\n printf '%s\\t%s\\t%s\\t%s\\t%s\\n' \"$key\" \"$typ\" \"$rc\" \"$start\" \"$finish\" >> \"$OUT/manifest.tsv\"\n {\n  printf '<section data-name=\"%s.txt\" data-type=\"%s\" data-exit=\"%s\"><h2>' \"$key\" \"$typ\" \"$rc\"\n  printf '%s' \"$title\" | escape_html\n  printf '</h2><div class=\"command\">'; printf '%s ' \"$@\" | escape_html\n  printf '</div><p>Started: %s; finished: %s; exit status: %s</p><pre class=\"stdout\">' \"$start\" \"$finish\" \"$rc\"\n  escape_html < \"$OUT/$key.txt\"\n  printf '</pre><details><summary>Diagnostics</summary><pre class=\"error\">'\n  escape_html < \"$OUT/$key.err\"\n  printf '</pre></details></section>\\n'\n } >> \"$REPORT\"\n}\nrun uname 'Supporting evidence' 'OS and kernel' sh -c 'uname -a'\nrun passwd 'User Accounts' 'Local accounts' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/passwd'\nrun group Groups 'Local groups' sh -c 'awk -F: '\"'\"'BEGIN{OFS=FS} {$2=($2==\"\"?\"\":\"x\"); print}'\"'\"' /etc/group'\nrun sshd_effective 'SSH Config' 'Effective OpenSSH configuration' sh -c '/usr/sbin/sshd -T'\nrun sudoers 'Privileged Access' 'Sudo policy' sh -c 'cat /etc/sudoers'\nrun hosts.equiv 'Host Trust (Global)' 'Global host trust' sh -c 'cat /etc/hosts.equiv'\nrun pam.conf 'PAM Config (pam.conf)' 'System PAM stack' sh -c 'cat /etc/pam.conf'\nrun last 'Supporting evidence' 'Recent login records' sh -c 'last -n 100'\nrun default_security 'HP-UX Security Defaults' 'HP-UX security defaults' sh -c 'cat /etc/default/security'\nrun getprpw 'Supporting evidence' 'HP-UX trusted account attributes' sh -c 'getprpw -a'\nrun swlist 'Software Patches (swlist)' 'HP-UX patches' sh -c 'swlist -l patch -a install_date'\nrun securetty Securetty 'Root terminal restrictions' sh -c 'cat /etc/securetty'\nrun sulog 'SU Log' 'SU activity sample' sh -c 'tail -n 2000 /var/adm/sulog'\nrun cron.allow 'Cron Access Control' cron.allow sh -c 'cat /var/adm/cron/cron.allow'\nrun cron.deny 'Cron Access Control' cron.deny sh -c 'cat /var/adm/cron/cron.deny'\nrun at.allow 'At Access Control' at.allow sh -c 'cat /var/adm/cron/at.allow'\nrun at.deny 'At Access Control' at.deny sh -c 'cat /var/adm/cron/at.deny'\n# Per-user host-trust files; absolute home paths only, no shell evaluation.\nwhile IFS=: read acct ignored uid gid gecos homedir shell; do\n case \"$homedir\" in /*) ;; *) continue ;; esac\n [ -f \"$homedir/.rhosts\" ] || continue\n safeacct=$(printf '%s' \"$acct\" | tr -c 'A-Za-z0-9._-' '_')\n run \"${safeacct}_rhosts\" 'Host Trust (User)' 'User host trust' cat \"$homedir/.rhosts\"\ndone < /etc/passwd\n# Sudo include fragments are separate named evidence sections.\nfor frag in /etc/sudoers.d/*; do\n [ -f \"$frag\" ] || continue\n name=$(basename \"$frag\" | tr -c 'A-Za-z0-9._-' '_')\n run \"sudoers_fragment_$name\" 'Privileged Access' 'Sudo include fragment' cat \"$frag\"\ndone\nprintf '%s\\n' '<p>Collection complete. Review failed commands in manifest.tsv. Samples are not proof of full log retention.</p></body></html>' >> \"$REPORT\"\nprintf 'Evidence folder: %s\\nConsolidated HTML: %s\\n' \"$OUT\" \"$REPORT\"\n"}};
// v3: local-only ingestion, collection-report adapter, assessment persistence and conservative evaluation.
const Upgrade={
 version:3,dirty:true,host:'',notes:'',assessmentDate:new Date().toISOString().slice(0,10),issues:[],
 types:new Set(['Supporting evidence','AIX Effective Users',...AuditEngine.rules.map(r=>r.targetEvidence)]),
 download(name,text,type='text/plain;charset=utf-8'){const u=URL.createObjectURL(new Blob([text],{type})),a=document.createElement('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),10000);},
 invalidate(){this.dirty=true;State.findings=[];State.untested=[];State.stats={pass:0,fail:0,warn:0,tested:0};document.getElementById('v3status').textContent='Evidence or settings changed — run analysis.';UI.renderFindings();UI.renderDashboard();},
 redact(name,text){if(/shadow/i.test(name))return text.split('\n').map(l=>{const p=l.split(':');if(p.length>=8&&p[1]&&!/^[!*]+$/.test(p[1]))p[1]=p[1].startsWith('!')?'!REDACTED':'REDACTED';return p.join(':');}).join('\n');if(/security.?passwd/i.test(name))return text.replace(/^(\s*password\s*=).*$/gmi,'$1 REDACTED');if(/sssd/i.test(name))return text.replace(/^(\s*(?:ldap_default_authtok|ldap_default_bind_password|krb5_password)\s*=).*$/gmi,'$1 REDACTED');return text;},
 extractHTML(name,html){
  // A template remains inert: uploaded scripts, handlers, frames and images are never inserted into the page.
  const tpl=document.createElement('template');tpl.innerHTML=html.replace(/<!doctype[^>]*>/ig,'');
  const root=tpl.content,meta=root.querySelector('[data-host]');const family=meta?.getAttribute('data-os')||(/\bAIX\b/i.test(root.querySelector('title')?.textContent||'')?'AIX':'');
  let host=meta?.getAttribute('data-host')||'';const out=[];
  const sections=[...root.querySelectorAll('section[data-name]')];
  if(sections.length){for(const section of sections){const pre=section.querySelector('pre.stdout'),rc=section.getAttribute('data-exit');if(!pre)continue;const n=section.getAttribute('data-name')||'section.txt';out.push({name:n,content:pre.textContent,manualOverride:rc==='0'?(section.getAttribute('data-type')||null):'Supporting evidence',collectorFailed:rc!=='0',exitCode:rc,origin:name,command:section.querySelector('.command')?.textContent||'',host,family});}}
  else {for(const h of root.querySelectorAll('h2')){let n=h.nextElementSibling,command='',pre=null;while(n&&n.tagName!=='H2'){if(n.classList.contains('command'))command=n.textContent.replace(/^\s*\$\s*/, '');if(n.tagName==='PRE'){pre=n;break;}n=n.nextElementSibling;}if(!pre)continue;let key=h.textContent.trim();if(/^uname -a\s*$/.test(command)){const parts=pre.textContent.trim().split(/\s+/);if(parts.length>1)host=parts[1];}const hint=command.match(/\bcat\s+(\/[^\s]+)/)?.[1];if(hint)key=hint.replace(/^\//,'').replace(/\//g,'_');else if(/^lslpp\s+-L\s+all\s*$/.test(command))key='lslpp.txt';else key='support_'+key+'.txt';out.push({name:key,content:pre.textContent,origin:name,command,legacy:true,host,family,manualOverride:key.startsWith('support_')?'Supporting evidence':null});}}
  if(!out.length)throw new Error('No supported command/output sections found. Use the supplied collector report format.');
  out.forEach(f=>{f.host=host;f.family=family;});return out;
 },
 async ingest(files){try{let added=0;for(const file of files){if(file.size>30*1024*1024)throw new Error('Maximum file size is 30 MB.');if(/\.(sh|js|exe)$/i.test(file.name))throw new Error('Upload collected evidence, not executable scripts.');const bytes=await file.arrayBuffer();const b=new Uint8Array(bytes);const text=new TextDecoder(b[0]===255&&b[1]===254?'utf-16le':'utf-8').decode(bytes).replace(/^\uFEFF/,'');const list=/\.html?$/i.test(file.name)?this.extractHTML(file.name,text):originalSplit({name:file.name,content:text,host:this.host});
   const hosts=[...new Set(list.map(f=>f.host).filter(Boolean))];if(hosts.length>1||hosts.length&&this.host&&hosts[0]!==this.host)throw new Error('Different host detected. Save this assessment and start a separate workspace for the other host.');
   if(hosts[0]){this.host=hosts[0];document.getElementById('v3host').value=this.host;}
   if(State.files.reduce((n,f)=>n+f.content.length,0)+list.reduce((n,f)=>n+f.content.length,0)>100*1024*1024)throw new Error('Assessment exceeds the 100 MB text limit.');
   for(const f of list){f.content=this.redact(f.name,f.content);if(State.files.some(x=>x.name===f.name&&x.content===f.content))continue;if(f.family&&!State.manualOS)App.setManualOS(f.family);State.files.push({...f,type:'',status:'Unprocessed',manualOverride:f.manualOverride||null});added++;}
  }Parsers.identifyAndParse();OSDetector.detect();this.invalidate();alert(added+' evidence sections loaded. Unknown inventory sections remain supporting evidence; they do not prove ITGC compliance.');}catch(e){Parsers.identifyAndParse();this.invalidate();alert('Upload: '+e.message);}},
 conflicts(){const singleton=new Set(['SSH Config','Login Defs','PWQuality Config','Faillock Config','SSSD Config','HP-UX Security Defaults','Solaris Passwd Defaults','Solaris Login Defaults','Solaris Policy Conf','Shadow / Passwords','Groups','User Accounts','AIX Security User','AIX Security Passwd','AIX Effective Users','Auth Log','System Log','SU Log','Software Patches (rpm)','Software Patches (lslpp)','Software Patches (showrev)','Software Patches (swlist)']);const seen=new Map(),bad=[];for(const f of State.files){if(!singleton.has(f.type)||f.collectorFailed)continue;if(seen.has(f.type))bad.push(f.type+': '+seen.get(f.type)+' and '+f.name);else seen.set(f.type,f.name);}return bad;},
 save(){this.readMetadata();const obj={format:'unix-itgc-assessment',version:3,savedAt:new Date().toISOString(),host:this.host,assessmentDate:this.assessmentDate,notes:this.notes,policy:State.policy,manualOS:State.manualOS,files:State.files.map(f=>({name:f.name,content:this.redact(f.name,f.content),manualOverride:f.manualOverride||null,host:f.host||this.host,origin:f.origin||'',command:f.command||'',collectorFailed:!!f.collectorFailed,exitCode:f.exitCode||'',legacy:!!f.legacy}))};this.download('Unix_ITGC_Assessment.json',JSON.stringify(obj),'application/json');},
 readMetadata(){this.host=document.getElementById('v3host').value.trim();this.notes=document.getElementById('v3notes').value;this.assessmentDate=document.getElementById('v3date').value;},
 validate(s){if(!s||s.format!=='unix-itgc-assessment'||s.version!==3||!Array.isArray(s.files)||s.files.length>3000)throw new Error('Unsupported assessment format.');let size=0;const files=s.files.map(f=>{if(!f||typeof f.name!=='string'||f.name.length>2000||typeof f.content!=='string'||f.content.length>30*1024*1024)throw new Error('Invalid evidence record.');size+=f.content.length;return {name:f.name,content:this.redact(f.name,f.content),manualOverride:typeof f.manualOverride==='string'?f.manualOverride:null,host:typeof f.host==='string'?f.host:'',origin:typeof f.origin==='string'?f.origin:'',command:typeof f.command==='string'?f.command:'',collectorFailed:f.collectorFailed===true,exitCode:String(f.exitCode||''),legacy:f.legacy===true};});if(size>100*1024*1024)throw new Error('Assessment text exceeds 100 MB.');const p={...State.policy};for(const k of Object.keys(p)){const v=s.policy?.[k];if(typeof p[k]==='number'){if(!Number.isInteger(v)||v<0||v>100000)throw new Error('Invalid numeric policy: '+k);p[k]=v;}else{if(!['yes','no','prohibit-password','without-password'].includes(v))throw new Error('Invalid policy: '+k);p[k]=v;}}
  if(!['Linux','AIX','Solaris','HP-UX',null,''].includes(s.manualOS))throw new Error('Invalid operating system.');const host=String(s.host||'');if(files.some(f=>f.host&&host&&f.host!==host))throw new Error('Assessment contains conflicting hosts.');return {files,policy:p,manualOS:s.manualOS,host,notes:String(s.notes||''),assessmentDate:String(s.assessmentDate||'')};},
 async load(file){try{if(file.size>150*1024*1024)throw new Error('Assessment exceeds 150 MB.');const s=this.validate(JSON.parse(await file.text()));if(State.files.length&&!confirm('Replace the current workspace? Save it first if needed.'))return;State.files=s.files;State.policy=s.policy;State.manualOS=s.manualOS;this.host=s.host;this.notes=s.notes;this.assessmentDate=s.assessmentDate;this.sync();Parsers.identifyAndParse();OSDetector.detect();this.invalidate();UI.switchTab('upload');alert('Assessment loaded. Review evidence and Run analysis to recalculate findings.');}catch(e){alert('Could not load: '+e.message);}},
 sync(){document.getElementById('v3host').value=this.host;document.getElementById('v3date').value=this.assessmentDate;document.getElementById('v3notes').value=this.notes;document.getElementById('manualOSSelect').value=State.manualOS||'';for(const [k,v]of Object.entries(State.policy)){const el=document.getElementById('pol_'+k);if(el)el.value=v;}document.getElementById('osAuditorLabel').textContent=State.manualOS||'Not Specified';},
 requirements(){const k=document.getElementById('reqOS').value,c=CollectionCatalog[k];document.getElementById('reqBody').innerHTML='<p class="v3notice">Run locally with approved read permissions. Commands write private evidence files only. Missing commands and denied reads must be reviewed. AIX, Solaris and HP-UX commands have not been executed on live target operating systems.</p>'+c.commands.map((x,i)=>'<details class="v3card"><summary>'+esc(x.title)+' <small>'+esc(x.type)+'</small></summary><p>'+esc(x.note)+'</p><pre>'+esc(x.command+' > '+x.key+'.txt 2> '+x.key+'.err')+'</pre><button onclick="Upgrade.copyQuery('+i+')">Copy TXT query</button></details>').join('')+'<details class="v3card"><summary>Full collector script — review before running</summary><pre>'+esc(c.script)+'</pre></details>';},
 async copyQuery(i){const x=CollectionCatalog[document.getElementById('reqOS').value].commands[i],s=x.command+' > '+x.key+'.txt 2> '+x.key+'.err';try{await navigator.clipboard.writeText(s);alert('Query copied.');}catch{this.download(x.key+'_query.txt',s);}},
 script(){const k=document.getElementById('reqOS').value;this.download(k+'_ITGC_collector.sh',CollectionCatalog[k].script);},
 report(){if(this.dirty){alert('Run analysis before exporting.');return;}this.readMetadata();let html='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'"><title>Unix ITGC working paper</title><style>body{font:14px Arial;margin:30px}table{border-collapse:collapse;width:100%}td,th{border:1px solid #ddd;padding:10px;text-align:left;vertical-align:top}pre{white-space:pre-wrap}section{break-inside:avoid}</style></head><body><h1>Unix ITGC working paper</h1><p>Host: '+esc(this.host)+' | Assessment: '+esc(this.assessmentDate)+'</p><h2>Auditor notes</h2><pre>'+esc(this.notes)+'</pre><h2>Baseline</h2><pre>'+esc(JSON.stringify(State.policy,null,2))+'</pre><h2>Findings</h2>';
 for(const f of State.findings)html+='<section><h3>'+esc(f.id+' — '+f.title+' — '+f.status)+'</h3><p>'+esc(f.observation)+'</p><p>Source: '+esc(f.src)+'</p><pre>'+esc(f.val)+'</pre><p>'+esc(f.rec)+'</p></section>';
 html+='<h2>Unable to assess</h2><ul>'+State.untested.map(f=>'<li>'+esc(f.id+' '+f.title+' — '+f.targetEvidence)+'</li>').join('')+'</ul><h2>Evidence inventory</h2><ul>'+State.files.map(f=>'<li>'+esc(f.name+' — '+f.type+' — '+f.status)+'</li>').join('')+'</ul></body></html>';this.download('Unix_ITGC_Working_Paper.html',html,'text/html');}
};
window.Upgrade=Upgrade;
// Retain the original parser/rule library; extend known gaps without replacing unrelated controls.
const originalSplit=Parsers.splitTranscript.bind(Parsers);
Parsers.splitTranscript=function(f){if(f.origin||f.collectorFailed||f.type==='Supporting evidence')return [f];return originalSplit(f);};
const originalClassify=Parsers.classifySegment.bind(Parsers);
Parsers.classifySegment=function(n,c,h){if(/(?:^|[-_/])secure(?:\.txt)?$/i.test(n)||/(?:^|[-_/])auth\.log(?:\.txt)?$/i.test(n))return 'Auth Log';if(c.split('\n').filter(l=>/^\s*(auth|account|password|session)\s+(required|requisite|sufficient|optional|include|substack|\[)/.test(l)).length)return 'PAM Config (pam.d)';if(/aix_effective_users/i.test(n))return 'AIX Effective Users';if(/support_|uname|oslevel|os-release|prtconf|lparstat|manifest|collection_meta|pkg_list|pkg_entire|account_policy|getprpw|dpkg|audit_rules|audit_config|auditconfig|audit_flags|security_lastlog|security_login.cfg|authselect|pwhistory.conf/i.test(n))return 'Supporting evidence';return originalClassify(n,c,h);};
Parsers.parseSSHD=function(content){const out=Object.create(null),keys={permitrootlogin:'PermitRootLogin',permitemptypasswords:'PermitEmptyPasswords',passwordauthentication:'PasswordAuthentication',maxauthtries:'MaxAuthTries',usepam:'UsePAM',protocol:'Protocol'};let conditional=false;content.split('\n').forEach((line,i)=>{const s=line.trim();if(!s||s.startsWith('#'))return;const m=s.match(/^(\S+)\s+(.+?)(?:\s+#.*)?$/);if(!m)return;const k=m[1].toLowerCase();if(k==='match'){conditional=true;return;}if(k==='include'){out.__contextUnresolved=true;return;}if(conditional){out.__contextUnresolved=true;return;}const key=keys[k]||m[1];if(!Object.hasOwn(out,key))out[key]={value:m[2].trim().replace(/^"|"$/g,''),line:i+1};});return out;};
const parseOriginal=Parsers.identifyAndParse.bind(Parsers);
Parsers.identifyAndParse=function(){State.files.forEach(f=>{if(f.collectorFailed)f.manualOverride='Supporting evidence';});parseOriginal();let redacted=false;for(const f of State.files){const kind=f.type==='Shadow / Passwords'?'shadow':f.type==='AIX Security Passwd'?'security_passwd':f.type==='SSSD Config'?'sssd':f.name;const safe=Upgrade.redact(kind,f.content);if(safe!==f.content){f.content=safe;redacted=true;}}if(redacted)parseOriginal();for(const f of State.files){if(f.collectorFailed){f.status='Collection failed (exit '+f.exitCode+')';f.type='Supporting evidence';}else if(f.type==='AIX Effective Users'||f.type==='Supporting evidence')f.status='Supporting / manual review';}UI.renderFileTable();};
const oldEvaluate=AuditEngine.evaluateRule.bind(AuditEngine);
AuditEngine.evaluateRule=function(rule){const wrapped={...rule,check:()=>{let result;try{result=rule.check();}catch(e){return {status:'UNABLE TO DETERMINE'};}if(/\bNaN\b/.test(JSON.stringify(result)))return {status:'UNABLE TO DETERMINE'};
 if(result.status==='FAIL'&&/not configured|not set|not explicitly|missing/i.test(result.obs||'')){result={...result,status:'WARNING',obs:result.obs+' Missing values alone do not establish effective OS defaults. Obtain effective settings.'};}
 if(result.status==='PASS'&&rule.id.startsWith('SSH')&&State.parsedData.sshd.__contextUnresolved)result={...result,status:'WARNING',obs:result.obs+' Includes or Match contexts remain unresolved; obtain effective context-specific sshd -T output.'};
 return result;}};oldEvaluate(wrapped);};
const oldAudit=AuditEngine.run.bind(AuditEngine);
AuditEngine.run=function(){oldAudit();const files=State.files.filter(f=>f.type==='AIX Effective Users'&&!f.collectorFailed);for(const f of files){const stanza=Parsers.parseAIXStanza(f.content,f.name).stanzas;for(const [account,v]of Object.entries(stanza)){if(account==='default')continue;for(const [key,id,criterion,fn]of [['minlen','AIX-USER-LEN',`minimum length >= ${State.policy.min_len}`,n=>n>=State.policy.min_len],['maxage','AIX-USER-AGE',`maximum age 1–${State.policy.max_age} days (AIX weeks × 7)`,n=>n>0&&n*7<=State.policy.max_age],['loginretries','AIX-USER-LOCK',`failed attempts 1–${State.policy.pam_deny}`,n=>n>0&&n<=State.policy.pam_deny],['histsize','AIX-USER-HISTORY',`history >= ${State.policy.pam_hist}`,n=>n>=State.policy.pam_hist]]){const raw=v[key],num=raw===undefined||raw===''?NaN:Number(raw);if(!Number.isFinite(num)){State.untested.push({id:id+':'+account,title:account+' '+key,frameworkId:'UNIX.05',targetEvidence:'Effective numeric '+key});continue;}State.findings.push({id:id+':'+account,title:account+' — effective '+key,frameworkId:'UNIX.05',area:'AIX effective user policy',status:fn(num)?'PASS':'FAIL',observation:key+'='+raw+'; '+criterion,src:f.name,line:'Stanza '+account,val:key+'='+raw,risk:'Per-user overrides may weaken the default account policy.',rec:'Reconcile the effective account policy to the approved baseline.'});}}}
 State.stats={pass:State.findings.filter(f=>f.status==='PASS').length,fail:State.findings.filter(f=>f.status==='FAIL').length,warn:State.findings.filter(f=>f.status==='WARNING').length,tested:State.findings.length};UI.renderFindings();UI.renderDashboard();};

// ControlLens adapter. Original engine and v3 fixes above are retained verbatim.
const Lens={results:[],warnings:[],excluded:[],remarks:Object.create(null),na:Object.create(null),dirty:true,context:{},busy:false};
const sourceParserNames=Object.keys(Parsers).filter(k=>/^parse[A-Z]/.test(k));
const sourceRules=AuditEngine.rules.map(r=>({...r,dependencies:[...new Set([...r.check.toString().matchAll(/State\.parsedData\.([a-z_]+)/g)].map(x=>x[1]))],policyKeys:[...new Set([...r.check.toString().matchAll(/State\.policy\.([a-z_]+)/g)].map(x=>x[1]))]}));
const typeKeys={'SSH Config':'sshd','Login Defs':'logindefs','PWQuality Config':'pwquality','Faillock Config':'faillock','SSSD Config':'sssd','HP-UX Security Defaults':'hpux_security','Solaris Passwd Defaults':'solaris_passwd','Solaris Login Defaults':'solaris_login','Solaris Policy Conf':'solaris_policy','Shadow / Passwords':'shadow','Groups':'group','User Accounts':'passwd','AIX Security User':'aix_user','AIX Security Passwd':'aix_passwd','AIX Effective Users':'aix_effective','Auth Log':'secure','System Log':'messages','SU Log':'sulog','Securetty':'securetty','Host Trust (Global)':'hosts_equiv','Host Trust (User)':'rhosts','PAM Config (pam.d)':'pam','PAM Config (pam.conf)':'pam','Privileged Access':'sudoers','Cron Access Control':'cron_allow_deny','At Access Control':'at_allow_deny','Cron Log':'cron_log','AIX Logins Output':'passwd'};
const types=[...new Set([...Object.keys(typeKeys),'Software Patches (rpm)','Software Patches (lslpp)','Software Patches (showrev)','Software Patches (swlist)','Supporting evidence'])];
function fileKey(f){return typeKeys[f.type]||(f.type.startsWith('Software Patches')?'patches':'');}
function relevantKeys(rule){let deps=[...(rule.dependencies||[])],os=State.manualOS||State.os.family;if(['PWD-AGE-001','PWD-LEN-001','PWD-CMP-001','PWD-HIS-001','AUTH-LOCK-001'].includes(rule.id)){const byOS={AIX:['aix_user'],Solaris:['solaris_passwd','solaris_login','solaris_policy','pam'],'HP-UX':['hpux_security'],Linux:['logindefs','pwquality','pam','faillock']};if(byOS[os])deps=deps.filter(k=>byOS[os].includes(k));}return deps;}
function sources(rule){let deps=relevantKeys(rule);return State.files.filter(f=>deps.includes(fileKey(f)));}
function contextNow(){return {server:document.getElementById('server-name').value.trim()};}
function notify(msg){document.getElementById('upload-toast-msg').textContent=msg;document.getElementById('upload-toast').classList.remove('hidden');document.getElementById('assessment-status').textContent=msg;}
function invalidate(){Lens.dirty=true;Upgrade.dirty=true;Lens.results=[];State.findings=[];State.untested=[];document.getElementById('assessment-status').textContent='Evidence or policy changed — run analysis.';renderResults();}
Upgrade.invalidate=invalidate;
Upgrade.readMetadata=function(){this.host=Lens.context.server||contextNow().server;this.notes='';};
function normalizedHost(h){return String(h||'').trim().toLowerCase().replace(/\.$/,'');}
function inferOS(){const active=State.files.filter(f=>!f.excluded&&!f.collectorFailed);const families=new Set();let label='',infra='Not Determined';for(const f of active){const s=f.content,n=f.name;if(f.family&&['Linux','AIX','Solaris','HP-UX'].includes(f.family))families.add(f.family);if(/AIX Security|AIX Effective/.test(f.type)||/^AIX\s/m.test(s))families.add('AIX');if(/Solaris/.test(f.type)||/^SunOS\s/m.test(s))families.add('Solaris');if(/HP-UX/.test(f.type)||/^HP-UX\s/m.test(s))families.add('HP-UX');if(['Login Defs','PWQuality Config','Faillock Config'].includes(f.type)||/^Linux\s/m.test(s)||/^ID=/m.test(s))families.add('Linux');if(/os-release/.test(n)){const pretty=s.match(/^PRETTY_NAME=["']?([^\r\n"']+)/m);if(pretty)label=pretty[1];}if(/oslevel/.test(n)&&/^7[123]00-/.test(s.trim()))label='IBM AIX '+s.trim().slice(0,1)+'.'+s.trim().slice(1,2);if(/systemd-detect-virt|virt-what/.test(n)&&/^vmware\s*$/im.test(s))infra='VMware VM';if(/lparstat|prtconf/.test(n)&&/Partition (?:Name|Number)|Shared-SMT|LPAR/i.test(s))infra='AIX LPAR';if(/systemd-detect-virt/.test(n)&&/^none\s*$/im.test(s))infra='Physical (collector reports no virtualization)';}
 State.os={family:families.size===1?[...families][0]:'Unknown',distro:label||'Unknown',confidence:families.size===1?'High':'Low',evidence:[...families]};if(families.size>1)Lens.warnings.push('Conflicting OS evidence detected. Select the assessed OS and remove unrelated evidence.');Lens.osConflict=families.size>1;document.getElementById('ws-os').textContent=(State.manualOS?State.manualOS+' (auditor selected)':label||State.os.family);document.getElementById('ws-infra').textContent=infra;}
function refreshEvidence(){Lens.warnings=[];const host=Win.selected&&Win.scope==='domain'?'':normalizedHost(Lens.context.server||contextNow().server);for(const f of State.files){f.excluded=!!(f.host&&host&&normalizedHost(f.host)!==host);if(f.excluded)Lens.warnings.push('Evidence hostname differs from assessment server name — review required: '+f.host+' in '+(f.origin||f.name)+'. Kept separately and excluded from this server’s results.');}
 // Parse only in-scope evidence; preserve every excluded block in the inventory.
 const excluded=State.files.filter(f=>f.excluded),active=State.files.filter(f=>!f.excluded);State.files=active;Parsers.identifyAndParse();State.files.push(...excluded);inferOS();winUpdatePresentation();UI.renderFileTable();renderWarnings();}
function renderWarnings(){document.getElementById('evidence-warnings').innerHTML=[...new Set(Lens.warnings)].map(w=>'<p class="toast-banner">'+esc(w)+'</p>').join('');}
const nativeSplit=Parsers.splitTranscript.bind(Parsers);
Parsers.splitTranscript=function(f){if(f.origin||f.segmented)return [f];return nativeSplit(f).map(x=>{const path=(x.command||'').match(/\bcat\s+(\/[^\s;|]+)/)?.[1];const cmd=(x.command||'').match(/^(?:\/[^ ]*\/)?(uname|oslevel|lparstat|prtconf|lslpp|showrev|swlist)\b/)?.[1];return {...f,...x,name:path?f.name+' ['+path.replaceAll('/','_')+']':cmd?f.name+' ['+cmd+']':x.name,segmented:true,origin:f.origin||f.name};});};
// Additional CSV envelope: name/content, optional host/type/command. Other CSV is kept for manual classification.
function csvRows(s){const rows=[];let row=[],value='',quoted=false;for(let i=0;i<s.length;i++){const c=s[i];if(c==='"'){if(quoted&&s[i+1]==='"'){value+='"';i++;}else quoted=!quoted;}else if(c===','&&!quoted){row.push(value);value='';}else if((c==='\n'||c==='\r')&&!quoted){if(c==='\r'&&s[i+1]==='\n')i++;row.push(value);if(row.some(Boolean))rows.push(row);row=[];value='';}else value+=c;}if(quoted)throw Error('CSV has an unterminated quoted field.');row.push(value);if(row.some(Boolean))rows.push(row);return rows;}
async function processUpload(files){if(Lens.busy)return;Lens.busy=true;let errors=[];try{for(const file of Array.from(files)){try{if(Win.selected&&!/\.txt$/i.test(file.name))throw Error('Windows/AD assessments accept TXT evidence only.');if(!/\.(txt|html|csv)$/i.test(file.name))throw Error('Only TXT, HTML and CSV evidence is accepted.');if(file.size>30*1024*1024)throw Error('File exceeds 30 MB.');const bytes=new Uint8Array(await file.arrayBuffer());const content=decodeEvidenceBytes(bytes);let blocks;
 if(/\.html$/i.test(file.name))blocks=Upgrade.extractHTML(file.name,content);else if(/\.csv$/i.test(file.name)){const rows=csvRows(content),header=(rows.shift()||[]).map(v=>v.trim().toLowerCase());if(header.includes('name')&&header.includes('content'))blocks=rows.map(r=>({name:r[header.indexOf('name')],content:r[header.indexOf('content')]||'',host:r[header.indexOf('host')]||'',manualOverride:types.includes(r[header.indexOf('type')])?r[header.indexOf('type')]:null,origin:file.name,command:r[header.indexOf('command')]||''}));else blocks=[{name:file.name,content}];}else blocks=Parsers.splitTranscript({name:file.name,content});
 if(State.files.reduce((n,f)=>n+f.content.length,0)+blocks.reduce((n,f)=>n+f.content.length,0)>100*1024*1024)throw Error('Assessment exceeds 100 MB.');for(const f of blocks){f.content=Upgrade.redact(f.name,f.content);f.origin=f.origin||file.name;f.segmented=true;if(State.files.some(x=>x.name===f.name&&x.content===f.content&&x.host===f.host)){errors.push('Duplicate skipped: '+f.name);continue;}State.files.push({...f,type:'',status:'Unprocessed'});}
 }catch(e){errors.push(file.name+': '+e.message);}}refreshEvidence();invalidate();notify(errors.length?errors.join(' | '):State.files.length+' evidence blocks loaded. Run analysis to evaluate controls.');}finally{Lens.busy=false;document.getElementById('file-input').value='';}}
function removeEvidence(i){State.files.splice(i,1);refreshEvidence();invalidate();}
function reclassify(i,type){State.files[i].manualOverride=type||null;refreshEvidence();invalidate();}
UI.renderFileTable=function(){const body=document.getElementById('file-list-body');body.innerHTML=State.files.map((f,i)=>'<tr><td><strong>'+esc(f.name)+'</strong><p>'+esc(f.origin||'')+(f.host?' · '+esc(f.host):'')+'</p><details><summary>Evidence / command</summary><pre style="white-space:pre-wrap;max-height:250px;overflow:auto">'+esc(f.command||'')+'\n'+esc(f.content)+'</pre></details></td><td><select class="form-input" aria-label="Evidence type" onchange="reclassify('+i+',this.value)"><option value="">Auto-detect</option>'+types.map(t=>'<option '+(t===f.type?'selected ':'')+'value="'+esc(t)+'">'+esc(t)+'</option>').join('')+'</select><p>'+esc(f.type)+'</p></td><td>'+esc(f.excluded?'Different server — excluded':f.status)+'</td><td style="text-align:right"><button class="btn btn-danger" onclick="removeEvidence('+i+')">Remove</button></td></tr>').join('')||'<tr><td colspan="4">No evidence uploaded yet.</td></tr>';};
function readPolicy(){if(Win.selected){readWindowsPolicy();return;}const next={...State.policy};for(const [key,value]of Object.entries(next)){if(key==='pam_minlen')continue;const el=document.getElementById('pol_'+key);if(!el)continue;if(typeof value==='number'){const n=Number(el.value);if(!el.value.trim()||!Number.isInteger(n)||n<0||n>100000)throw Error('Enter a valid non-negative integer for '+key);next[key]=n;}else next[key]=el.value;}next.pam_minlen=next.min_len;State.policy=next;}
function savePolicy(){try{readPolicy();invalidate();alert('Policy saved. Run analysis to apply the baseline.');}catch(e){alert(e.message);}}
function initializeControlMatrix(){renderResults();}
const ITCLScope=(function(){
 const optional=new Set([
   'PAM-SESS-001','ACC-SYS-001',
   'WIN-16','WIN-23','WIN-24','WIN-25','WIN-26','WIN-27','WIN-28','WIN-29','WIN-30','WIN-31',
   'AD-08','AD-11','AD-12','AD-13','AD-16','AD-17','AD-18'
 ]);
 let includeOptional=false;
 function context(){
   try{const db=window.ITControlLens?.Database?.DB;if(db?.active)return db.engine==='mssql'?'sql':'other';
     const sap=window.ITControlLens?.SAP?.SAP;if(sap?.active)return 'other';
     if(typeof Win!=='undefined'&&Win.selected)return Win.scope==='domain'?'ad':'windows';
   }catch(e){}return 'unix';
 }
 function opt(id){return optional.has(id);}
 const SQL={
   'SQL-AUTH':{id:'AUTHENTICATION',name:'Authentication and Password Management',description:'SQL.05 — authentication mode, account status, password policy and blank-password checks',manual:'Review the approved password standard and authorization of SQL-authenticated accounts.'},
   'SQL-PRIV':{id:'PRIVILEGED',name:'Privileged Access Management',description:'SQL.06 — server/database roles, permissions and ownership',manual:'Compare every privileged account and role assignment with authorization and periodic access review.'},
   'SQL-JOB':{id:'AGENT-ACCESS',name:'SQL Agent Access Management',description:'SQL.15 — SQL Agent roles, job owners and job-management permissions',manual:'Verify authorized assignment of SQL Agent job creation and modification privileges.'},
   'SQL-OPS':{id:'JOB-MONITOR',name:'SQL Agent Job Monitoring',description:'SQL.16 — SQL Agent job populations, history, schedules and failures',manual:'Inspect manual investigation, corrective action and rerun evidence for failed critical jobs.'},
   'SQL-AUD':{id:'AUDIT-TRAIL',name:'Database Audit Trail',description:'SQL Server Audit and server/database audit specifications',manual:'Confirm that the audit-trail scope, event review and retention satisfy the audit requirement.'},
   'SQL-BACK':{id:'BACKUPS',name:'Database Backups',description:'Production database full backup currency and backup inventory',manual:'Review restoration tests, failed jobs and backup retention; backup existence alone is insufficient.'},
   'SQL-NET':{id:'ENCRYPTION',name:'Encrypted Connections',description:'SQL connection encryption sample',manual:'Validate complete TLS policy and certificate coverage; current connection samples are not comprehensive.'}
 };
 const UNIX={
  'UNIX.05':['Authentication and Password Management','Local/central authentication, password parameters, PAM, aging and lockout','Confirm effective account-specific settings and exception approvals.'],
  'UNIX.06':['Privileged Access Management','Root, UID/GID 0, privileged groups and sudo','Validate approvals and periodic privileged-user access reviews.'],
  'UNIX.09':['Security Configuration','SSH/root access, critical security attributes and file permissions','Inspect the critical file ownership and permission evidence; metadata alone does not establish adequacy.'],
  'UNIX.10':['Operating System Changes and Patching','OS and patch inventory, installed fixes','Inspect patch dates, change testing and approval records.'],
  'UNIX.15':['Job Scheduling Access','Cron/at access controls and authorized jobs','Review scheduler file permissions, job ownership and authorization.'],
  'UNIX.16':['Job Monitoring and Logs','Cron and operating-system activity, exceptions','Review complete job history, failure monitoring and corrective-action evidence.']
 };
 const WINDOWS={
  'WIN.02':['Termination Access Removal','Disabled and expired AD accounts; termination population reconciliation','Reconcile the HR leaver population to AD status and deactivation timing.'],
  'WIN.05':['Authentication and Password Management','Domain and server password, lockout, fine-grained policy and session controls','Confirm effective GPO precedence and applicable policy scope.'],
  'WIN.06':['Privileged Access and Audit Monitoring','Administrator groups, OU delegation, local rights and audit logs','Validate approvals, recursive memberships, effective delegations and monitoring.'],
  'WIN.10':['Windows Change and Patch Management','Installed updates and OS change populations','Inspect applicable critical updates, deployment evidence, approvals and testing.']
 };
 function mapped(id,kind,framework){
  if(kind==='sql')return id.split('-').slice(0,2).join('-');
  if(kind==='unix')return framework&&UNIX[framework]?framework:(/^(PATCH)/.test(id)?'UNIX.10':/^(CRON-ACC|AT-ACC)/.test(id)?'UNIX.15':/^(LOG-)/.test(id)?'UNIX.16':/^(PRIV-|ACC-UID|ACC-GID|ACC-GRP)/.test(id)?'UNIX.06':/^(SSH-ROOT|ACC-TTY)/.test(id)?'UNIX.09':'UNIX.05');
  if(kind==='ad'){
    if(['AD-19','AD-20'].includes(id))return 'WIN.02';
    if(['AD-01','AD-02','AD-10'].includes(id))return 'WIN.05';
    if(['AD-13'].includes(id))return 'WIN.10';return 'WIN.06';
  }
  if(kind==='windows'){
    const n=Number(String(id).split('-')[1]);
    return n>=22&&n<=25?'WIN.10':n<=8||n===15||n===32?'WIN.05':'WIN.06';
  }
  return null;
 }
 function aggregate(checks){const statuses=checks.map(c=>c.status);if(statuses.includes('FAIL'))return 'FAIL';if(statuses.includes('REVIEW'))return 'REVIEW';if(statuses.includes('NT')&&statuses.some(s=>s==='PASS'))return 'REVIEW';if(statuses.every(s=>s==='NT'))return 'NT';if(statuses.every(s=>s==='N/A'))return 'N/A';if(statuses.every(s=>s==='PASS'||s==='N/A'))return 'PASS';return 'REVIEW';}
 function grouped(){return ['sql','windows','ad','unix'].includes(context());}
 function group(raw){const kind=context();const defs=kind==='sql'?SQL:kind==='unix'?UNIX:WINDOWS;
   const map=new Map();
   for(const r of raw){const key=mapped(r.id,kind,r.frameworkId);if(!key)continue;
      const d=defs[key];if(!d)continue;
      if(!map.has(key))map.set(key,{id:key,title:Array.isArray(d)?d[0]:d.name,area:'Workpaper control',description:Array.isArray(d)?d[1]:d.description,manual:Array.isArray(d)?d[2]:d.manual,checks:[],status:'NT'});
      map.get(key).checks.push(r);
   }
   return [...map.values()].map(g=>({...g,status:aggregate(g.checks),technicalCount:g.checks.length}));
 }
 return {isOptional:opt,context,group,isGrouped:grouped,get includeOptional(){return includeOptional;},setOptional:v=>{includeOptional=!!v;}};
})();
function currentRows(){const all=Lens.results.length?Lens.results:activeControlRules().map(r=>({...r,status:'NT',observation:'Not tested — run analysis with the required evidence.',val:'—',src:r.targetEvidence}));return all.filter(r=>ITCLScope.includeOptional||!ITCLScope.isOptional(r.id));}
function baseline(r){if(r.params?.length)return r.params.map(p=>p.label+': '+p.required).join('\n');const rule=sourceRules.find(x=>x.id===r.id);if(rule?.policyKeys.length)return rule.policyKeys.map(k=>k+' = '+State.policy[k]).join('\n');return r.expected||r.testPerformed||r.rec||'See testing procedure';}
function detail(r){return '<p><b>Objective:</b> '+esc(r.description||r.title)+'</p><p><b>Procedure:</b> '+esc(r.testPerformed||'Compare effective user settings with policy.')+'</p><p><b>Evidence source:</b> '+esc(r.src||r.targetEvidence||'Not received')+' · '+esc(r.line||'')+'</p><p><b>Analysis:</b> '+esc(r.observation)+'</p><p><b>Risk:</b> '+esc(r.risk)+'</p><p><b>Recommendation:</b> '+esc(r.rec)+'</p>'+(r.params?.length?'<div class="matrix-container"><table><tr><th>Parameter</th><th>Actual</th><th>Expected</th><th>Result</th></tr>'+r.params.map(p=>'<tr><td>'+esc(p.label+' ('+p.key+')')+'</td><td>'+esc(p.actual)+'</td><td>'+esc(p.required)+'</td><td>'+esc(p.pass?'PASS':'FAIL')+'</td></tr>').join('')+'</table></div>':'')+'<p><b>Actual configuration:</b></p><pre style="white-space:pre-wrap;max-height:300px;overflow:auto">'+esc(r.val)+'</pre>';}
function badge(s){return '<span class="status-badge status-'+({'N/A':'na',REVIEW:'review',PASS:'pass',FAIL:'fail',NT:'nt'}[s]||'nt')+'">'+esc(s)+'</span>';}
// Presentation-only views reuse the migrated control definitions and result dataset.
function openWorkspace(platform){if(typeof windowsReady!=='undefined'&&windowsReady){const selected=platform==='windows';const changed=Win.selected!==selected;if(changed){if(Win.selected){Win.scopeFiles[Win.scope]=State.files;Win.names[Win.scope]=document.getElementById('server-name').value.trim();}else{Win.unixFiles=State.files;Win.unixName=document.getElementById('server-name').value.trim();}Win.selected=selected;State.files=selected?(Win.scopeFiles[Win.scope]||[]):Win.unixFiles;document.getElementById('server-name').value=selected?(Win.names[Win.scope]||''):Win.unixName;syncServer();invalidate();}}navigateTo('analyzer-workspace');switchTab('tab-upload',document.querySelector('[onclick*="tab-upload"]'));refreshScopePresentation();refreshEvidence();renderResults();}
function syncServer(){const name=document.getElementById('server-name').value.trim();Lens.context={server:name};if(Win.selected){Win.names[Win.scope]=name;Lens.context.assessmentScope=Win.scope;}document.getElementById('ws-server').textContent=name||'Not entered';}
function serverChanged(){syncServer();refreshEvidence();invalidate();}
function visibleResultRows(){const status=document.getElementById('filter-result').value,domain=document.getElementById('filter-domain').value,query=document.getElementById('filter-search').value.trim().toLowerCase(),risk=document.getElementById('filter-risk').value.trim().toLowerCase();return currentRows().filter(r=>(!status||r.status===status)&&(!domain||r.area===domain)&&(!risk||String(r.risk||'').toLowerCase().includes(risk))&&(!query||[r.id,r.title,r.area,r.targetEvidence,r.src,r.status,r.status==='NT'?'Not Tested':'',r.observation,r.val].join(' ').toLowerCase().includes(query)));}
(function(){const findings=document.getElementById('tab-findings');if(!findings)return;
 const slot=document.createElement('div');slot.className='itcl-optional-toggle';slot.innerHTML='<label><input type="checkbox" id="itcl-include-optional"> Include additional security checks</label><span>Off by default. Enable only when the engagement requires a broader technical review. Re-run analysis after changing.</span>';
 const target=document.getElementById('finding-status-summary');if(target)target.parentNode.insertBefore(slot,target);
 slot.querySelector('input').addEventListener('change',e=>{ITCLScope.setOptional(e.target.checked);invalidate();renderResults();});
})();
function renderWorkpaperFindings(){
 const all=ITCLScope.group(currentRows());
 const domain=document.getElementById('filter-domain');domain.innerHTML='<option value="">All workpaper controls</option>';
 const activeStatus=document.getElementById('filter-result').value;
 const counts=Object.fromEntries(['FAIL','REVIEW','NT','PASS','N/A'].map(k=>[k,all.filter(r=>r.status===k).length]));
 document.getElementById('finding-status-summary').innerHTML=[['FAIL','Failed'],['REVIEW','Review'],['NT','Not tested'],['PASS','Passed'],['N/A','N/A']].map(([k,label])=>
 '<button type="button" class="finding-filter-card'+(activeStatus===k?' active':'')+'" data-finding-filter="'+k+'"><span class="count">'+counts[k]+'</span><span class="name">'+label+'</span></button>').join('');
 const query=document.getElementById('filter-search').value.trim().toLowerCase();
 const risk=document.getElementById('filter-risk').value.trim().toLowerCase();
 const order={FAIL:0,REVIEW:1,NT:2,PASS:3,'N/A':4};
 const visible=all.filter(g=>(!activeStatus||g.status===activeStatus)&&(!query||[g.id,g.title,g.description,...g.checks.map(x=>x.title+' '+x.id)].join(' ').toLowerCase().includes(query))&&(!risk||g.checks.some(x=>String(x.risk||'').toLowerCase().includes(risk)))).sort((a,b)=>order[a.status]-order[b.status]);
 document.getElementById('findings-count').textContent=visible.length+' of '+all.length+' consolidated controls · '+currentRows().length+' technical checks. Status reflects technical evidence, not completion of manual audit procedures.';
 document.getElementById('results-body').innerHTML=visible.map(g=>'<details class="finding-card itcl-group" data-status="'+esc(g.status)+'"><summary class="finding-head"><div style="min-width:0"><div class="finding-title">'+esc(g.title)+'</div><div class="finding-meta">'+esc(g.id)+' · '+g.technicalCount+' underlying technical checks</div></div><div class="finding-badge-wrap">'+badge(g.status)+'<span class="finding-chevron">›</span></div></summary><div class="finding-detail-body"><p><b>Control scope:</b> '+esc(g.description)+'</p><p><b>Manual audit evidence:</b> '+esc(g.manual)+'</p><p class="itcl-disclaimer">An automated PASS does not confirm manual approval, authorization, population completeness or corrective action.</p>'+g.checks.map(r=>{
 const expected=baseline(r), actual=r.val||'Not available';
 const evidence=(r.src||r.targetEvidence||'Not provided');
 return '<details class="itcl-subcheck" data-status="'+esc(r.status)+'"><summary><span class="itcl-subtitle">'+esc(r.title||r.id)+'</span><span class="itcl-submeta">'+esc(r.id)+'</span>'+badge(r.status)+'</summary><div class="itcl-subbody"><p><b>Testing procedure:</b> '+esc(r.testPerformed||r.description||'Refer to workpaper')+'</p><p><b>Expected:</b> '+esc(expected)+'</p><p><b>Observed:</b> '+esc(actual)+'</p><p><b>Evidence:</b> '+esc(evidence)+'</p><p><b>Analysis:</b> '+esc(r.observation||'')+'</p><p><b>Risk:</b> '+esc(r.risk||'')+'</p><label class="form-label">Auditor comment</label><textarea class="form-input" data-remark="'+esc(r.id)+'">'+esc(Lens.remarks[r.id]||'')+'</textarea><label class="form-label">Not applicable rationale</label><input class="form-input" data-na="'+esc(r.id)+'" value="'+esc(Lens.na[r.id]||'')+'"></div></details>';
 }).join('')+'</div></details>').join('')||'<div class="finding-empty">No controls match your filter.</div>';
}
function renderFindingsView(){
 if(ITCLScope.isGrouped())return renderWorkpaperFindings();
 const all=currentRows(),domain=document.getElementById('filter-domain'),selected=domain.value;
 domain.innerHTML='<option value="">All domains</option>'+[...new Set(all.map(r=>r.area).filter(Boolean))].sort().map(x=>'<option value="'+esc(x)+'">'+esc(x)+'</option>').join('');
 if([...domain.options].some(o=>o.value===selected))domain.value=selected;
 const activeStatus=document.getElementById('filter-result').value;
 const counts=Object.fromEntries(['FAIL','REVIEW','NT','PASS','N/A'].map(k=>[k,all.filter(r=>r.status===k).length]));
 document.getElementById('finding-status-summary').innerHTML=[['FAIL','Failed'],['REVIEW','Review'],['NT','Not tested'],['PASS','Passed'],['N/A','N/A']].map(([k,label])=>
 '<button type="button" class="finding-filter-card'+(activeStatus===k?' active':'')+'" data-finding-filter="'+k+'" aria-pressed="'+(activeStatus===k)+'" title="'+(activeStatus===k?'Show all results':'Filter to '+label)+'"><span class="count">'+counts[k]+'</span><span class="name">'+label+'</span></button>').join('');
 const order={FAIL:0,REVIEW:1,NT:2,PASS:3,'N/A':4};
 const rows=visibleResultRows().slice().sort((a,b)=>(order[a.status]??9)-(order[b.status]??9));
 document.getElementById('findings-count').textContent=rows.length+' of '+all.length+' controls shown'+(Lens.dirty?' · Run analysis to calculate results.':'')+' · Select a card to view evidence, risk and auditor comments.';
 document.getElementById('results-body').innerHTML=rows.map(r=>{
  const spec=activeControlRules().find(x=>x.id===r.id);
  const received=spec?sources(spec).filter(f=>!f.excluded&&!f.collectorFailed):State.files.filter(f=>f.type==='AIX Effective Users'&&!f.excluded&&!f.collectorFailed);
  const trace=received.map(f=>(f.origin?f.origin+' / ':'')+f.name).join('; ');
  const expected=baseline(r);
  const actual=r.val||'Not available';
  return '<details class="finding-card" data-status="'+esc(r.status)+'"><summary class="finding-head"><div style="min-width:0"><div class="finding-title">'+esc(r.title||r.id)+'</div><div class="finding-meta">'+esc(r.id)+' · '+esc(r.area||'General')+(r.frameworkId?' · '+esc(r.frameworkId):'')+'</div></div><div class="finding-badge-wrap">'+(r.status==='NT'?'<span class="status-badge status-nt">NOT TESTED</span>':badge(r.status))+'<span class="finding-chevron" aria-hidden="true">›</span></div></summary><div class="finding-detail-body">'+
    '<div class="finding-compare"><div class="finding-compare-cell"><div class="heading">Expected baseline</div><pre>'+esc(expected)+'</pre></div><div class="finding-compare-cell"><div class="heading">Actual configuration</div><pre>'+esc(actual)+'</pre></div></div>'+
    '<div class="finding-audit-grid"><div><p><b>Evidence required:</b> '+esc(r.targetEvidence||'AIX effective user policy')+'</p><p><b>Evidence received:</b> '+esc(trace||'No usable evidence received')+'</p>'+detail(r)+'</div><div class="finding-inputs"><label class="form-label">Auditor comment</label><textarea class="form-input" data-remark="'+esc(r.id)+'">'+esc(Lens.remarks[r.id]||'')+'</textarea><label class="form-label">Not applicable reason (leave blank to test)</label><input class="form-input" data-na="'+esc(r.id)+'" value="'+esc(Lens.na[r.id]||'')+'"><p style="font-size:.8rem">Comments are retained in the assessment and reports. Changing applicability requires reanalysis.</p></div></div></div></details>';
 }).join('')||'<div class="finding-empty">No controls match the selected filters.</div>';
}
function renderResults(){const rows=ITCLScope.isGrouped()?ITCLScope.group(currentRows()):currentRows();renderFindingsView();
 const count=s=>rows.filter(r=>r.status===s).length;for(const [id,n]of Object.entries({'dash-total':rows.length-count('N/A'),'dash-pass':count('PASS'),'dash-fail':count('FAIL'),'dash-rev':count('REVIEW'),'dash-nt':count('NT'),'dash-na':count('N/A')})){const el=document.getElementById(id);if(el)el.textContent=n;}
 const cov=document.getElementById('evidence-coverage');if(cov)cov.innerHTML='<h3>Evidence Coverage</h3><p>'+(ITCLScope.isGrouped()?currentRows().length:rows.length)+' registered checks · '+(count('PASS')+count('FAIL')+count('REVIEW'))+' assessed · '+count('NT')+' not tested · '+count('N/A')+' not applicable</p><div class="matrix-container mt-4"><table><tr><th>Control</th><th>Required evidence</th><th>Received / excluded</th></tr>'+activeControlRules().map(r=>'<tr><td>'+esc(r.id)+'</td><td>'+esc(r.targetEvidence)+'</td><td>'+esc(sources(r).map(f=>f.name+(f.excluded?' (different host)':f.collectorFailed?' (collection failed)':'')).join(', ')||'Not received')+'</td></tr>').join('')+'</table></div>';
 updateReferenceDashboard();
}
const guideParameters={
 'AUTH-AD-001':'id_provider / auth_provider', 'SSH-PWD-002':'PermitEmptyPasswords',
 'PWD-AGE-001':'Linux PASS_MAX_DAYS; AIX maxage (weeks × 7); Solaris MAXWEEKS (weeks × 7); HP-UX PASSWORD_MAXDAYS',
 'PWD-LEN-001':'Linux PASS_MIN_LEN / pwquality or PAM minlen; AIX minlen; Solaris PASSLENGTH; HP-UX MIN_PASSWORD_LENGTH',
 'PAM-AUTH-001':'PAM auth stack and authentication modules','PAM-ACCT-001':'PAM account stack',
 'AUTH-LOCK-001':'Linux deny; AIX loginretries; Solaris RETRIES and LOCK_AFTER_RETRIES; HP-UX AUTH_MAXTRIES',
 'PWD-CMP-001':'Linux minlen, dcredit, ucredit, lcredit, ocredit, minclass, maxrepeat, retry; AIX minalpha, minother, maxrepeats; Solaris MINALPHA, MINNONALPHA, MAXREPEATS and PAM module; HP-UX PASSWORD_MIN_*_CHARS',
 'PWD-HIS-001':'Linux PAM remember / history; AIX histsize; Solaris HISTORY; HP-UX PASSWORD_HISTORY_DEPTH',
 'PWD-SHD-001':'Shadow password state (empty hash field)','SSH-ROOT-001':'PermitRootLogin',
 'PRIV-SUDO-001':'NOPASSWD directives','PRIV-SUDO-002':'Explicit sudo access grants','PRIV-SUDO-003':'#include / #includedir directives',
 'ACC-UID0-001':'Account UID and root identity','ACC-GID-001':'Primary GID','ACC-GRP-001':'Privileged group names and membership',
 'ACC-TTY-001':'Permitted terminal entries','TRUST-HOST-001':'hosts.equiv entries and + wildcards','TRUST-HOST-002':'.rhosts entries and + wildcards',
 'ACC-SHELL-001':'Account shell and interactive status','ACC-SYS-001':'Default system-account password lock state','PAM-SESS-001':'PAM session stack',
 'PATCH-GEN-001':'Installed software / patch inventory','CRON-ACC-001':'cron.allow / cron.deny entries','AT-ACC-001':'at.allow / at.deny entries',
 'LOG-CRON-001':'Cron activity records','LOG-PRIV-001':'su activity records','LOG-AUTH-001':'Authentication events','LOG-SYS-001':'System log records'
};
function guideOS(r){if(r.id==='AUTH-AD-001')return 'Linux environments using SSSD';if(['PWD-SHD-001','ACC-SYS-001'].includes(r.id))return 'Linux / Solaris / HP-UX with shadow evidence';if(r.id==='ACC-TTY-001')return 'Systems using securetty (commonly Linux / HP-UX)';if(r.id==='PATCH-GEN-001')return 'Linux (RPM), AIX (lslpp), Solaris (showrev), HP-UX (swlist)';return 'Linux, AIX, Solaris, HP-UX — using the applicable evidence format and OS branch';}
function guideLogic(r){if(/^(ACC-SHELL|ACC-GRP|PRIV-SUDO-002)/.test(r.id))return 'Extracts an access population for auditor review. A populated list normally returns REVIEW; the tool does not confirm business authorization.';if(r.id==='PATCH-GEN-001')return 'PASS indicates that inventory was extracted; it does not establish patch currency or change approval. Reconcile with approved changes and vulnerability evidence.';if(r.id.startsWith('LOG-'))return 'Available log records support the presence check; empty or unrecognized records require REVIEW. Log samples do not prove complete retention or monitoring effectiveness.';if(r.id==='AUTH-AD-001')return 'A recognized AD/LDAP/IPA provider establishes centralized authentication configuration; directory policy still requires separate review.';return r.testPerformed+' '+(r.policyKeys.length?'Compare detected parameters with the configured policy. ':'')+'Definite exceptions produce FAIL; missing evidence produces NOT TESTED and unresolved evidence produces REVIEW.';}
function renderTestingGuide(){document.getElementById('guide-controls').innerHTML=sourceRules.filter(r=>ITCLScope.includeOptional||!ITCLScope.isOptional(r.id)).map(r=>'<details class="premium-card guide-control mb-4"><summary><span class="badge">'+esc(r.id)+'</span> <strong>'+esc(r.title)+'</strong><span class="guide-domain">'+esc(r.area)+'</span></summary><div class="guide-body"><p><b>Framework:</b> '+esc(r.frameworkId+' — '+(ControlFramework.find(f=>f.id===r.frameworkId)?.name||''))+'</p><p><b>Objective:</b> '+esc(r.description)+'</p><p><b>What the tool checks:</b> '+esc(r.testPerformed)+'</p><p><b>Evidence / command output expected:</b> '+esc(r.targetEvidence)+'</p><p><b>Relevant parameters:</b> '+esc(guideParameters[r.id]||r.targetEvidence)+'</p><p><b>Policy / baseline:</b> '+esc(r.policyKeys.length?r.policyKeys.join(', ')+' — configured in Configure Policy':r.rec)+'</p><p><b>Applicable systems:</b> '+esc(guideOS(r))+'</p><p><b>Result logic:</b> '+esc(guideLogic(r))+'</p><p><b>Risk addressed:</b> '+esc(r.risk)+'</p></div></details>').join('');
 const templates=[['AIX-USER-LEN','Effective per-user minimum length','minlen','min_len','>='],['AIX-USER-AGE','Effective per-user maximum age','maxage (weeks × 7)','max_age','positive and <='],['AIX-USER-LOCK','Effective per-user lockout threshold','loginretries','pam_deny','positive and <='],['AIX-USER-HISTORY','Effective per-user password history','histsize','pam_hist','>=']];document.getElementById('guide-templates').innerHTML=templates.map(([id,title,param,policy,op])=>'<details class="premium-card guide-control mb-4"><summary><span class="badge">'+id+':account</span> <strong>'+title+'</strong></summary><div class="guide-body"><p><b>Domain:</b> AIX effective user policy · UNIX.05</p><p><b>Applicable system:</b> AIX</p><p><b>Objective:</b> Identify per-account overrides that weaken the approved policy.</p><p><b>Evidence expected:</b> AIX Effective Users stanza output (aix_effective_users), generated using the original collection catalogue.</p><p><b>Parameter / baseline:</b> '+param+' '+esc(op)+' configured '+policy+'.</p><p><b>Logic:</b> Evaluate each named account separately. Meets threshold: PASS; below the required standard: FAIL; missing numeric evidence: NOT TESTED; conflicting snapshots: REVIEW.</p></div></details>').join('');}

// Gate only affected controls, allowing the remaining original checks to run.
const migratedEvaluate=AuditEngine.evaluateRule.bind(AuditEngine);
AuditEngine.evaluateRule=function(rule){if(!ITCLScope.includeOptional&&ITCLScope.isOptional(rule.id))return;const spec=sourceRules.find(x=>x.id===rule.id)||rule,deps=relevantKeys(spec);let reason='';if(Lens.na[rule.id]){State.untested.push({...rule,naReason:Lens.na[rule.id]});return;}if(deps.some(k=>Lens.conflictKeys?.has(k)))reason='Conflicting evidence snapshots: '+Lens.conflictNames.filter(f=>deps.includes(fileKey(f))).map(f=>f.name).join(', ')+'. Remove superseded evidence and re-run.';if(Lens.osConflict&&!State.manualOS&&/^(PWD-(AGE|LEN|CMP|HIS)|AUTH-LOCK|PAM-AUTH)/.test(rule.id))reason='Conflicting OS evidence prevents selection of the applicable rule.';
 if(reason){State.findings.push({...rule,status:'WARNING',observation:reason,val:'Conflicting evidence',src:sources(spec).map(f=>f.origin+' / '+f.name).join('; ')});return;}
 // Original initialized empty objects can appear as supplied evidence to some OS checks.
 const os=State.manualOS||State.os.family,p=State.parsedData;let missing=false;if(['PWD-AGE-001','PWD-LEN-001','PWD-CMP-001','PWD-HIS-001','AUTH-LOCK-001'].includes(rule.id)){if(os==='AIX')missing=!p.aix_user.file;if(os==='HP-UX')missing=!p.hpux_security.file;if(os==='Solaris')missing=rule.id==='AUTH-LOCK-001'?(!p.solaris_login.file||!p.solaris_policy.file):!p.solaris_passwd.file;if(os==='Solaris'&&rule.id==='PWD-CMP-001')missing=missing||!p.pam.length;}if(missing){State.untested.push({...rule,targetEvidence:rule.targetEvidence});return;}
 let err='';const guarded={...rule,check(){try{const r=rule.check();if(/\bNaN\b/.test(JSON.stringify(r)))throw Error('Invalid numeric evidence');return r;}catch(e){err=e.message;return {status:'WARNING',obs:'Control could not be evaluated: '+e.message,val:'Invalid / unsupported evidence'};}}};migratedEvaluate(guarded);
};
function runAnalysisEngine(){syncServer();if(!Lens.context.server){notify(Win.selected&&Win.scope==='domain'?'Enter Domain Name before running analysis.':'Enter Server Name before running analysis.');switchTab('tab-upload');document.getElementById('server-name').focus();return;}if(Lens.busy){alert('Wait for evidence upload to finish.');return;}try{readPolicy();refreshEvidence();const all=State.files;const active=all.filter(f=>!f.excluded);Lens.conflictKeys=new Set();Lens.conflictNames=[];const multi=new Set(['pam','sudoers','rhosts','hosts_equiv','cron_allow_deny','at_allow_deny','cron_log']);const seen=new Map();for(const f of active){const k=fileKey(f);if(!k||f.collectorFailed)continue;const key=multi.has(k)?k+'|'+f.name:k;if(seen.has(key)){Lens.conflictKeys.add(k);Lens.conflictNames.push(seen.get(key),f);}else seen.set(key,f);}
 State.files=active;try{Parsers.identifyAndParse();if(!Win.selected)AuditEngine.run();}finally{State.files=all;}const byId=new Map(State.findings.map(f=>[f.id,f]));Lens.results=sourceRules.map(r=>{const f=byId.get(r.id);const na=Lens.na[r.id];let row={...r,...f,status:na?'N/A':f?({WARNING:'REVIEW','UNABLE TO DETERMINE':'NT'}[f.status]||f.status):'NT',observation:na?'Auditor marked not applicable: '+na:f?.observation||'Required evidence not received or insufficient to test: '+r.targetEvidence,val:na?'Not applicable':f?.val||'Not available'};const matched=sources(r).filter(x=>!x.excluded&&!x.collectorFailed);row.src=matched.length?matched.map(x=>(x.origin?x.origin+' / ':'')+x.name).join('; '):r.targetEvidence;return row;});for(const f of State.findings.filter(f=>!sourceRules.some(r=>r.id===f.id)))Lens.results.push({...f,status:Lens.conflictKeys.has('aix_effective')?'REVIEW':f.status==='WARNING'?'REVIEW':f.status,observation:Lens.conflictKeys.has('aix_effective')?'Conflicting effective-user snapshots; reconcile evidence before concluding.':f.observation});for(const f of State.untested.filter(f=>!sourceRules.some(r=>r.id===f.id)))Lens.results.push({...f,status:'NT',observation:'Effective numeric evidence missing.',val:'Not available'});
 runWindowsRules();Lens.dirty=false;Upgrade.dirty=false;State.stats={pass:Lens.results.filter(r=>r.status==='PASS').length,fail:Lens.results.filter(r=>r.status==='FAIL').length,warn:Lens.results.filter(r=>r.status==='REVIEW').length,tested:Lens.results.filter(r=>['PASS','FAIL','REVIEW'].includes(r.status)).length};renderResults();notify('Analysis complete: '+Lens.results.length+' checks; '+State.stats.tested+' assessed.');renderWarnings();migrationValidation();switchTab('tab-findings',document.querySelector('[onclick*="tab-findings"]'));
 }catch(e){invalidate();notify('Analysis could not complete: '+e.message);console.error(e);}}
function migrationValidation(){const rows=currentRows(),summary={originalControls:30,registeredControls:AuditEngine.rules.length,frameworkAreas:ControlFramework.length,originalPerUserTemplates:4,originalParsers:20,registeredParsers:sourceParserNames.filter(k=>typeof Parsers[k]==='function').length,osFamilies:['Linux','AIX','Solaris','HP-UX'],collectorProfiles:Object.keys(CollectionCatalog).length,evidenceBlocks:State.files.length,parsedBlocks:State.files.filter(f=>f.status==='Parsed'&&!f.excluded).length,parserErrors:State.files.filter(f=>f.status==='Error').length,excludedBlocks:State.files.filter(f=>f.excluded).length,controlsEvaluated:rows.filter(r=>['PASS','FAIL','REVIEW'].includes(r.status)).length,statuses:Object.fromEntries(['PASS','FAIL','REVIEW','NT','N/A'].map(s=>[s,rows.filter(r=>r.status===s).length]))};console.info('IT ControlLens Migration Validation',summary);return summary;}
function download(name,text,type){Upgrade.download(name,text,type);}
function saveAssessment(){try{syncServer();readPolicy();download('IT_ControlLens_Assessment.json',JSON.stringify({format:'it-controllens',version:1,context:Lens.context,policy:State.policy,windowsPolicy:State.windowsPolicy,windowsSelected:Win.selected,windowsScope:Win.scope,windowsNames:Win.names,windowsOtherScopeFiles:(Win.selected?(Win.scopeFiles[Win.scope==='domain'?'server':'domain']||[]).map(f=>({...f,content:Upgrade.redact(f.name,f.content)})):[]),manualOS:State.manualOS,remarks:Lens.remarks,na:Lens.na,files:State.files.map(f=>({...f,content:Upgrade.redact(f.name,f.content)}))},null,2),'application/json');}catch(e){alert(e.message);}}
async function loadAssessment(file){try{if(file.size>150*1024*1024)throw Error('Assessment exceeds 150 MB.');const s=JSON.parse(await file.text());let data;if(s.format==='unix-itgc-assessment'){const v=Upgrade.validate(s);data={...v,context:{server:v.host}};}else{if(s.format!=='it-controllens'||s.version!==1)throw Error('Unsupported assessment format.');data=Upgrade.validate({format:'unix-itgc-assessment',version:3,...s,format:'unix-itgc-assessment',version:3,host:''});data={...data,context:s.context,remarks:s.remarks,na:s.na};}if(!data.context||typeof data.context.server!=='string')throw Error('Invalid assessment metadata.');const windowsPolicy=validateWindowsPolicy(s.windowsPolicy);State.files=data.files;State.policy=data.policy;State.windowsPolicy=windowsPolicy;Win.selected=s.windowsSelected===true;Win.scope=s.windowsScope==='domain'?'domain':'server';Win.names={server:s.windowsNames?.server||'',domain:s.windowsNames?.domain||''};Win.names[Win.scope]=data.context.server;Win.scopeFiles={server:[],domain:[]};Win.scopeFiles[Win.scope]=data.files;const other=Win.scope==='domain'?'server':'domain';Win.scopeFiles[other]=Array.isArray(s.windowsOtherScopeFiles)?s.windowsOtherScopeFiles.filter(f=>f&&typeof f.name==='string'&&typeof f.content==='string'&&f.content.length<=30*1024*1024):[];Win.unixFiles=Win.selected?[]:data.files;Win.unixName=Win.selected?'':data.context.server;State.manualOS=data.manualOS;Lens.context={server:data.context.server};Lens.remarks=Object.assign(Object.create(null),data.remarks||{});Lens.na=Object.assign(Object.create(null),data.na||{});document.getElementById('server-name').value=Lens.context.server;syncServer();for(const [k,v]of Object.entries(State.policy)){const e=document.getElementById('pol_'+k);if(e)e.value=v;}document.getElementById('manual-os').value=State.manualOS||'';refreshScopePresentation();refreshEvidence();invalidate();navigateTo('analyzer-workspace');switchTab('tab-upload');}catch(e){alert('Could not load assessment: '+e.message);}}
function exportOriginal(method){if(Lens.dirty){alert('Run analysis before exporting.');return;}const saved=State.findings;State.findings=Lens.results.map(r=>({...r,status:r.status==='REVIEW'?'WARNING':r.status,observation:r.observation+(Lens.remarks[r.id]?' Auditor remarks: '+Lens.remarks[r.id]:''),src:r.src||r.targetEvidence,val:r.val||'Not available'}));prepareWindowsExportRows(State.findings);const savedOS=State.os;if(Lens.results.some(r=>r.platform))State.os={...State.os,family:document.getElementById('ws-os').textContent};const extra=windowsExportFrameworks();try{Exporters[method]();}finally{State.findings=saved;State.os=savedOS;if(extra.length)ControlFramework.splice(ControlFramework.length-extra.length,extra.length);}}
function exportReport(){if(Lens.dirty){alert('Run analysis before exporting.');return;}const rows=Lens.results;const content='<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src \'none\';style-src \'unsafe-inline\'"><title>IT ControlLens report</title><style>body{font:14px system-ui;max-width:1100px;margin:36px auto;color:#172a46}section{border-top:1px solid #ddd;padding:20px 0}pre{white-space:pre-wrap}table{border-collapse:collapse}td,th{border:1px solid #ddd;padding:8px}p{line-height:1.6}</style></head><body><h1>IT ControlLens — ITGC Assessment</h1><p>'+esc(Object.entries(Lens.context).map(([k,v])=>(k==='server'&&Win.selected&&Win.scope==='domain'?'Domain':k)+': '+v).join(' | '))+'</p><p>Assessment platform: '+esc(document.getElementById('ws-os').textContent)+'</p><pre>'+esc(JSON.stringify(migrationValidation().statuses,null,2))+'</pre><h2>Baseline</h2><pre>'+esc(JSON.stringify(State.policy,null,2))+'</pre>'+rows.map(r=>'<section><h2>'+esc(r.id+' — '+r.title+' — '+r.status)+'</h2>'+detail(r)+'<p>Auditor remarks: '+esc(Lens.remarks[r.id]||'')+'</p></section>').join('')+'<h2>Evidence warnings</h2>'+Lens.warnings.map(w=>'<p>'+esc(w)+'</p>').join('')+'</body></html>';download('IT_ControlLens_Report.html',content,'text/html');}
function renderRequirements(){const c=CollectionCatalog[document.getElementById('collector-os').value];document.getElementById('command-list').innerHTML=c.commands.map(x=>'<details class="mb-4"><summary>'+esc(x.title)+' — '+esc(x.type)+'</summary><div class="code-block"><code>'+esc(x.command+' > '+x.key+'.txt 2> '+x.key+'.err')+'</code></div><p>'+esc(x.note)+'</p></details>').join('');document.getElementById('collector-preview').textContent=c.script;}
        function showOsOptions(category) {
            if(window.ITCLCollectors) { window.ITCLCollectors.showCategory(category); return; }
            document.getElementById('view-collector-output')?.classList.remove('collector-live');
            const container = document.getElementById('os-options-container');
            const grid = document.getElementById('os-options-grid');
            const title = document.getElementById('os-options-title');
            
            container.classList.remove('hidden');
            grid.innerHTML = '';
            
            let options = [];
            if(category === 'unix') {
                title.innerText = "Select Unix / Linux Flavour";
                options = ["RHEL 8", "RHEL 9", "Ubuntu 22.04", "Ubuntu 24.04", "SLES 15", "Oracle Linux 9", "AlmaLinux 9", "AIX 7.3", "Solaris 11", "HP-UX 11i v3"];
            } else if (category === 'windows') {
                title.innerText = "Select Windows Server Version";
                options = ["Windows Server 2012 R2", "Windows Server 2016", "Windows Server 2019", "Windows Server 2022", "Windows Server 2025"];
            } else if (category === 'db') {
                title.innerText = "Select Database Platform";
                options = ["Microsoft SQL Server", "Oracle Database", "MySQL", "PostgreSQL", "SAP HANA"];
            } else if (category === 'sap') {
                title.innerText = "Select SAP Environment";
                options = ["SAP ECC", "SAP S/4HANA"];
            }

            options.forEach(opt => {
                const btn = document.createElement('button');
                btn.className = "btn btn-outline";
                btn.style.width = "100%";
                btn.style.justifyContent = "center";
                btn.innerText = opt;
                btn.onclick = () => {
                    document.getElementById('collector-output-title').innerText = opt + " Evidence Requirements";
                    navigateTo('collector-output');
                };
                grid.appendChild(btn);
            });
            
            // Scroll to options smoothly
            container.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
        }


// Reference dashboard presentation reads the existing rendered counts; it does not change evaluation.
function updateReferenceDashboard(){
 const count=id=>Number(document.getElementById(id).textContent)||0;
 const counts={PASS:count('dash-pass'),FAIL:count('dash-fail'),REVIEW:count('dash-rev'),NT:count('dash-nt'),'N/A':count('dash-na')};
 const total=Object.values(counts).reduce((a,b)=>a+b,0),tested=counts.PASS+counts.FAIL+counts.REVIEW,applicable=count('dash-total');
 document.querySelectorAll('#dashboard-progress [data-progress]').forEach(el=>{const status=el.dataset.progress;el.style.width=(total?counts[status]/total*100:0)+'%';el.title=status+': '+counts[status];});
 document.getElementById('dashboard-progress').setAttribute('aria-label',Object.entries(counts).map(([status,n])=>status+': '+n).join(', '));
 document.getElementById('dashboard-state').textContent=Lens.dirty?'Not yet analyzed / results need refresh':'Analysis current';
 document.getElementById('dashboard-progress-text').textContent=tested+' of '+applicable+' applicable controls assessed'+(applicable?' ('+Math.round(tested/applicable*100)+'%)':'')+'. '+counts.NT+' not tested; '+counts['N/A']+' not applicable. Bar shows all '+total+' registered results.';
 const groups=new Map();for(const r of currentRows()){const key=r.area||'Other';if(!groups.has(key))groups.set(key,{PASS:0,FAIL:0,REVIEW:0,NT:0,'N/A':0});groups.get(key)[r.status]++;}
 document.getElementById('dashboard-domains').innerHTML='<table><thead><tr><th>Domain</th><th>Pass</th><th>Fail</th><th>Review</th><th>Not Tested</th><th>N/A</th></tr></thead><tbody>'+[...groups].map(([domain,c])=>'<tr><td>'+esc(domain)+'</td>'+['PASS','FAIL','REVIEW','NT','N/A'].map(k=>'<td>'+c[k]+'</td>').join('')+'</tr>').join('')+'</tbody></table>';
}
function setupAdapter(){const labels={pam_hist:'Password History',pam_comp:'Require Complexity',pam_dcredit:'Required Digits',pam_ucredit:'Required Uppercase Characters',pam_lcredit:'Required Lowercase Characters',pam_ocredit:'Required Special Characters',pam_minclass:'Minimum Character Classes',pam_maxrepeat:'Maximum Repeated Characters',pam_retry:'Password-change Retry Limit',pam_deny:'Failed-login Lockout Threshold'};const grid=document.querySelector('#tab-policy .grid');const card=document.createElement('div');card.className='premium-card';card.innerHTML='<h3>Original Policy Baselines</h3>'+Object.entries(labels).map(([k,label])=>'<div class="form-group flex justify-between items-center"><label class="form-label" for="pol_'+k+'">'+label+'</label>'+(typeof State.policy[k]==='number'?'<input type="number" min="0" max="100000" class="form-input" style="width:100px" id="pol_'+k+'" value="'+State.policy[k]+'">':'<select class="form-input" style="width:100px" id="pol_'+k+'"><option value="yes">yes</option><option value="no">no</option></select>')+'</div>').join('');grid.append(card);
 const os=document.createElement('div');os.className='premium-card';os.innerHTML='<h3>Operating System Applicability</h3><p>Automatic detection uses supplied evidence. Select an OS only when independently confirmed.</p><select id="manual-os" class="form-input"><option value="">Automatic detection</option>'+['Linux','AIX','Solaris','HP-UX'].map(x=>'<option>'+x+'</option>').join('')+'</select>';grid.append(os);document.getElementById('manual-os').onchange=e=>{State.manualOS=e.target.value||null;refreshEvidence();invalidate();};document.getElementById('tab-policy').addEventListener('input',invalidate);
 const dash=document.getElementById('tab-dashboard');dash.insertAdjacentHTML('beforeend','<div id="evidence-coverage" class="premium-card mt-4"></div>');
 document.getElementById('file-input').onchange=e=>processUpload(e.target.files);const zone=document.getElementById('upload-zone');zone.ondragover=e=>{e.preventDefault();zone.classList.add('dragover');};zone.ondragleave=()=>zone.classList.remove('dragover');zone.ondrop=e=>{e.preventDefault();zone.classList.remove('dragover');processUpload(e.dataTransfer.files);};document.getElementById('assessment-load').onchange=e=>{if(e.target.files[0])loadAssessment(e.target.files[0]);e.target.value='';};document.addEventListener('change',e=>{if(e.target.dataset.remark){Lens.remarks[e.target.dataset.remark]=e.target.value;document.querySelectorAll('[data-remark]').forEach(x=>{if(x.dataset.remark===e.target.dataset.remark)x.value=e.target.value;});}if(e.target.dataset.na){Lens.na[e.target.dataset.na]=e.target.value.trim();invalidate();}});
 document.getElementById('finding-status-summary').addEventListener('click',e=>{const b=e.target.closest('[data-finding-filter]');if(!b)return;const filter=document.getElementById('filter-result');filter.value=filter.value===b.dataset.findingFilter?'':b.dataset.findingFilter;renderFindingsView();}); document.getElementById('server-name').addEventListener('input',serverChanged);for(const id of ['filter-result','filter-domain','filter-risk','filter-search'])document.getElementById(id).addEventListener('input',renderFindingsView);renderTestingGuide();renderResults();}
setupAdapter();

window.ITControlLens={State,Parsers,AuditEngine,ControlFramework,Upgrade,Lens,CollectionCatalog,sourceRules,sourceParserNames,runAnalysisEngine,processUpload,migrationValidation};

window.ITControlLens.migrationInventory = {originalControlCount:30,originalParserNames:["parseAssignmentFile", "parseSSHD", "parseShadow", "parsePasswd", "parseLoginsAxo", "parseGroup", "parseSudoers", "parseLinuxPAM", "parseSystemPAMConf", "parseHostTrust", "parseAccessList", "parseSuLog", "parseSecureLog", "parseMessagesLog", "parseSecuretty", "parseRpmQa", "parseLslpp", "parseShowrev", "parseSwlist", "parseAIXStanza"],framework:ControlFramework,controls:sourceRules.map(r=>({...r,check:r.check.toString(),migrated:true,uiBindings:['matrix','findings','dashboard','report']})),perUserTemplates:['AIX-USER-LEN','AIX-USER-AGE','AIX-USER-LOCK','AIX-USER-HISTORY'],collectorProfiles:Object.keys(CollectionCatalog),deliberateChanges:['WARNING mapped to REVIEW','UNABLE TO DETERMINE mapped to NT','Missing OS evidence gated to NT','Conflicting snapshots held for REVIEW','Different-host evidence retained but excluded','Auditor N/A requires a reason'],validation:'Synthetic Linux, AIX, Solaris and HP-UX results matched original; no live OS execution performed.'};
// Additive Windows / Active Directory adapter. Linux parsers and rule objects are unchanged.
const WIN_POLICY = {minPwdLen:14,maxPwdAgeDays:90,minPwdAgeDays:1,pwdHistory:24,lockoutThreshold:5,lockoutDurationMin:15,lockoutResetMin:15,dormantDays:90,screenTimeoutSeconds:900,krbtgtMaxAgeDays:180,patchMaxAgeDays:60,maxDomainAdmins:5,eventLogMinSizeKB:{Security:196608,System:32768,Application:32768},lmCompatibilityLevel:5,requiredAuditSubcategories:['Logon','Logoff','Account Lockout','User Account Management','Security Group Management','Sensitive Privilege Use','Audit Policy Change','Authentication Policy Change','Process Creation','Other Object Access Events','Security System Extension'],unsupportedOS:'Windows (?:Server (?:2000|2003|2008|2012)(?: R2)?|XP|Vista|7)(?:\\b|_)'};
const WIN_TYPES={secpol:'Windows Security Policy',auditpol:'Windows Audit Policy',netaccounts:'Windows Net Accounts',localusers:'Windows Local Users',localgroup:'Windows Local Group',hotfix:'Windows Hotfix',systeminfo:'Windows System Information',schtasks:'Windows Scheduled Tasks',services:'Windows Services',smbshares:'Windows SMB Shares',smbconfig:'Windows SMB Configuration',firewall:'Windows Firewall',defender:'Windows Defender',eventlogcfg:'Windows Event Log Configuration',rdpreg:'Windows RDP Registry',screensaver:'Windows Screen Lock Settings',adpwdpolicy:'AD Default Password Policy',adfgpp:'AD Fine-Grained Password Policy',adgroupmembers:'AD Group Members',adusers:'AD Users',adcomputers:'AD Computers',krbtgt:'AD krbtgt',adtrust:'AD Trusts',addomain:'AD Domain / Forest',adcontrollers:'AD Domain Controllers',gpo:'AD Group Policy Objects',repl:'AD Replication Health',protectedusers:'AD Protected Users',laps:'Windows / AD LAPS',events:'Windows Event Samples'};
const Win={selected:false,scope:"server",names:{server:"",domain:""},scopeFiles:{server:[],domain:[]},unixFiles:[],unixName:"",blocks:[],warnings:[],rules:[],auditDate:new Date()};
function winText(v){return Array.isArray(v)?v.join(', '):v==null?'':String(v);}
function winGet(o,k){if(!o)return undefined;const key=Object.keys(o).find(x=>x.toLowerCase()===k.toLowerCase());return key===undefined?undefined:o[key];}
function winBool(v){if(/^(true|yes|enabled|on|1)$/i.test(winText(v).trim()))return true;if(/^(false|no|disabled|off|0)$/i.test(winText(v).trim()))return false;return null;}
function winNumber(v){if(typeof v==='number')return Number.isFinite(v)?v:null;const s=winText(v).trim();return /^(?:-?\d+(?:\.\d+)?|0x[\da-f]+)$/i.test(s)?Number(s):null;}
function winDays(v,minutes=false){const s=winText(v).trim();if(/^-?\d+$/.test(s))return Number(s);const m=s.match(/^(\d+)\.(\d{1,2}):(\d{2}):(\d{2})$/)||s.match(/^()(\d{1,2}):(\d{2}):(\d{2})$/);if(!m)return null;const days=Number(m[1]||0)+Number(m[2])/24+Number(m[3])/1440+Number(m[4])/86400;return minutes?days*1440:days;}
function winDate(v){const s=winText(v).trim();if(!s)return null;let m,y,mo,d,tail='';if((m=s.match(/^(\d{4})-(\d{2})-(\d{2})(.*)$/))){[,y,mo,d,tail]=m;}else if((m=s.match(/^(\d{1,2})\/(\d{1,2})\/(\d{4})(.*)$/))){mo=m[1];d=m[2];y=m[3];tail=m[4];}else if((m=s.match(/^(\d{1,2})-(\d{1,2})-(\d{4})(.*)$/))){d=m[1];mo=m[2];y=m[3];tail=m[4];}else return null;const check=new Date(Date.UTC(+y,+mo-1,+d));if(check.getUTCFullYear()!==+y||check.getUTCMonth()!==+mo-1||check.getUTCDate()!==+d)return null;const date=new Date(String(y)+'-'+String(mo).padStart(2,'0')+'-'+String(d).padStart(2,'0')+(tail||'T00:00:00'));return Number.isNaN(+date)?null:date;}
function winAge(v,date=Win.auditDate){const d=winDate(v);return d?Math.floor((date-d)/86400000):null;}
function decodeEvidenceBytes(bytes){let enc='utf-8';if(bytes[0]===255&&bytes[1]===254)enc='utf-16le';else if(bytes[0]===254&&bytes[1]===255)enc='utf-16be';else if(!(bytes[0]===239&&bytes[1]===187&&bytes[2]===191)){const sample=bytes.slice(0,8192);let odd=0,even=0;sample.forEach((b,i)=>{if(!b)(i%2?odd++:even++);});if(odd>sample.length*.15&&odd>even*3)enc='utf-16le';}return new TextDecoder(enc).decode(bytes).replace(/^\uFEFF/,'').replace(/\r\n?/g,'\n');}
function winParseSafe(text,fn,empty){try{return fn(String(text??''));}catch(e){const result=empty();Object.defineProperty(result,'parseWarning',{value:'Malformed evidence: '+e.message,enumerable:false});return result;}}
function parseIni(text){return winParseSafe(text,s=>{const out=Object.create(null);let section='';for(const l of s.split('\n')){const t=l.trim();if(!t||/^[;#]/.test(t))continue;const h=t.match(/^\[([^\]]+)\]$/);if(h){section=h[1];out[section]??=Object.create(null);continue;}const m=t.match(/^([^=]+?)\s*=\s*(.*)$/);if(m){out[section]??=Object.create(null);out[section][m[1].trim()]=m[2].trim().replace(/^"(.*)"$/,'$1');}}return out;},()=>Object.create(null));}
function parseFormatList(text){return winParseSafe(text,s=>{const rows=[];let row=Object.create(null),key='';const flush=()=>{if(Object.keys(row).length)rows.push(row);row=Object.create(null);key='';};for(const line of s.split('\n')){if(!line.trim()){flush();continue;}const m=line.match(/^\s*([A-Za-z_][\w .()\/-]*?)\s*:\s?(.*)$/);if(m){if(Object.hasOwn(row,m[1].trim()))flush();key=m[1].trim();row[key]=m[2].trim();}else if(key&&/^\s+\S/.test(line))row[key]+=' '+line.trim();}flush();for(const row of rows)for(const k of Object.keys(row)){if(/^\{[\s\S]*\}$/.test(row[k]))row[k]=row[k].slice(1,-1).split(/,\s*/).filter(Boolean);}return rows;},()=>[]);}
function parseTableSplit2(text){return winParseSafe(text,s=>{let category='';const rows=[];for(const l of s.split('\n')){const t=l.trim();if(!t||/^[-=]+$/.test(t)||/^(System audit policy|Category\/Subcategory)/i.test(t))continue;const cols=t.split(/\s{2,}|\t+/);if(cols.length>=2&&/^(Success|Failure|No Auditing)/i.test(cols[cols.length-1]))rows.push({Category:category,Subcategory:cols[0],Setting:cols[cols.length-1]});else if(cols.length===1)category=t;}return rows;},()=>[]);}
function parseNetList(text){return winParseSafe(text,s=>{let members=false;const rows=[];for(const l of s.split('\n')){if(/^\s*-{3,}/.test(l)){members=true;continue;}if(/The command completed/i.test(l))break;if(members&&l.trim())rows.push({Name:l.trim()});}return rows;},()=>[]);}
function parseSchtasksList(text){return parseFormatList(text);}
function parseWevtutil(text){return parseFormatList(text);}
function parseNetAccounts(text){return parseFormatList(text);}
const WIN_SIDS={'S-1-5-32-544':'Administrators','S-1-5-32-545':'Users','S-1-5-32-546':'Guests','S-1-5-32-551':'Backup Operators','S-1-5-32-555':'Remote Desktop Users','S-1-1-0':'Everyone','S-1-5-11':'Authenticated Users','S-1-5-18':'SYSTEM','S-1-5-19':'Local Service','S-1-5-20':'Network Service'};
function winSID(s){s=String(s).trim().replace(/^\*/,'');return WIN_SIDS[s]||(/^S-1-5-21-(?:\d+-){3}(500|501|502|512|519|518)$/.test(s)?({'500':'Administrator','501':'Guest','502':'krbtgt','512':'Domain Admins','519':'Enterprise Admins','518':'Schema Admins'}[s.split('-').pop()]+' ['+s+']'):s);}
function classifyWindows(f){const s=f.content||'',c=f.command||'';if(/ScreenSaverIsSecure|ScreenSaveTimeOut|ScreenSaveActive|ScreenLockTimeoutSeconds/i.test(s)||/reg(?:\.exe)?\s+query[^\r\n]*(?:ScreenSave|Control Panel\\Desktop)/i.test(c))return 'screensaver';if(f.manualOverride)return Object.keys(WIN_TYPES).find(k=>WIN_TYPES[k]===f.manualOverride)||null;
 const commands=[[/Get-ADUser\s+['"]?krbtgt\b/i,'krbtgt'],[/Get-ADGroupMember\s+['"]Protected Users/i,'protectedusers'],[/Get-ADFineGrainedPasswordPolicy/i,'adfgpp'],[/Get-ADDefaultDomainPasswordPolicy|net\s+accounts\s+\/domain/i,'adpwdpolicy'],[/Get-ADGroupMember/i,'adgroupmembers'],[/Get-ADDomainController/i,'adcontrollers'],[/Get-ADComputer.*(?:ms-Mcs-AdmPwd|ms-LAPS|LAPS)/i,'laps'],[/Get-ADComputer/i,'adcomputers'],[/Get-ADUser/i,'adusers'],[/Get-ADTrust|nltest.*domain_trusts/i,'adtrust'],[/Get-ADDomain\b|Get-ADForest\b|netdom\s+query\s+fsmo/i,'addomain'],[/Get-GPO\b/i,'gpo'],[/repadmin|dcdiag/i,'repl'],[/Get-LocalUser|net\s+user\s+[^/\s]+/i,'localusers'],[/net\s+localgroup/i,'localgroup'],[/Get-HotFix|wmic\s+qfe\b/i,'hotfix'],[/\bsysteminfo\b/i,'systeminfo'],[/\bschtasks\b/i,'schtasks'],[/Win32_Service/i,'services'],[/Get-SmbServerConfiguration/i,'smbconfig'],[/Get-SmbShare/i,'smbshares'],[/netsh\s+advfirewall/i,'firewall'],[/Get-MpComputerStatus/i,'defender'],[/wevtutil\s+gl/i,'eventlogcfg'],[/reg\s+query.*(?:fDenyTSConnections|UserAuthentication)/i,'rdpreg'],[/\bauditpol\b/i,'auditpol'],[/\bnet\s+accounts\b/i,'netaccounts'],[/Get-(?:WinEvent|EventLog)/i,'events'],[/Get-.*Laps|Get-AdmPwd/i,'laps']];for(const [re,k]of commands)if(re.test(c))return k;
 if(/^\s*(?:Name|SamAccountName)\s*:\s*krbtgt\s*$/im.test(s)&&/\bPasswordLastSet\s*:/i.test(s))return 'krbtgt';if(/^\s*Group(?:Name)?\s*:\s*Protected Users\s*$/im.test(s))return 'protectedusers';
 const pairs=[['localusers',/\bName\s*:/i,/\bPasswordRequired\s*:/i],['services',/\bStartName\s*:/i,/\bPathName\s*:/i],['hotfix',/\bHotFixID\s*:/i,/\bInstalledOn\s*:/i],['schtasks',/\bTaskName\s*:/i,/\bRun As User\s*:/i]];for(const [k,a,b]of pairs)if(a.test(s)&&b.test(s))return k;
 if(/\bPrecedence\s*:/i.test(s)&&/\bAppliesTo\s*:/i.test(s))return 'adfgpp';if(/\bSamAccountName\s*:/i.test(s)&&/\bEnabled\s*:/i.test(s)&&/\b(?:LastLogonDate|AccountExpirationDate|lastLogonTimestamp)\s*:/i.test(s))return 'adusers';if(/\bOperatingSystem\s*:/i.test(s)&&/\b(?:LastLogonDate|TrustedForDelegation)\s*:/i.test(s)&&!/IsGlobalCatalog\s*:/i.test(s))return 'adcomputers';if(/\b(?:SamAccountName|DoesNotRequirePreAuth)\s*:/i.test(s)&&/\b(?:PasswordNeverExpires|PasswordLastSet|AdminCount)\s*:/i.test(s))return /^\s*(?:Name|SamAccountName)\s*:\s*krbtgt\s*$/im.test(s)?'krbtgt':'adusers';
 const tests=[[/\[(?:System Access|Privilege Rights|Registry Values)\]/i,'secpol'],[/\bPrecedence\s*:.*\n[\s\S]*\bAppliesTo\s*:/i,'adfgpp'],[/\bComplexityEnabled\s*:|\bMinPasswordLength\s*:/i,'adpwdpolicy'],[/\b(?:ms-Mcs-AdmPwd|ms-?LAPS-(?:Password|EncryptedPassword|PasswordExpirationTime)|LapsEnabled|AdmPwdEnabled)\s*[:=]/i,'laps'],[/\bIsGlobalCatalog\s*:/i,'adcontrollers'],[/\b(?:DomainMode|ForestMode)\s*:|Schema master\s+|PDC\s+\S+/i,'addomain'],[/\bTrustDirection\s*:|SIDFilteringQuarantined\s*:|^List of domain trusts:/im,'adtrust'],[/\bGpoStatus\s*:/i,'gpo'],[/\b(?:DoesNotRequirePreAuth|PasswordNotRequired|SamAccountName)\s*:[\s\S]*\b(?:PasswordNeverExpires|PasswordLastSet|AdminCount)\s*:/i,'adusers'],[/\bOperatingSystem\s*:[\s\S]*\b(?:LastLogonDate|TrustedForDelegation)\s*:/i,'adcomputers'],[/\bSamAccountName\s*:[\s\S]*\bobjectClass\s*:|\bobjectClass\s*:[\s\S]*\bSamAccountName\s*:/i,'adgroupmembers'],[/\bName\s*:[\s\S]*\bPasswordRequired\s*:/i,'localusers'],[/\bAlias name\s+[\s\S]*\bMembers\b/i,'localgroup'],[/\bHotFixID\s*:[\s\S]*\bInstalledOn\s*:/i,'hotfix'],[/^OS Name\s*:|^OS Version\s*:/im,'systeminfo'],[/\bTaskName\s*:[\s\S]*\bRun As User\s*:/i,'schtasks'],[/\bStartName\s*:[\s\S]*\bPathName\s*:/i,'services'],[/\b(?:EnableSMB1Protocol|RequireSecuritySignature)\s*:/i,'smbconfig'],[/\b(?:ShareState|AccessRight)\s*:/i,'smbshares'],[/\b(?:Domain|Private|Public) Profile Settings/i,'firewall'],[/\b(?:RealTimeProtectionEnabled|AntivirusSignatureLastUpdated)\s*:/i,'defender'],[/^\s*name\s*:[\s\S]*\b(?:maxSize|retention|enabled)\s*:/im,'eventlogcfg'],[/\b(?:fDenyTSConnections|UserAuthentication)\s+REG_DWORD/i,'rdpreg'],[/Lockout threshold\s*:|Minimum password length\s*:/i,'netaccounts'],[/\b(?:Logon\/Logoff|Account Management)[\s\S]*(?:Success|Failure|No Auditing)/i,'auditpol'],[/Replication Summary|fails\/total|failed test|passed test|Directory Server Diagnosis/i,'repl']];for(const [re,k]of tests)if(re.test(s))return k;return null;}
function splitWindowsTranscript(file){const lines=String(file.content||'').split('\n'),marks=[];const w=/^\s*(?:PS\s+)?[A-Za-z]:\\[^>\r\n]*>\s*(.*)$/i;const unix=/^\s*(?:\[[^\]\r\n]+\]|[^\s#:$@]+@[^\s:#$]+(?::[^\s#$]+)?)\s*[#$]\s+.+$/;lines.forEach((l,i)=>{const m=l.match(w);if(m)marks.push({i,command:m[1],windows:true});else if(unix.test(l))marks.push({i,windows:false});});if(!marks.some(m=>m.windows))return null;const out=[];if(marks[0].i&&lines.slice(0,marks[0].i).join('\n').trim())out.push({...file,content:lines.slice(0,marks[0].i).join('\n'),segmented:true,origin:file.origin||file.name,name:file.name+' [preamble]'});marks.forEach((m,i)=>{const end=marks[i+1]?.i??lines.length;if(m.windows){if(!m.command.trim())return;out.push({...file,name:file.name+' ['+(i+1)+': '+m.command.slice(0,100)+']',content:lines.slice(m.i+1,end).join('\n').trim(),command:m.command,origin:file.origin||file.name,segmented:true});}else out.push(...winOriginalSplit({...file,content:lines.slice(m.i,end).join('\n'),origin:undefined,segmented:false}));});return out;}
function winGroup(f){const c=f.command||'',s=f.content||'';return (c.match(/Get-ADGroupMember\s+(?:-Identity\s+)?["']([^"']+)["']/i)||c.match(/Get-ADGroupMember\s+(?:-Identity\s+)?([^\s|]+)/i)||c.match(/net\s+localgroup\s+["']([^"']+)["']/i)||c.match(/net\s+localgroup\s+([^|>\r\n]+)/i)||s.match(/^Alias name\s+(.+)$/im)||s.match(/^\s*Group(?:Name)?\s*:\s*(.+)$/im)||[])[1]?.trim()||'';}
function parseScreenSaverText(text){const converted=text.split('\n').map(line=>{const hit=line.match(/^\s*(ScreenSaveActive|ScreenSaverIsSecure|ScreenSaveTimeOut|ScreenLockTimeoutSeconds|CoverageValidated|CoverageScope|CoveredAccounts|TotalInteractiveAccounts|Account|User)\s+REG_\w+\s+(.+)$/i);return hit?hit[1]+' : '+hit[2]:line;}).join('\n');return parseFormatList(converted);}
function parseWindowsEvidence(f,key){const text=f.content||'';let data;if(key==='screensaver')data=parseScreenSaverText(text);else if(key==='hotfix'&&/^(?:HotFixID|Description|InstalledOn|Caption)\s*=/im.test(text))data=parseFormatList(text.replace(/^([A-Za-z][\w ]+)\s*=\s*(.*)$/gm,'$1 : $2'));else if(key==='secpol')data=parseIni(text);else if(key==='auditpol')data=parseTableSplit2(text);else if(key==='localgroup')data=parseNetList(text);else if(key==='schtasks')data=parseSchtasksList(text);else if(key==='eventlogcfg')data=parseWevtutil(text);else if(key==='netaccounts')data=parseNetAccounts(text);else if(key==='localusers'&&/^\s*User name\s{2,}/im.test(text)){const row={};for(const line of text.split('\n')){const m=line.match(/^\s*(User name|Account active|Password required|Password expires|Last logon)\s{2,}(.+)$/i);if(!m)continue;const k=m[1].toLowerCase(),v=m[2].trim();if(k==='user name')row.Name=v;else if(k==='account active')row.Enabled=v;else if(k==='password required')row.PasswordRequired=v;else if(k==='password expires')row.PasswordNeverExpires=/^Never$/i.test(v)?'True':'False';else if(k==='last logon')row.LastLogon=v;}data=[row];}else if(key==='rdpreg')data=parseFormatList(text.replace(/^\s*(\w+)\s+REG_\w+\s+(.*)$/gm,'$1 : $2'));else if(key==='firewall'){data=[];for(const chunk of text.split(/(?=(?:Domain|Private|Public) Profile Settings)/i)){const profile=chunk.match(/^(Domain|Private|Public) Profile Settings/i)?.[1];if(profile)data.push({Profile:profile,...parseFormatList(chunk.replace(/^(State|Firewall Policy)\s{2,}(.*)$/gm,'$1 : $2'))[0]});}}else if(key==='repl')data=[{Text:text}];else if(key==='addomain'&&/netdom\s+query\s+fsmo/i.test(f.command||''))data=parseFormatList(text.replace(/^(Schema master|Domain naming master|PDC|RID pool manager|Infrastructure master)\s{2,}(.*)$/gim,'$1 : $2'));else if(key==='adtrust'&&/nltest/i.test(f.command||''))data=parseFormatList('Name : nltest trust summary\nSummary : '+text.replace(/\n/g,' '));else data=parseFormatList(text);
 if(key==='adusers'&&Array.isArray(data)){for(const row of data){if(winGet(row,'LastLogonDate')!==undefined)continue;const value=winText(winGet(row,'lastLogonTimestamp')).trim();if(!value)continue;let parsed=null;if(/^\d{15,19}$/.test(value)){try{const ms=Number(BigInt(value)/10000n)-11644473600000;if(ms>0&&Number.isFinite(ms))parsed=new Date(ms);}catch{}}else parsed=winDate(value);if(parsed&&!Number.isNaN(+parsed))row.LastLogonDate=parsed.toISOString().slice(0,10);}}
 if(['adgroupmembers','protectedusers'].includes(key)&&Array.isArray(data))data=data.filter(r=>Object.keys(r).some(k=>!/^Group(?:Name)?$|^(?:EvidenceDate|CollectionDate|CollectedAt)$/i.test(k)));const warnings=[];if(data.parseWarning)warnings.push(data.parseWarning);if(/(?:\.\.\.|…)\s*\}?\s*$/m.test(text))warnings.push('Output appears truncated; recollect untruncated Format-List output.');if(/(?:Access is denied|AccessDenied|UnauthorizedAccess|not recognized as|Cannot find an object|PermissionDenied|fullyqualifiederrorid)/i.test(text))warnings.push('Collection failed or was incomplete.');if(key==='repl'&&!text.trim()&&!/dcdiag\b.*\/q/i.test(f.command||''))warnings.push('Empty replication output without command context.');if(!['localgroup','adgroupmembers','protectedusers','adfgpp','gpo','hotfix','repl'].includes(key)&&!(Array.isArray(data)?data.length:Object.keys(data).length))warnings.push('No structured records could be parsed. Supply English Format-List output.');if(['localgroup','adgroupmembers','protectedusers'].includes(key)&&text.trim()&&!data.length&&!/command completed successfully/i.test(text))warnings.push('Membership output was not parseable; use Format-List.');
 const dateText=text.match(/^\s*(?:EvidenceDate|CollectionDate|CollectedAt)\s*:\s*(.+)$/im)?.[1],evidenceDate=dateText?winDate(dateText):null;if(dateText&&!evidenceDate)warnings.push('Evidence date is invalid.');return {file:f,key,data,group:key==='protectedusers'?'Protected Users':winGroup(f),warnings,evidenceDate};}
const winOriginalSplit=Parsers.splitTranscript.bind(Parsers);
Parsers.splitTranscript=function(f){return (!f.segmented&&!f.origin?splitWindowsTranscript(f):null)||winOriginalSplit(f);};
const winOriginalIdentify=Parsers.identifyAndParse.bind(Parsers);
Parsers.identifyAndParse=function(){const all=State.files.flatMap(f=>this.splitTranscript(f)),windows=[],other=[];for(const f of all){const key=classifyWindows(f);if(key)windows.push({f,key});else other.push(f);}State.files=other;winOriginalIdentify();const parsed=State.files;Win.blocks=[];for(const {f,key}of windows){const b=parseWindowsEvidence(f,key);Win.blocks.push(b);f.type=WIN_TYPES[key];f.winKey=key;f.status=b.warnings.length?'Manual review':'Parsed';}State.files=windows.length?all.map(f=>windows.some(x=>x.f===f)?f:parsed.find(x=>x===f)||f):parsed;State.windows=Win.blocks;UI.renderFileTable();};
function winBlocks(...keys){return Win.blocks.filter(b=>keys.includes(b.key)&&!b.file.excluded&&!b.file.collectorFailed);}
function winRecords(...keys){return winBlocks(...keys).flatMap(b=>Array.isArray(b.data)?b.data.map(r=>({...r,_block:b})):[]);}
function winName(r){return winText(winGet(r,'SamAccountName')||winGet(r,'Name')||winGet(r,'TaskName')||winGet(r,'AccountName')||'(unidentified record)');}
function winEvidenceActive(){return Win.blocks.some(b=>!b.file.excluded);}
function winLinuxActive(){return State.files.some(f=>!f.excluded&&!classifyWindows(f)&&fileKey(f)&&fileKey(f).indexOf('win_')!==0);}
function winADActive(){return winBlocks('adpwdpolicy','adfgpp','adgroupmembers','adusers','adcomputers','krbtgt','adtrust','addomain','adcontrollers','gpo','repl','protectedusers').length>0||winBlocks('laps').some(b=>/Get-ADComputer/i.test(b.file.command||''));}
var windowsReady=true;
function activeControlRules(){if(!windowsReady||!Win.selected)return sourceRules.filter(r=>ITCLScope.includeOptional||!ITCLScope.isOptional(r.id));return Win.rules.filter(r=>r.platform===(Win.scope==='domain'?'Active Directory':'Windows Server')&&(ITCLScope.includeOptional||!ITCLScope.isOptional(r.id)));}
function winPolicy(){return State.windowsPolicy||WIN_POLICY;}
function winResult(status,observed,expected,exceptions=[],kind=''){return {status,observed:winText(observed),expected:winText(expected),exceptions:exceptions.map(x=>typeof x==='string'?{item:x}:x),reviewKind:kind};}
function winCheck(params){const bad=params.filter(p=>!p.pass);return {...winResult(bad.length?'FAIL':'PASS',params.map(p=>p.key+'='+winText(p.actual===undefined?'not configured':p.actual)).join('; '),params.map(p=>p.key+': '+p.required).join('; '),bad.map(p=>({item:p.key,observed:winText(p.actual===undefined?'not configured':p.actual),expected:p.required}))),params:params.map(p=>({...p,label:p.key,actual:p.actual===undefined?'not configured':winText(p.actual)}))};}
function winParam(key,actual,required,predicate){return {key,actual,required,pass:actual!==undefined&&actual!==''&&predicate(actual)};}
function winSetting(key){const values=[];for(const b of winBlocks('secpol'))for(const section of Object.values(b.data))for(const [k,v]of Object.entries(section))if(k.toLowerCase()===key.toLowerCase()||k.toLowerCase().endsWith('\\'+key.toLowerCase()))values.push(v);if(!values.length)return undefined;if(new Set(values.map(winText)).size>1)throw Error('Conflicting values for '+key);let v=values[0];if(/^\d+,/.test(v))v=v.replace(/^\d+,/,'').replace(/^"(.*)"$/,'$1');return v;}
function winSingle(keys,prop){const rows=winRecords(...keys),values=rows.map(r=>winGet(r,prop)).filter(v=>v!==undefined);if(new Set(values.map(winText)).size>1)throw Error('Conflicting values for '+prop);return values[0];}
function winLocal(key,label){const value=winSetting(key);if(value!==undefined)return value;return label?winSingle(['netaccounts'],label):undefined;}
function winAudit(names){const records=winRecords('auditpol');return winCheck(names.map(name=>{const rows=records.filter(r=>r.Subcategory.toLowerCase()===name.toLowerCase());const vals=[...new Set(rows.map(r=>r.Setting))];if(vals.length>1)throw Error('Conflicting audit policy for '+name);return winParam(name,vals[0],'Success and Failure',v=>/Success/i.test(v)&&/Failure/i.test(v));}));}
function winLog(names,retention){const p=winPolicy(),logs=winRecords('eventlogcfg');return winCheck(names.flatMap(name=>{const rows=logs.filter(r=>winText(winGet(r,'name')).toLowerCase()===name.toLowerCase());if(rows.length>1&&new Set(rows.map(r=>JSON.stringify(Object.fromEntries(Object.entries(r).filter(([k])=>k!=='_block'))))).size>1)throw Error('Conflicting log configuration: '+name);const r=rows[0]||{};return [winParam(name+' enabled',winGet(r,'enabled'),'true',v=>winBool(v)===true),winParam(name+' maxSize',winGet(r,'maxSize'),'>= '+(p.eventLogMinSizeKB[name]||32768)*1024+' bytes',v=>winNumber(v)>=(p.eventLogMinSizeKB[name]||32768)*1024),...(retention?[winParam(name+' retention',winGet(r,'retention'),'true (autoBackup='+winText(winGet(r,'autoBackup'))+')',v=>winBool(v)===true)]:[])];}));}
function winReview(rows,expected,kind='Manual review'){return winResult('REVIEW',rows.length+' record(s) require '+kind.toLowerCase(),expected,rows,kind);}
function winFlag(rows,expected,total){return winResult(rows.length?'FAIL':'PASS',rows.length+' exception(s) in '+total+' records',expected,rows);}
function winUnsupported(v){return new RegExp(WIN_POLICY.unsupportedOS,'i').test(winText(v));}
function winDateCheck(records,property,limit,label){const errors=[],unknown=[];for(const r of records){const raw=winGet(r,property),age=winAge(raw,r._block?.evidenceDate||Win.auditDate);if(raw===undefined||raw==='')errors.push({item:winName(r),reason:property+' not configured / not recorded'});else if(age===null||age<0)unknown.push({item:winName(r),reason:'Unparseable or future date: '+winText(raw)});else if(age>limit)errors.push({item:winName(r),reason:age+' days; maximum '+limit,observed:winText(raw)});}return winResult(errors.length?'FAIL':unknown.length?'REVIEW':'PASS',label+' checked for '+records.length+' records','Age <= '+limit+' days',[...errors,...unknown],unknown.length?'Manual review':'');}
function addWinRule(id,title,needs,expected,check,risk,rec){const platform=id.startsWith('AD-')?'Active Directory':'Windows Server';const r={id,title,needs,dependencies:needs.map(k=>'win_'+k),policyKeys:[],platform,frameworkId:id.startsWith('AD-')?'AD.ITGC':'WIN.ITGC',area:platform,targetEvidence:needs.map(k=>WIN_TYPES[k]).join(' / '),description:title,testPerformed:expected,risk:risk||'Weak or unverified '+title.toLowerCase()+' may permit unauthorized activity or prevent timely detection.',rec:rec||'Validate the listed exceptions with the system owner and align '+title.toLowerCase()+' with the approved baseline.',check};Win.rules.push(r);return r;}
// Windows Server controls. No original control or check function is modified.
addWinRule('WIN-01','Minimum password length',['secpol','netaccounts'],'Minimum length meets Windows policy.',()=>winCheck([winParam('MinimumPasswordLength',winLocal('MinimumPasswordLength','Minimum password length'),'>= '+winPolicy().minPwdLen,v=>winNumber(v)!==null&&winNumber(v)>=winPolicy().minPwdLen)]));
addWinRule('WIN-02','Maximum password age',['secpol','netaccounts'],'Maximum age is positive and within policy.',()=>winCheck([winParam('MaximumPasswordAge',winLocal('MaximumPasswordAge','Maximum password age (days)'),'1..'+winPolicy().maxPwdAgeDays+' days',v=>winNumber(v)>0&&winNumber(v)<=winPolicy().maxPwdAgeDays)]));
addWinRule('WIN-03','Minimum password age',['secpol','netaccounts'],'Minimum age meets policy.',()=>winCheck([winParam('MinimumPasswordAge',winLocal('MinimumPasswordAge','Minimum password age (days)'),'>= '+winPolicy().minPwdAgeDays+' days',v=>winNumber(v)!==null&&winNumber(v)>=winPolicy().minPwdAgeDays)]));
addWinRule('WIN-04','Password complexity',['secpol'],'PasswordComplexity = 1.',()=>winCheck([winParam('PasswordComplexity',winSetting('PasswordComplexity'),'1',v=>winNumber(v)===1)]));
addWinRule('WIN-05','Password history',['secpol','netaccounts'],'Password history meets policy.',()=>winCheck([winParam('PasswordHistorySize',winLocal('PasswordHistorySize','Length of password history maintained'),'>= '+winPolicy().pwdHistory,v=>winNumber(v)!==null&&winNumber(v)>=winPolicy().pwdHistory)]));
addWinRule('WIN-06','Reversible encryption disabled',['secpol'],'ClearTextPassword = 0.',()=>winCheck([winParam('ClearTextPassword',winSetting('ClearTextPassword'),'0',v=>winNumber(v)===0)]));
addWinRule('WIN-07','Blank passwords limited',['secpol'],'LimitBlankPasswordUse = 1 (REG_DWORD type 4).',()=>winCheck([winParam('LimitBlankPasswordUse',winSetting('LimitBlankPasswordUse'),'1',v=>winNumber(v)===1)]));
addWinRule('WIN-08','Account lockout policy',['secpol','netaccounts'],'Threshold, duration and reset window meet policy.',()=>{const p=winPolicy();return winCheck([winParam('LockoutBadCount',winLocal('LockoutBadCount','Lockout threshold'),'1..'+p.lockoutThreshold,v=>winNumber(v)>0&&winNumber(v)<=Math.min(5,p.lockoutThreshold)),winParam('LockoutDuration',winLocal('LockoutDuration','Lockout duration (minutes)'),'>= '+p.lockoutDurationMin+' minutes',v=>winNumber(v)>=p.lockoutDurationMin),winParam('ResetLockoutCount',winLocal('ResetLockoutCount','Lockout observation window (minutes)'),'>= '+p.lockoutResetMin+' minutes',v=>winNumber(v)>=p.lockoutResetMin)]);});
addWinRule('WIN-09','Guest account disabled',['secpol','localusers'],'Guest is disabled.',()=>{let v=winSetting('EnableGuestAccount');if(v===undefined){const r=winRecords('localusers').find(r=>/-501$/.test(winText(winGet(r,'SID')))||/^Guest$/i.test(winName(r)));const b=winBool(winGet(r,'Enabled'));v=b===null?undefined:b?1:0;}return winCheck([winParam('EnableGuestAccount',v,'0',v=>winNumber(v)===0)]);});
addWinRule('WIN-10','Default Administrator account',['secpol','localusers'],'Built-in Administrator is renamed or disabled.',()=>{const renamed=winSetting('NewAdministratorName'),enabled=winSetting('EnableAdminAccount');const r=winRecords('localusers').find(r=>/-500$/.test(winText(winGet(r,'SID')))||/^Administrator$/i.test(winName(r)));const pass=(renamed!==undefined&&String(renamed).trim()&&!/^Administrator$/i.test(renamed))||winNumber(enabled)===0||(r&&(winBool(winGet(r,'Enabled'))===false||(/-500$/.test(winText(winGet(r,'SID')))&&!/^Administrator$/i.test(winName(r)))));return winCheck([winParam('Built-in Administrator',r?winName(r)+'; Enabled='+winText(winGet(r,'Enabled')):renamed===undefined&&enabled===undefined?undefined:'Name='+renamed+'; Enabled='+enabled,'renamed or disabled',()=>!!pass)]);});
function winAccountHygiene(records,ad){const bad=[],review=[];for(const r of records){const item=winName(r),enabled=winBool(winGet(r,'Enabled'));if(enabled===null)bad.push({item,reason:'Enabled not configured / recorded'});if(enabled===false)continue;for(const [key,undesired]of ad?[['PasswordNeverExpires',true],['PasswordNotRequired',true],['DoesNotRequirePreAuth',true]]:[['PasswordNeverExpires',true],['PasswordRequired',false]]){let v=winGet(r,key);if(!ad&&key==='PasswordNeverExpires'&&v===undefined&&winGet(r,'PasswordExpires')!==undefined)v=winText(winGet(r,'PasswordExpires')).trim()==='';const b=winBool(v);if(b===null)bad.push({item,reason:key+' not configured / recorded'});else if(b===undesired)bad.push({item,reason:key+'='+b});}const last=winGet(r,ad?'LastLogonDate':'LastLogon')??winGet(r,'LastLogonDate');if(last===undefined||last==='')bad.push({item,reason:'Enabled account has no logon recorded; confirm account creation date'});else{const age=winAge(last,r._block?.evidenceDate||Win.auditDate);if(age===null||age<0)review.push({item,reason:'Unparseable or future last-logon date: '+winText(last)});else if(age>winPolicy().dormantDays)bad.push({item,reason:'Dormant '+age+' days'});}if(ad&&winNumber(winGet(r,'AdminCount'))===1){const privileged=winRecords('adgroupmembers').filter(m=>/^(Domain Admins|Enterprise Admins|Administrators|Schema Admins)$/i.test(m._block.group));if(!privileged.some(m=>winName(m).toLowerCase()===item.toLowerCase()))review.push({item,reason:'AdminCount=1; no matching privileged membership in supplied group evidence'});}}return winResult(bad.length?'FAIL':review.length?'REVIEW':'PASS',bad.length+' hygiene exceptions; '+review.length+' unresolved dates/memberships','Enabled accounts meet password and inactivity policy',[...bad,...review],review.length?'Manual review':'');}
addWinRule('WIN-11','Local accounts review',['localusers'],'Review enabled accounts, password flags and dormant accounts.',()=>winAccountHygiene(winRecords('localusers'),false));
function winMembership(keys,pattern,mode='review'){const blocks=winBlocks(...keys),unknown=blocks.filter(b=>!b.group);const relevant=blocks.filter(b=>pattern.test(b.group));if(!relevant.length&&!unknown.length)return winResult('NT','Relevant group evidence not provided','Provide membership for '+pattern);const items=relevant.flatMap(b=>b.data.map(r=>({item:winName(r),group:b.group,reason:/\\|^(?:svc|service|admin|shared|test|sql)/i.test(winName(r))?'Domain / shared / service identity: validate authorization':'Validate authorization'})));items.push(...unknown.flatMap(b=>b.data.length?b.data.map(r=>({item:winName(r),group:'Not identified',reason:'Group not identified; supply the command line'})):[{item:b.file.name,reason:'Group not identified'}]));if(unknown.length)return winReview(items,'Group identity and complete membership required');if(mode==='empty')return winFlag(items,'Group should be empty outside approved changes',items.length);if(mode==='admin'&&relevant.some(b=>b.data.length>winPolicy().maxDomainAdmins))return winReview(items,'Validate membership; maximum '+winPolicy().maxDomainAdmins+' per privileged group','Warning');return winReview(items,'Reconcile all members with approved access, including nested membership');}
addWinRule('WIN-12','Local Administrators membership',['localgroup'],'Review all local Administrators and domain/shared identities.',()=>winMembership(['localgroup'],/^Administrators$/i));
addWinRule('WIN-13','Other privileged local groups',['localgroup'],'Review Remote Desktop Users, Backup / Power / Server Operators.',()=>winMembership(['localgroup'],/^(Remote Desktop Users|Backup Operators|Power Users|Server Operators)$/i));
addWinRule('WIN-14','User rights assignment review',['secpol'],'Review sensitive rights and deny-logon rights for Guests.',()=>{const rights=['SeDebugPrivilege','SeRemoteInteractiveLogonRight','SeNetworkLogonRight','SeBackupPrivilege','SeRestorePrivilege','SeTakeOwnershipPrivilege','SeBatchLogonRight','SeInteractiveLogonRight','SeLoadDriverPrivilege','SeTcbPrivilege'],deny=['SeDenyInteractiveLogonRight','SeDenyRemoteInteractiveLogonRight','SeDenyNetworkLogonRight'],bad=[],list=[];for(const k of rights){const raw=winSetting(k);if(raw===undefined){bad.push({item:k,reason:'Not configured'});continue;}const names=String(raw).split(',').filter(Boolean).map(winSID);list.push({item:k,members:names.join(', ')});for(const n of names)if(/^(Everyone|Users|Authenticated Users|Guests)$/i.test(n))bad.push({item:k,member:n,reason:'Broad group holds sensitive privilege'});}for(const k of deny){const raw=winSetting(k);if(raw===undefined||!String(raw).split(',').map(winSID).some(n=>/^Guests?(?:\s|$|\[)/i.test(n)))bad.push({item:k,reason:'Guest deny-logon assignment not configured'});}return winResult(bad.length?'FAIL':'REVIEW',bad.length+' exceptions; full rights population listed','Restrict sensitive rights and deny Guest logon',[...bad,...list],'Manual review');});
addWinRule('WIN-15','RDP / remote access',['rdpreg'],'RDP disabled, or enabled with Network Level Authentication.',()=>{const deny=winSingle(['rdpreg'],'fDenyTSConnections'),nla=winSingle(['rdpreg'],'UserAuthentication');return winCheck([winParam('RDP / NLA',deny===undefined?undefined:'fDenyTSConnections='+deny+'; UserAuthentication='+nla,'RDP disabled (1), or enabled (0) with NLA (1)',()=>winNumber(deny)===1||(winNumber(deny)===0&&winNumber(nla)===1))]);});
addWinRule('WIN-16','Security options',['secpol'],'NTLMv2 only, no LM hashes, banner, inactivity timeout and hidden last user.',()=>winCheck([winParam('LmCompatibilityLevel',winSetting('LmCompatibilityLevel'),'>= '+winPolicy().lmCompatibilityLevel,v=>winNumber(v)>=winPolicy().lmCompatibilityLevel),winParam('NoLMHash',winSetting('NoLMHash'),'1',v=>winNumber(v)===1),winParam('LegalNoticeText',winSetting('LegalNoticeText'),'non-empty',v=>!!String(v).trim()),winParam('LegalNoticeCaption',winSetting('LegalNoticeCaption'),'non-empty',v=>!!String(v).trim()),winParam('InactivityTimeoutSecs',winSetting('InactivityTimeoutSecs'),'1..900',v=>winNumber(v)>0&&winNumber(v)<=900),winParam('DontDisplayLastUserName',winSetting('DontDisplayLastUserName'),'1',v=>winNumber(v)===1)]));
addWinRule('WIN-17','Audit policy',['auditpol'],'Required subcategories audit Success and Failure; DS auditing on DCs.',()=>winAudit([...winPolicy().requiredAuditSubcategories,...(winBlocks('adcontrollers').length?['Directory Service Changes','Directory Service Access']:[])]));
addWinRule('WIN-18','Event log configuration',['eventlogcfg'],'Security/System/Application enabled, sized and protected against silent overwrite.',()=>winLog(['Security','System','Application'],true));
addWinRule('WIN-19','Authentication logging active',['auditpol'],'Logon, Logoff, Account Lockout and credential-validation auditing enabled.',()=>winAudit(['Logon','Logoff','Account Lockout','Credential Validation']));
addWinRule('WIN-20','Privileged activity logging',['auditpol','events'],'Sensitive Privilege Use, Special Logon and Security Group Management audited.',()=>{if(!winBlocks('auditpol').length)return winResult('NT','Audit policy evidence not provided','Provide auditpol; events alone do not prove configuration');const result=winAudit(['Sensitive Privilege Use','Special Logon','Security Group Management']);const samples=winRecords('events').filter(r=>[4672,4728,4732].includes(winNumber(winGet(r,'Id')??winGet(r,'EventID'))));result.observed+='; sample events 4672/4728/4732 supplied: '+samples.length;result.exceptions.push(...samples.map(r=>({item:winGet(r,'Id')??winGet(r,'EventID'),sample:winText(winGet(r,'Message'))})));return result;});
addWinRule('WIN-21','System anomaly logging',['eventlogcfg'],'System/Application logs enabled and sized.',()=>winLog(['System','Application'],false));
addWinRule('WIN-22','Patching',['hotfix','systeminfo'],'Latest dated hotfix within policy; unsupported OS fails.',()=>{const systems=winRecords('systeminfo'),os=systems.map(r=>winGet(r,'OS Name')).filter(Boolean).join('; '),build=systems.map(r=>winGet(r,'OS Version')).filter(Boolean).join('; ');if(winUnsupported(os))return winResult('FAIL',os+'; '+build,'Supported OS / validated support entitlement',[{item:os,reason:'OS beyond standard extended support; validate any ESU entitlement separately'}]);const rows=winRecords('hotfix'),dates=rows.map(r=>({r,date:winDate(winGet(r,'InstalledOn'))}));if(!dates.length)return winResult('REVIEW',os+'; build '+build+'; no dated hotfix evidence','Dated Get-HotFix output within '+winPolicy().patchMaxAgeDays+' days',[],'Manual review');if(dates.some(x=>!x.date))return winReview(dates.filter(x=>!x.date).map(x=>({item:winText(winGet(x.r,'HotFixID')),reason:'InstalledOn missing or unparseable'})),'Provide valid installation dates before concluding patch currency');dates.sort((a,b)=>b.date-a.date);const latest=dates[0],age=Math.floor(((latest.r._block.evidenceDate||Win.auditDate)-latest.date)/86400000);return winResult(age>winPolicy().patchMaxAgeDays?'FAIL':age<0||!os?'REVIEW':'PASS',os+'; build '+build+'; latest '+winText(winGet(latest.r,'HotFixID'))+' on '+winText(winGet(latest.r,'InstalledOn'))+' ('+age+' days)','Latest hotfix age <= '+winPolicy().patchMaxAgeDays+' days',age>winPolicy().patchMaxAgeDays?[{item:winText(winGet(latest.r,'HotFixID')),ageDays:age}]:[],age<0||!os?'Manual review':'');});
addWinRule('WIN-23','Scheduled tasks review',['schtasks'],'Review non-Microsoft tasks, privileged run-as identities and script/writable paths.',()=>{const rows=winRecords('schtasks'),list=rows.filter(r=>!/^\\Microsoft\\/i.test(winText(winGet(r,'TaskName')))||/SYSTEM|Administrator/i.test(winText(winGet(r,'Run As User')))||/\\(?:Temp|ProgramData|Users)\\|\.(?:ps1|bat|cmd|vbs)\b/i.test(winText(winGet(r,'Task To Run'))));return winReview(list.map(r=>({item:winGet(r,'TaskName'),runAs:winGet(r,'Run As User'),command:winGet(r,'Task To Run'),state:winGet(r,'Scheduled Task State')})),'Validate task ownership, command path permissions and authorization');});
addWinRule('WIN-24','Scheduled task activity logging',['eventlogcfg','auditpol'],'TaskScheduler Operational enabled and task-change auditing configured.',()=>{const a=winLog(['Microsoft-Windows-TaskScheduler/Operational'],false);a.params=a.params.filter(p=>!p.key.endsWith(' maxSize'));const b=winAudit(['Other Object Access Events']);return winCheck([...a.params,...b.params]);});
addWinRule('WIN-25','Batch logon right',['secpol'],'Review SeBatchLogonRight holders.',()=>{const raw=winSetting('SeBatchLogonRight');if(raw===undefined)return winResult('FAIL','SeBatchLogonRight not configured','Explicit approved assignment');return winReview(String(raw).split(',').filter(Boolean).map(s=>({item:winSID(s)})),'Validate approved identities permitted to run batch tasks');});
addWinRule('WIN-26','Services review',['services'],'Review user service identities and unquoted executable paths.',()=>{const list=[];for(const r of winRecords('services')){const name=winName(r),account=winText(winGet(r,'StartName')),path=winText(winGet(r,'PathName'));if(!account||!path)list.push({item:name,reason:'StartName / PathName not recorded'});else{if(!/^(LocalSystem|NT AUTHORITY\\(?:LocalService|NetworkService|SYSTEM)|NT SERVICE\\.+)$/i.test(account))list.push({item:name,reason:'Service runs as user account',account,path});const exe=path.match(/^(.+?\.exe)(?:\s|$)/i)?.[1];if(exe&&!path.startsWith('"')&&/\s/.test(exe))list.push({item:name,reason:'Unquoted executable path with spaces; validate ACLs',path});}}return winReview(list,'Validate service identities, least privilege and executable path permissions');});
addWinRule('WIN-27','Network shares',['smbshares'],'Flag broad full-control access; review non-default shares.',()=>{const rows=winRecords('smbshares'),bad=[],review=[];for(const r of rows){const name=winText(winGet(r,'Name')),account=winText(winGet(r,'AccountName')),right=winText(winGet(r,'AccessRight')),accessType=winText(winGet(r,'AccessControlType'));if(/(?:^|\\)(Everyone|Authenticated Users)$/i.test(account)&&/^Full(?: Control)?$/i.test(right)&&!/^Deny$/i.test(accessType))bad.push({item:name||'(share not identified)',account,access:right,reason:'Broad principal has full control'});if(name&&!/^(ADMIN\$|IPC\$|[A-Z]\$)$/i.test(name))review.push({item:name,account,access:right||'ACL not provided',reason:'Non-default share'});}return winResult(bad.length?'FAIL':'REVIEW',bad.length+' broad full-control grants; '+review.length+' share records','Approved shares and least-privilege ACLs',[...bad,...review],'Manual review');});
addWinRule('WIN-28','SMB hardening',['smbconfig'],'SMBv1 disabled and signing required.',()=>winCheck([winParam('EnableSMB1Protocol',winSingle(['smbconfig'],'EnableSMB1Protocol'),'False',v=>winBool(v)===false),winParam('RequireSecuritySignature',winSingle(['smbconfig'],'RequireSecuritySignature'),'True',v=>winBool(v)===true)]));
addWinRule('WIN-29','Windows Firewall',['firewall'],'Domain/Private/Public profiles ON, inbound block.',()=>{const rows=winRecords('firewall');return winCheck(['Domain','Private','Public'].flatMap(p=>{const profiles=rows.filter(r=>r.Profile===p);if(profiles.length>1)throw Error('Multiple firewall snapshots for '+p);const r=profiles[0];return [winParam(p+' State',winGet(r,'State'),'ON',v=>winBool(v)===true),winParam(p+' inbound',winGet(r,'Firewall Policy'),'BlockInbound',v=>/^BlockInbound(?:Always)?\b/i.test(v))];}));});
addWinRule('WIN-30','Antivirus / Defender',['defender'],'Real-time and engine enabled; signatures <= 7 days.',()=>{const raw=winSingle(['defender'],'AntivirusSignatureLastUpdated'),age=winAge(raw,winBlocks('defender')[0]?.evidenceDate||Win.auditDate);const r=winCheck([winParam('RealTimeProtectionEnabled',winSingle(['defender'],'RealTimeProtectionEnabled'),'True',v=>winBool(v)===true),winParam('AntivirusEnabled',winSingle(['defender'],'AntivirusEnabled'),'True',v=>winBool(v)===true),winParam('AMServiceEnabled',winSingle(['defender'],'AMServiceEnabled'),'True',v=>winBool(v)===true),winParam('AntivirusSignatureLastUpdated',raw,'Age <= 7 days',()=>age!==null&&age>=0&&age<=7)]);if(raw&& (age===null||age<0)&&r.params.slice(0,3).every(p=>p.pass))r.status='REVIEW';return r;});
addWinRule('WIN-31','LAPS configuration',['laps'],'Check LAPS configured; attribute visibility alone does not prove complete coverage.',()=>{const rows=winRecords('laps'),flags=rows.flatMap(r=>['LapsEnabled','AdmPwdEnabled'].filter(k=>winGet(r,k)!==undefined).map(k=>({item:winName(r),key:k,value:winGet(r,k)}))),disabled=flags.filter(x=>winBool(x.value)===false);if(disabled.length)return winResult('FAIL','LAPS disabled','Enabled and validated LAPS policy',disabled);return winReview(rows.map(r=>({item:winName(r),evidence:Object.keys(r).filter(k=>/laps|admpwd/i.test(k)).join(', ')})),'Validate LAPS policy, rotation, reader permissions and coverage; hidden attributes may reflect read permissions');});
function winDomainParams(r){const p=winPolicy();return [winParam('MinPasswordLength',winGet(r,'MinPasswordLength'),'>= '+p.minPwdLen,v=>winNumber(v)>=p.minPwdLen),winParam('ComplexityEnabled',winGet(r,'ComplexityEnabled'),'True',v=>winBool(v)===true),winParam('PasswordHistoryCount',winGet(r,'PasswordHistoryCount'),'>= '+p.pwdHistory,v=>winNumber(v)>=p.pwdHistory),winParam('MaxPasswordAge',winGet(r,'MaxPasswordAge'),'1..'+p.maxPwdAgeDays+' days',v=>winDays(v)>0&&winDays(v)<=p.maxPwdAgeDays),winParam('MinPasswordAge',winGet(r,'MinPasswordAge'),'>= '+p.minPwdAgeDays+' days',v=>winDays(v)>=p.minPwdAgeDays),winParam('LockoutThreshold',winGet(r,'LockoutThreshold'),'1..'+p.lockoutThreshold,v=>winNumber(v)>0&&winNumber(v)<=Math.min(5,p.lockoutThreshold)),winParam('LockoutDuration',winGet(r,'LockoutDuration'),'>= '+p.lockoutDurationMin+' minutes',v=>winDays(v,true)>=p.lockoutDurationMin),winParam('LockoutObservationWindow',winGet(r,'LockoutObservationWindow'),'>= '+p.lockoutResetMin+' minutes',v=>winDays(v,true)>=p.lockoutResetMin),winParam('ReversibleEncryptionEnabled',winGet(r,'ReversibleEncryptionEnabled'),'False',v=>winBool(v)===false)];}
addWinRule('AD-01','Domain password policy',['adpwdpolicy'],'Domain policy meets password, lockout and reversible-encryption baselines.',()=>{const rows=winRecords('adpwdpolicy');if(rows.length>1)throw Error('Multiple domain policy records; reconcile the effective domain');let r=rows[0]||{};if(winGet(r,'Minimum password length')!==undefined){r={MinPasswordLength:winGet(r,'Minimum password length'),MaxPasswordAge:winGet(r,'Maximum password age (days)'),MinPasswordAge:winGet(r,'Minimum password age (days)'),PasswordHistoryCount:winGet(r,'Length of password history maintained'),LockoutThreshold:winGet(r,'Lockout threshold'),LockoutDuration:winGet(r,'Lockout duration (minutes)'),LockoutObservationWindow:winGet(r,'Lockout observation window (minutes)')};}return winCheck(winDomainParams(r));});
addWinRule('AD-02','Fine-grained password policies',['adfgpp'],'Compare each PSO to the domain baseline and identify its subjects.',()=>{const domain=winRecords('adpwdpolicy')[0],rows=winRecords('adfgpp');const list=[];for(const r of rows){const deviations=winDomainParams(r).filter(p=>!p.pass).map(p=>p.key+'='+winText(p.actual)+' (required '+p.required+')');if(domain){for(const key of ['MinPasswordLength','PasswordHistoryCount','MinPasswordAge','MaxPasswordAge','LockoutThreshold','LockoutDuration','LockoutObservationWindow']){const minutes=/Duration|Window/.test(key),a=/Age|Duration|Window/.test(key)?winDays(winGet(r,key),minutes):winNumber(winGet(r,key)),b=/Age|Duration|Window/.test(key)?winDays(winGet(domain,key),minutes):winNumber(winGet(domain,key));if(a!==null&&b!==null&&(/MaxPasswordAge|LockoutThreshold/.test(key)?a===0||(b>0&&a>b):a<b))deviations.push(key+' weaker than domain ('+winText(winGet(domain,key))+')');}for(const key of ['ComplexityEnabled','ReversibleEncryptionEnabled'])if(winBool(winGet(r,key))!==winBool(winGet(domain,key)))deviations.push(key+' differs from domain');}list.push({item:winName(r),precedence:winGet(r,'Precedence'),appliesTo:winText(winGet(r,'AppliesTo'))||'Not identified',reason:deviations.join('; ')||'Review assignment and effective policy'});}if(!domain)list.push({item:'Domain policy',reason:'Not provided; comparison incomplete'});return winReview(list,'No weaker effective policies without approved exceptions');});
addWinRule('AD-03','Privileged administrator groups',['adgroupmembers'],'Review Domain Admins / Enterprise Admins / Administrators membership and counts.',()=>winMembership(['adgroupmembers'],/^(Domain Admins|Enterprise Admins|Administrators)$/i,'admin'));
addWinRule('AD-04','Schema Admins',['adgroupmembers'],'Schema Admins empty outside approved schema changes.',()=>winMembership(['adgroupmembers'],/^Schema Admins$/i,'empty'));
addWinRule('AD-05','Operator groups',['adgroupmembers'],'Review Account / Server / Backup / Print Operators.',()=>winMembership(['adgroupmembers'],/^(Account Operators|Server Operators|Backup Operators|Print Operators)$/i));
addWinRule('AD-06','Account hygiene exceptions',['adusers'],'Review enabled accounts, password/pre-auth flags, inactivity and AdminCount.',()=>winAccountHygiene(winRecords('adusers'),true));
addWinRule('AD-07','Privileged or non-expiring SPN accounts',['adusers','adgroupmembers'],'Review SPN accounts with privileged membership or non-expiring passwords.',()=>{if(!winBlocks('adusers').length)return winResult('NT','AD user evidence not provided','AD users with SPNs and group membership');const privileged=new Set(winRecords('adgroupmembers').filter(r=>/^(Domain Admins|Enterprise Admins|Administrators|Schema Admins)$/i.test(r._block.group)).map(r=>winName(r).toLowerCase()));const rows=winRecords('adusers'),list=rows.filter(r=>winText(winGet(r,'ServicePrincipalName')).trim()&&(privileged.has(winName(r).toLowerCase())||winBool(winGet(r,'PasswordNeverExpires'))===true)).map(r=>({item:winName(r),SPNs:winText(winGet(r,'ServicePrincipalName')),privileged:privileged.has(winName(r).toLowerCase()),PasswordNeverExpires:winGet(r,'PasswordNeverExpires')}));if(!winBlocks('adgroupmembers').length)list.push({item:'Privileged membership',reason:'Not supplied; correlation incomplete'});return winReview(list,'Review service account privilege, password rotation and managed-account alternatives');});
addWinRule('AD-08','krbtgt password age',['krbtgt','adusers'],'krbtgt PasswordLastSet within policy.',()=>{const rows=[...winRecords('krbtgt'),...winRecords('adusers').filter(r=>/^krbtgt$/i.test(winName(r))||/-502$/.test(winText(winGet(r,'SID'))))];if(!rows.length)return winResult('REVIEW','krbtgt account not identified in supplied user evidence','Provide Get-ADUser krbtgt',[],'Manual review');return winDateCheck(rows,'PasswordLastSet',winPolicy().krbtgtMaxAgeDays,'krbtgt password age');});
addWinRule('AD-09','Default domain accounts',['adusers'],'Guest disabled and built-in Administrator renamed or disabled/restricted.',()=>{const rows=winRecords('adusers'),guest=rows.find(r=>/-501$/.test(winText(winGet(r,'SID')))||/^Guest$/i.test(winName(r))),admin=rows.find(r=>/-500$/.test(winText(winGet(r,'SID')))||/^Administrator$/i.test(winName(r)));const result=winCheck([winParam('Guest Enabled',winGet(guest,'Enabled'),'False',v=>winBool(v)===false),winParam('Administrator',admin?winName(admin)+'; Enabled='+winText(winGet(admin,'Enabled')):undefined,'renamed or disabled; validate restrictions',()=>!!admin&&(winBool(winGet(admin,'Enabled'))===false||(/-500$/.test(winText(winGet(admin,'SID')))&&!/^Administrator$/i.test(winName(admin)))))]);result.observed+='; SID required to identify renamed built-in accounts';return result;});
addWinRule('AD-10','Domain trusts',['adtrust'],'Review trust direction, type, filtering and quarantine.',()=>winReview(winRecords('adtrust').map(r=>({item:winName(r),direction:winGet(r,'TrustDirection')??winGet(r,'Direction'),type:winGet(r,'TrustType'),SIDFilteringQuarantined:winGet(r,'SIDFilteringQuarantined'),SIDFilteringForestAware:winGet(r,'SIDFilteringForestAware'),reason:/Bidirectional/i.test(winText(winGet(r,'TrustDirection')??winGet(r,'Direction')))?'Bidirectional trust: validate need':(winBool(winGet(r,'SIDFilteringQuarantined'))!==true&&winBool(winGet(r,'SIDFilteringForestAware'))!==true)?'SID filtering / quarantine not demonstrated':'Validate scope and authorization'})),'Approved trusts with appropriate SID filtering and least privilege'));
addWinRule('AD-11','Unconstrained delegation',['adcomputers','adusers','adcontrollers'],'Unconstrained delegation must not apply to non-DC accounts.',()=>{const dcs=new Set(winRecords('adcontrollers').flatMap(r=>[winName(r),winText(winGet(r,'HostName'))]).map(s=>s.toLowerCase().replace(/\$$/,'')));const rows=winRecords('adcomputers','adusers'),bad=[],unknown=[];if(!winBlocks('adcomputers','adusers').length)return winResult('NT','User/computer delegation evidence not provided','Provide TrustedForDelegation on user and computer records');for(const r of rows){const v=winBool(winGet(r,'TrustedForDelegation'));if(v===null){bad.push({item:winName(r),reason:'TrustedForDelegation not recorded'});continue;}if(!v)continue;const name=winName(r).toLowerCase().replace(/\$$/,''),isDC=dcs.has(name)||dcs.has(winText(winGet(r,'DNSHostName')).toLowerCase())||/OU=Domain Controllers,/i.test(winText(winGet(r,'DistinguishedName')));if(!isDC){if(r._block.key==='adcomputers'&&!dcs.size&&!winGet(r,'DistinguishedName'))unknown.push({item:winName(r),reason:'Delegation enabled; DC inventory / DN missing'});else bad.push({item:winName(r),reason:'Unconstrained delegation on non-DC account'});}}return winResult(bad.length?'FAIL':unknown.length?'REVIEW':'PASS',bad.length+' exceptions; '+unknown.length+' unresolved DC identities','No unconstrained delegation on non-DC accounts',[...bad,...unknown],unknown.length?'Manual review':'');});
addWinRule('AD-12','Domain and forest functional levels',['addomain'],'Review functional levels below Windows Server 2016 baseline.',()=>{const fields=['DomainMode','ForestMode'],items=fields.map(k=>({item:k,value:winSingle(['addomain'],k)})),missing=items.filter(x=>x.value===undefined);if(missing.length)return winResult('FAIL','Functional level not recorded','DomainMode and ForestMode recorded',missing.map(x=>({item:x.item,reason:'Not configured / recorded'})));const low=items.filter(x=>/2000|2003|2008|2012/i.test(winText(x.value))),unknown=items.filter(x=>!/(?:2016|2025)/.test(winText(x.value))&&!low.includes(x));return winResult(low.length||unknown.length?'REVIEW':'PASS',items.map(x=>x.item+'='+x.value).join('; '),'Windows Server 2016 or later functional level (audit baseline)',[...low.map(x=>({...x,reason:'Below audit baseline; review compatibility and upgrade plan'})),...unknown.map(x=>({...x,reason:'Unrecognized level; validate manually'}))],low.length?'Warning':unknown.length?'Manual review':'');});
addWinRule('AD-13','Domain controllers and FSMO roles',['adcontrollers','addomain'],'Review DC OS support, redundancy and FSMO role holders.',()=>{const rows=winRecords('adcontrollers');if(!rows.length)return winResult('NT','DC inventory not provided','Get-ADDomainController inventory');const list=rows.map(r=>({item:winName(r),OS:winGet(r,'OperatingSystem'),roles:winText(winGet(r,'OperationMasterRoles')),globalCatalog:winGet(r,'IsGlobalCatalog')}));const roles=winRecords('addomain').flatMap(r=>Object.entries(r).filter(([k])=>/Master|Emulator|Schema|Naming/i.test(k)).map(([role,holder])=>({item:role,holder:winText(holder)})));const bad=list.filter(r=>winUnsupported(r.OS)||!r.OS);return winResult(bad.length?'FAIL':rows.length===1?'REVIEW':'REVIEW',rows.length+' DC(s); '+bad.length+' unsupported / unrecorded OS','Supported DCs with redundancy and validated FSMO placement',[...list,...roles],rows.length===1?'Warning':'Manual review');});
addWinRule('AD-14','DC audit policy',['auditpol'],'DS Access, Account Logon and Account Management audit Success and Failure.',()=>winAudit(['Directory Service Access','Directory Service Changes','Credential Validation','Kerberos Authentication Service','Kerberos Service Ticket Operations','User Account Management','Security Group Management']));
addWinRule('AD-15','GPO review',['gpo'],'Review disabled GPOs and modification history.',()=>winReview(winRecords('gpo').map(r=>{const age=winAge(winGet(r,'ModificationTime'),r._block.evidenceDate||Win.auditDate);return {item:winGet(r,'DisplayName'),status:winGet(r,'GpoStatus'),modified:winGet(r,'ModificationTime'),reason:!/^AllSettingsEnabled$/i.test(winText(winGet(r,'GpoStatus')))?'Settings disabled / status not recorded':age===null||age<0?'Unparseable or future modification date':age<=30?'Recently modified ('+age+' days)':age>365?'Not modified for over one year':'Review change authorization'};}),'Reconcile GPO status, scope and changes with approved requests'));
addWinRule('AD-16','Replication health',['repl'],'No repadmin failures or dcdiag failed tests.',()=>{const bad=[],unknown=[];let proof=0;for(const b of winBlocks('repl')){const s=b.file.content;if(!s.trim()&&/dcdiag.*\/q/i.test(b.file.command)){proof++;continue;}for(const l of s.split('\n')){const m=l.match(/\b(\d+)\s*\/\s*(\d+)\s+(?:\d+|\d+\.\d+)/);if(m){proof++;if(+m[1]>0)bad.push({item:b.file.name,reason:l.trim()});}if(/failed test|replication.*failed|experienced.*operational errors/i.test(l))bad.push({item:b.file.name,reason:l.trim()});if(/passed test/i.test(l))proof++;}if(!s.trim()||(!/fails\/total|passed test|failed test/i.test(s)&&s.trim()))unknown.push({item:b.file.name,reason:'No recognizable replication-test result'});}return winResult(bad.length?'FAIL':unknown.length||!proof?'REVIEW':'PASS',bad.length+' failure(s); '+proof+' result rows','Zero failed replication operations / diagnostic tests',[...bad,...unknown],unknown.length||!proof?'Manual review':'');});
addWinRule('AD-17','Stale computers and unsupported OS',['adcomputers'],'Review dormant computers and unsupported OS.',()=>{const rows=winRecords('adcomputers'),bad=[],unknown=[];for(const r of rows){const item=winName(r),os=winGet(r,'OperatingSystem'),raw=winGet(r,'LastLogonDate'),age=winAge(raw,r._block.evidenceDate||Win.auditDate);if(winUnsupported(os)||!os)bad.push({item,reason:'Unsupported OS or OS not recorded',OS:os});if(raw===undefined||raw==='')bad.push({item,reason:'No last-logon date recorded'});else if(age===null||age<0)unknown.push({item,reason:'Unparseable or future date: '+winText(raw)});else if(age>winPolicy().dormantDays)bad.push({item,reason:'Dormant '+age+' days'});}return winResult(bad.length?'FAIL':unknown.length?'REVIEW':'PASS',bad.length+' exceptions; '+unknown.length+' dates needing review','Supported OS and last logon within '+winPolicy().dormantDays+' days',[...bad,...unknown],unknown.length?'Manual review':'');});
addWinRule('AD-18','Protected Users and LAPS coverage',['protectedusers','adgroupmembers','laps','adcomputers'],'Review privileged membership protection and LAPS coverage without exposing passwords.',()=>{const members=winRecords('protectedusers'),protectedSet=new Set(members.map(r=>winName(r).toLowerCase())),admins=winRecords('adgroupmembers').filter(r=>/^(Domain Admins|Enterprise Admins|Administrators|Schema Admins)$/i.test(r._block.group)),list=admins.filter(r=>!protectedSet.has(winName(r).toLowerCase())).map(r=>({item:winName(r),reason:'Privileged account not found in supplied Protected Users membership'}));if(!winBlocks('protectedusers').length)list.push({item:'Protected Users',reason:'Membership evidence not provided'});if(!winBlocks('adgroupmembers').length)list.push({item:'Privileged groups',reason:'Membership evidence not provided'});const computers=winRecords('adcomputers'),laps=winRecords('laps');for(const r of computers){const match=laps.find(x=>winName(x).toLowerCase()===winName(r).toLowerCase())||r;const attrs=['ms-Mcs-AdmPwd','ms-LAPS-Password','msLAPS-Password','msLAPS-EncryptedPassword'];if(!attrs.some(k=>winText(winGet(match,k)).trim()))list.push({item:winName(r),reason:'LAPS attribute absent / unreadable; validate permissions and deployment coverage'});}if(!computers.length)list.push({item:'Computers',reason:'Computer population not provided; coverage cannot be established'});return winReview(list,'Validate eligible privileged accounts in Protected Users and LAPS coverage; account compatibility requires owner review',admins.some(r=>!protectedSet.has(winName(r).toLowerCase()))?'Warning':'Manual review');});
// New AD risk indicators. Existing AD-01 through AD-18 evaluation objects remain untouched.
addWinRule('AD-19','Expired accounts still enabled',['adusers'],'Enabled domain users must not have a past AccountExpirationDate.',()=>{
 const records=winRecords('adusers'),expired=[],unknown=[];if(!records.some(r=>winGet(r,'AccountExpirationDate')!==undefined))return winResult('NT','AccountExpirationDate was not included in the user listing','TXT user export must contain the AccountExpirationDate field');
 for(const r of records){const enabled=winBool(winGet(r,'Enabled'));if(enabled!==true)continue;
  const raw=winGet(r,'AccountExpirationDate');if(raw==null||/^(?:|never|none|not set|0|9223372036854775807|\$null)$/i.test(winText(raw).trim()))continue;
  const expiry=winDate(raw),now=r._block?.evidenceDate||Win.auditDate;
  if(!expiry)unknown.push({item:winName(r),reason:'Expiration date could not be parsed',value:winText(raw)});
  else if(+expiry<+now)expired.push({item:winName(r),accountExpirationDate:raw,reason:'Account remains enabled after expiration'});
 }
 return winResult(expired.length?'FAIL':unknown.length?'REVIEW':'PASS',expired.length+' enabled expired account(s); '+unknown.length+' unparseable dates','No enabled account past its expiration date',[...expired,...unknown],unknown.length?'Manual review':'');
});
addWinRule('AD-20','Disabled users retaining privileged memberships',['adusers','adgroupmembers'],'Review disabled accounts with residual membership in sensitive AD groups.',()=>{
 if(!winBlocks('adusers').length||!winBlocks('adgroupmembers').length)return winResult('NT','Both AD user listing and privileged-group membership exports are required','Provide complete user and privileged group populations');
 const users=new Map(winRecords('adusers').map(r=>[winName(r).trim().toLowerCase(),r]));
 const relevant=/^(?:Domain Admins|Enterprise Admins|Schema Admins|Administrators|Account Operators|Server Operators|Backup Operators|Print Operators)$/i;
 const found=winRecords('adgroupmembers').filter(r=>relevant.test(r._block.group||'')).flatMap(r=>{
  const u=users.get(winName(r).trim().toLowerCase());return u&&winBool(winGet(u,'Enabled'))===false?[{item:winName(r),group:r._block.group,reason:'Disabled user retains privileged group membership; validate cleanup and authorization'}]:[];
 });
 const names=new Set(winBlocks('adgroupmembers').map(b=>(b.group||'').toLowerCase()));const required=['Domain Admins','Enterprise Admins','Schema Admins','Administrators','Account Operators','Server Operators','Backup Operators','Print Operators'];const missing=required.filter(g=>!names.has(g.toLowerCase()));if(missing.length)found.push({item:'Incomplete privileged group population',reason:'Group exports absent: '+missing.join(', ')});
 return winResult(found.length?'REVIEW':'PASS',found.length+' disabled membership / evidence-coverage review item(s)','Review disabled-user memberships and demonstrate the complete privileged group population',found,found.length?'Manual review':'');
});
addWinRule('WIN-32','Screen saver lock and timeout',['screensaver'],'Screen lock is enabled, password-protected and within the configured timeout; coverage must be demonstrated.',()=>{
 const records=winRecords('screensaver');if(!records.length)return winResult('NT','No structured screen-lock settings','Supply a TXT export with screen-lock settings');
 const settings=records.filter(r=>winGet(r,'ScreenSaveActive')!==undefined||winGet(r,'ScreenSaverIsSecure')!==undefined||winGet(r,'ScreenSaveTimeOut')!==undefined||winGet(r,'ScreenLockTimeoutSeconds')!==undefined);
 if(!settings.length)return winReview([{item:'Screen lock',reason:'No recognizable screen saver or lock timeout settings'}],'Review per-user settings');
 const failed=[],uncertain=[];
 for(const r of settings){const name=winGet(r,'Account')||winGet(r,'User')||r._block?.file.name||'Provided user context';
  const enabled=winNumber(winGet(r,'ScreenSaveActive')),secure=winNumber(winGet(r,'ScreenSaverIsSecure'));
  const seconds=winNumber(winGet(r,'ScreenSaveTimeOut')??winGet(r,'ScreenLockTimeoutSeconds'));
  if(enabled===null||secure===null||seconds===null)uncertain.push({item:name,reason:'Required lock settings absent or not numeric'});
  else if(enabled!==1||secure!==1||seconds<1||seconds>winPolicy().screenTimeoutSeconds)failed.push({item:name,screenSaveActive:enabled,screenSaverIsSecure:secure,seconds,requiredSeconds:winPolicy().screenTimeoutSeconds});
 }
 const evidence=winRecords('screensaver');
 const observedSubjects=new Set(settings.map(r=>winText(winGet(r,'Account')||winGet(r,'User')).trim().toLowerCase()).filter(Boolean));
 const validated=evidence.some(r=>{const total=winNumber(winGet(r,'TotalInteractiveAccounts'));return winBool(winGet(r,'CoverageValidated'))===true&&/all relevant interactive users/i.test(winText(winGet(r,'CoverageScope')))&&total>0&&winNumber(winGet(r,'CoveredAccounts'))>=total&&observedSubjects.size>=total;});
 if(!validated)return winResult('REVIEW',failed.length+' noncompliant settings; '+uncertain.length+' incomplete settings; population coverage not independently established','Demonstrate all relevant interactive user coverage and enforce password protection and timeout <= '+winPolicy().screenTimeoutSeconds+' seconds',[...failed,...uncertain,{item:'Coverage',reason:'Single HKCU/current-user output does not demonstrate population-wide coverage; independent evidence/attestation required'}],'Manual review');
 return winResult(failed.length?'FAIL':uncertain.length?'REVIEW':'PASS',failed.length+' noncompliant settings; '+uncertain.length+' incomplete settings across demonstrated coverage','Enabled, password-protected screen lock within '+winPolicy().screenTimeoutSeconds+' seconds',[...failed,...uncertain],uncertain.length?'Manual review':'');
});
function runWindowsRules(){if(!Win.selected)return;State.windowsPolicy=validateWindowsPolicy(State.windowsPolicy);Win.auditDate=new Date();const selected=activeControlRules().filter(r=>r.platform);Lens.results=[];for(const rule of selected){const blocks=winBlocks(...rule.needs);let r;if(Lens.na[rule.id])r=winResult('N/A','Auditor marked not applicable: '+Lens.na[rule.id],rule.testPerformed);else if(!blocks.length)r=winResult('NT','Not tested — evidence not provided',rule.testPerformed);else if(blocks.some(b=>b.warnings.length))r=winReview(blocks.flatMap(b=>b.warnings.map(reason=>({item:b.file.name,reason}))),'Resolve parse / collection warnings and rerun');else try{r=rule.check();}catch(e){r=winReview([{item:rule.id,reason:e.message}],'Resolve conflicting or malformed evidence and rerun');}const exceptions=r.exceptions||[],text=exceptions.length?'\nExceptions / review population:\n'+exceptions.map(x=>Object.entries(x).map(([k,v])=>k+': '+winText(v)).join(' | ')).join('\n'):'';const observation=(r.reviewKind?r.reviewKind+': ':'')+r.observed+'. Expected: '+r.expected;Lens.results.push({...rule,...r,observation,val:r.observed+text,src:blocks.map(b=>(b.file.origin?b.file.origin+' / ':'')+b.file.name).join('; ')||'Evidence not provided',line:blocks.some(b=>b.evidenceDate)?'Dates evaluated at recorded collection date where provided':'Dates evaluated at audit run date',rec:rule.rec,params:r.params||[]});}}
function renderWindowsGuide(){
 let el=document.getElementById('windows-guide');
 if(!el){el=document.createElement('div');el.id='windows-guide';document.getElementById('tab-matrix').append(el);}
 el.hidden=!Win.selected;
 if(!Win.selected)return;
 const rules=activeControlRules().filter(r=>r.platform);
 const domain=Win.scope==='domain';
 const applicable=domain?'Active Directory Domain Services on supported domain controllers (Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025); review OS lifecycle separately.':'Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025; feature and command availability varies by edition, installed role and PowerShell version.';
 el.innerHTML='<h3 class="mb-4">'+(domain?'Active Directory domain-level checks':'Windows Server server-level checks')+' — '+rules.length+' controls</h3>'+
 '<p class="mb-4"><b>Applicable platforms:</b> '+esc(applicable)+'</p>'+
 '<p class="mb-4">Upload English-language TXT exports. This matrix describes audit logic, not evidence-collector commands. Missing evidence is NOT TESTED; incomplete or unverified evidence is REVIEW. A PASS describes the specific automated test only, not full authorization or control effectiveness. Domain-wide AD results are assessed independently of individual Windows servers.</p>'+
 rules.map(r=>'<details class="premium-card guide-control mb-4"><summary><span class="badge">'+esc(r.id)+'</span> <strong>'+esc(r.title)+'</strong><span class="guide-domain">'+esc(r.platform)+'</span></summary><div class="guide-body"><p><b>Applicable platforms:</b> '+esc(applicable)+'</p><p><b>Required TXT evidence:</b> '+esc(r.targetEvidence)+'</p><p><b>Control objective / test:</b> '+esc(r.testPerformed)+'</p><p><b>Risk:</b> '+esc(r.risk)+'</p><p><b>Audit action:</b> '+esc(r.rec)+'</p><p><b>Possible outcomes:</b> PASS / FAIL / REVIEW / NOT TESTED / N/A (as supported by this control)</p></div></details>').join('');
}
function winUpdatePresentation(){if(!Win.selected)return;document.getElementById('ws-os').textContent=Win.scope==='domain'?'Active Directory Domain Services':'Windows Server';}
function openWindowsWorkspace(){openWorkspace('windows');}
const winOriginalRedact=Upgrade.redact.bind(Upgrade);
function redactWindowsSecrets(text){let hiding=false;return String(text).split('\n').map(line=>{const m=line.match(/^(\s*(?:ms-Mcs-AdmPwd|ms-?LAPS-(?:Password|EncryptedPassword))\s*:\s*)(.*)$/i);if(m){hiding=!!m[2].trim();return m[1]+(hiding?'[REDACTED: present]':'');}if(hiding){if(!line.trim()){hiding=false;return line;}if(/^\s*[A-Za-z_][\w .()\/-]*?\s*:\s?/.test(line))hiding=false;else if(/^\s+/.test(line))return '';else hiding=false;}return line;}).join('\n');}
Upgrade.redact=function(name,text){return winOriginalRedact(name,redactWindowsSecrets(text));};

for(const [key,label]of Object.entries(WIN_TYPES)){types.push(label);typeKeys[label]='win_'+key;}
State.windowsPolicy=structuredClone(WIN_POLICY);
AuditEngine.windowsRules=Win.rules;
function validateWindowsPolicy(p){const next=structuredClone(WIN_POLICY);if(!p||typeof p!=='object')return next;for(const [k,v]of Object.entries(next)){if(typeof v==='number'&&p[k]!==undefined){if(!Number.isFinite(p[k])||p[k]<0||p[k]>100000)throw Error('Invalid Windows policy: '+k);next[k]=p[k];}}if(next.lockoutThreshold<1||next.lockoutThreshold>5)throw Error('Windows lockout threshold must be 1..5');if(p.eventLogMinSizeKB)for(const k of Object.keys(next.eventLogMinSizeKB)){const n=p.eventLogMinSizeKB[k];if(!Number.isInteger(n)||n<=0||n>10000000)throw Error('Invalid log size: '+k);next.eventLogMinSizeKB[k]=n;}if(p.requiredAuditSubcategories){if(!Array.isArray(p.requiredAuditSubcategories)||!p.requiredAuditSubcategories.length||p.requiredAuditSubcategories.some(s=>typeof s!=='string'||s.length>150))throw Error('Invalid Windows audit subcategories');next.requiredAuditSubcategories=[...new Set(p.requiredAuditSubcategories)];}return next;}
function windowsExportFrameworks(){if(!Lens.results.some(r=>r.platform))return [];const extra=[{id:'WIN.ITGC',name:'Windows Server',desc:'Windows Server ITGC controls'},{id:'AD.ITGC',name:'Active Directory',desc:'Active Directory ITGC controls'}];ControlFramework.push(...extra);return extra;}
renderWindowsGuide();
window.ITControlLens.Windows={Win,WIN_POLICY,WIN_TYPES,parseIni,parseFormatList,parseTableSplit2,parseNetList,parseSchtasksList,parseWevtutil,parseNetAccounts,winDate,winSID,classifyWindows,decodeEvidenceBytes,splitWindowsTranscript,validateWindowsPolicy};


// Environment-scoped Windows/AD presentation and policy adapter; no Linux rule bodies are changed.
const WIN_SETTINGS_UI=[
 ['minPwdLen','Minimum password length','Password policy',1,128],
 ['maxPwdAgeDays','Maximum password age (days)','Password policy',1,10000],
 ['minPwdAgeDays','Minimum password age (days)','Password policy',0,10000],
 ['pwdHistory','Password history count','Password policy',0,128],
 ['lockoutThreshold','Failed logon lockout threshold','Account lockout',1,5],
 ['lockoutDurationMin','Lockout duration (minutes)','Account lockout',0,100000],
 ['lockoutResetMin','Lockout reset window (minutes)','Account lockout',0,100000],
 ['dormantDays','Inactive enabled account threshold (days)','Account hygiene',1,100000],
 ['krbtgtMaxAgeDays','krbtgt maximum password age (days)','Account hygiene',1,100000],
 ['patchMaxAgeDays','Maximum patch age (days)','Windows monitoring',1,100000],
 ['maxDomainAdmins','Maximum Domain Admin accounts','Privileged access',1,100000],
 ['screenTimeoutSeconds','Maximum screen lock timeout (seconds)','Windows monitoring',1,86400]
];
function setupWindowsScopeUI(){
 const panel=document.createElement('div');panel.id='windows-policy';panel.className='grid grid-cols-2 gap-8 hidden';
 for(const group of [...new Set(WIN_SETTINGS_UI.map(x=>x[2]))]){
  const card=document.createElement('div');card.className='premium-card';
  card.innerHTML='<h3 style="padding-bottom:.5rem;margin-bottom:1rem;border-bottom:1px solid var(--border-color)">'+esc(group)+'</h3>'+WIN_SETTINGS_UI.filter(x=>x[2]===group).map(([key,label,,min,max])=>'<div class="form-group flex justify-between items-center" style="gap:1rem"><label class="form-label" for="wpol_'+esc(key)+'" style="margin:0">'+esc(label)+'</label><input id="wpol_'+esc(key)+'" type="number" step="1" min="'+min+'" max="'+max+'" class="form-input" style="width:105px;text-align:center" value="'+winPolicy()[key]+'"></div>').join('');panel.append(card);
 }
 const applicability=document.createElement('div');applicability.className='premium-card';applicability.innerHTML='<h3>Operating System Applicability</h3><p id="win-applicability">Windows Server 2012 / 2012 R2 / 2016 / 2019 / 2022 / 2025, with role-dependent features. Domain scope: Active Directory Domain Services. TXT-based parsers; OS release does not imply feature presence.</p>';panel.append(applicability);
 document.getElementById('tab-policy').append(panel);
 document.getElementById('windows-scope').addEventListener('change',e=>setWindowsScope(e.target.value));
}
function readWindowsPolicy(){
 const p={...winPolicy()};
 for(const [key,, ,minimum,maximum] of WIN_SETTINGS_UI){const input=document.getElementById('wpol_'+key);if(!input)continue;const n=Number(input.value);if(!input.value.trim()||!Number.isInteger(n)||n<minimum||n>maximum)throw Error('Enter a valid value for '+key+' ('+minimum+'–'+maximum+').');p[key]=n;}
 State.windowsPolicy=validateWindowsPolicy(p);
}
function renderWindowsPolicy(){for(const [key] of WIN_SETTINGS_UI){const el=document.getElementById('wpol_'+key);if(el)el.value=winPolicy()[key];}}
function setWindowsScope(next){if(!Win.selected||!['server','domain'].includes(next)||next===Win.scope)return;
 Win.names[Win.scope]=document.getElementById('server-name').value.trim();Win.scopeFiles[Win.scope]=State.files;Win.scope=next;
 State.files=Win.scopeFiles[next]||[];document.getElementById('server-name').value=Win.names[next]||'';
 syncServer();refreshScopePresentation();refreshEvidence();invalidate();
}
function refreshScopePresentation(){
 const windows=Win.selected,domain=windows&&Win.scope==='domain';
 document.getElementById('windows-scope-row').classList.toggle('hidden',!windows);
 document.getElementById('windows-scope').value=Win.scope;
 document.getElementById('assessment-target-heading').textContent=domain?'Active Directory Domain Details':'Server Details';
 document.getElementById('assessment-name-label').textContent=domain?'Domain Name *':'Server Name *';
 document.getElementById('ws-scope-label').textContent=domain?'Domain':'Server';
 document.getElementById('server-name').placeholder=domain?'e.g. corp.example.com':'e.g. APP-SRV-01';
 document.getElementById('assessment-name-hint').textContent=domain?'Enter the AD domain name for this independent domain-wide assessment.':'Enter the server name before running analysis. Evidence can be uploaded while you complete this field.';
 document.getElementById('upload-formats').textContent=windows?'Supported format: TXT only':'Supported formats: TXT, HTML and CSV';
 document.getElementById('file-input').accept=windows?'.txt':'.txt,.html,.csv';
 const unixGrid=document.querySelector('#tab-policy > .grid');if(unixGrid)unixGrid.classList.toggle('hidden',windows);
 const windowsGrid=document.getElementById('windows-policy');if(windowsGrid)windowsGrid.classList.toggle('hidden',!windows);
 for(const id of ['guide-unix-title','guide-controls','guide-aix-title','guide-aix-desc','guide-templates']){const el=document.getElementById(id);if(el)el.classList.toggle('hidden',windows);}
 if(windows)renderWindowsPolicy();renderWindowsGuide();winUpdatePresentation();
}
setupWindowsScopeUI();
refreshScopePresentation();

function prepareWindowsExportRows(rows){for(const r of rows){if(!r.platform)continue;const full=r.val+'\nEvidence sources: '+r.src+'\nObservation and expected baseline: '+r.observation;const lines=[];for(const line of full.split('\n')){let left=line;while(left.length>100){let cut=left.lastIndexOf(' ',100);if(cut<30)cut=100;lines.push(left.slice(0,cut));left=left.slice(cut).trimStart();}lines.push(left);}r.val=lines.join('\n');if(r.observation.length>420)r.observation=(r.reviewKind?r.reviewKind+': ':'')+r.title+'. '+r.status+'; '+(r.exceptions||[]).length+' exception / review records. Expected: '+r.testPerformed+' Full observed values and baselines are in Extracted Details / Appendix.';if(r.src.length>65)r.src='Multiple / long evidence references; see extracted details';r.line='Evidence block';}}

