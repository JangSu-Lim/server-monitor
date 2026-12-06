@{
    # =========================================================================
    # Detection rules (declarative). Add a rule = add one record here.
    # Type: diff | absence | threshold | pattern
    # Severity: critical | warning | summary
    # Placeholders: {server} {item} {age} {value} {detail}
    # Set Enabled=$false to turn a rule OFF (default is ON).
    # Korean alert text lives in messages.ko.json (looked up by Id).
    # =========================================================================
    Rules = @(
        # ---- layer1 security (diff = baseline change) ----------------------
        @{ Id='admin_group_added'; Type='diff'; Severity='critical'
           Kind='admin_member'; Change='added'
           Title='Admin group member added'
           Message='{server}: account added to Administrators -> {item}' }
         @{ Id='disabled_admin_present'; Type='diff'; Severity='warning'
           Kind='admin_disabled'; Change='added'
           Title='Disabled account in Administrators group'
           Message='{server}: disabled account remains in Administrators -> {item}' }  

        @{ Id='rdp_open_all'; Type='diff'; Severity='critical'
           Kind='listen_port'; Change='added'; ItemMatch='^0\.0\.0\.0:3389\|'
           Title='RDP exposed to all'
           Message='{server}: RDP(3389) now on 0.0.0.0 (full exposure)' }

        @{ Id='new_port_open_all'; Type='diff'; Severity='warning'
           Kind='listen_port'; Change='added'; ItemMatch='^0\.0\.0\.0:'
           IgnoreItems=@()
           IgnoreMatch='\|(ClaimGW|ClaimClient)\(|^0\.0\.0\.0:(4[5-9][0-9]{3}|5[0-9]{4}|6[0-4][0-9]{3})\|'
           Title='New port exposed to all'
           Message='{server}: new listening port on 0.0.0.0 -> {item}' }
        @{ Id='network_down'; Type='absence'; Check='net_probe'; Severity='critical'
           AnchorServer='EMRSRV1'
           IgnoreMatch='^StaffGW-'   # staff segments have their own rule below
           Title='Network target not responding'
           Message='network target down -> {item}' }

        # 2026-12-02. Staff-segment gateways, split out of network_down so a lost
        # ping does not raise a CRITICAL at 3am. warning is burst suppressed and
        # night held. No consecutive-failure condition yet - watch a week of real
        # counts first rather than guessing a number.
        #
        # This says the monitor PC can reach the segment gateway. It does not say a
        # desk PC can reach the servers: a policy that applies only to those
        # segments, or anything on the server application layer, leaves this green.
        @{ Id='staff_net_down'; Type='absence'; Check='net_probe'; Severity='warning'
           AnchorServer='EMRSRV1'
           Match='^StaffGW-'
           Title='Staff segment gateway not responding'
           Message='staff network segment unreachable -> {item}' }

        @{ Id='firewall_rule_added'; Type='diff'; Severity='critical'
           Kind='fw_rule'; Change='added'
           IgnoreMatch='^(Microsoft |Windows |Cast to Device|Delivery Optimization|Connected Devices|DIAL protocol|Wireless Display|Work or school|Your account|3D Viewer|Feedback Hub|Xbox|Groove|Films|Get Office|Microsoft Photos|Cortana|AllJoyn|Proximity|Wi-Fi Direct|mDNS|Netlogon|Core Networking|File and Printer|Remote Desktop|Windows Defender|Windows Management|Windows Remote|DHCP|DNS|Distributed Transaction|Hyper-V|iSCSI|Key Management|Media Center|Netw|Perf|Remote Assist|Remote Event|Remote Scheduled|Remote Service|Remote Volume|Routing|Secure Socket|SNMP|TPM|Virtual Machine|Windows Collab|Windows Firewall|Windows Peer|World Wide Web)'
           Title='Firewall rule added'
           Message='{server}: inbound allow rule added -> {item}' }           

        @{ Id='suspicious_outbound'; Type='diff'; Severity='critical'
         Enabled=$false
           Kind='outbound'; Change='added'
           ItemMatch=':(6666|4444|1337|31337|8081|9001)\|'
           Title='Suspicious outbound connection'
           Message='{server}: outbound to suspicious port -> {item}' }

        @{ Id='new_outbound'; Type='diff'; Severity='critical'
           Kind='outbound'; Change='added'
           ItemMatch='\|(explorer|rundll32|regsvr32|mshta|wscript|cscript|powershell|cmd|notepad)(\(|$)|\|svchost\((?!C:\\Windows\\[Ss]ystem32\\svchost\.exe\))'
           IgnoreMatch='^REPLACE_WITH_VENDOR_IP:443\|powershell'   # 승인된 유지보수 업체 서버(점은 \. 로)
           Title='System process outbound connection'
           Message='{server}: system process connecting outbound -> {item}' }          

        # 2026-09-28: Chrome's updater registers a new task on every version
        # bump, e.g. \GoogleSystem\GoogleUpdater\GoogleUpdaterTaskSystem156.0.
        # 8067.0{GUID}. Version and GUID are both in the name, so the key is
        # new every time. IgnoreItems is a prefix match on the item key.
        @{ Id='new_scheduled_task'; Type='diff'; Severity='warning'; OnlyFirstSeen=$true
           Kind='sched_task'; Change='added'
           IgnoreItems=@('\Microsoft\Windows\SoftwareProtectionPlatform\','\Microsoft\VisualStudio\','\Microsoft\Windows\UpdateOrchestrator\','\Microsoft\Windows\Flighting\','\Microsoft\Windows\InstallService\','\Microsoft\Windows\WindowsUpdate\','\GoogleSystem\GoogleUpdater\')
           Title='New scheduled task'
           Message='{server}: new scheduled task -> {item}' }
           
        @{ Id='new_service_installed'; Type='diff'; Severity='critical'
           Kind='service_installed'; Change='added'
           IgnoreItems=@('GoogleUpdater','edgeupdate','MicrosoftEdgeUpdate','CDPUserSvc','WpnUserService','cbdhsvc','OneSyncSvc','PimIndexMaintenanceSvc','UnistoreSvc','UserDataSvc','DevicesFlowUserSvc','MessagingService','PrintWorkflowUserSvc','BluetoothUserService','NPSMSvc','UdkUserSvc','webthreatdefusersvc','CaptureService','DevicePickerUserSvc','AarSvc','BcastDVRUserService','ConsentUxUserSvc','CredentialEnrollmentManagerUserSvc','DeviceAssociationBrokerSvc','P9RdrService','PenService')
           # 2026-11-30: RemoteSupportTool stands for a vendor's remote support program (example)
           # (Seongmin Networks), and our own team is the one that launches it. It
           # removes itself when the session ends - 19 minutes on 2026-11-30 - and it
           # has fired this way 7 times since 2026-09-15, legitimately every time.
           # Keep the alert, but drop it to warning and label it, so that a session
           # nobody on the team started is the thing that stands out.
           Tags=@(
             @{ Label='vendor_remote'; Match='(?i)RemoteSupportTool' }
           )
           DowngradeMatch='(?i)RemoteSupportTool'
           Title='New service installed'
           Message='{server}: new service registered -> {item}' }

        @{ Id='service_path_changed'; Type='diff'; Severity='critical'
           Kind='service_path'; Change='added'
           IgnoreItems=@('GoogleUpdater','edgeupdate','MicrosoftEdgeUpdate','CDPUserSvc','WpnUserService','cbdhsvc','OneSyncSvc','PimIndexMaintenanceSvc','UnistoreSvc','UserDataSvc','DevicesFlowUserSvc','MessagingService','PrintWorkflowUserSvc','BluetoothUserService','NPSMSvc','UdkUserSvc','webthreatdefusersvc','CaptureService','DevicePickerUserSvc','AarSvc','BcastDVRUserService','ConsentUxUserSvc','CredentialEnrollmentManagerUserSvc','DeviceAssociationBrokerSvc','P9RdrService','PenService')
           IgnoreMatch='^(MicrosoftEdgeElevationService|GoogleChromeElevationService)\||\\Microsoft\\Edge\\Application\\|\\Google\\Chrome\\Application\\|\\Google\\Update\\|\\ProgramData\\Microsoft\\Windows Defender\\Platform\\'
           # 2026-11-30: RemoteSupportTool stands for a vendor's remote support program (example)
           # (Seongmin Networks), and our own team is the one that launches it. It
           # removes itself when the session ends - 19 minutes on 2026-11-30 - and it
           # has fired this way 7 times since 2026-09-15, legitimately every time.
           # Keep the alert, but drop it to warning and label it, so that a session
           # nobody on the team started is the thing that stands out.
           Tags=@(
             @{ Label='vendor_remote'; Match='(?i)RemoteSupportTool' }
           )
           DowngradeMatch='(?i)RemoteSupportTool'
           Title='Service binary path changed'
           Message='{server}: service path added or changed -> {item}' }           

        @{ Id='standby_service_started'; Type='diff'; Severity='critical'
           Kind='service'; Change='added'; ItemMatch='^(MSSQLSERVER|mariadb-.*)$'
           OnlyServers=@('EMRSRV2','CRMSRV2','EXAMSRV2')
           Title='Standby DB service started'
           Message='{server}: standby DB started -> failover may have occurred' }

        @{ Id='account_created'; Type='pattern'; Check='sec_event'; Severity='critical'
           Log='Security'; WindowMin=60
           WatchIds=@(4720, 4732)
           Title='Account created or added to group'
           Message='{server}: account created / group membership changed -> {item}' }

        @{ Id='logon_failures'; Type='pattern'; Check='sec_event'; Severity='warning'
           Log='Security'; WindowMin=10; MinCount=10
           WatchIds=@(4625)
           Title='Repeated logon failures'
           Message='{server}: repeated logon failures -> {item}' }                    

        # ---- layer2 availability (absence) ---------------------------------
        # server_down is PARKED (MaxAgeMin huge) while running MANUALLY.
        # When you schedule collection every 1 min, set MaxAgeMin back to 8.
        @{ Id='server_down'; Type='absence'; Check='heartbeat'; Severity='critical'
           MaxAgeMin=8
           Title='Server not responding'
           Message='{server}: no data for {age} min (down?)' }

        @{ Id='boot_loop'; Type='absence'; Check='boot_loop'; Severity='critical'
           WindowMin=30; UptimeMaxSec=300; Repeat=3
           Title='Reboot loop detected'
           Message='{server}: uptime under 5 min repeatedly (boot loop?)' }
         
        @{ Id='server_rebooted'; Type='absence'; Check='reboot'; Severity='warning'
           MaxUptimeSec=1800
           Title='Server rebooted'
           Message='{server}: server was rebooted -> {item}' }
           
        # 2026-09-28: Defender definition updates run from
        #   C:\Windows\TEMP\<GUID>[MpCommU]\mpam-d_bd_<version>.exe
        #   C:\Windows\TEMP\<GUID>\MpSigStub.exe
        # every evening on every server - 8 critical alerts in the week of
        # 2026-09-21, all of them this. The GUID folder has no braces and is
        # sometimes glued to a suffix, so the pattern allows trailing letters.
        # Note this rule reads running processes, not 4688 events, so the
        # path normalisation in 2_Collect-ServerStatus.ps1 does not apply.
        @{ Id='temp_path_exec'; Type='pattern'; Check='temp_exec'; Severity='critical'
           PathMatch='(?i)\\(Temp|Downloads|Desktop|Public)\\'
           AllowPathMatch=@('(?i)\\Temp\\[0-9A-F\-]{36}\\dismhost\.exe$','(?i)\\Temp\\.*\\vs_setup','(?i)\\Temp\\[0-9A-F\-]{36}[A-Za-z]*\\(mpam-\S+|MpSigStub|MpCmdRun)\.exe$')
           Title='Process running from temp path'
           Message='{server}: process from temporary path -> {item}' }           

        @{ Id='core_service_down'; Type='absence'; Check='core_service'; Severity='critical'
           Title='Core service not running'
           Message='{server}: core service stopped -> {item}' }

        # Collection failure is recorded in run_log but was never evaluated.
        # Without this rule a collection failure (for example an expired
        # service-account password) only shows up as server_down, which reads
        # like a dead server. Repeat=5 at a 2-minute
        # schedule means about 10 minutes of consecutive failures.
        @{ Id='collect_failed'; Type='absence'; Check='collect_fail'; Severity='critical'
           Repeat=5
           Title='Collection failing'
           Message='{server}: collection failed {value}x in a row -> {item}' }

        # The VIP web access log had nobody watching it (2026-10-12 review).
        # The collector reports on YESTERDAY'S dated file (rotated logs all
        # carry the midnight timestamp, so "newest file" proves nothing).
        # age_min = -1 -> missing or empty, fires immediately.
        # 2160 min = 36h: tolerates a late rotation, catches a day that never
        # produced a file.
        @{ Id='log_stale'; Type='absence'; Check='log_stale'; Severity='warning'
           MaxAgeMin=2160
           Title='Log folder not updated'
           Message='{server}: log not written -> {item} ({detail})' }

        # Example layout: backup is taken from the replica VMs rather than
        # the physical servers (CRMSRV1->CRMSRV2, EMRSRV1->EMRSRV2, EXAMSRV2->EXAMREPL).
        # EXAMSRV1 is excluded too, but for a different reason: its data
        # reaches BACKUPSRV only through the DR replication to EXAMREPL.
        # An exclusion like this can hide a stopped replication, so the rule
        # repl_lag below watches that link separately.
        # The old folders are kept and not cleaned up, so
        # they would alert forever. Collection still records their real age;
        # only the alert is suppressed.
        # DELETE THESE ENTRIES IF THE FOLDERS ARE EVER REMOVED - a
        # forgotten exclusion is how a real backup failure goes unnoticed.
        @{ Id='backup_stale'; Type='absence'; Check='backup_stale'
           IgnoreItems=@('CRMSRV1','EMRSRV1','EXAMSRV1','EXAMSRV2'); Severity='critical'
           MaxAgeMin=1800
           Title='Backup not updated'
           Message='{server}: backup target not updated -> {item}' }

        # 2026-12-04: replication_status has been collected since the table
        # was created and nothing ever read it. Two rules, because the two
        # setups fail in different ways:
        #   real-time HA pairs - peer sessions drop to 0
        #   file-level DR pair - peers read 0 even when healthy, so the
        #                        master and replica timestamps are compared
        @{ Id='repl_peers_down'; Type='absence'; Check='repl_peers'; Severity='critical'
           WatchServers=@('CRMSRV1','CRMSRV2','EMRSRV1','EMRSRV2')
           # Listed explicitly rather than excluding the rest: WEBSRV has no
           # replication partner and BACKUPSRV only hosts the manager
           # console, so both sit at their own normal value. EXAMSRV1 and
           # EXAMSRV2 are the DR pair and are covered by repl_lag.
           Title='Replication peers lost'
           Message='{server}: replication peer sessions = {value}' }

        @{ Id='repl_lag'; Type='absence'; Check='repl_lag'; Severity='warning'
           AnchorServer='EXAMSRV1'
           Master='EXAMSRV1'; Replica='EXAMSRV2'
           MaxLagHours=72
           # EXAMSRV2 is the host now named EXAMREPL; the monitor still
           # keys it by the old name. File-level DR is not instant, so a day
           # or two of lag is normal - 72h is the line. This fires right away
           # on the current backlog, and that is correct: it stays up until
           # the vendor restores the scenario.
           Title='Replication lagging'
           Message='{server}: replica behind master by {value}h ({item})' }           

        # ---- resource (threshold) ------------------------------------------
        @{ Id='disk_high'; Type='threshold'; Column='disk_max'; Op='ge'; Value=80
           Severity='warning'
           ExcludeServers=@('BACKUPSRV')
           Title='Disk usage high'
           Message='{server}: disk {value}% ({detail})' }
        # BACKUPSRV only (the other 7 are excluded). It is the replication /
        # backup box, so G: sitting at 88-90% during backup is normal. At 85%
        # the rule was permanently firing - it sat in the weekly report's
        # "stale alerts" section for 27 days, which hides a real warning.
        # 2026-10-12: 85 -> 92. Not excluded outright: G: reached 98% once.
        @{ Id='disk_high_backup'; Type='threshold'; Column='disk_max'; Op='ge'; Value=92
           Severity='warning'
           ExcludeServers=@('CRMSRV1','CRMSRV2','EMRSRV1','EMRSRV2','WEBSRV','EXAMSRV1','EXAMSRV2')
           Title='Disk usage high'
           Message='{server}: disk {value}% ({detail})' }
        @{ Id='commit_high'; Type='threshold'; Severity='warning'
           Column='commit_pct'; Op='ge'; Value=85; AvgSamples=3
           # 2026-11-30: commit charge, collected since 2026-11-30. Across 114
           # samples the standby server sits at 82.1-82.3% - 0.2pp of movement -
           # and the next server up is at 67.2%, so this threshold answers for
           # that one server and stays quiet in normal running. AvgSamples keeps
           # a single spike from firing it.
           # It warns early; it does not prevent anything. That server has about
           # 11.8GB of commit headroom against the 48GB leak of 2026-11-05, so a
           # larger page file is the fix, not this alert.
           Title='Commit charge high'
           Message='{server}: commit charge {value}%' }

        @{ Id='seclog_mode'; Type='threshold'; Severity='warning'
           Check='seclog_mode'; GoodMode='AutoBackup'
           # 2026-11-30: a Circular security log overwrites its oldest records in
           # silence. That pushes the "days since archive" figure DOWN, so the
           # loss hides itself from seclog_full - the rule meant to catch it.
           # Retain stops logging altogether once full, which is no better, so
           # anything other than AutoBackup warns.
           # All 8 servers are AutoBackup as of 2026-11-30: this stays silent
           # until someone changes one.
           Title='Security log overwrite mode'
           Message='{server}: security log mode is {value}, not AutoBackup ({item})' }

        @{ Id='mem_high'; Type='threshold'; Column='mem'; Op='ge'; Value=93
           Severity='warning'
           ExcludeServers=@('BACKUPSRV')
           Title='Memory usage high'
           Message='{server}: memory {value}%' }
        # 2026-10-29: a disk that climbs steadily rather than jumping.
        # CRMSRV2 rose 0.9%/day for two weeks (30.4 -> 42.2) and neither
        # disk_surge (15%/24h) nor disk_high (80%) had anything to say.
        # Seven-day spread across the estate: CRMSRV2 10.5%, next highest
        # 1.5%, so 5% separates the one real case from the noise.
        @{ Id='disk_climb'; Type='trend'; Mode='sustained'; Column='disk_max'; Severity='warning'
           WindowHours=168; DeltaValue=5; MaxDipPct=2
           # 2026-11-30: CRMSRV2 excluded. The vendor owns that disk and clears it
           # when it fills, so the climb is expected and tracking it only keeps
           # an alert open with nothing for us to do. disk_critical (95%) still
           # covers CRMSRV2 and is the signal to contact them.
           ExcludeServers=@('CRMSRV2')
           Message='{server}: disk climbing steadily -> {detail}'
           Title='Disk usage climbing' }
        @{ Id='disk_surge'; Type='trend'; Column='disk_max'
           WindowHours=24; DeltaValue=15
           Severity='critical'
           Title='Disk usage surge'
           Message='{server}: disk usage surged {item} ({detail})' }
        @{ Id='removable_drive'; Type='diff'; Severity='critical'
           Kind='removable'; Change='added'
           Title='Removable drive attached'
           Message='{server}: removable drive attached -> {item}' }                      

                # ---- layer1/3 pattern ----------------------------------------------
        # unknown_process is ON for SERVERS: an app running outside
        # C:\Windows / Program Files IS suspicious. Whitelist holds the
        # known business apps.
        @{ Id='unknown_process'; Type='pattern'; Check='process'; Severity='warning'
           AllowedPathPrefix=@('C:\Windows','C:\Program Files','C:\Program Files (x86)','C:\ProgramData')
           SuspiciousPathMatch='(?i)\\(Desktop|Downloads|Temp|AppData\\Local\\Temp)\\'
           Whitelist=@('EmrClient.exe','OrderClient.exe','ImageViewer.exe','ClaimClient.exe','DurClient.exe',
                       'MsgService.exe','MsgSend.exe','CloudBackup.exe','BackupAgent.exe',
                       'WEBAPP.exe','DismHost.exe','mysqld.exe','tomcat8.exe','DbMonitor.exe','CrmClient.exe','MsgControl.exe','WMIADAP.exe','mysql.exe','AcroDiff.exe','AcroEdit.exe', 'CloudBackup_4.5.exe')
           Title='Unknown / suspicious-path process'
           Message='{server}: {item}' }

        @{ Id='remote_tool_running'; Type='pattern'; Check='process_name'; Severity='critical'
           NameMatch='(?i)^(anydesk|teamviewer|rustdesk|ammyy|supremo|ultraviewer|todesk|gotohttp|radmin|vnc|tightvnc|realvnc|ngrok|frpc|chrome_remote_desktop|remotepc|splashtop|helpu)'
           Title='Remote access tool running'
           Message='{server}: remote access tool detected -> {item}' }           

        # task_failed stays OFF: no automation tasks on the monitored servers.
        # Our automation will live on the MONITORING PC itself, which is not a
        # collect target. Poller health is covered by the dead-man switch
        # (heartbeat -> healthchecks.io) in step 9, not by this rule.
        @{ Id='task_failed'; Type='pattern'; Check='task_result'; Severity='warning'
           Enabled=$false
           AllowedResults=@(0, 267009, 267011, 267014, 2147943467, 2147942402, 2147942450,
                            2147746132, 2147746065, 2147946720, 2147944110, 1073807364)
           WatchOnly=@()   # e.g. @('EMR-Close-Check','DailyBackup') -> only these task names. empty = all
           Title='Scheduled task failed'
           Message='{server}: task failed -> {item}' }
                 @{ Id='defender_tampered'; Type='pattern'; Check='sec_event'; Severity='critical'
           Log='Defender'; WindowMin=30
           WatchIds=@(5001, 5010, 5012, 1013)
           Title='Antivirus tampering detected'
           Message='{server}: Defender protection disabled or history cleared -> {item}' }
                   @{ Id='unsigned_binary'; Type='pattern'; Check='signature'; Severity='warning'
           AllowStatus=@('Valid')
           Whitelist=@('EmrClient.exe','OrderClient.exe','ImageViewer.exe','ClaimClient.exe','DurClient.exe',
                       'MsgService.exe','MsgSend.exe','CloudBackup.exe','BackupAgent.exe',
                       'WEBAPP.exe','httpd.exe',
                       'rotatelogs.exe','java.exe','BACSTray.exe','hpepqiesrv.exe','ClientProxy.exe',
                       'ssacli.exe','sum_service_x64.exe','mysqld.exe','tomcat8.exe','DbMonitor.exe','CrmClient.exe','MsgControl.exe','AcroDiff.exe','AcroEdit.exe', 'CloudBackup_4.5.exe')
           Title='Unsigned executable running'
           ScopedIgnore=@(
             @{ Name='DismHost.exe'
                PathMatch='\\AppData\\Local\\Temp\\[0-9A-Fa-f-]{36}\\dismhost\.exe$'
                Status='Error' }
           )
           Message='{server}: unsigned binary -> {item}' }

        # ---- tampering signals ------------------------------------------
        # Blackholing AV vendor domains via hosts, disabling Windows Update
        # binaries via IFEO Debugger, and turning off the update services are
        # common tampering techniques that the other rules do not see.

        @{ Id='hosts_changed'; Type='diff'; Severity='critical'
           Kind='hosts_entry'; Change='added'
           IgnoreMatch='^127\.0\.0\.1 localhost|^::1 localhost'
           Title='hosts file entry added'
           Message='{server}: hosts entry added -> {item}' }

        @{ Id='ifeo_added'; Type='diff'; Severity='critical'
           Kind='ifeo_debugger'; Change='added'
           Title='IFEO debugger set'
           Message='{server}: IFEO debugger set -> {item}' }

        @{ Id='service_disabled_new'; Type='diff'; Severity='warning'
           Kind='service_disabled'; Change='added'
           Title='Service set to disabled'
           Message='{server}: service disabled -> {item}' }

        @{ Id='defender_exclusion_added'; Type='diff'; Severity='critical'
           Kind='defender_exclusion'; Change='added'
           Title='Defender exclusion added'
           Message='{server}: Defender exclusion added -> {item}' }

        @{ Id='cpu_high'; Type='threshold'; Severity='warning'
           Column='cpu'; Op='ge'; Value=95
           AvgSamples=5
           ExcludeServers=@('EMRSRV2')
           Title='CPU usage high'
           Message='{server}: CPU {value}%' }

        @{ Id='disk_critical'; Type='threshold'; Severity='critical'
           Column='disk_max'; Op='ge'; Value=95
           Title='Disk critically high'
           Message='{server}: disk {value}%' }

        @{ Id='orphan_conhost'; Type='diff'; Severity='critical'
           Kind='orphan_conhost'; Change='added'
           Title='Orphaned conhost process'
           Message='{server}: parentless conhost -> {item}' }

        @{ Id='suspicious_command'; Type='pattern'; Severity='critical'
           Check='sec_event'; Log='Security'; WatchIds=@(4688); WindowMin=30
           Title='Suspicious command executed'
           Message='{server}: {detail}' }

        @{ Id='malware_detected'; Type='pattern'; Severity='critical'
           Check='sec_event'; Log='Defender'; WatchIds=@(1006,1015,1116,1117); WindowMin=30
           Title='Malware detected'
           Message='{server}: {detail}' }

        @{ Id='defender_malfunction'; Type='pattern'; Severity='warning'
           Check='sec_event'; Log='Defender'; WatchIds=@(1005,2001,2003); WindowMin=60
           Title='Defender not working properly'
           Message='{server}: {detail}' }

        @{ Id='defender_rtp_error'; Type='pattern'; Severity='warning'
           Check='sec_event'; Log='Defender'; WatchIds=@(3002); WindowMin=60
           SuppressAfterIds=@(2014); SuppressWithinMin=10
           ResolveOnIds=@(1150); ResolveWhenRtpOk=$true; NoTimeoutResolve=$true
           Title='Defender real-time protection error'
           Message='{server}: {detail}' }

        @{ Id='service_ip_moved'; Type='diff'; Severity='critical'
           Kind='service_ip'; Change='added'
           Title='Service IP moved'
           Message='{server}: service IP moved here -> {item}' }

        @{ Id='cert_expiring'; Type='threshold'; Severity='warning'
           Check='cert'; DaysLeft=21
           Title='TLS certificate expiring'
           Message='{server}: {item} expires in {value} days' }

        @{ Id='defender_off'; Type='threshold'; Severity='critical'
           Check='defender'
           Title='Defender not running'
           Message='{server}: Defender {item} / RTP={value}' }

        @{ Id='autoload_added'; Type='diff'; Severity='critical'
           Kind='autoload'; Change='added'
           Title='SYSTEM autoload entry added'
           Message='{server}: SYSTEM DLL load point added -> {item}' }

        # Windows housekeeping binaries run on their own schedule - daily,
        # weekly, or only when an update lands. They filled the first night
        # with 40 alerts, so severity stayed at info while the baseline built up.
        # 2026-09-29: raised to warning. Weekly count went 531 -> 143 -> a
        # handful, after OnlyFirstSeen (09-22) and the path normalisation
        # rounds for Defender definitions, Chrome and Edge updaters.
        @{ Id='new_exec_path'; Type='diff'; Severity='warning'
           Kind='exec_path'; Change='added'; OnlyFirstSeen=$true
           # Windows housekeeping and vendor updaters run on their own
           # schedule - daily, weekly, or only when an update lands. They
           # are not "new" in any meaningful sense.
           IgnoreMatch='\\(wsqmcons|wermgr|UsoClient|wuauclt|sppsvc|SppExtComObj|taskhostw|WmiPrvSE|SIHClient|upfc|dllhost|rundll32|CompatTelRunner|MusNotification\w*|MoUsoCoreWorker|TrustedInstaller|TiWorker|MpCmdRun|MpSigStub|mpam-\S+|NisSrv|MpDefenderCoreService|consent|conhost|taskeng|SearchIndexer|SearchProtocolHost|SearchFilterHost|backgroundTaskHost|smartscreen|SecurityHealth\w*|DeviceCensus|DismHost|CompatTel\w*|sihclient|WerFault|WerFaultSecure|slui|ngen|ngentask|mscorsvw|sc|netsh|auditpol|cleanmgr|DiskSnapshot|dstokenclean|AppHostRegistrationVerifier|msfeedssync|SpeechModelDownload|BackgroundDownload|VSIXAutoUpdate|ClaimGW|ClaimGW_Mon|HWN\.Launcher)\.exe$'
           # Tags: the alert still goes out; only a [label] is prefixed.
           # Updater and Defender-definition paths are legitimate but become
           # "first seen" on every version bump, so they are labelled rather
           # than suppressed. Korean labels live in messages.ko.json (tags);
           # without them the English label is used as-is.
           Tags=@(
             @{ Label='updater'
                Match='(?i)\\(EdgeUpdate|GoogleUpdater|GoogleUpdater_\{ID\}|Google\{ID\}|Google\\Update)\\|\\MicrosoftEdge[^\\]*\.exe$|_chrome_installer' }
             @{ Label='defender'
                Match='(?i)\\Windows Defender\\Platform\\|\\SoftwareDistribution\\Download\\Install\\|\\(AM_Delta|AM_Base|AM_Engine|mpam-|MpSigStub|MpCmdRun|MpRecovery|UpdatePlatform|MpDefenderCoreService|DefenderSessionHelper)[^\\]*\.exe$' }
              @{ Label='vendor-update'
                 Match='(?i)\\(Msg(Service|Send|Control)|BackupAgent|CloudBackup[^\\]*)\.exe$' }
           )
           Title='New executable seen'
           Message='{server}: first time seen -> {item}' }

        # ---- 2026-10-22 watched external addresses -----------------------
        # config.psd1 WatchIps lists third-party hosts that are allowed in
        # but are not ours to secure. Right now that is the hospital website
        # (10.0.10.104), which talks to the CRM database on 1433 and runs
        # a PHP stack that cannot be upgraded until the December rebuild.
        #
        # Measured 2026-08-30..10-07: 1-3 connections a day, port 1433 only,
        # zero failed logons, and nothing at all since 10-07. Anything
        # outside that shape is worth waking someone up for, so both rules
        # are critical rather than info.

        @{ Id='watch_ip_logon_fail'; Type='threshold'; Check='watch_ip_logon'; Severity='critical'
           WindowMin=60
           Title='Failed logon from watched host'
           Message='{server}: failed logon from watched host -> {item} ({detail})' }

        @{ Id='watch_ip_new_port'; Type='threshold'; Check='watch_ip_port'; Severity='critical'
           AllowPorts='1433'
           Title='Watched host on an unexpected port'
           Message='{server}: watched host on unexpected port -> {item} ({detail})' }
        # ---- 2026-10-15 threat intel feed --------------------------------
        # threat_ip is refreshed daily by 7_Update-ThreatFeed.ps1 from the
        # public AbuseIPDB blacklist. Matching is a local join - nothing of
        # ours is sent anywhere. Our own ranges are dropped at load time, so
        # a match is always a third-party address.
        #
        # Severity starts at info on purpose. We do not yet know how often
        # these fire in this environment; new_exec_path taught us to watch
        # first and raise afterwards. Review after two weeks.

        @{ Id='threat_outbound'; Type='threshold'; Check='threat_outbound'; Severity='warning'
           MinHits=3; HitsWindowMin=1440
           Title='Known-bad IP contact'
           Message='{server}: {dir} - known-bad IP {item} ({detail})' }

        @{ Id='threat_logon_ip'; Type='threshold'; Check='threat_logon'; Severity='info'
           WindowMin=1440
           Title='Logon failure from known-bad IP'
           Message='{server}: logon failures from reported IP -> {item} ({detail})' }

        # The feed is only useful while it is fresh. If the daily download
        # stops - expired key, quota, network - the join keeps succeeding
        # against an ageing list and nobody would notice.
        # 2026-11-02: automation jobs on this PC (see 6_Check-Automation.ps1).
        # Anchor server only - this is about the monitoring PC itself, not
        # about the eight monitored servers.
        @{ Id='automation_job_failed'; Type='threshold'; Check='automation'; Severity='critical'
           AnchorServer='CRMSRV1'; MatchStatus=@('fail','missed')
           Title='Automation job failed'
           Message='{item}: {detail}' }

        @{ Id='automation_job_warn'; Type='threshold'; Check='automation'; Severity='warning'
           AnchorServer='CRMSRV1'; MatchStatus=@('warn')
           Title='Automation job warning'
           Message='{item}: {detail}' }

        @{ Id='automation_stale'; Type='threshold'; Check='automation_stale'; Severity='warning'
           AnchorServer='CRMSRV1'; MaxAgeMin=30
           Title='Automation check not running'
           Message='automation check last ran {value}' }

        @{ Id='threat_feed_stale'; Type='threshold'; Check='threat_feed'; Severity='warning'
           MaxAgeHours=72
           AnchorServer='CRMSRV1'
           Title='Threat feed not updated'
           Message='threat feed last updated {value} ({item})' }

        @{ Id='admin_unexpected'; Type='threshold'; Severity='critical'
           Check='admin_allowed'
           Title='Unexpected account in Administrators'
           Message='{server}: not on the allow list -> {item}' }

        # 2026-11-06: was Value=90 (percent used). On a Circular log that is
        # the normal resting state, so the alert never cleared - EMRSRV1
        # and BACKUPSRV sat at 90% with 55 days of history, which is a good
        # position, not a fault. What matters is how far back the log reaches:
        # WEBSRV had the lowest usage of all eight and only 8 days, so an
        # investigation like the 10/22 two-month trace is impossible there.
        # 2026-11-30: inverted. The monthly archive backs the log up and clears it,
        # so 'oldest' resets every month and a minimum-days test can never clear.
        # 'oldest' is now read as the last successful archive, so a LARGE gap means
        # the archive stopped. Usage is a second trigger for a log filling faster
        # than the archive cycle.
        @{ Id='seclog_full'; Type='threshold'; Severity='warning'
           Check='seclog'; MaxSinceArchiveDays=40; MaxUsedPct=95
           Title='Security log archive overdue'
           Message='{server}: no archive for {value} days ({item})' }
    )
}
