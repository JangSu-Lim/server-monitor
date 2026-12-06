@{
    # =========================================================================
    # Target servers to collect from.
    #   Name : display name
    #   Code : unique internal id (used as DB key)
    #   Host : computer name or IP reachable via WinRM
    #
    # Onboard each server before adding it here
    #   (TrustedHosts -> svc_monitor account -> WMI / WinRM access).
    # All names and addresses below are examples.
    # =========================================================================
    Servers = @(
         @{ Name = 'EMR1'; Code = 'EMRSRV1'; Host = '10.0.10.115' }
         @{ Name = 'EMR2'; Code = 'EMRSRV2'; Host = '10.0.10.116' }
         @{ Name = 'CRM1'; Code = 'CRMSRV1'; Host = '10.0.10.117' }
         @{ Name = 'STANDBY'; Code = 'BACKUPSRV'; Host = '10.0.10.111' }
         @{ Name = 'WEB'; Code = 'WEBSRV'; Host = '10.0.10.106' }
         @{ Name = 'CRM2'; Code = 'CRMSRV2'; Host = '10.0.10.118' }
        @{ Name = 'EXAM1'; Code = 'EXAMSRV1'; Host = '10.0.10.109' }
	@{ Name = 'EXAM2'; Code = 'EXAMSRV2'; Host = '10.0.10.119' }                     
    )
    NetTargets = @(
        @{ Name = 'Gateway';  Host = '10.0.10.120'; Port = 0    }
        @{ Name = 'DNS-1';    Host = '10.0.10.121';  Port = 53   }
        @{ Name = 'DNS-2';    Host = '10.0.10.122';  Port = 53   }
        @{ Name = 'Internet'; Host = '1.1.1.1';       Port = 443  }
        @{ Name = 'FW-Public'; Host = '10.0.10.123'; Port = 443 }
        @{ Name = 'StaffGW-4'; Host = '10.0.10.107'; Port = 0 }
        @{ Name = 'StaffGW-5'; Host = '10.0.10.108'; Port = 0 }
    )
    # Per-server "must be running" core services (layer-2 not-running check)
    # Keyed by Code. Fill EMR's real Oracle/SQL service name when known.
    CoreServices = @{
        EMRSRV1 = @('MSSQLSERVER', 'ReplicationService')
        CRMSRV1      = @('MSSQLSERVER', 'SQLSERVERAGENT', 'ReplicationService')
        WEBSRV       = @('MSSQLSERVER', 'SQLSERVERAGENT')
        EMRSRV2 = @('ReplicationService')
        CRMSRV2       = @('ReplicationService')
        EXAMSRV1 = @('mariadb-10.6.11')
        EXAMSRV2 = @('ReplicationService')
        BACKUPSRV  = @('vmms', 'vmcompute', 'BackupAgent', 'BackupAgentPS', 'MSSQL$BACKUP_APP', 'ReplicationManager')
    }

    # 예약 작업 실행 계정 (Register-Task.ps1). 기본 SYSTEM.
    # 공유폴더로 백업을 복사하려면 암호 로그온 계정(예: 'DOMAIN\svc_mon')으로 바꾼다.
    TaskAccount = 'SYSTEM'

    # 백업·복제 제품의 서비스·프로세스 이름. 운영 환경에서 쓰는 제품에 맞게 바꾼다.
    # 위 CoreServices 에도 같은 서비스 이름을 직접 적는다 (psd1 안에서는 서로 참조할 수 없다).
    ServiceNames = @{
        ReplicationService   = 'ReplicationService'                       # 복제 엔진 서비스
        ReplicationManager   = 'ReplicationManager'                       # 복제 관리 서비스
        ReplicationProcesses = @('repl_engine.exe', 'repl_manager.exe', 'repl_console.exe')   # 서명 없는 복제 프로그램 실행 파일
        ReplicationPort      = 25000                                      # 복제 노드끼리 맺는 TCP 포트
        BackupServices       = @('BackupAgent', 'BackupAgentPS', 'MSSQL$BACKUP_APP')        # 백업 제품 서비스
        BackupTrayProcess    = 'BackupTray'                               # 백업 제품의 자동 실행 트레이 항목
    }

    # Administrators should only ever hold these accounts. Anything else in
    # the group is reported by the weekly audit.
    AdminAllowed = @('Administrator','svc_monitor')

    # 알림에 붙는 대응 가이드 주소. 내부망에서만 열린다.
    GuideUrl = 'http://10.0.10.124:8787/guide.html'

    # NOT USED - disk thresholds live in rules.psd1
    #   disk_high         80%  (all except BACKUPSRV)
    #   disk_high_backup  85%  (BACKUPSRV only)

    # SQLite DB file path. A relative path is resolved against this file's folder.
    DbPath = 'monitoring.db'   # 상대 경로 = config.psd1 폴더 기준

    # Encrypted credential path (created by Save-MonCredential.ps1, DPAPI)
    CredentialPath = 'cred.xml'

    # metrics retention days
    MetricsRetentionDays = 14

    # Telegram alert settings.
    #   Secrets are NOT stored here. Real values live in the .env file
    #   (git-ignored) and are loaded at runtime by 3_Evaluate-Rules.ps1.
    Telegram = @{
        BotToken = ''
        ChatId   = ''
    }

        # 2026-09: backup moved off the physical servers onto their replica
        # VMs to cut load. The folders named after the physical servers are
        # no longer written to, so their age means nothing - the dashboard
        # reads the replica instead. Remove an entry if a server ever goes
        # back to being backed up directly.
        BackupReplica = @{
            CRMSRV1      = 'CRMSRV2'
            EMRSRV1 = 'EMRSRV2'
            EXAMSRV1 = 'EXAMREPL'
            EXAMSRV2 = 'EXAMREPL'
        }

        BackupPaths = @{
        BACKUPSRV = @('REPLACE_WITH_BACKUP_ROOT')    # 예: 백업 장비의 백업 드라이브 루트
        CRMSRV1 = @('REPLACE_WITH_BACKUP_DIR')       # 예: 서버 자체 백업 폴더
    }

    LogPaths = @{
        WEBSRV = @('web_app|REPLACE_WITH_APP_LOG_DIR')   # '<표시 이름>|<로그 폴더>'
    }

    WatchIps = @{
    'public-web' = '10.0.10.104'
    'public-dev' = '10.0.10.125'
}
}
