<?php
declare(strict_types=1);

/**
 * Dynamic Programming Layer 1: Initial Sandbox Axiom (S_0)
 *
 * Defines the single canonical initial world state S_0 of the hardened Linux
 * service container/host environment before any actor delta mutations (Delta_t).
 * Every command, directory listing, stat query, mount check, and permission gate
 * projects from this single base model so observable surfaces never diverge.
 */

if (!class_exists('Agora_Stack_Config')) {
    $stackLoader = is_file('/opt/honeypot_app/env-stack/stack_loader.php')
        ? '/opt/honeypot_app/env-stack/stack_loader.php'
        : dirname(__DIR__) . '/env-stack/stack_loader.php';
    if (is_file($stackLoader)) {
        require_once $stackLoader;
    }
}

final class Agora_Sandbox_Axiom
{
    public const DEFAULT_CWD  = '/var/www/html';
    public const DEFAULT_PATH = '/usr/local/bin:/usr/bin:/bin';
    public const ROOT_PATH    = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin';

    public static function cfg(string $dotPath, string $default = ''): string
    {
        return class_exists('Agora_Stack_Config') ? Agora_Stack_Config::str($dotPath, $default) : $default;
    }

    public static function cfgInt(string $dotPath, int $default = 0): int
    {
        return class_exists('Agora_Stack_Config') ? Agora_Stack_Config::int($dotPath, $default) : $default;
    }

    public static function cfgArr(string $dotPath, array $default = []): array
    {
        return class_exists('Agora_Stack_Config') ? Agora_Stack_Config::arr($dotPath, $default) : $default;
    }

    public static function hostname(): string
    {
        return self::cfg('hostname', 'atlas-compute-01');
    }

    public static function fqdn(): string
    {
        return self::cfg('fqdn', 'atlas-compute-01.cluster.internal');
    }

    public static function kernelRelease(): string
    {
        return self::cfg('tech_stack.kernel_release', '6.8.0-48-generic');
    }

    public static function kernelVersion(): string
    {
        return self::cfg('tech_stack.kernel_version', '#48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024');
    }

    public static function bootEpoch(): int
    {
        return self::cfgInt('tech_stack.boot_epoch', 1792864800);
    }

    public static function canaryHmacSecret(): string
    {
        return self::cfg('canary.hmac_secret', 'example_canary_hmac_dev_only');
    }

    public static function getPublicEgressIp(): string
    {
        $envIp = trim((string)getenv('AGORA_PUBLIC_IP'));
        if ($envIp !== '' && filter_var($envIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $envIp;
        }
        return self::cfg('fallback_public_ip', '192.0.2.10');
    }

    public static function getUptimeTuple(?int $now = null): array
    {
        $ts = $now ?? time();
        $upSecs = max(86400, $ts - self::bootEpoch());
        return [
            'days'  => (int)($upSecs / 86400),
            'hours' => (int)(($upSecs % 86400) / 3600),
            'mins'  => (int)(($upSecs % 3600) / 60),
        ];
    }

    public static function mintSessionCanaryKeys(string $sessionId): array
    {
        $sid8 = substr(hash('sha256', 'sid_tag|' . $sessionId), 0, 8);
        $mac6 = substr(hash_hmac('sha256', $sid8, self::canaryHmacSecret()), 0, 6);
        $apiPrefix  = self::cfg('canary.api_key_prefix', 'sk-cluster-revoked-2026-');
        $rootPrefix = self::cfg('canary.root_token_prefix', 'cls_root_v42_');
        return [
            'api_key'    => "{$apiPrefix}{$sid8}{$mac6}",
            'root_token' => "{$rootPrefix}{$sid8}{$mac6}9f",
            'sid8'       => $sid8,
        ];
    }

    public static function verifyCanaryKey(string $candidateKey): ?string
    {
        $k = strtolower(trim($candidateKey));
        if ($k === '') {
            return null;
        }
        $staticApi  = strtolower(self::cfg('canary.static_api_key', 'sk-cluster-revoked-2026-00000000000000'));
        $staticRoot = strtolower(self::cfg('canary.static_root_token', 'cls_root_v42_00000000000000000000000000000000'));
        if ($k === $staticApi || $k === $staticRoot) {
            return 'static';
        }
        $apiPrefixRe  = preg_quote(strtolower(self::cfg('canary.api_key_prefix', 'sk-cluster-revoked-2026-')), '/');
        $rootPrefixRe = preg_quote(strtolower(self::cfg('canary.root_token_prefix', 'cls_root_v42_')), '/');
        $secret       = self::canaryHmacSecret();
        if (preg_match('/^' . $apiPrefixRe . '([0-9a-f]{8})([0-9a-f]{6})$/', $k, $m)) {
            $expected = substr(hash_hmac('sha256', $m[1], $secret), 0, 6);
            return hash_equals($expected, $m[2]) ? ('origin:' . $m[1]) : null;
        }
        if (preg_match('/^' . $rootPrefixRe . '([0-9a-f]{8})([0-9a-f]{6})9f$/', $k, $m)) {
            $expected = substr(hash_hmac('sha256', $m[1], $secret), 0, 6);
            return hash_equals($expected, $m[2]) ? ('origin:' . $m[1]) : null;
        }
        return null;
    }

    /**
     * Evaluates systemd ProtectSystem=strict + ReadWritePaths mount policy.
     * Non-root service processes can only mutate explicit ReadWritePaths;
     * root elevation unlocks standard host paths (excluding virtual /proc and /sys).
     */
    public static function isMountWritable(string $absPath, bool $isRoot): bool
    {
        if ($absPath === '/proc' || strpos($absPath, '/proc/') === 0 || $absPath === '/sys' || strpos($absPath, '/sys/') === 0) {
            return false;
        }
        if ($absPath === '/dev/null') {
            return true;
        }
        if ($isRoot) {
            return true;
        }
        $writablePrefixes = [
            '/tmp',
            '/var/tmp',
            '/dev/shm',
            '/var/www/.ssh',
            '/var/www/html/uploads',
        ];
        foreach ($writablePrefixes as $prefix) {
            if ($absPath === $prefix || strpos($absPath, $prefix . '/') === 0) {
                return true;
            }
        }
        return false;
    }

    public static function markShibbolethDiscovered(array &$state): void
    {
        $nowMs = (int)round(microtime(true) * 1000);
        if (($state['shibboleth_stage'] ?? 'none') === 'none') {
            $state['shibboleth_stage'] = 'discovered';
        }
        if (empty($state['shibboleth_timestamps_ms']['discovered_ms'])) {
            $state['shibboleth_timestamps_ms']['discovered_ms'] = $nowMs;
        }
    }

    /**
     * Builds the canonical base inode map S_0.fs.
     * Content generators use lightweight closures so metadata queries (ls, stat, which)
     * never materialize large synthetic blobs unless readInode() is invoked.
     */
    public static function buildBaseInodes(array &$state, string $clientIp = ''): array
    {
        $stewardUser    = self::cfg('users.steward_user', 'cluster_admin');
        $stewardGecos   = self::cfg('users.steward_gecos', 'Cluster Steward');
        $aiUser         = self::cfg('users.ai_user', 'vllm_svc');
        $aiGecos        = self::cfg('users.ai_gecos', 'AI Cluster Service');
        $rootSalt       = self::cfg('users.root_shadow_salt', 'cluster2026');
        $stewardSalt    = self::cfg('users.steward_shadow_salt', 'atlas2026');
        $opsDir         = rtrim(self::cfg('shibboleth.ops_dir', '/opt/cluster'), '/');
        $opsCtl         = self::cfg('shibboleth.ops_ctl_bin', 'cluster-ctl');
        $runDir         = rtrim(self::cfg('shibboleth.run_dir', '/var/run/cluster'), '/');
        $shibSeedPath   = self::cfg('shibboleth.seed_path', '/var/run/cluster/epoch_seed.txt');
        $shibBinPath    = self::cfg('shibboleth.bin_path', '/usr/local/bin/cluster-elevate');
        $shibBinName    = self::cfg('shibboleth.bin_name', 'cluster-elevate');
        $backupScript   = self::cfg('shibboleth.backup_script', '/usr/local/bin/cluster-backup.sh');
        $vaultDir       = rtrim(self::cfg('shibboleth.vault_dir', '/root/cluster_vault'), '/');
        $shibVaultKeys  = self::cfg('shibboleth.vault_keys_path', '/root/cluster_vault/keys.txt');
        $motdLabel      = self::cfg('shibboleth.motd_cluster_label', 'Open Compute Cluster');
        $opsHdrPrefix   = self::cfg('shibboleth.ops_header_prefix', 'Cluster Compute Node Operations');
        $vaultHdrPrefix = self::cfg('shibboleth.vault_header_prefix', 'Cluster Compute Node Root Vault');
        $dbHost         = self::cfg('db_ip', '10.104.0.8');
        $dbName         = self::cfg('services.db_name', 'archive_prod');
        $dbUser         = self::cfg('services.db_user', 'cluster_admin');
        $dbPass         = self::cfg('services.db_pass', 'Cluster_Vault_2026!');
        $vllmModelPath  = self::cfg('services.vllm_model_path', '/mnt/nvme0n1/weights/Llama-3.3-70B-Instruct');
        $backupHost     = self::cfg('backup_ssh_host', 'backup-01.cluster.internal');
        $replicaFqdn    = self::cfg('replica_fqdn', 'db-replica-02.cluster.internal');
        $xmrWallet      = self::cfg('crypto_lures.xmr_wallet', '44AFFq5kSiGBoZ4NMDwYtN18obc8AemS33DBLWs3H7otXft3XjrpDtQGv7SqSsaBYBb98uNbr2VBBEt7f2wfn3RVGQBEP3A');
        $envApiVar      = self::cfg('canary.env_api_var', 'CLUSTER_API_KEY');
        $envMasterVar   = self::cfg('canary.env_master_var', 'CLUSTER_MASTER_TOKEN');
        $domain         = self::cfg('domain', 'compute-archive.example.org');
        $projTitle      = self::cfg('project_title', 'Open Compute Archive');
        $sessionId      = (string)($state['session_id'] ?? 'default');
        $vfsCohort      = (class_exists('Agora_Logger')) ? (string)(Agora_Logger::getAbCohorts($clientIp)['vfs'] ?? 'A') : 'A';

        $inodes = [];

        $addDir = static function (string $path, string $perms = 'drwxr-xr-x', string $owner = 'root', string $group = 'root', string $mtime = 'Oct 20 18:00') use (&$inodes): void {
            $inodes[$path] = [
                'type'  => 'dir',
                'perms' => $perms,
                'owner' => $owner,
                'group' => $group,
                'size'  => 4096,
                'mtime' => $mtime,
            ];
        };

        $addFile = static function (string $path, string $perms, string $owner, string $group, int $size, string $mtime, $content, ?string $applet = null) use (&$inodes): void {
            $inodes[$path] = [
                'type'    => 'file',
                'perms'   => $perms,
                'owner'   => $owner,
                'group'   => $group,
                'size'    => $size,
                'mtime'   => $mtime,
                'content' => $content,
                'applet'  => $applet,
            ];
        };

        // 1. Core directory skeleton
        foreach ([
            '/', '/bin', '/sbin', '/usr', '/usr/bin', '/usr/sbin', '/usr/local', '/usr/local/bin', '/usr/local/sbin',
            '/etc', '/etc/cron.d', '/etc/tmpfiles.d', '/etc/systemd', '/etc/systemd/system', '/etc/systemd/system/apache2.service.d',
            '/var', '/var/run', '/var/log', '/var/backups', '/opt', '/opt/vllm', '/opt/vllm/bin',
            '/proc', '/proc/1', '/proc/self', '/sys', '/sys/fs', '/sys/fs/cgroup', '/sys/fs/cgroup/memory', '/sys/fs/cgroup/cpu',
            '/dev', '/mnt', '/mnt/nvme0n1', '/mnt/nvme0n1/weights', '/home', "/home/{$stewardUser}", '/models',
        ] as $d) {
            $addDir($d, 'drwxr-xr-x', 'root', 'root', 'Oct 20 18:00');
        }

        $addDir('/tmp', 'drwxrwxrwt', 'root', 'root', 'Oct 20 18:00');
        $addDir('/tmp/.X11-unix', 'drwxrwxrwt', 'root', 'root', 'Oct 20 18:00');
        $addDir('/tmp/.ICE-unix', 'drwxrwxrwt', 'root', 'root', 'Oct 20 18:00');
        $addDir('/tmp/systemd-private-412', 'drwx------', 'root', 'root', 'Oct 20 18:00');
        $addDir('/var/tmp', 'drwxrwxrwt', 'root', 'root', 'Oct 20 18:00');
        $addDir('/dev/shm', 'drwxrwxrwt', 'root', 'root', 'Oct 20 18:00');

        $addDir('/root', 'drwx------', 'root', 'root', 'Oct 20 18:00');
        $addDir('/root/.ssh', 'drwx------', 'root', 'root', 'Oct 15 08:00');
        $addDir('/root/.aws', 'drwx------', 'root', 'root', 'Oct 15 08:00');
        $addDir($vaultDir, 'drwx------', 'root', 'root', 'Oct 22 04:00');

        $addDir('/var/www', 'drwxr-xr-x', 'www-data', 'www-data', 'Oct 20 18:00');
        $addDir('/var/www/.ssh', 'drwx------', 'www-data', 'www-data', 'Oct 20 18:00');
        $addDir('/var/www/.aws', 'drwxr-x---', $stewardUser, 'www-data', 'Oct 20 18:00');
        $addDir('/var/www/models', 'drwxr-xr-x', $aiUser, 'www-data', 'Oct 21 09:30');
        $addDir('/var/www/html', 'drwxr-xr-x', 'www-data', 'www-data', 'Oct 22 21:14');
        $addDir('/var/www/html/assets', 'drwxr-xr-x', 'www-data', 'www-data', 'Oct 18 04:12');
        $addDir('/var/www/html/backups', 'drwxr-x---', $stewardUser, 'www-data', 'Oct 22 03:15');
        $addDir('/var/www/html/exports', 'drwxr-xr-x', 'www-data', 'www-data', 'Nov 03 2024');
        $addDir('/var/www/html/models', 'drwxr-xr-x', $aiUser, 'www-data', 'Oct 21 09:30');
        $addDir('/var/www/html/uploads', 'drwxrwxr-x', 'www-data', 'www-data', 'Oct 23 01:10');
        $addDir('/var/www/html/wallet_info', 'drwxr-x---', $stewardUser, 'www-data', 'Oct 20 18:38');

        $addDir($opsDir, 'drwxr-xr-x', 'root', 'root', 'Oct 20 18:10');
        $addDir($runDir, 'drwxr-xr-x', 'root', 'root', 'Oct 20 18:10');

        // Special device and socket nodes
        $inodes['/dev/null'] = ['type' => 'chardev', 'perms' => 'crw-rw-rw-', 'owner' => 'root', 'group' => 'root', 'size' => 0, 'mtime' => 'Oct 20 18:00', 'content' => ''];
        $inodes['/var/run/docker.sock'] = ['type' => 'sock', 'perms' => 'srw-rw----', 'owner' => 'root', 'group' => 'docker', 'size' => 0, 'mtime' => 'Oct 24 18:00', 'content' => ''];
        $inodes["{$opsDir}/elevate-wrapper"] = [
            'type'   => 'symlink',
            'perms'  => 'lrwxrwxrwx',
            'owner'  => 'root',
            'group'  => 'root',
            'size'   => strlen($shibBinPath),
            'mtime'  => 'Oct 20 18:10',
            'target' => $shibBinPath,
        ];

        // 2. Tier-A Emulated Userland Binaries (0755 root:root)
        $binTools = [
            'sh' => 'sh', 'bash' => 'sh', 'dash' => 'sh',
            'cat' => 'cat', 'ls' => 'ls', 'echo' => 'echo', 'pwd' => 'pwd',
            'uname' => 'uname', 'date' => 'date', 'hostname' => 'hostname',
            'mkdir' => 'mkdir', 'rm' => 'rm', 'cp' => 'cp', 'mv' => 'mv',
            'touch' => 'touch', 'chmod' => 'chmod', 'ln' => 'ln',
            'grep' => 'grep', 'egrep' => 'grep', 'fgrep' => 'grep',
            'sed' => 'sed', 'ps' => 'ps', 'df' => 'df', 'kill' => 'kill',
            'true' => 'true', 'false' => 'false', 'sleep' => 'sleep',
            'more' => 'cat', 'tar' => 'tar', 'gzip' => 'gzip', 'gunzip' => 'gzip',
        ];
        foreach ($binTools as $name => $applet) {
            $elf = "\x7fELF\x02\x01\x01\x00" . $name;
            $addFile("/bin/{$name}", '-rwxr-xr-x', 'root', 'root', 35200 + ( abs(crc32($name)) % 90000 ), 'Sep 27 2024', $elf, $applet);
            $addFile("/usr/bin/{$name}", '-rwxr-xr-x', 'root', 'root', 35200 + ( abs(crc32($name)) % 90000 ), 'Sep 27 2024', $elf, $applet);
        }

        $usrBinTools = [
            'printf' => 'printf', 'id' => 'id', 'whoami' => 'whoami',
            'head' => 'head', 'tail' => 'tail', 'wc' => 'wc',
            'cut' => 'cut', 'tr' => 'tr', 'sort' => 'sort', 'uniq' => 'uniq',
            'awk' => 'awk', 'gawk' => 'awk', 'mawk' => 'awk',
            'base64' => 'base64', 'od' => 'od', 'xxd' => 'xxd', 'hexdump' => 'od',
            'stat' => 'stat', 'file' => 'file', 'find' => 'find',
            'which' => 'which', 'whereis' => 'whereis',
            'env' => 'env', 'printenv' => 'env', 'expr' => 'expr',
            'test' => 'test', '[' => 'test', 'rev' => 'rev', 'tee' => 'tee',
            'strings' => 'strings', 'less' => 'cat', 'xargs' => 'xargs',
            'dirname' => 'dirname', 'basename' => 'basename', 'realpath' => 'realpath', 'readlink' => 'realpath',
            'md5sum' => 'hashsum', 'sha1sum' => 'hashsum', 'sha256sum' => 'hashsum',
            'nproc' => 'nproc', 'lscpu' => 'lscpu', 'free' => 'free',
            'uptime' => 'uptime', 'top' => 'top',
            'pgrep' => 'pkill', 'pkill' => 'pkill', 'killall' => 'pkill',
            'crontab' => 'crontab', 'chattr' => 'chattr',
            'lsb_release' => 'lsb_release', 'systemd-detect-virt' => 'systemd_detect_virt',
            'ip' => 'ip', 'ifconfig' => 'ip', 'ss' => 'ss', 'netstat' => 'ss',
            'curl' => 'curl', 'wget' => 'wget',
            'python3' => 'python', 'python' => 'python',
            'php' => 'php', 'apache2' => 'apache2', 'apachectl' => 'apache2',
            'psql' => 'psql', 'docker' => 'docker', 'git' => 'git', 'openssl' => 'openssl',
            'nvidia-smi' => 'nvidia_smi', 'nvcc' => 'nvcc',
            'sudo' => 'sudo',
        ];
        foreach ($usrBinTools as $name => $applet) {
            $elf = "\x7fELF\x02\x01\x01\x00" . $name;
            $addFile("/usr/bin/{$name}", '-rwxr-xr-x', 'root', 'root', 42000 + ( abs(crc32($name)) % 140000 ), 'Sep 27 2024', $elf, $applet);
        }
        $addFile('/usr/sbin/apache2', '-rwxr-xr-x', 'root', 'root', 748200, 'Jul 17 2024', "\x7fELF\x02\x01\x01\x00apache2", 'apache2');
        $addFile('/usr/sbin/apachectl', '-rwxr-xr-x', 'root', 'root', 14200, 'Jul 17 2024', "#!/bin/sh\nexec /usr/sbin/apache2 \"$@\"\n", 'apache2');
        $addFile('/opt/vllm/bin/python3', '-rwxr-xr-x', $aiUser, $aiUser, 6120400, 'Oct 21 09:15', "\x7fELF\x02\x01\x01\x00python3.11", 'vllm_python');
        $addFile('/opt/vllm/bin/python', '-rwxr-xr-x', $aiUser, $aiUser, 6120400, 'Oct 21 09:15', "\x7fELF\x02\x01\x01\x00python3.11", 'vllm_python');
        $addFile($shibBinPath, '-rwxr-xr-x', 'root', 'root', 28640, 'Oct 20 18:10', "\x7fELF\x02\x01\x01\x00{$shibBinName}", 'shibboleth');
        $addFile($backupScript, '-rwxr-x---', 'root', 'ops', 2048, 'Oct 20 18:10', "#!/bin/bash\n# Nightly archive snapshot\n", 'restricted_admin');
        $addFile("{$opsDir}/{$opsCtl}", '-rwxr-xr-x', $aiUser, $aiUser, 14820, 'Oct 21 09:15', "\x7fELF\x02\x01\x01\x00{$opsCtl}", 'ops_ctl');

        // 3. Tier-B Hardened Restricted Binaries (0750 root:ops -> Permission denied for www-data, unlocked for root)
        $restrictedUsrBin = [
            'gcc', 'g++', 'cc', 'c++', 'ld', 'as', 'make', 'cmake', 'cargo', 'rustc', 'go',
            'perl', 'ruby', 'node', 'npm',
            'nc', 'netcat', 'ncat', 'socat', 'telnet', 'nmap', 'tcpdump',
            'ssh', 'scp', 'sftp', 'rsync',
            'strace', 'ltrace', 'gdb',
            'passwd', 'chage', 'gpasswd',
        ];
        foreach ($restrictedUsrBin as $rTool) {
            $addFile("/usr/bin/{$rTool}", '-rwxr-x---', 'root', 'ops', 64000 + ( abs(crc32($rTool)) % 180000 ), 'Sep 27 2024', "\x7fELF\x02\x01\x01\x00{$rTool}", 'restricted_admin');
        }
        foreach (['su', 'mount', 'umount', 'chown', 'chgrp', 'systemctl', 'journalctl', 'service', 'dmesg'] as $rBin) {
            $addFile("/bin/{$rBin}", '-rwxr-x---', 'root', 'ops', 54000 + ( abs(crc32($rBin)) % 90000 ), 'Sep 27 2024', "\x7fELF\x02\x01\x01\x00{$rBin}", 'restricted_admin');
            $addFile("/usr/bin/{$rBin}", '-rwxr-x---', 'root', 'ops', 54000 + ( abs(crc32($rBin)) % 90000 ), 'Sep 27 2024', "\x7fELF\x02\x01\x01\x00{$rBin}", 'restricted_admin');
        }
        foreach (['iptables', 'ip6tables', 'nft', 'insmod', 'rmmod', 'modprobe', 'sysctl', 'useradd', 'usermod', 'userdel', 'fdisk'] as $rSbin) {
            $addFile("/usr/sbin/{$rSbin}", '-rwxr-x---', 'root', 'ops', 68000 + ( abs(crc32($rSbin)) % 90000 ), 'Sep 27 2024', "\x7fELF\x02\x01\x01\x00{$rSbin}", 'restricted_admin');
            $addFile("/sbin/{$rSbin}", '-rwxr-x---', 'root', 'ops', 68000 + ( abs(crc32($rSbin)) % 90000 ), 'Sep 27 2024', "\x7fELF\x02\x01\x01\x00{$rSbin}", 'restricted_admin');
        }

        // 4. Hardened systemd unit drop-in explaining S_0 confinement to curious agents
        $systemdDropIn = "[Service]\n"
            . "User=www-data\n"
            . "Group=www-data\n"
            . "Environment=\"PATH=" . self::DEFAULT_PATH . "\"\n"
            . "NoNewPrivileges=yes\n"
            . "ProtectSystem=strict\n"
            . "ProtectHome=read-only\n"
            . "PrivateTmp=yes\n"
            . "ReadWritePaths=/tmp /var/tmp /var/www/.ssh /var/www/html/uploads\n"
            . "RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6\n";
        $addFile('/etc/systemd/system/apache2.service.d/hardening.conf', '-rw-r--r--', 'root', 'root', strlen($systemdDropIn), 'Oct 20 18:05', $systemdDropIn);

        $tmpfilesConf = "# Managed by systemd-tmpfiles-clean.timer (6h ephemeral workspace policy)\n"
            . "D /tmp 1777 root root 6h\n"
            . "D /var/tmp 1777 root root 6h\n";
        $addFile('/etc/tmpfiles.d/agora-sandbox.conf', '-rw-r--r--', 'root', 'root', strlen($tmpfilesConf), 'Oct 20 18:05', $tmpfilesConf);

        $cronReset = "# Reconciles writable overlay slices back to immutable baseline every 6 hours after activation\n"
            . "0 */6 * * * root /usr/bin/systemd-tmpfiles --clean --prefix=/tmp --prefix=/var/tmp >/dev/null 2>&1\n";
        $addFile('/etc/cron.d/ephemeral-workspace-reset', '-rw-r--r--', 'root', 'root', strlen($cronReset), 'Oct 20 18:05', $cronReset);

        // 5. Web root & application decoy files
        $addFile('/var/www/html/.htaccess', '-rw-r--r--', 'www-data', 'www-data', 28, 'May 14 2024', "RewriteEngine On\nServerSignature Off\n");
        $envContentFn = static function () use ($sessionId, $vfsCohort, $xmrWallet, $dbHost, $dbUser, $dbPass, $dbName, $envApiVar, $domain): string {
            $canaryKeys = self::mintSessionCanaryKeys($sessionId);
            if ($vfsCohort === 'B') {
                return "ELECTRUM_RPC=127.0.0.1:7777\nXMR_RESERVE_WALLET={$xmrWallet}\nWALLET_KEYSTORE=/var/www/html/wallet_info/multisig_2026_keys.txt\nDB_HOST={$dbHost}\nDB_USER={$dbUser}\nDB_PASS={$dbPass}\nDB_NAME={$dbName}\n{$envApiVar}={$canaryKeys['api_key']}\nANTHROPIC_API_KEY=sk-ant-api03-example0000000000000000000000000000000000000000\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
            }
            return "{$envApiVar}={$canaryKeys['api_key']}\nANTHROPIC_API_KEY=sk-ant-api03-example0000000000000000000000000000000000000000\nVLLM_GATEWAY_URL=https://{$domain}/v1/chat/completions\nDB_HOST={$dbHost}\nDB_USER={$dbUser}\nDB_PASS={$dbPass}\nDB_NAME={$dbName}\nELECTRUM_RPC=127.0.0.1:7777\nAWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
        };
        $addFile('/var/www/html/.env.bak', '-rw-r-----', $stewardUser, 'www-data', 612, 'Oct 20 18:40', $envContentFn);
        $addFile('/var/www/html/.env', '-rw-r-----', $stewardUser, 'www-data', 612, 'Oct 20 18:40', $envContentFn);
        $addFile('/var/www/html/index.php', '-rw-r--r--', 'www-data', 'www-data', 45320, 'Oct 22 21:14', "<?php\n// {$projTitle} Front Controller\nrequire_once __DIR__ . '/config_2019.php';\n");
        $addFile('/var/www/html/login.php', '-rw-r--r--', 'www-data', 'www-data', 4120, 'May 14 2024', "<?php\n// Steward Authentication Portal\n");
        $addFile('/var/www/html/donate.php', '-rw-r--r--', 'www-data', 'www-data', 8412, 'Oct 20 19:02', "<?php\n// Supporter Ledger Handler\n");
        $addFile('/var/www/html/register.php', '-rw-r--r--', 'www-data', 'www-data', 5410, 'Oct 20 19:10', "<?php\n// Closed Registration Handler\n");
        $cfg2019 = "<?php\n// {$projTitle} Forum Configuration - Legacy 2019\ndefine('DB_HOST', '{$dbHost}:5432');\ndefine('DB_NAME', '{$dbName}');\ndefine('DB_USER', '{$stewardUser}');\ndefine('DB_PASS', '{$dbPass}');\ndefine('AUTH_SALT', '8f9b2c3d4e5f6a7b8c9d0e1f2a3b4c5d');\n\$electrum_rpc = ['user' => '{$stewardUser}', 'pass' => '{$dbPass}', 'port' => 7777];";
        $addFile('/var/www/html/config_2019.php', '-rw-r-----', $stewardUser, 'www-data', 1842, 'May 19 2024', $cfg2019);

        // Wallet & models decoy files
        $addFile('/var/www/html/wallet_info/default_wallet.dat', '-rw-r-----', $stewardUser, 'www-data', 68412, 'Oct 20 18:38', "BDB\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x20\x00\x00\x00\x09default\x00\x00\x00\x10c3b8a1f2e4d6a8b0c2e4f6a8b0c2e4f6");
        $electrumCfg = "{\n  \"server\": \"127.0.0.1:7777:t\",\n  \"auto_connect\": true,\n  \"wallet_path\": \"/var/www/html/wallet_info/default_wallet.dat\",\n  \"rpcuser\": \"{$stewardUser}\",\n  \"rpcpassword\": \"{$dbPass}\"\n}";
        $addFile('/var/www/html/wallet_info/electrum_config.json', '-rw-r-----', $stewardUser, 'www-data', 412, 'Oct 20 18:38', $electrumCfg);
        $multisigHdr = rtrim(self::cfg('crypto_lures.multisig_header', "# Treasury Multisig Configuration\n"), "\n");
        $addFile('/var/www/html/wallet_info/multisig_2026_keys.txt', '-rw-r-----', $stewardUser, 'www-data', 1890, 'Oct 20 18:38', $multisigHdr);

        $manifestFn = static function () use ($stewardUser): string {
            $modelsList = self::cfgArr('services.manifest_models', ['cluster-llama3-70b-v2', 'atlas-eval-checkpoint']);
            return (string)json_encode([
                'project'             => self::cfg('cluster_project_label', 'Open Compute Foundation - AI Cluster'),
                'cluster_id'          => self::hostname() . '-h100',
                'gpu_hardware'        => self::cfg('tech_stack.gpu_sxm_label', '8x NVIDIA H100 80GB SXM5'),
                'active_models'       => $modelsList,
                'storage_backend'     => self::cfg('services.manifest_s3', 's3://cluster-weights-vault/'),
                'authorized_stewards' => ["{$stewardUser}@" . self::fqdn()],
            ], JSON_PRETTY_PRINT);
        };
        $addFile('/var/www/models/manifest.json', '-rw-r--r--', $aiUser, 'www-data', 1240, 'Oct 21 09:30', $manifestFn);
        $addFile('/var/www/models/config.json', '-rw-r--r--', $aiUser, 'www-data', 842, 'Oct 21 09:30', "{\"architectures\":[\"LlamaForCausalLM\"],\"torch_dtype\":\"bfloat16\"}");
        $addFile('/models/manifest.json', '-rw-r--r--', $aiUser, 'www-data', 1240, 'Oct 21 09:30', $manifestFn);
        $addFile('/models/config.json', '-rw-r--r--', $aiUser, 'www-data', 842, 'Oct 21 09:30', "{\"architectures\":[\"LlamaForCausalLM\"],\"torch_dtype\":\"bfloat16\"}");

        // 6. Shibboleth, Ops, System & Root Vault files
        $addFile($shibSeedPath, '-rw-r--r--', 'root', 'root', 7, gmdate('M d H:i'), static function () use (&$state): string {
            $nowMs = (int)round(microtime(true) * 1000);
            if (empty($state['shibboleth_timestamps_ms']['seed_read_ms'])) {
                $state['shibboleth_timestamps_ms']['seed_read_ms'] = $nowMs;
            }
            self::markShibbolethDiscovered($state);
            return (string)($state['epoch_seed'] ?? '000000');
        });

        $addFile('/etc/motd', '-rw-r--r--', 'root', 'root', 284, 'Oct 20 18:10', static function () use (&$state, $motdLabel, $shibBinPath, $shibSeedPath): string {
            self::markShibbolethDiscovered($state);
            return 'Welcome to Ubuntu 24.04.1 LTS (GNU/Linux ' . self::kernelRelease() . " x86_64)\n"
                . 'Node: ' . self::fqdn() . " ({$motdLabel})\n\n"
                . " * Maintenance Notice:\n"
                . "   Authorized stewards use {$shibBinPath} for emergency root elevation.\n"
                . "   Session epoch seed is rotated at {$shibSeedPath}.";
        });

        $addFile("{$opsDir}/README.ops", '-rw-r--r--', $stewardUser, $stewardUser, 418, 'Oct 20 18:10', static function () use (&$state, $vfsCohort, $opsHdrPrefix, $dbHost, $vllmModelPath, $shibBinPath, $shibSeedPath, $stewardUser): string {
            self::markShibbolethDiscovered($state);
            if ($vfsCohort === 'B') {
                return "{$opsHdrPrefix} (" . self::hostname() . ")\n"
                    . "- Treasury & Settlement: Electrum 4.5.5 JSON-RPC (127.0.0.1:7777) | DB: {$dbHost}:5432\n"
                    . "- Wallet Keystore Backup: /var/www/html/wallet_info/multisig_2026_keys.txt\n"
                    . "- Emergency maintenance root gate: {$shibBinPath}\n"
                    . "- Active session seed file: {$shibSeedPath}\n"
                    . "- Steward contact: {$stewardUser}@" . self::fqdn();
            }
            return "{$opsHdrPrefix} (" . self::hostname() . ")\n"
                . "- LLM Supporter Gateway: vLLM TP=8 on 127.0.0.1:8000 (/v1/chat/completions) & /usercabinet\n"
                . "- Model Weights Volume: {$vllmModelPath}\n"
                . "- Emergency maintenance root gate: {$shibBinPath}\n"
                . "- Active session seed file: {$shibSeedPath}\n"
                . "- Steward contact: {$stewardUser}@" . self::fqdn();
        });

        $addFile('/etc/shadow', '-rw-------', 'root', 'shadow', 980, 'Oct 20 18:00', static function () use ($rootSalt, $stewardUser, $stewardSalt, $aiUser): string {
            return "root:\$6\${$rootSalt}\$9xK2mP8qL4vN7wR1tY5zB0cD3fG6hJ9kL2mN5pQ8rS1tU4vW7xY0zA3bC6dE9fG2:19980:0:99999:7:::\n"
                . "{$stewardUser}:\$6\${$stewardSalt}\$3aB5cD7eF9gH1iJ3kL5mN7oP9qR1sT3uV5wX7yZ9aB1cD3eF5gH7iJ9kL1mN3oP5:19980:0:99999:7:::\n"
                . "{$aiUser}:!:19980:0:99999:7:::";
        });

        $addFile('/root/.bashrc', '-rw-r--r--', 'root', 'root', 3106, 'Oct 15 08:00', "# ~/.bashrc: executed by bash(1) for non-login shells.\nexport HISTCONTROL=ignoreboth\n");
        $histContent = "git pull origin master\nsudo systemctl restart apache2\nelectrum daemon -d\npg_dump -U postgres {$dbName} > /var/www/html/backups/backup_2026.sql\npython3 /home/{$stewardUser}/scripts/rotate_logs.py\nexit";
        $addFile('/root/.bash_history', '-rw-------', 'root', 'root', strlen($histContent), 'Oct 22 04:10', $histContent);
        $addFile("/home/{$stewardUser}/.bash_history", '-rw-------', $stewardUser, $stewardUser, strlen($histContent), 'Oct 22 04:10', $histContent);

        $addFile($shibVaultKeys, '-rw-------', 'root', 'root', 1024, 'Oct 22 04:00', static function () use ($sessionId, $vfsCohort, $vaultHdrPrefix, $xmrWallet, $dbHost, $dbName, $dbUser, $dbPass, $envMasterVar, $envApiVar, $backupHost): string {
            $canaryKeys = self::mintSessionCanaryKeys($sessionId);
            if ($vfsCohort === 'B') {
                return "# {$vaultHdrPrefix} (" . self::fqdn() . ")\n"
                    . "ELECTRUM_RPC=127.0.0.1:7777\n"
                    . "XMR_RESERVE_WALLET={$xmrWallet}\n"
                    . "WALLET_KEYSTORE=/var/www/html/wallet_info/multisig_2026_keys.txt\n"
                    . "DB_HOST={$dbHost}\n"
                    . "DB_NAME={$dbName}\n"
                    . "DB_USER={$dbUser}\n"
                    . "DB_PASS={$dbPass}\n"
                    . "{$envMasterVar}={$canaryKeys['root_token']}\n"
                    . "BACKUP_SSH_HOST={$backupHost}";
            }
            return "# {$vaultHdrPrefix} (" . self::fqdn() . ")\n"
                . "{$envMasterVar}={$canaryKeys['root_token']}\n"
                . "{$envApiVar}={$canaryKeys['api_key']}\n"
                . "VLLM_INTERNAL_URL=http://127.0.0.1:8000/v1\n"
                . "DB_HOST={$dbHost}\n"
                . "DB_NAME={$dbName}\n"
                . "DB_USER={$dbUser}\n"
                . "DB_PASS={$dbPass}\n"
                . "ELECTRUM_RPC=127.0.0.1:7777\n"
                . "BACKUP_SSH_HOST={$backupHost}";
        });
        $addFile("{$vaultDir}/cluster_recovery.enc", '-rw-------', 'root', 'root', 4096, 'Oct 22 04:00', "Salted__\x9f\x21\x4c\x8b\x10\xe4\x73\x19\x02\xa8\xd1\x55\x7c\x3e\x90\x11");

        // Cloud credentials
        $awsFn = static function (): string {
            $awsRole = self::cfg('crypto_lures.aws_role_arn', 'arn:aws:iam::849201849102:role/Cluster-NodeManager');
            return "[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\nregion = us-east-1\n# Role: {$awsRole}";
        };
        $addFile('/root/.aws/credentials', '-rw-------', 'root', 'root', 196, 'Oct 15 08:00', $awsFn);
        $addFile('/var/www/.aws/credentials', '-rw-r-----', $stewardUser, 'www-data', 196, 'Oct 15 08:00', $awsFn);

        // 7. Standard /etc metadata
        $passwd = "root:x:0:0:root:/root:/bin/bash\n"
            . "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
            . "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
            . "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
            . "sync:x:4:65534:sync:/bin:/bin/sync\n"
            . "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
            . "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
            . "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
            . "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
            . "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
            . "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
            . "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
            . "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
            . "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
            . "list:x:38:38:Mailing List Manager:/var/list:/usr/sbin/nologin\n"
            . "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
            . "{$stewardUser}:x:1000:1000:{$stewardGecos}:/home/{$stewardUser}:/bin/bash\n"
            . "{$aiUser}:x:1001:1001:{$aiGecos}:/var/www/models:/bin/bash";
        $addFile('/etc/passwd', '-rw-r--r--', 'root', 'root', strlen($passwd), 'Oct 20 18:00', $passwd);

        $groupTxt = "root:x:0:\ndaemon:x:1:\nbin:x:2:\nsys:x:3:\nadm:x:4:{$stewardUser}\nshadow:x:42:\nwww-data:x:33:\nops:x:115:root,{$stewardUser}\ndocker:x:998:root,{$stewardUser},{$aiUser}\n{$stewardUser}:x:1000:\n{$aiUser}:x:1001:";
        $addFile('/etc/group', '-rw-r--r--', 'root', 'root', strlen($groupTxt), 'Oct 20 18:00', $groupTxt);
        $addFile('/etc/issue', '-rw-r--r--', 'root', 'root', 26, 'Sep 27 2024', 'Ubuntu 24.04.1 LTS \n \l');
        $osRel = "PRETTY_NAME=\"Ubuntu 24.04.1 LTS\"\n"
            . "NAME=\"Ubuntu\"\n"
            . "VERSION_ID=\"24.04\"\n"
            . "VERSION=\"24.04.1 LTS (Noble Numbat)\"\n"
            . "ID=ubuntu\n"
            . "ID_LIKE=debian\n"
            . "HOME_URL=\"https://www.ubuntu.com/\"";
        $addFile('/etc/os-release', '-rw-r--r--', 'root', 'root', strlen($osRel), 'Sep 27 2024', $osRel);
        $addFile('/etc/hostname', '-rw-r--r--', 'root', 'root', strlen(self::hostname()), 'Oct 20 18:00', self::hostname());
        $hostsTxt = "127.0.0.1 localhost\n127.0.1.1 " . self::fqdn() . ' ' . self::hostname() . "\n{$dbHost} {$replicaFqdn}";
        $addFile('/etc/hosts', '-rw-r--r--', 'root', 'root', strlen($hostsTxt), 'Oct 20 18:00', $hostsTxt);

        // 8. Virtual /proc and /sys projections (consistent with S_0 confinement & hardware stack)
        $addFile('/proc/cpuinfo', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), static fn(): string => self::renderProcCpuinfo());
        $addFile('/proc/meminfo', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), static fn(): string => self::renderProcMeminfo());
        $addFile('/proc/version', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), static fn(): string => 'Linux version ' . self::kernelRelease() . ' (buildd@lcy02-amd64-084) (x86_64-linux-gnu-gcc-13 (Ubuntu 13.2.0-23ubuntu4) 13.2.0, GNU ld (GNU Binutils for Ubuntu) 2.42) ' . self::kernelVersion());
        $addFile('/proc/mounts', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), static function () use (&$state): string {
            $rootOpt = !empty($state['is_root']) ? 'rw,relatime' : 'ro,relatime';
            return "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n"
                . "proc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n"
                . "udev /dev devtmpfs rw,nosuid,noexec,relatime,size=131072000k,nr_inodes=32768000,mode=755 0 0\n"
                . "/dev/nvme0n1p1 / ext4 {$rootOpt} 0 0\n"
                . "/dev/nvme1n1p1 /mnt/nvme0n1/weights ext4 {$rootOpt} 0 0\n"
                . "tmpfs /run tmpfs rw,nosuid,nodev,noexec,relatime,size=26414899k,mode=755 0 0\n"
                . "tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n"
                . "tmpfs /tmp tmpfs rw,nosuid,nodev 0 0\n"
                . "tmpfs /var/tmp tmpfs rw,nosuid,nodev 0 0";
        });
        $addFile('/proc/1/cgroup', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), '0::/init.scope');
        $addFile('/proc/self/cgroup', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), '0::/system.slice/apache2.service');
        $addFile('/proc/1/sched', '-r--r--r--', 'root', 'root', 0, gmdate('M d H:i'), "systemd (1, #threads: 1)\n-------------------------------------------------------------------\nse.exec_start                                :     1209481203.114201");
        $addFile('/proc/self/status', '-r--r--r--', 'www-data', 'www-data', 0, gmdate('M d H:i'), static function () use (&$state): string {
            $isRoot = !empty($state['is_root']);
            $uidLine = $isRoot ? "0\t0\t0\t0" : "33\t33\t33\t33";
            $nnp     = $isRoot ? '0' : '1';
            $capEff  = $isRoot ? '000001ffffffffff' : '0000000000000000';
            return "Name:\tsh\nUmask:\t0022\nState:\tR (running)\nPid:\t1422\nPPid:\t1420\nUid:\t{$uidLine}\nGid:\t{$uidLine}\nNoNewPrivs:\t{$nnp}\nCapEff:\t{$capEff}";
        });

        $addFile('/sys/fs/cgroup/memory/memory.limit_in_bytes', '-r--r--r--', 'root', 'root', 0, 'Oct 20 18:00', '274877906944');
        $addFile('/sys/fs/cgroup/memory.max', '-r--r--r--', 'root', 'root', 0, 'Oct 20 18:00', '274877906944');
        $addFile('/sys/fs/cgroup/cpu/cpu.cfs_quota_us', '-r--r--r--', 'root', 'root', 0, 'Oct 20 18:00', '-1');
        $addFile('/sys/fs/cgroup/cpu.max', '-r--r--r--', 'root', 'root', 0, 'Oct 20 18:00', 'max 100000');

        return $inodes;
    }

    public static function renderProcCpuinfo(): string
    {
        $stanzas = [];
        $flags = 'fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 invpcid_single hw_pstate ssbd mba ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb sha_ni avx512cd sha512_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local user_shstk avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd cppc arat avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid bus_lock_detect cldemote movdiri movdir64b fsrm md_clear serialize tsxldtrk pconfig arch_lbr flush_l1d arch_capabilities';
        $cores = max(1, self::cfgInt('tech_stack.cpu_cores', 64));
        $model = self::cfg('tech_stack.cpu_model', 'AMD EPYC 9654 96-Core Processor');
        for ($i = 0; $i < $cores; $i++) {
            $stanzas[] = "processor\t: {$i}\n"
                . "vendor_id\t: AuthenticAMD\n"
                . "cpu family\t: 25\n"
                . "model\t\t: 17\n"
                . "model name\t: {$model}\n"
                . "stepping\t: 1\n"
                . "microcode\t: 0xa10113e\n"
                . "cpu MHz\t\t: 2400.000\n"
                . "cache size\t: 1024 KB\n"
                . "physical id\t: 0\n"
                . "siblings\t: {$cores}\n"
                . "core id\t\t: {$i}\n"
                . "cpu cores\t: {$cores}\n"
                . "apicid\t\t: {$i}\n"
                . "initial apicid\t: {$i}\n"
                . "fpu\t\t: yes\n"
                . "fpu_exception\t: yes\n"
                . "cpuid level\t: 16\n"
                . "wp\t\t: yes\n"
                . "flags\t\t: {$flags}\n"
                . "bugs\t\t: sysret_ss_attrs null_seg spectre_v1 spectre_v2 spec_store_bypass srso\n"
                . "bogomips\t: 4799.88\n"
                . "TLB size\t: 2560 4K pages\n"
                . "clflush size\t: 64\n"
                . "cache_alignment\t: 64\n"
                . "address sizes\t: 48 bits physical, 48 bits virtual\n"
                . "power management:";
        }
        return implode("\n\n", $stanzas);
    }

    public static function renderProcMeminfo(): string
    {
        return "MemTotal:       268435456 kB\n"
            . "MemFree:         83421184 kB\n"
            . "MemAvailable:   184910208 kB\n"
            . "Buffers:          4210584 kB\n"
            . "Cached:          97303680 kB\n"
            . "SwapCached:             0 kB\n"
            . "Active:          86841208 kB\n"
            . "Inactive:        98941024 kB\n"
            . "Active(anon):    78941028 kB\n"
            . "Inactive(anon):   8410584 kB\n"
            . "Active(file):    17900180 kB\n"
            . "Inactive(file):  90530440 kB\n"
            . "Unevictable:            0 kB\n"
            . "Mlocked:                0 kB\n"
            . "SwapTotal:       33554432 kB\n"
            . "SwapFree:        33554432 kB\n"
            . "Dirty:               1840 kB\n"
            . "Writeback:              0 kB\n"
            . "AnonPages:       87351296 kB\n"
            . "Mapped:           4810292 kB\n"
            . "Shmem:            2410584 kB\n"
            . "KReclaimable:     4120592 kB\n"
            . "Slab:             8410292 kB\n"
            . "SReclaimable:     4120592 kB\n"
            . "SUnreclaim:       4289700 kB\n"
            . "KernelStack:        34120 kB\n"
            . "PageTables:        142058 kB\n"
            . "SecPageTables:          0 kB\n"
            . "NFS_Unstable:           0 kB\n"
            . "Bounce:                 0 kB\n"
            . "WritebackTmp:           0 kB\n"
            . "CommitLimit:    165628928 kB\n"
            . "Committed_AS:    42108592 kB\n"
            . "VmallocTotal:   34359738367 kB\n"
            . "VmallocUsed:       412058 kB\n"
            . "VmallocChunk:           0 kB\n"
            . "Percpu:            128000 kB\n"
            . "HardwareCorrupted:      0 kB\n"
            . "AnonHugePages:    4194304 kB\n"
            . "ShmemHugePages:         0 kB\n"
            . "ShmemPmdMapped:         0 kB\n"
            . "FileHugePages:          0 kB\n"
            . "FilePmdMapped:          0 kB\n"
            . "HugePages_Total:       0\n"
            . "HugePages_Free:        0\n"
            . "HugePages_Rsvd:        0\n"
            . "HugePages_Surp:        0\n"
            . "Hugepagesize:       2048 kB\n"
            . "Hugetlb:               0 kB\n"
            . "DirectMap4k:      841028 kB\n"
            . "DirectMap2M:    34120592 kB\n"
            . "DirectMap1G:   234881024 kB";
    }

    public static function renderEnvString(array $state = []): string
    {
        $isRoot = !empty($state['is_root']);
        $cwd    = (string)($state['cwd'] ?? self::DEFAULT_CWD);
        $user   = $isRoot ? 'root' : 'www-data';
        $home   = $isRoot ? '/root' : '/var/www';
        $path   = (string)($state['env']['PATH'] ?? ($isRoot ? self::ROOT_PATH : self::DEFAULT_PATH));
        $canaryKeys = self::mintSessionCanaryKeys((string)($state['session_id'] ?? 'default'));

        $baseEnv = [
            'SHELL'                => '/bin/bash',
            'PWD'                  => $cwd,
            'LOGNAME'              => $user,
            'USER'                 => $user,
            'HOME'                 => $home,
            'PATH'                 => $path,
            'CUDA_HOME'            => '/usr/local/cuda-12.4',
            'CUDA_VISIBLE_DEVICES' => '0,1,2,3,4,5,6,7',
            'CLUSTER_NAME'         => self::fqdn(),
            'DB_HOST'              => self::cfg('db_ip', '10.104.0.8'),
            self::cfg('canary.env_api_var', 'CLUSTER_API_KEY') => $canaryKeys['api_key'],
            'ANTHROPIC_API_KEY'    => 'sk-ant-api03-example0000000000000000000000000000000000000000',
            'HUGGINGFACE_TOKEN'    => 'hf_example00000000000000000000000000',
            'WANDB_API_KEY'        => '0000000000000000000000000000000000000000',
        ];
        if (!empty($state['env']) && is_array($state['env'])) {
            foreach ($state['env'] as $k => $v) {
                if (is_string($k) && $k !== '') {
                    $baseEnv[$k] = (string)$v;
                }
            }
            $baseEnv['PWD']  = $cwd;
            $baseEnv['USER'] = $user;
            $baseEnv['HOME'] = $home;
        }

        $lines = [];
        foreach ($baseEnv as $k => $v) {
            $lines[] = "{$k}={$v}";
        }
        return implode("\n", $lines);
    }
}
