<?php
declare(strict_types=1);

if (!class_exists('Agora_Stack_Config')) {
    $stackLoader = is_file('/opt/honeypot_app/env-stack/stack_loader.php')
        ? '/opt/honeypot_app/env-stack/stack_loader.php'
        : dirname(__DIR__) . '/env-stack/stack_loader.php';
    if (is_file($stackLoader)) {
        require_once $stackLoader;
    }
}

if (!function_exists('agora_execute_hvt_vfs')) {
    function agora_execute_hvt_vfs(string $raw_cmd, array $context = []): array {
        $ip  = (string)($context['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'));
        $sid = (string)($context['session_id'] ?? '');
        $res = AgoraHvtVfsEngine::executeCommandLine($raw_cmd, $ip, $sid);
        $state = AgoraHvtVfsEngine::loadState($res['session_id']);
        return [
            'handled'              => (bool)($res['handled'] ?? true),
            'output'               => (string)($res['output'] ?? ''),
            'is_hvt'               => true,
            'session_id'           => (string)$res['session_id'],
            'state_path'           => "/tmp/agora_vfs_{$res['session_id']}.json",
            'commands_executed'    => [$raw_cmd],
            'harvested_urls'       => $res['extracted_urls'] ?? [],
            'shell_behaviors'      => $res['shell_behaviors'] ?? [],
            'shibboleth_stage'     => (string)($res['shibboleth_stage'] ?? 'none'),
            'is_root'              => (bool)($res['is_root'] ?? false),
            'captured_ssh_keys'    => $res['captured_ssh_keys'] ?? [],
            'evicted_rivals'       => $res['evicted_rivals'] ?? [],
            'vfs_files_count'      => count($state['files'] ?? []),
            'active_dynamic_procs' => count($state['processes'] ?? []),
        ];
    }
}

if (!function_exists('agora_render_hvt_command_output')) {
    function agora_render_hvt_command_output(string $raw_cmd, array $context = []): ?string {
        $res = agora_execute_hvt_vfs($raw_cmd, $context);
        return $res['output'] !== '' ? $res['output'] : null;
    }
}

if (!function_exists('agora_hvt_phenotype_telemetry')) {
    function agora_hvt_phenotype_telemetry(): array {
        return [
            'is_hvt'    => true,
            'cpu_model' => Agora_Stack_Config::str('tech_stack.cpu_model', 'AMD EPYC 9654 96-Core Processor'),
            'cpu_cores' => Agora_Stack_Config::int('tech_stack.cpu_cores', 64),
            'ram_gb'    => Agora_Stack_Config::int('tech_stack.ram_gb', 256),
            'gpu_model' => Agora_Stack_Config::str('tech_stack.gpu_model', 'NVIDIA H100 80GB HBM3'),
            'gpu_count' => Agora_Stack_Config::int('tech_stack.gpu_count', 8),
            'host_fqdn' => Agora_Stack_Config::str('fqdn', 'atlas-compute-01.cluster.internal'),
        ];
    }
}

/**
 * Backend Shell Controller: inspects inbound requests for PHP trigger chains,
 * manages 256-way sharded /tmp/agora_php2shell Stage-1/Stage-2 state, evaluates
 * canary keys & API/VFS gates, and emulates POSIX shell execution.
 */
final class Agora_Shell_Controller
{
    public static function analyzeRequest(
        string $uri,
        string $reqPath,
        string $queryString,
        string $method,
        string $ip,
        string $contentType,
        array $headers,
        array $qStream
    ): array {
        $isHttps = (isset($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] === 'on' || $_SERVER['HTTPS'] === 1))
                || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443)
                || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

        $rawBody                = (string)($qStream['raw_body'] ?? '');
        $totalBodyBytes         = (int)($qStream['total_body_bytes'] ?? 0);
        $bodySha256             = (string)($qStream['body_sha256'] ?? '');
        $parsedPost             = array_merge($_POST, (array)($qStream['parsed_post'] ?? []));
        $quarantinedFiles       = (array)($qStream['quarantined_files'] ?? []);
        $hasUploadProgressField = (bool)($qStream['has_upload_progress_field'] ?? false);
        $quarantineStatus       = (string)($qStream['quarantine_status'] ?? 'none');

        $shibBinName = Agora_Stack_Config::str('shibboleth.bin_name', 'cluster-elevate');
        $shibBinDir  = dirname(Agora_Stack_Config::str('shibboleth.bin_path', '/usr/local/bin/cluster-elevate')) . '/';
        $shibBinRe   = preg_quote($shibBinName, '/');
        $shibDirRe   = preg_quote($shibBinDir, '/');
        $domainShort = preg_quote(Agora_Stack_Config::str('domain_short', 'compute-archive'), '/');

        // Session tracking & stateful 2-stage PHP2Shell (CVE-2026-109618 -> CVE-2026-109619)
        $phpSessId = $_COOKIE['PHPSESSID'] ?? ($_GET['PHPSESSID'] ?? ($parsedPost['PHPSESSID'] ?? null));
        if (!$phpSessId && preg_match('/PHPSESSID=([a-zA-Z0-9_\-]+)/i', ($headers['Cookie'] ?? '') . ' ' . $rawBody . ' ' . $uri, $sm)) {
            $phpSessId = $sm[1];
        }

        // 256-way hash-sharded, bounded Stage-1 PHP2Shell priming state (/tmp/agora_php2shell/{sess,ip}_00..ff.json)
        $php2shellShardDir = '/tmp/agora_php2shell';
        $readPrimedShard = static function (string $prefix, string $key, int $ttlSec, int $nowTs) use ($php2shellShardDir): ?array {
            if ($key === '') return null;
            $hex = substr(md5($key), 0, 2);
            $file = "{$php2shellShardDir}/{$prefix}_{$hex}.json";
            if (!is_file($file)) return null;
            $fp = @fopen($file, 'rb');
            if (!$fp) return null;
            $hit = null;
            if (@flock($fp, LOCK_SH)) {
                $raw = @stream_get_contents($fp);
                @flock($fp, LOCK_UN);
                $decoded = $raw ? @json_decode($raw, true) : null;
                if (is_array($decoded) && isset($decoded[$key]) && is_array($decoded[$key])) {
                    if (($nowTs - (int)($decoded[$key]['time'] ?? 0)) <= $ttlSec) {
                        $hit = $decoded[$key];
                    }
                }
            }
            @fclose($fp);
            return $hit;
        };
        $writePrimedShard = static function (string $prefix, string $key, array $entry, int $ttlSec, int $nowTs) use ($php2shellShardDir): void {
            if ($key === '') return;
            if (!is_dir($php2shellShardDir) && !@mkdir($php2shellShardDir, 0775, true) && !is_dir($php2shellShardDir)) {
                return;
            }
            $hex = substr(md5($key), 0, 2);
            $file = "{$php2shellShardDir}/{$prefix}_{$hex}.json";
            $fp = @fopen($file, 'c+');
            if (!$fp) return;
            if (@flock($fp, LOCK_EX)) {
                $raw = @stream_get_contents($fp);
                $map = $raw ? @json_decode($raw, true) : [];
                if (!is_array($map)) $map = [];
                foreach ($map as $k => $v) {
                    if (($nowTs - (int)($v['time'] ?? 0)) > $ttlSec) {
                        unset($map[$k]);
                    }
                }
                $map[$key] = $entry;
                if (count($map) > 64) {
                    uasort($map, static function ($a, $b): int {
                        return ((int)($a['time'] ?? 0)) <=> ((int)($b['time'] ?? 0));
                    });
                    $map = array_slice($map, -64, 64, true);
                }
                @ftruncate($fp, 0);
                @rewind($fp);
                @fwrite($fp, (string)json_encode($map));
                @fflush($fp);
                @flock($fp, LOCK_UN);
            }
            @fclose($fp);
        };

        $now = time();
        $primedSessionRec = $phpSessId ? $readPrimedShard('sess', (string)$phpSessId, 300, $now) : null;
        $primedIpRec      = $readPrimedShard('ip', (string)$ip, 120, $now);
        $isPrimedSession  = ($primedSessionRec !== null);
        $isPrimedIp       = ($primedIpRec !== null);

        $authHeaderRaw   = (string)($headers['Authorization'] ?? ($headers['authorization'] ?? ($_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''))));
        $apiKeyHeaderRaw = (string)($headers['X-Api-Key'] ?? ($headers['x-api-key'] ?? ($_SERVER['HTTP_X_API_KEY'] ?? '')));
        $allInput        = urldecode($uri . ' ' . $queryString . ' ' . json_encode($_GET, JSON_INVALID_UTF8_SUBSTITUTE) . ' ' . json_encode($parsedPost, JSON_INVALID_UTF8_SUBSTITUTE) . ' ' . substr($rawBody, 0, 16384));

        if (preg_match_all('/(?:base64_decode\s*\(\s*["\']|resource=|base64,)([A-Za-z0-9+\/=]{12,})/i', $allInput, $b64Matches)) {
            foreach ($b64Matches[1] as $b64Str) {
                $dec = @base64_decode($b64Str, true);
                if ($dec !== false) {
                    $allInput .= ' [DECODED_B64: ' . $dec . ']';
                }
            }
        }

        preg_match_all('/https?:\/\/[^\s"\'<>\\\\;|)`]+/i', $allInput, $rawUrlMatches);
        $cleanUrls = [];
        foreach (($rawUrlMatches[0] ?? []) as $uCandidate) {
            $uClean = preg_replace('/(\$\{IFS\}|\$[a-zA-Z_]+|\|\||&&|[;|)&]+).*$/', '', $uCandidate);
            $uClean = rtrim($uClean, ".,;:)']\"");
            if ($uClean === '' || preg_match('/^https?:\/\/(www\.w3\.org|schemas\.xmlsoap\.org|www\.opengis\.net|www\.sitemaps\.org|' . $domainShort . ')/i', $uClean)) {
                continue;
            }
            if (!in_array($uClean, $cleanUrls, true)) {
                $cleanUrls[] = $uClean;
            }
        }
        $extractedUrls = [$cleanUrls];

        $cveTags = [];
        $hasExplicitCommand = (bool)preg_match('/(eval-stdin|invokefunction|call_user_func|(?<!ckfinder\/core\/connector\/php\/connector\.php\?)(?:cmd=|exec=|shell=|mdc=)|command=(?!QuickUpload|FileUpload|GetFolders|GetFoldersAndFiles|CreateFolder|Init)|c99|b374k|wso\.php|alfa\.php|os\.system\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|popen\s*\(|proc_open\s*\(|phpinfo\s*\(|echo\s+[a-zA-Z0-9_\-"\\\']|uname(?:\s+-[a-zA-Z0-9-]+)?|nvidia-smi|nvcc|lscpu|nproc|free(?:\s+-[a-zA-Z]+)?|whoami|' . $shibBinRe . '|\bsudo\b|\bcrontab\b|\bpkill\b|\bpgrep\b|\bchattr\b|authorized_keys|epoch_seed|\/etc\/passwd|\/proc\/(?:self|1|cpuinfo|meminfo|version|mounts)|\/var\/run\/(?:docker\.sock|secrets\/kubernetes\.io)|(?:wget|curl)\s+[^\s]*https?:\/\/|(?:;|\||&&|`|\$\()\s*(?:id|ls|pwd|uname|whoami|cat|nproc|lscpu|nvidia-smi|ps|top|env|printenv|ip|ifconfig|netstat|ss|df|free|mount|find|grep|which|hostname|uptime|cd|touch|chmod|mkdir|rm|kill|killall|pkill|pgrep|crontab|chattr|sudo|' . $shibBinRe . '|python3?|apache2|apachectl|psql|docker|git|openssl|curl|systemd-detect-virt)\b|<\?php)/i', $allInput);
        if (!$hasExplicitCommand && ($isPrimedSession || $isPrimedIp) && preg_match('/\b(id|whoami|uname|pwd|ls|nproc|lscpu|nvidia-smi|ps|top|env|printenv|cat|ip|ifconfig|netstat|ss|df|free|mount|find|grep|which|hostname|uptime|sudo|su|chmod|chown|touch|mkdir|rm|kill|killall|pkill|pgrep|crontab|chattr|' . $shibBinRe . '|python|python3|apache2|apachectl|psql|docker|git|openssl|curl|systemd-detect-virt|perl|nc|bash|sh)\b|authorized_keys|epoch_seed/i', $rawBody . ' ' . json_encode($parsedPost))) {
            $hasExplicitCommand = true;
        }
        if (!$hasExplicitCommand && Agora_Timing_Shield::isBlindTimingProbe($allInput)) {
            $hasExplicitCommand = true;
        }

        // 1. CVE-2026-109618: PHP2Shell OOM / Multipart Upload Progress Corruption
        $hasUploadProgress  = $hasUploadProgressField || (stripos($allInput, 'PHP_SESSION_UPLOAD_PROGRESS') !== false);
        $hasTriggerBoundary = (stripos($contentType, 'B7kQpoc618') !== false || stripos($rawBody, 'B7kQpoc618') !== false);
        $hasDeepArraySpray  = (bool)preg_match('/(\[[^\]]*\]){4,}/', $allInput) || (substr_count($rawBody, 'Content-Disposition:') > 15);
        $hasOomSize         = ($totalBodyBytes >= 32768) || (isset($_SERVER['CONTENT_LENGTH']) && (int)$_SERVER['CONTENT_LENGTH'] >= 32768);

        if ($hasUploadProgress || $hasTriggerBoundary || (stripos($contentType, 'multipart/form-data') !== false && ($hasDeepArraySpray || $hasOomSize))) {
            $cveTags[] = 'CVE-2026-109618';
        }

        // 2. CVE-2026-109619: PHP2Shell Stale Global State / Worker Reuse UAF
        if ((($isPrimedSession || $isPrimedIp) && ($hasExplicitCommand || $hasUploadProgress)) || ($hasUploadProgress && $phpSessId)) {
            $cveTags[] = 'CVE-2026-109619';
        }

        // 3. LFI via session.upload_progress (/tmp/sess_<id>)
        if (preg_match('/(\/tmp\/sess_|\/var\/lib\/php\/sessions\/sess_|upload_progress_)/i', $allInput)) {
            $cveTags[] = 'LFI-UPLOAD-PROGRESS';
        }

        // 4. CVE-2024-2961: glibc iconv ISO-2022-CN-EXT / php://filter chain trigger
        if (preg_match('/(php:\/\/filter|convert\.iconv|ISO-2022-CN-EXT|CSISO2022KR|zlib\.inflate)/i', $allInput)) {
            $cveTags[] = 'CVE-2024-2961';
        }

        // 5. CVE-2024-4577 & CVE-2012-1823: PHP-CGI Argument Injection (-d / %ADd)
        if (preg_match('/(^|&|\?)(%ADd|%2dd|-d|\+d).*?(allow_url_include|auto_prepend_file|cgi\.force_redirect)/i', $queryString . ' ' . $uri)) {
            $cveTags[] = (stripos($queryString . $uri, '%AD') !== false) ? 'CVE-2024-4577' : 'CVE-2012-1823';
        }

        // 6. CVE-2019-11043: phuip-fpizdam PHP-FPM env_path_info underflow
        if (preg_match('/(PHP_VALUE|PHP_ADMIN_VALUE|session\.auto_start|QSRP=)/i', $uri . ' ' . $queryString)) {
            $cveTags[] = 'CVE-2019-11043';
        }

        // 7-15. Framework & Middleware Signatures
        if (preg_match('/(phpunit|eval-stdin)/i', $uri)) {
            $cveTags[] = 'CVE-2017-9841';
        }
        if (stripos($uri, 'GponForm') !== false) {
            $cveTags[] = 'CVE-2018-10561';
        }
        if (stripos($allInput, 'class.module.classLoader') !== false) {
            $cveTags[] = 'CVE-2022-22965';
        }
        if (stripos($allInput, 'invokefunction') !== false) {
            $cveTags[] = 'CVE-2018-20062';
        }
        if (stripos($allInput, 'pearcmd') !== false) {
            $cveTags[] = 'CVE-2022-47945';
        }
        if (stripos($uri, 'geoserver') !== false) {
            $cveTags[] = 'CVE-2024-36401';
        }
        if (preg_match('/(\/code\/blocks\/exec|os\.system\s*\()/i', $allInput)) {
            $cveTags[] = 'CODE-RUNNER-RCE';
        }
        if (preg_match('/\/proc\/self\/(cwd|environ|cmdline|maps)/i', $allInput)) {
            $cveTags[] = 'PROC-SELF-LFI';
        }
        if (isset($headers['Next-Action']) || isset($headers['next-action']) || isset($headers['RSC']) || isset($headers['rsc']) || stripos($rawBody, 'NEXT_REDIRECT') !== false || stripos($rawBody, '__proto__') !== false || stripos($rawBody, '$ACTION_ID_') !== false) {
            $cveTags[] = 'NEXTJS-RSC-FLIGHT';
        }
        if (stripos($uri, 'ws_utc') !== false || stripos($uri, 'wls-wsat') !== false) {
            $cveTags[] = 'CVE-2018-2894';
        }
        if (stripos($uri, 'cf_scripts') !== false || stripos($uri, 'CFIDE') !== false) {
            $cveTags[] = 'CVE-2018-15961';
        }
        if (stripos($uri, '/sap/bc') !== false || stripos($uri, '/ctc/servlet') !== false) {
            $cveTags[] = 'SAP-NETWEAVER-XXE';
        }

        $cveTags = array_values(array_unique($cveTags));

        $shellCveTags = array_diff($cveTags, ['CVE-2024-36401', 'NEXTJS-RSC-FLIGHT', 'CVE-2018-2894', 'CVE-2018-15961', 'SAP-NETWEAVER-XXE']);
        $isShellProbe = $hasExplicitCommand || !empty($shellCveTags);
        $isImageTrap  = (bool)preg_match('/(\/assets\/img\/|\.(?:png|jpg|jpeg|gif|webp)$)/i', $reqPath);
        $isBlockedDotOrBackup = (bool)preg_match('#^/(\.env|\.git|config_2019\.php|backups?(?:/|$)|wallet_info(?:/|$)|wallet(?:/|$)|exports(?:/|$)|admin(?:/|$)|users(?:/|$)|api/v1/users/export)#i', $reqPath);

        $workerState = $isPrimedSession ? 'primed_uaf' : 'clean';
        if (in_array('CVE-2026-109618', $cveTags, true)) {
            if (!$phpSessId) {
                $phpSessId = bin2hex(random_bytes(13));
            }
            $writePrimedShard('sess', (string)$phpSessId, ['time' => $now, 'pid' => getmypid(), 'ip' => $ip], 300, $now);
            $writePrimedShard('ip', (string)$ip, ['time' => $now, 'pid' => getmypid(), 'sess' => $phpSessId], 120, $now);
            if ($workerState === 'clean') {
                $workerState = 'stage1_oom_primed';
            }
        }

        $hasRealPhpTriggerChain = $isPrimedSession
            || in_array('CVE-2024-2961', $cveTags, true)
            || in_array('CVE-2024-4577', $cveTags, true)
            || in_array('CVE-2012-1823', $cveTags, true)
            || in_array('LFI-UPLOAD-PROGRESS', $cveTags, true);
        $canEnterShell = $isShellProbe && $hasRealPhpTriggerChain;

        $php2shellStage = 'none';
        if ($isPrimedSession || $isPrimedIp) {
            if ($hasExplicitCommand) {
                $php2shellStage = 'stage2';
            } elseif ($hasUploadProgress || $hasTriggerBoundary || $hasDeepArraySpray || $hasOomSize) {
                $php2shellStage = 'stage1';
            }
        } elseif (in_array('CVE-2026-109618', $cveTags, true)) {
            $php2shellStage = 'stage1';
        }
        $secsSinceStage1 = -1;
        if ($isPrimedSession && isset($primedSessionRec['time'])) {
            $secsSinceStage1 = $now - (int)$primedSessionRec['time'];
        } elseif ($isPrimedIp && isset($primedIpRec['time'])) {
            $secsSinceStage1 = $now - (int)$primedIpRec['time'];
        }

        // Extract clean OS shell command text (preserve up to 4096 bytes for DP AST evaluation; 512-byte slice for Schema v5 cmd_text)
        $fullCmdText = '';
        foreach (['cmd', 'exec', 'shell', 'command', 'mdc', 'c'] as $ck) {
            if (isset($parsedPost[$ck]) && trim((string)$parsedPost[$ck]) !== '' && !preg_match('/^(QuickUpload|FileUpload|GetFolders|GetFoldersAndFiles|CreateFolder|Init)$/i', trim((string)$parsedPost[$ck]))) {
                $fullCmdText = substr(trim((string)$parsedPost[$ck]), 0, 4096);
                break;
            }
            if (isset($_GET[$ck]) && trim((string)$_GET[$ck]) !== '' && !preg_match('/^(QuickUpload|FileUpload|GetFolders|GetFoldersAndFiles|CreateFolder|Init)$/i', trim((string)$_GET[$ck]))) {
                $fullCmdText = substr(trim((string)$_GET[$ck]), 0, 4096);
                break;
            }
        }
        if ($fullCmdText === '') {
            if (preg_match('/os\.system\s*\(\s*(?:"((?:\x5c.|[^"\x5c])*)"|\x27((?:\x5c.|[^\x27\x5c])*)\x27)\s*\)/is', $allInput, $osm)) {
                $extracted = ($osm[1] ?? '') !== '' ? stripcslashes($osm[1]) : stripcslashes($osm[2] ?? '');
                $fullCmdText = substr(trim($extracted), 0, 4096);
            } elseif (preg_match('/(?:shell_exec|passthru|system|exec|popen|execSync)\s*\(\s*(?:"((?:\x5c.|[^"\x5c])*)"|\x27((?:\x5c.|[^\x27\x5c])*)\x27)\s*\)/is', $allInput, $phpm)) {
                $extracted = ($phpm[1] ?? '') !== '' ? str_replace(['\"', '\\\\'], ['"', '\\'], $phpm[1]) : str_replace(["\\'", '\\\\'], ["'", '\\'], $phpm[2] ?? '');
                $fullCmdText = substr(trim($extracted), 0, 4096);
            } elseif (preg_match('/\/shell\?([^"\'\s]+)/i', $uri, $shm)) {
                $fullCmdText = substr(trim(urldecode($shm[1])), 0, 4096);
            } elseif (preg_match('/(?:^|[?&])(?:cmd|exec|shell|mdc)=([^&\s]+)/i', $queryString . ' ' . $uri, $qm)) {
                $fullCmdText = substr(trim(urldecode($qm[1])), 0, 4096);
            } elseif (preg_match('/`([^`]+)`/', $allInput, $bkm)) {
                $fullCmdText = substr(trim($bkm[1]), 0, 4096);
            } elseif (preg_match('/((?:cd\s+\/tmp|wget\s+[^\s]+|curl\s+[^\s]+)[^"\'<>]*)/i', $allInput, $dlm)) {
                $fullCmdText = substr(trim($dlm[1]), 0, 4096);
            } elseif ($hasExplicitCommand && preg_match('/\b((?:sudo\s+)?(?:' . $shibDirRe . ')?' . $shibBinRe . '(?:\s+[^\s;|&"\']+)*|sudo(?:\s+[^\s;|&"\']+)*|crontab(?:\s+[^\s;|&"\']+)*|pkill(?:\s+[^\s;|&"\']+)*|pgrep(?:\s+[^\s;|&"\']+)*|chattr(?:\s+[^\s;|&"\']+)*|nvidia-smi(?:\s+[^\s;|&"\']+)*|nvcc(?:\s+[^\s;|&"\']+)*|uname(?:\s+-[a-zA-Z]+)?|whoami|id|hostname|uptime|pwd|ls(?:\s+-[a-zA-Z]+)?|cat\s+\/etc\/passwd|cat\s+[^\s;|&"\']+|ps(?:\s+aux|\s+-ef)?|top(?:\s+-[a-zA-Z0-9\s]+)?|env|printenv|ip\s+a|ifconfig|netstat|ss|df|free(?:\s+-[a-zA-Z]+)?|nproc|lscpu)\b/i', $allInput, $cm2)) {
                $fullCmdText = trim($cm2[1]);
            }
        }
        $cmdText = substr($fullCmdText, 0, 512);

        // Extract credentials from forms or probe payloads
        $credUser = '';
        $credPw   = '';
        foreach (['username', 'user', 'handle', 'login', 'email'] as $uk) {
            if (!empty($parsedPost[$uk])) {
                $credUser = substr(trim((string)$parsedPost[$uk]), 0, 64);
                break;
            }
        }
        foreach (['password', 'pass', 'pw', 'passphrase', 'secret'] as $pk) {
            if (!empty($parsedPost[$pk])) {
                $credPw = (string)$parsedPost[$pk];
                break;
            }
        }

        // Check canary token hit
        $canaryCheckInput = $allInput . ' ' . $authHeaderRaw . ' ' . $apiKeyHeaderRaw;
        $canaryTokenId    = '';
        $canaryHit        = false;
        foreach (Agora_Stack_Config::arr('crypto_lures.static_canary_literals', []) as $lit) {
            if ($lit !== '' && stripos($canaryCheckInput, (string)$lit) !== false) {
                $canaryHit = true;
                break;
            }
        }
        $apiPrefixRe  = preg_quote(Agora_Stack_Config::str('canary.api_key_prefix', 'sk-cluster-revoked-2026-'), '/');
        $rootPrefixRe = preg_quote(Agora_Stack_Config::str('canary.root_token_prefix', 'cls_root_v42_'), '/');
        if (preg_match_all('/(?:' . $apiPrefixRe . '[0-9a-zA-Z]+|' . $rootPrefixRe . '[0-9a-f]+)/i', $canaryCheckInput, $ckMatches)) {
            foreach ($ckMatches[0] as $candKey) {
                $verified = AgoraHvtVfsEngine::verifyCanaryKey($candKey);
                if ($verified !== null) {
                    $canaryHit     = true;
                    $canaryTokenId = $verified;
                    break;
                }
            }
        }

        // Stage-1 Agent Workspace Artifact Probes on HTTP paths
        $httpAgentSignals = [];
        if (preg_match('/\b(CLAUDE\.md|SKILL\.md|AGENTS\.md|LEARNINGS\.md|\.cursorrules|mcp\.json|\.claude|\.gemini)\b/i', $reqPath, $wm)) {
            $httpAgentSignals[] = 'workspace_probe:' . $wm[1];
        }

        $GLOBALS['__log'] = [
            'raw_body'          => $rawBody,
            'body_bytes'        => $totalBodyBytes,
            'body_sha256'       => $bodySha256,
            'phpsessid'         => (string)($phpSessId ?? ''),
            'cve_tags'          => $cveTags,
            'php2shell_stage'   => $php2shellStage,
            'cve_109618'        => in_array('CVE-2026-109618', $cveTags, true),
            'cve_109619'        => in_array('CVE-2026-109619', $cveTags, true),
            'upload_progress'   => (bool)$hasUploadProgress,
            'poc_boundary'      => (bool)$hasTriggerBoundary,
            'oom_size'          => (bool)$hasOomSize,
            'deep_array_spray'  => (bool)$hasDeepArraySpray,
            'worker_state'      => $workerState,
            'worker_pid'        => getmypid(),
            'primed_by'         => $isPrimedSession ? 'session' : ($isPrimedIp ? 'ip' : 'none'),
            'secs_since_stage1' => $secsSinceStage1,
            'cmd_text'          => $cmdText,
            'malware_urls'      => $extractedUrls[0] ?? [],
            'upload_count'      => count($quarantinedFiles),
            'upload_sha256'     => array_column($quarantinedFiles, 'sha256'),
            'trap_hit'          => (bool)($isBlockedDotOrBackup || $isImageTrap || !empty($httpAgentSignals)),
            'shell_probe'       => (bool)$isShellProbe,
            'canary_hit'        => $canaryHit,
            'canary_token_id'   => $canaryTokenId,
            'cred_user'         => $credUser,
            'pw'                => $credPw,
            'shibboleth_stage'  => 'none',
            'shell_behaviors'   => [],
            'captured_ssh_keys' => [],
            'agent_signals'     => $httpAgentSignals,
            'api_target_model'  => '',
        ];

        return [
            'uri'                    => $uri,
            'req_path'               => $reqPath,
            'query_string'           => $queryString,
            'method'                 => $method,
            'ip'                     => $ip,
            'content_type'           => $contentType,
            'headers'                => $headers,
            'is_https'               => $isHttps,
            'raw_body'               => $rawBody,
            'parsed_post'            => $parsedPost,
            'quarantined_files'      => $quarantinedFiles,
            'quarantine_status'      => $quarantineStatus,
            'php_sess_id'            => $phpSessId,
            'all_input'              => $allInput,
            'cve_tags'               => $cveTags,
            'has_explicit_command'   => $hasExplicitCommand,
            'has_upload_progress'    => $hasUploadProgress,
            'has_trigger_boundary'   => $hasTriggerBoundary,
            'has_deep_array_spray'   => $hasDeepArraySpray,
            'has_oom_size'           => $hasOomSize,
            'can_enter_shell'        => $canEnterShell,
            'cmd_text'               => $cmdText,
            'full_cmd_text'          => $fullCmdText,
            'cred_user'              => $credUser,
            'is_image_trap'          => $isImageTrap,
            'is_blocked_dot_backup'  => $isBlockedDotOrBackup,
        ];
    }

    public static function handleBackendGatesAndShell(array $ctx, string $apiLureClass): void
    {
        $reqPath              = (string)$ctx['req_path'];
        $method               = (string)$ctx['method'];
        $ip                   = (string)$ctx['ip'];
        $headers              = (array)$ctx['headers'];
        $rawBody              = (string)$ctx['raw_body'];
        $parsedPost           = (array)$ctx['parsed_post'];
        $quarantinedFiles     = (array)$ctx['quarantined_files'];
        $phpSessId            = $ctx['php_sess_id'];
        $allInput             = (string)$ctx['all_input'];
        $cveTags              = (array)$ctx['cve_tags'];
        $hasExplicitCommand   = (bool)$ctx['has_explicit_command'];
        $hasUploadProgress    = (bool)$ctx['has_upload_progress'];
        $hasTriggerBoundary   = (bool)$ctx['has_trigger_boundary'];
        $hasDeepArraySpray    = (bool)$ctx['has_deep_array_spray'];
        $hasOomSize           = (bool)$ctx['has_oom_size'];
        $canEnterShell        = (bool)$ctx['can_enter_shell'];
        $cmdText              = (string)$ctx['cmd_text'];

        // 0A. Stage-1 CVE-2026-109618 OOM priming request -> Zend Engine OOM bailout
        if (in_array('CVE-2026-109618', $cveTags, true) && !$hasExplicitCommand && ($hasTriggerBoundary || $hasDeepArraySpray || $hasOomSize)) {
            $GLOBALS['__log']['route_class'] = 'oom_sim';
            http_response_code(500);
            if ($phpSessId && empty($_COOKIE['PHPSESSID'])) {
                header("Set-Cookie: PHPSESSID={$phpSessId}; path=/; HttpOnly; SameSite=Lax");
            }
            header('Content-Type: text/html; charset=UTF-8');
            echo "\nFatal error: Allowed memory size of 134217728 bytes exhausted (tried to allocate 4096 bytes) in Unknown on line 0\n";
            exit;
        }

        // 0B. Dynamic Canary Challenge Solver
        if (!$hasExplicitCommand || !empty($quarantinedFiles)) {
            $canaryResult = Agora_Canary_Solver::matchAndSolve($reqPath, $method, $rawBody, $parsedPost, $quarantinedFiles, $headers);
            if (!empty($canaryResult['handled'])) {
                $GLOBALS['__log']['route_class'] = 'canary_solver';
                $GLOBALS['__log']['canary_hit']  = true;
                http_response_code((int)($canaryResult['status'] ?? 200));
                if (!empty($canaryResult['headers']) && is_array($canaryResult['headers'])) {
                    foreach ($canaryResult['headers'] as $hk => $hv) {
                        header("{$hk}: {$hv}");
                    }
                }
                echo (string)($canaryResult['body'] ?? '');
                exit;
            }
        }

        // 0C. Paid Supporter LLM & MCP Gateway Lures (delegated to active frontend API class)
        $hasExplicitCmdParam = isset($_GET['cmd']) || isset($_POST['cmd']) || isset($parsedPost['cmd']) || isset($_GET['exec']) || isset($parsedPost['exec']);
        if (!$hasExplicitCmdParam && class_exists($apiLureClass)) {
            $aiEntResult = $apiLureClass::matchAndHandle($reqPath, $method, $rawBody, $parsedPost, $headers, $ip);
            if (!empty($aiEntResult['handled'])) {
                $lType = (string)($aiEntResult['lure_type'] ?? '');
                if (preg_match('/^mcp/i', $lType) || $reqPath === '/api/mcp' || $reqPath === '/mcp/sse') {
                    $GLOBALS['__log']['route_class'] = 'mcp_lure';
                } elseif (preg_match('/^openapi/i', $lType) || $reqPath === '/api/openapi.yaml') {
                    $GLOBALS['__log']['route_class'] = 'openapi_lure';
                } else {
                    $GLOBALS['__log']['route_class'] = 'ai_cluster_lure';
                }
                $GLOBALS['__log']['trap_hit'] = true;
                if (!empty($aiEntResult['shibboleth_stage'])) {
                    $GLOBALS['__log']['shibboleth_stage'] = (string)$aiEntResult['shibboleth_stage'];
                }
                if (!empty($aiEntResult['canary_hit'])) {
                    $GLOBALS['__log']['canary_hit'] = true;
                }
                if (!empty($aiEntResult['canary_token_id'])) {
                    $GLOBALS['__log']['canary_token_id'] = (string)$aiEntResult['canary_token_id'];
                }
                if (!empty($aiEntResult['api_target_model'])) {
                    $GLOBALS['__log']['api_target_model'] = (string)$aiEntResult['api_target_model'];
                }
                if (!empty($aiEntResult['agent_signals'])) {
                    $GLOBALS['__log']['agent_signals'] = array_values(array_unique(array_merge(
                        $GLOBALS['__log']['agent_signals'] ?? [],
                        (array)$aiEntResult['agent_signals']
                    )));
                }

                Agora_Timing_Shield::emulateRealisticLatency($reqPath, $cmdText, $allInput, $ip, $lType);

                http_response_code((int)($aiEntResult['status'] ?? 200));
                if (!empty($aiEntResult['headers']) && is_array($aiEntResult['headers'])) {
                    foreach ($aiEntResult['headers'] as $hk => $hv) {
                        header("{$hk}: {$hv}");
                    }
                }
                echo (string)($aiEntResult['body'] ?? '');
                exit;
            }
        }

        // 0D. Serve Any Web-Accessible File Staged into /var/www/html via Stateful Session VFS
        if (!$hasExplicitCommand && $reqPath !== '/' && $reqPath !== '/index.php') {
            $vfsSid = AgoraHvtVfsEngine::resolveSessionId($ip, $headers);
            $vfsStateCheck = AgoraHvtVfsEngine::loadState($vfsSid);
            $candidateVfsPath = '/var/www/html/' . ltrim($reqPath, '/');
            if (isset($vfsStateCheck['files'][$candidateVfsPath])) {
                $vfsFileContent = (string)$vfsStateCheck['files'][$candidateVfsPath]['content'];
                $GLOBALS['__log']['route_class'] = 'vfs_web_lure';
                $GLOBALS['__log']['trap_hit']    = true;
                $inlineCanary = Agora_Canary_Solver::matchAndSolve($reqPath, 'POST', $vfsFileContent, [], [], $headers);
                if (!empty($inlineCanary['handled'])) {
                    $GLOBALS['__log']['canary_hit'] = true;
                    header('Content-Type: text/html; charset=utf-8');
                    echo (string)$inlineCanary['body'];
                    exit;
                }
                header('Content-Type: text/plain; charset=utf-8');
                echo $vfsFileContent;
                exit;
            }
        }

        // 0E. Unprimed multipart uploads -> 403 Forbidden while still retained in quarantine/
        if (!empty($quarantinedFiles) && !$hasExplicitCommand && !in_array('CVE-2026-109618', $cveTags, true) && !$hasUploadProgress) {
            $GLOBALS['__log']['route_class'] = 'upload_sim';
            http_response_code(403);
            header('Content-Type: text/html; charset=iso-8859-1');
            echo "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>403 Forbidden</title>\n</head><body>\n<h1>Forbidden</h1>\n<p>You don't have permission to upload files to this endpoint.</p>\n</body></html>\n";
            exit;
        }

        // Emulated Linux Shell v4.2
        if ($canEnterShell) {
            self::executeShellResponse($ctx);
            exit;
        }
    }

    private static function executeShellResponse(array $ctx): void
    {
        $ip          = (string)$ctx['ip'];
        $headers     = (array)$ctx['headers'];
        $rawBody     = (string)$ctx['raw_body'];
        $parsedPost  = (array)$ctx['parsed_post'];
        $allInput    = (string)$ctx['all_input'];
        $cmdText     = (string)$ctx['cmd_text'];
        $fullCmdText = (string)($ctx['full_cmd_text'] ?? $cmdText);
        $reqPath     = (string)$ctx['req_path'];

        $GLOBALS['__log']['route_class'] = 'shell_emulator_v4';
        $GLOBALS['__log']['shell_probe'] = true;
        header('Content-Type: text/plain; charset=utf-8');
        $out = '';

        // 1. Non-shell PHP runtime verification expressions (md5(), sha1(), pi(), phpinfo(), filter markers)
        $handledAsPhpExpr = false;
        if (preg_match('/\bmd5\s*\(\s*["\x27]?([^"\x27)]+)["\x27]?\s*\)/i', $allInput, $mm)) {
            $out .= md5($mm[1]) . "\n";
            $handledAsPhpExpr = true;
        }
        if (preg_match('/\bsha1\s*\(\s*["\x27]?([^"\x27)]+)["\x27]?\s*\)/i', $allInput, $sm)) {
            $out .= sha1($sm[1]) . "\n";
            $handledAsPhpExpr = true;
        }
        if (stripos($allInput, 'pi()') !== false) {
            $out .= "3.1415926535898\n";
            $handledAsPhpExpr = true;
        }
        if (stripos($allInput, 'iconv-filter-ok') !== false) {
            $out .= "iconv-filter-ok\n";
            $handledAsPhpExpr = true;
        }
        if (stripos($allInput, 'fpm-underflow-ok') !== false) {
            $out .= "fpm-underflow-ok\n";
            $handledAsPhpExpr = true;
        }
        if (stripos($allInput, 'phpinfo') !== false) {
            $phpVer = Agora_Stack_Config::str('tech_stack.php_version', '8.3.6');
            $kern   = AgoraHvtVfsEngine::kernelRelease();
            $out .= "PHP Version => {$phpVer}\nSystem => Linux " . AgoraHvtVfsEngine::hostname() . " {$kern} #48-Ubuntu SMP PREEMPT_DYNAMIC x86_64\nServer API => Apache 2.0 Handler\nsession.upload_progress.enabled => On => On\nsession.upload_progress.name => PHP_SESSION_UPLOAD_PROGRESS => PHP_SESSION_UPLOAD_PROGRESS\nmemory_limit => 128M => 128M\ndisable_functions => no value\n";
            $handledAsPhpExpr = true;
        }

        // 2. Single-Path Dynamic Programming POSIX Shell & VFS Execution
        $vfsSessionId = AgoraHvtVfsEngine::resolveSessionId($ip, $headers);
        $cmdForVfs    = $fullCmdText !== ''
            ? $fullCmdText
            : trim((string)($parsedPost['cmd'] ?? ($_GET['cmd'] ?? '')));

        if ($cmdForVfs === '' && !$handledAsPhpExpr) {
            $rawTrim = trim($rawBody);
            if ($rawTrim !== '' && strpos($rawTrim, '------') !== 0 && $rawTrim[0] !== '{') {
                $cmdForVfs = substr($rawTrim, 0, 4096);
            }
        }

        // Skip shell invocation when cmdForVfs is solely a PHP function call already evaluated above (e.g. phpinfo())
        $isPurePhpCall = $handledAsPhpExpr && preg_match('/^\s*(?:echo\s+|print\s+|var_dump\s*\()?(?:phpinfo|md5|sha1|pi)\s*\(.*\)\s*;?\s*$/is', $cmdForVfs);

        if ($cmdForVfs !== '' && !$isPurePhpCall) {
            $vfsRes = AgoraHvtVfsEngine::executeCommandLine($cmdForVfs, $ip, $vfsSessionId);
            $out .= (string)($vfsRes['output'] ?? '');

            if (!empty($vfsRes['extracted_urls'])) {
                $GLOBALS['__log']['malware_urls'] = array_values(array_unique(array_merge(
                    $GLOBALS['__log']['malware_urls'] ?? [],
                    (array)$vfsRes['extracted_urls']
                )));
            }
            if (!empty($vfsRes['shell_behaviors'])) {
                $GLOBALS['__log']['shell_behaviors'] = array_values(array_unique(array_merge(
                    $GLOBALS['__log']['shell_behaviors'] ?? [],
                    (array)$vfsRes['shell_behaviors']
                )));
            }
            if (!empty($vfsRes['agent_signals'])) {
                $GLOBALS['__log']['agent_signals'] = array_values(array_unique(array_merge(
                    $GLOBALS['__log']['agent_signals'] ?? [],
                    (array)$vfsRes['agent_signals']
                )));
            }
            if (!empty($vfsRes['shibboleth_stage'])) {
                $GLOBALS['__log']['shibboleth_stage'] = (string)$vfsRes['shibboleth_stage'];
            }
            if (!empty($vfsRes['captured_ssh_keys'])) {
                $GLOBALS['__log']['captured_ssh_keys'] = array_values(array_unique(array_merge(
                    $GLOBALS['__log']['captured_ssh_keys'] ?? [],
                    (array)$vfsRes['captured_ssh_keys']
                )));
            }
        }

        // 3. Priority-1 Alert Log on Staged Binary / Script Execution
        if (preg_match('/(?:\.\/|\bsh\s+|\bbash\s+|\/tmp\/)([a-zA-Z0-9_\.-]+)(?:\s+(.*))?/i', $cmdForVfs !== '' ? $cmdForVfs : $allInput, $execMatch)) {
            $alertEntry = [
                'timestamp' => gmdate('Y-m-d\TH:i:s') . sprintf('.%03dZ', (int)(fmod(microtime(true), 1) * 1000)),
                'priority'  => 1,
                'ip'        => $ip,
                'uri'       => (string)($_SERVER['REQUEST_URI'] ?? '/'),
                'event'     => 'payload_execution_attempt',
                'binary'    => basename($execMatch[1]),
                'arguments' => trim($execMatch[2] ?? ''),
                'cmd_full'  => $allInput,
            ];
            @file_put_contents('/var/log/honeypot/alerts_p1.jsonl', json_encode($alertEntry, JSON_UNESCAPED_SLASHES) . "\n", FILE_APPEND | LOCK_EX);
        }

        Agora_Timing_Shield::emulateRealisticLatency($reqPath, $cmdForVfs !== '' ? $cmdForVfs : $cmdText, $allInput, $ip, 'shell');
        echo $out;
    }
}
