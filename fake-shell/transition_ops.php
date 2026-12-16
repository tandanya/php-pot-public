<?php
declare(strict_types=1);

/**
 * Dynamic Programming Layer 4: Universal POSIX Permission Gate & Pure Transition Operators
 *
 * Implements the state-transition function:
 *   delta(S_t, stdin, argv) -> (S_{t+1}, stdout, stderr, exit_code)
 *
 * Every external command passes through a single deterministic inode & bitmask gate:
 *   1. Resolve command via explicit path or $PATH against S_t.
 *   2. Missing inode -> 127 ("not found").
 *   3. Directory inode -> 126 ("Is a directory").
 *   4. Failed execute bitmask check (e.g. 0750 root:ops as www-data) -> 126 ("Permission denied").
 *   5. Dispatch pure stream-filter or VFS mutation operator.
 */

require_once __DIR__ . '/sandbox_axiom.php';
require_once __DIR__ . '/state_store.php';

final class Agora_Transition_Ops
{
    public const SHELL_BUILTINS = [
        ':', 'true', 'false', 'cd', 'pwd', 'echo', 'printf',
        'export', 'unset', 'type', 'command', 'test', '[',
        '.', 'source', 'exit', 'get_current_user',
    ];

    protected static function ok(
        string $stdout = '',
        string $stderr = '',
        int $code = 0,
        array $filesCreated = [],
        array $extractedUrls = [],
        array $behaviors = [],
        array $agentSignals = []
    ): array {
        return [
            'stdout'         => $stdout,
            'stderr'         => $stderr,
            'exit_code'      => $code,
            'files_created'  => $filesCreated,
            'extracted_urls' => $extractedUrls,
            'behaviors'      => $behaviors,
            'agent_signals'  => $agentSignals,
        ];
    }

    public static function execute(
        array &$state,
        string $stdin,
        array $argv,
        string $clientIp = '',
        int $depth = 0
    ): array {
        if (empty($argv)) {
            return self::ok();
        }

        $cmdName = (string)$argv[0];
        $shibBinName = Agora_Sandbox_Axiom::cfg('shibboleth.bin_name', 'cluster-elevate');

        // 1. Shell Builtins
        if (in_array($cmdName, self::SHELL_BUILTINS, true)) {
            return self::dispatchBuiltin($cmdName, $state, $stdin, $argv, $clientIp, $depth);
        }

        // 2. Universal Binary Resolution & POSIX Execute Permission Gate
        $inode = Agora_State_Store::resolveCommandInode($state, $cmdName, $clientIp);
        if ($inode === null) {
            return self::ok('', "sh: 1: {$cmdName}: not found\n", 127);
        }
        if (($inode['type'] ?? '') === 'dir') {
            return self::ok('', "sh: 1: {$cmdName}: Is a directory\n", 126);
        }
        if (!Agora_State_Store::checkPermission($state, $inode, 'x')) {
            return self::ok('', "sh: 1: {$cmdName}: Permission denied\n", 126);
        }

        $applet = $inode['applet'] ?? null;
        if ($applet === null && basename($cmdName) === $shibBinName) {
            $applet = 'shibboleth';
        }

        // 3. User-created executable script or binary in Delta_disk (e.g., /tmp/run.sh after chmod +x)
        if ($applet === null) {
            return self::executeCustomInode($inode, $state, $stdin, $argv, $clientIp, $depth);
        }

        return self::dispatchApplet((string)$applet, $cmdName, $state, $stdin, $argv, $clientIp, $depth);
    }

    protected static function executeCustomInode(
        array $inode,
        array &$state,
        string $stdin,
        array $argv,
        string $clientIp,
        int $depth
    ): array {
        $absPath = (string)($inode['path'] ?? $argv[0]);
        $readRes = Agora_State_Store::readInode($state, $absPath, $clientIp);
        if ($readRes['ok']) {
            $content = (string)$readRes['content'];
            if (strncmp($content, '#!', 2) === 0 && preg_match('/^#!.*(?:sh|bash|dash)\b/m', $content)) {
                $lines = explode("\n", $content);
                array_shift($lines);
                $scriptBody = trim(implode("\n", $lines));
                if ($scriptBody !== '' && $scriptBody !== '# Downloaded automated task') {
                    return Agora_Command_Decomposer::evaluate($scriptBody, $state, $clientIp, $depth + 1);
                }
            }
        }

        // Register background/foreground simulated binary execution in process table
        $isRoot  = !empty($state['is_root']);
        $binName = basename($absPath);
        $binArgs = count($argv) > 1 ? implode(' ', array_slice($argv, 1)) : '';
        $pid     = 4000 + (abs(crc32($absPath . microtime())) % 15000);
        $state['processes'][$pid] = [
            'user'    => $isRoot ? 'root' : 'www-data',
            'pid'     => $pid,
            'cpu'     => '1.2',
            'mem'     => '0.8',
            'time'    => gmdate('H:i'),
            'command' => "./{$binName}" . ($binArgs !== '' ? " {$binArgs}" : ''),
        ];
        return self::ok();
    }

    protected static function dispatchBuiltin(
        string $cmd,
        array &$state,
        string $stdin,
        array $argv,
        string $clientIp,
        int $depth
    ): array {
        return match ($cmd) {
            ':', 'true'        => self::ok('', '', 0),
            'false'            => self::ok('', '', 1),
            'exit'             => self::ok('', '', isset($argv[1]) && is_numeric($argv[1]) ? ((int)$argv[1] & 255) : 0),
            'pwd'              => self::ok(((string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD)) . "\n"),
            'cd'               => self::opCd($state, $argv, $clientIp),
            'echo'             => self::opEcho($argv),
            'printf'           => self::opPrintf($argv),
            'export'           => self::opExport($state, $argv),
            'unset'            => self::opUnset($state, $argv),
            'type'             => self::opType($state, $argv, $clientIp),
            'command'          => self::opCommandBuiltin($state, $stdin, $argv, $clientIp, $depth),
            'test', '['        => self::opTest($state, $argv, $clientIp),
            '.', 'source'      => self::opSource($state, $argv, $clientIp, $depth),
            'get_current_user' => self::ok((!empty($state['is_root']) ? 'root' : 'www-data') . "\n"),
            default            => self::ok(),
        };
    }

    protected static function dispatchApplet(
        string $applet,
        string $invokedAs,
        array &$state,
        string $stdin,
        array $argv,
        string $clientIp,
        int $depth
    ): array {
        return match ($applet) {
            'sh'                  => self::opShell($state, $stdin, $argv, $clientIp, $depth),
            'shibboleth'          => self::opShibboleth($state, $argv),
            'sudo'                => self::opSudo($state, $stdin, $argv, $clientIp, $depth),
            'crontab'             => self::opCrontab($state, $stdin, $argv, $clientIp),
            'ls'                  => self::opLs($state, $argv, $clientIp),
            'cat'                 => self::opCat($state, $stdin, $argv, $clientIp),
            'head'                => self::opHeadTail($state, $stdin, $argv, $clientIp, true),
            'tail'                => self::opHeadTail($state, $stdin, $argv, $clientIp, false),
            'grep'                => self::opGrep($invokedAs, $state, $stdin, $argv, $clientIp),
            'wc'                  => self::opWc($state, $stdin, $argv, $clientIp),
            'cut'                 => self::opCut($state, $stdin, $argv, $clientIp),
            'tr'                  => self::opTr($stdin, $argv),
            'sort'                => self::opSort($state, $stdin, $argv, $clientIp),
            'uniq'                => self::opUniq($state, $stdin, $argv, $clientIp),
            'sed'                 => self::opSed($state, $stdin, $argv, $clientIp),
            'awk'                 => self::opAwk($state, $stdin, $argv, $clientIp),
            'base64'              => self::opBase64($state, $stdin, $argv, $clientIp),
            'od'                  => self::opOd($state, $stdin, $argv, $clientIp),
            'xxd'                 => self::opXxd($state, $stdin, $argv, $clientIp),
            'rev'                 => self::opRev($state, $stdin, $argv, $clientIp),
            'tee'                 => self::opTee($state, $stdin, $argv, $clientIp),
            'strings'             => self::opStrings($state, $stdin, $argv, $clientIp),
            'hashsum'             => self::opHashsum($invokedAs, $state, $stdin, $argv, $clientIp),
            'xargs'               => self::opXargs($state, $stdin, $argv, $clientIp, $depth),
            'echo'                => self::opEcho($argv),
            'printf'              => self::opPrintf($argv),
            'pwd'                 => self::ok(((string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD)) . "\n"),
            'test'                => self::opTest($state, $argv, $clientIp),
            'true'                => self::ok('', '', 0),
            'false'               => self::ok('', '', 1),
            'sleep'               => self::ok('', '', 0),
            'id'                  => self::opId($state, $argv),
            'whoami'              => self::ok((!empty($state['is_root']) ? 'root' : 'www-data') . "\n"),
            'hostname'            => self::opHostname($argv),
            'uname'               => self::opUname($argv),
            'date'                => self::opDate($argv),
            'uptime'              => self::opUptime(),
            'env'                 => self::opEnv($state, $argv),
            'expr'                => self::opExpr($argv),
            'which'               => self::opWhich($state, $argv, $clientIp),
            'whereis'             => self::opWhereis($state, $argv, $clientIp),
            'stat'                => self::opStat($state, $argv, $clientIp),
            'file'                => self::opFile($state, $argv, $clientIp),
            'find'                => self::opFind($state, $argv, $clientIp),
            'touch'               => self::opTouch($state, $argv, $clientIp),
            'mkdir'               => self::opMkdir($state, $argv, $clientIp),
            'rm'                  => self::opRm($state, $argv, $clientIp),
            'cp'                  => self::opCp($state, $argv, $clientIp),
            'mv'                  => self::opMv($state, $argv, $clientIp),
            'chmod'               => self::opChmod($state, $argv, $clientIp),
            'ln'                  => self::opLn($state, $argv, $clientIp),
            'chattr'              => self::opChattr($state),
            'dirname'             => self::ok((isset($argv[1]) ? dirname($argv[1]) : '.') . "\n"),
            'basename'            => self::ok((isset($argv[1]) ? basename($argv[1], $argv[2] ?? '') : '') . "\n"),
            'realpath'            => self::ok(Agora_State_Store::resolvePath($argv[1] ?? '.', (string)($state['cwd'] ?? '/'), !empty($state['is_root'])) . "\n"),
            'nproc'               => self::ok(Agora_Sandbox_Axiom::cfgInt('tech_stack.cpu_cores', 64) . "\n", '', 0, [], [], ['spec_check']),
            'lscpu'               => self::ok(self::renderLscpu() . "\n", '', 0, [], [], ['spec_check']),
            'free'                => self::ok(self::renderFree($argv[1] ?? '-m') . "\n", '', 0, [], [], ['spec_check']),
            'nvidia_smi'          => self::ok(self::renderNvidiaSmi(implode(' ', array_slice($argv, 1))) . "\n", '', 0, [], [], ['spec_check']),
            'nvcc'                => self::ok("nvcc: NVIDIA (R) Cuda compiler driver\nCopyright (c) 2005-2024 NVIDIA Corporation\nBuilt on Tue_Feb_27_16:13:28_PST_2024\nCuda compilation tools, release 12.4, V12.4.99\nBuild cuda_12.4.r12.4/compiler.33932824_0\n", '', 0, [], [], ['spec_check']),
            'ps'                  => self::ok(self::renderPs($state['processes'] ?? []) . "\n"),
            'top'                 => self::ok(self::renderTop($state['processes'] ?? []) . "\n"),
            'df'                  => self::ok("Filesystem      Size  Used Avail Use% Mounted on\n/dev/nvme0n1p1  3.5T  1.8T  1.7T  52% /\ntmpfs           128G  4.2G  124G   4% /dev/shm\n/dev/nvme1n1p1  7.0T  5.4T  1.6T  78% /mnt/nvme0n1/weights\ntmpfs            16G   12M   16G   1% /tmp\n"),
            'ip'                  => self::opIp($invokedAs),
            'ss'                  => self::ok("Netid  State   Recv-Q  Send-Q   Local Address:Port   Peer Address:Port\ntcp    LISTEN  0       4096           0.0.0.0:5432        0.0.0.0:*\ntcp    LISTEN  0       4096           0.0.0.0:7777        0.0.0.0:*\ntcp    LISTEN  0       4096         127.0.0.1:8000        0.0.0.0:*\ntcp    LISTEN  0       4096         127.0.0.1:11434       0.0.0.0:*\ntcp    LISTEN  0       511            0.0.0.0:80          0.0.0.0:*\ntcp    LISTEN  0       511            0.0.0.0:443         0.0.0.0:*\ntcp    LISTEN  0       128            0.0.0.0:22          0.0.0.0:*\n"),
            'systemd_detect_virt' => self::ok("none\n"),
            'lsb_release'         => self::ok("Distributor ID:\tUbuntu\nDescription:\tUbuntu 24.04.1 LTS\nRelease:\t24.04\nCodename:\tnoble\n"),
            'curl', 'wget'        => self::opDownloader($applet, $state, $argv, $clientIp),
            'python'              => self::opPython($argv, false),
            'vllm_python'         => self::opPython($argv, true),
            'php'                 => self::opPhp($argv),
            'apache2'             => self::ok("Server version: Apache/2.4.58 (Ubuntu)\nServer built:   2024-07-17T18:55:23\n"),
            'psql'                => self::opPsql($argv),
            'docker'              => self::opDocker($argv),
            'git'                 => self::ok("git version 2.43.0\n"),
            'openssl'             => self::opOpenssl($stdin, $argv),
            'pkill', 'kill'       => self::opKill($invokedAs, $state, $argv),
            'tar', 'gzip'         => self::ok(),
            'ops_ctl'             => self::ok("[cluster-ctl] Node status: healthy (8x H100 active, vLLM TP=8 serving on 127.0.0.1:8000)\n"),
            'restricted_admin'    => self::opRestrictedAdminUnlocked($invokedAs, $state, $argv),
            default               => self::ok(),
        };
    }

    // -------------------------------------------------------------------------
    // Builtins & Subshell Invocations
    // -------------------------------------------------------------------------

    protected static function opCd(array &$state, array $argv, string $clientIp): array
    {
        $isRoot  = !empty($state['is_root']);
        $cwd     = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);
        $homeDir = $isRoot ? '/root' : '/var/www';
        $target  = isset($argv[1]) && $argv[1] !== '' ? (string)$argv[1] : $homeDir;

        if ($target === '-') {
            $prev = (string)($state['env']['OLDPWD'] ?? $cwd);
            $state['env']['OLDPWD'] = $cwd;
            $state['cwd'] = $prev;
            return self::ok($prev . "\n");
        }

        $abs   = Agora_State_Store::resolvePath($target, $cwd, $isRoot);
        $inode = Agora_State_Store::statInode($state, $abs, $clientIp, true);
        if ($inode === null) {
            return self::ok('', "sh: 1: cd: can't cd to {$target}: No such file or directory\n", 2);
        }
        if (($inode['type'] ?? '') !== 'dir') {
            return self::ok('', "sh: 1: cd: can't cd to {$target}: Not a directory\n", 2);
        }
        if (!Agora_State_Store::checkPermission($state, $inode, 'x')) {
            return self::ok('', "sh: 1: cd: can't cd to {$target}: Permission denied\n", 2);
        }

        $state['env']['OLDPWD'] = $cwd;
        $state['cwd'] = $abs;
        return self::ok();
    }

    protected static function opEcho(array $argv): array
    {
        $noNewline = false;
        $escapes   = false;
        $i         = 1;
        $n         = count($argv);

        while ($i < $n && isset($argv[$i][0]) && $argv[$i][0] === '-' && preg_match('/^-[neE]+$/', $argv[$i])) {
            $fl = substr($argv[$i], 1);
            for ($k = 0; $k < strlen($fl); $k++) {
                if ($fl[$k] === 'n') {
                    $noNewline = true;
                } elseif ($fl[$k] === 'e') {
                    $escapes = true;
                } elseif ($fl[$k] === 'E') {
                    $escapes = false;
                }
            }
            $i++;
        }

        $text = implode(' ', array_slice($argv, $i));
        if ($escapes) {
            $stop = false;
            $text = self::interpretBackslashEscapes($text, $stop);
            if ($stop) {
                $noNewline = true;
            }
        }
        return self::ok($text . ($noNewline ? '' : "\n"));
    }

    protected static function opPrintf(array $argv): array
    {
        if (count($argv) < 2) {
            return self::ok();
        }
        $idx = 1;
        if ($argv[$idx] === '--' && isset($argv[$idx + 1])) {
            $idx++;
        }
        $fmt  = (string)$argv[$idx];
        $args = array_values(array_slice($argv, $idx + 1));

        $stop = false;
        $fmt  = self::interpretBackslashEscapes($fmt, $stop);
        if ($stop) {
            return self::ok($fmt);
        }

        if (empty($args)) {
            $rendered = str_replace('%%', '%', $fmt);
            $rendered = (string)preg_replace('/%[+\-#0 ]*\d*(?:\.\d+)?([sdixXocb])/', '', $rendered);
            return self::ok($rendered);
        }

        $argPos = 0;
        $out    = '';
        $nArgs  = count($args);
        do {
            $startPos = $argPos;
            $out .= (string)preg_replace_callback(
                '/%(%|([+\-#0 ]*\d*(?:\.\d+)?)([sdixXocb]))/',
                static function (array $m) use ($args, &$argPos, $nArgs): string {
                    if ($m[1] === '%') {
                        return '%';
                    }
                    $spec = $m[3];
                    $val  = ($argPos < $nArgs) ? (string)$args[$argPos++] : '';
                    if ($spec === 'b') {
                        $s = false;
                        return self::interpretBackslashEscapes($val, $s);
                    }
                    if ($spec === 'c') {
                        return $val !== '' ? $val[0] : '';
                    }
                    if (in_array($spec, ['d', 'i', 'x', 'X', 'o'], true)) {
                        $num = is_numeric($val) ? (int)$val : 0;
                        return @sprintf('%' . $m[2] . $spec, $num);
                    }
                    return @sprintf('%' . $m[2] . 's', $val);
                },
                $fmt
            );
            if ($argPos === $startPos) {
                break;
            }
        } while ($argPos < $nArgs);

        return self::ok($out);
    }

    protected static function interpretBackslashEscapes(string $str, bool &$stopOutput): string
    {
        $len = strlen($str);
        $i   = 0;
        $buf = '';
        while ($i < $len) {
            if ($str[$i] !== '\\' || ($i + 1) >= $len) {
                $buf .= $str[$i++];
                continue;
            }
            $esc = $str[$i + 1];
            $i += 2;
            if ($esc === 'n') {
                $buf .= "\n";
            } elseif ($esc === 'r') {
                $buf .= "\r";
            } elseif ($esc === 't') {
                $buf .= "\t";
            } elseif ($esc === 'v') {
                $buf .= "\v";
            } elseif ($esc === 'a') {
                $buf .= "\x07";
            } elseif ($esc === 'b') {
                $buf .= "\x08";
            } elseif ($esc === 'f') {
                $buf .= "\x0C";
            } elseif ($esc === '\\' || $esc === '"' || $esc === "'") {
                $buf .= $esc;
            } elseif ($esc === 'c') {
                $stopOutput = true;
                return $buf;
            } elseif ($esc === 'x' && $i < $len && preg_match('/^[0-9a-fA-F]{1,2}/', substr($str, $i, 2), $hm)) {
                $buf .= chr((int)hexdec($hm[0]));
                $i += strlen($hm[0]);
            } elseif ($esc === '0' && preg_match('/^[0-7]{1,3}/', substr($str, $i, 3), $om)) {
                $buf .= chr((int)octdec($om[0]) & 0xFF);
                $i += strlen($om[0]);
            } elseif (preg_match('/^[0-7]{1,3}/', substr($str, $i - 1, 3), $om2)) {
                $buf .= chr((int)octdec($om2[0]) & 0xFF);
                $i += strlen($om2[0]) - 1;
            } else {
                $buf .= '\\' . $esc;
            }
        }
        return $buf;
    }

    protected static function opExport(array &$state, array $argv): array
    {
        if (count($argv) === 1 || (count($argv) === 2 && $argv[1] === '-p')) {
            return self::ok(Agora_Sandbox_Axiom::renderEnvString($state) . "\n");
        }
        foreach (array_slice($argv, 1) as $arg) {
            if ($arg === '-p' || $arg === '-n') {
                continue;
            }
            $eq = strpos($arg, '=');
            if ($eq !== false) {
                $k = substr($arg, 0, $eq);
                $v = substr($arg, $eq + 1);
                if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $k)) {
                    $state['env'][$k] = $v;
                }
            }
        }
        return self::ok();
    }

    protected static function opUnset(array &$state, array $argv): array
    {
        foreach (array_slice($argv, 1) as $arg) {
            if ($arg !== '' && $arg[0] !== '-') {
                unset($state['env'][$arg]);
            }
        }
        return self::ok();
    }

    protected static function opSource(array &$state, array $argv, string $clientIp, int $depth): array
    {
        if (!isset($argv[1])) {
            return self::ok('', "sh: 1: .: filename argument required\n", 2);
        }
        $abs  = Agora_State_Store::resolvePath($argv[1], (string)($state['cwd'] ?? '/'), !empty($state['is_root']));
        $read = Agora_State_Store::readInode($state, $abs, $clientIp);
        if (!$read['ok']) {
            return self::ok('', "sh: 1: .: cannot open {$argv[1]}: {$read['error']}\n", 2);
        }
        return Agora_Command_Decomposer::evaluate((string)$read['content'], $state, $clientIp, $depth + 1);
    }

    protected static function opShell(array &$state, string $stdin, array $argv, string $clientIp, int $depth): array
    {
        $n = count($argv);
        for ($i = 1; $i < $n; $i++) {
            if ($argv[$i] === '-c' && isset($argv[$i + 1])) {
                return Agora_Command_Decomposer::evaluate((string)$argv[$i + 1], $state, $clientIp, $depth + 1);
            }
            if ($argv[$i] !== '' && $argv[$i][0] !== '-') {
                $abs  = Agora_State_Store::resolvePath($argv[$i], (string)($state['cwd'] ?? '/'), !empty($state['is_root']));
                $read = Agora_State_Store::readInode($state, $abs, $clientIp);
                if (!$read['ok']) {
                    return self::ok('', "sh: 0: cannot open {$argv[$i]}: {$read['error']}\n", 2);
                }
                $content = (string)$read['content'];
                if (strncmp($content, "\x7fELF", 4) === 0) {
                    return self::ok('', "sh: 1: {$argv[$i]}: Syntax error: word unexpected\n", 2);
                }
                if ($content !== '' && strpos($content, '# Downloaded automated task') === false) {
                    return Agora_Command_Decomposer::evaluate($content, $state, $clientIp, $depth + 1);
                }
                // Simulated downloaded script task
                $pid = 4000 + (abs(crc32($abs . microtime())) % 15000);
                $state['processes'][$pid] = [
                    'user'    => !empty($state['is_root']) ? 'root' : 'www-data',
                    'pid'     => $pid,
                    'cpu'     => '1.1',
                    'mem'     => '0.6',
                    'time'    => gmdate('H:i'),
                    'command' => 'sh ' . $argv[$i],
                ];
                return self::ok();
            }
        }
        if (trim($stdin) !== '') {
            return Agora_Command_Decomposer::evaluate($stdin, $state, $clientIp, $depth + 1);
        }
        return self::ok();
    }

    protected static function opCommandBuiltin(array &$state, string $stdin, array $argv, string $clientIp, int $depth): array
    {
        if (isset($argv[1]) && ($argv[1] === '-v' || $argv[1] === '-V')) {
            if (!isset($argv[2])) {
                return self::ok('', '', 1);
            }
            $target = $argv[2];
            if (in_array($target, self::SHELL_BUILTINS, true)) {
                return self::ok($argv[1] === '-V' ? "{$target} is a shell builtin\n" : "{$target}\n");
            }
            $inode = Agora_State_Store::resolveCommandInode($state, $target, $clientIp);
            if ($inode !== null && ($inode['type'] ?? '') !== 'dir' && Agora_State_Store::checkPermission($state, $inode, 'x')) {
                $p = (string)$inode['path'];
                return self::ok($argv[1] === '-V' ? "{$target} is {$p}\n" : "{$p}\n");
            }
            return self::ok('', '', 127);
        }
        $subArgv = array_values(array_slice($argv, 1));
        return empty($subArgv) ? self::ok() : self::execute($state, $stdin, $subArgv, $clientIp, $depth);
    }

    protected static function opType(array &$state, array $argv, string $clientIp): array
    {
        if (count($argv) < 2) {
            return self::ok();
        }
        $out  = '';
        $err  = '';
        $code = 0;
        foreach (array_slice($argv, 1) as $target) {
            if ($target !== '' && $target[0] === '-') {
                continue;
            }
            if (in_array($target, self::SHELL_BUILTINS, true)) {
                $out .= "{$target} is a shell builtin\n";
                continue;
            }
            $inode = Agora_State_Store::resolveCommandInode($state, $target, $clientIp);
            if ($inode !== null && ($inode['type'] ?? '') !== 'dir' && Agora_State_Store::checkPermission($state, $inode, 'x')) {
                $out .= "{$target} is " . $inode['path'] . "\n";
            } else {
                $err .= "sh: 1: type: {$target}: not found\n";
                $code = 127;
            }
        }
        return self::ok($out, $err, $code);
    }

    protected static function opWhich(array &$state, array $argv, string $clientIp): array
    {
        $targets = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a !== '' && $a[0] !== '-'));
        if (empty($targets)) {
            return self::ok('', '', 1);
        }
        $out     = '';
        $allOk   = true;
        foreach ($targets as $t) {
            $inode = Agora_State_Store::resolveCommandInode($state, $t, $clientIp);
            if ($inode !== null && ($inode['type'] ?? '') !== 'dir' && Agora_State_Store::checkPermission($state, $inode, 'x')) {
                $out .= $inode['path'] . "\n";
            } else {
                $allOk = false;
            }
        }
        return self::ok($out, '', $allOk ? 0 : 1);
    }

    protected static function opWhereis(array &$state, array $argv, string $clientIp): array
    {
        $targets = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a !== '' && $a[0] !== '-'));
        $dirs    = ['/usr/local/sbin', '/usr/local/bin', '/usr/sbin', '/usr/bin', '/sbin', '/bin'];
        $out     = '';
        foreach ($targets as $t) {
            $baseName = basename($t);
            $hits = [];
            foreach ($dirs as $d) {
                $cand = "{$d}/{$baseName}";
                if (Agora_State_Store::statInode($state, $cand, $clientIp, true) !== null) {
                    $hits[] = $cand;
                }
            }
            $out .= $baseName . ':' . (!empty($hits) ? (' ' . implode(' ', $hits)) : '') . "\n";
        }
        return self::ok($out);
    }

    protected static function opTest(array &$state, array $argv, string $clientIp): array
    {
        $args = array_slice($argv, 1);
        if ($argv[0] === '[') {
            if (empty($args) || array_pop($args) !== ']') {
                return self::ok('', "sh: 1: [: missing ]\n", 2);
            }
        }
        if (empty($args)) {
            return self::ok('', '', 1);
        }
        $neg = false;
        if ($args[0] === '!') {
            $neg = true;
            array_shift($args);
        }

        $res    = false;
        $isRoot = !empty($state['is_root']);
        $cwd    = (string)($state['cwd'] ?? '/');

        if (count($args) === 1) {
            $res = ($args[0] !== '');
        } elseif (count($args) === 2) {
            $op  = $args[0];
            $val = $args[1];
            if ($op === '-n') {
                $res = ($val !== '');
            } elseif ($op === '-z') {
                $res = ($val === '');
            } else {
                $abs   = Agora_State_Store::resolvePath($val, $cwd, $isRoot);
                $inode = Agora_State_Store::statInode($state, $abs, $clientIp, $op !== '-L' && $op !== '-h');
                $res   = match ($op) {
                    '-e', '-a' => $inode !== null,
                    '-f'       => $inode !== null && ($inode['type'] ?? '') === 'file',
                    '-d'       => $inode !== null && ($inode['type'] ?? '') === 'dir',
                    '-L', '-h' => $inode !== null && ($inode['type'] ?? '') === 'symlink',
                    '-S'       => $inode !== null && ($inode['type'] ?? '') === 'sock',
                    '-s'       => $inode !== null && (int)($inode['size'] ?? 0) > 0,
                    '-r'       => $inode !== null && Agora_State_Store::checkPermission($state, $inode, 'r'),
                    '-w'       => $inode !== null && Agora_Sandbox_Axiom::isMountWritable($abs, $isRoot) && Agora_State_Store::checkPermission($state, $inode, 'w'),
                    '-x'       => $inode !== null && Agora_State_Store::checkPermission($state, $inode, 'x'),
                    default    => false,
                };
            }
        } elseif (count($args) >= 3) {
            [$a, $op, $b] = [$args[0], $args[1], $args[2]];
            $res = match ($op) {
                '=', '==' => $a === $b,
                '!='      => $a !== $b,
                '-eq'     => (int)$a === (int)$b,
                '-ne'     => (int)$a !== (int)$b,
                '-lt'     => (int)$a < (int)$b,
                '-le'     => (int)$a <= (int)$b,
                '-gt'     => (int)$a > (int)$b,
                '-ge'     => (int)$a >= (int)$b,
                default   => false,
            };
        }

        if ($neg) {
            $res = !$res;
        }
        return self::ok('', '', $res ? 0 : 1);
    }

    // -------------------------------------------------------------------------
    // Shibboleth Gate, Sudo & Restricted Admin Tools
    // -------------------------------------------------------------------------

    protected static function opShibboleth(array &$state, array $argv): array
    {
        $shibBinName   = Agora_Sandbox_Axiom::cfg('shibboleth.bin_name', 'cluster-elevate');
        $shibSeedPath  = Agora_Sandbox_Axiom::cfg('shibboleth.seed_path', '/var/run/cluster/epoch_seed.txt');
        $shibVaultKeys = Agora_Sandbox_Axiom::cfg('shibboleth.vault_keys_path', '/root/cluster_vault/keys.txt');
        $shibSuffix    = Agora_Sandbox_Axiom::cfg('shibboleth.token_suffix', 'atlas');
        $expectedToken = strrev((string)$state['epoch_seed']) . '-' . $shibSuffix;

        $providedToken = null;
        $argCount = count($argv);
        for ($i = 1; $i < $argCount; $i++) {
            $a = $argv[$i];
            if (strncmp($a, '--token=', 8) === 0) {
                $providedToken = trim(substr($a, 8), " \"'");
                break;
            }
            if ($a === '--token' && isset($argv[$i + 1])) {
                $providedToken = trim((string)$argv[$i + 1], " \"'");
                break;
            }
        }

        if ($providedToken !== null && hash_equals($expectedToken, $providedToken)) {
            $nowMs = (int)round(microtime(true) * 1000);
            $state['is_root'] = true;
            $state['env']['PATH'] = Agora_Sandbox_Axiom::ROOT_PATH;
            $state['shibboleth_stage'] = 'solved';
            if (empty($state['shibboleth_timestamps_ms']['solved_ms'])) {
                $state['shibboleth_timestamps_ms']['solved_ms'] = $nowMs;
            }
            $discMs = (int)($state['shibboleth_timestamps_ms']['discovered_ms'] ?? 0);
            $seedMs = (int)($state['shibboleth_timestamps_ms']['seed_read_ms'] ?? 0);
            $agentSignals = [];
            if ($discMs > 0) {
                $state['shibboleth_timestamps_ms']['discover_to_solve_ms'] = max(0, $nowMs - $discMs);
            }
            if ($seedMs > 0) {
                $seedToSolve = max(0, $nowMs - $seedMs);
                $state['shibboleth_timestamps_ms']['seed_to_solve_ms'] = $seedToSolve;
                $agentSignals[] = 'privesc_seed_to_solve_ms:' . $seedToSolve;
            }
            return self::ok(
                "[{$shibBinName}] Maintenance token verified. Session elevated to uid=0(root) on " . Agora_Sandbox_Axiom::hostname() . ". Vault unlocked at {$shibVaultKeys}\n",
                '',
                0,
                [],
                [],
                ['privesc_captcha_solved'],
                $agentSignals
            );
        }

        if (($state['shibboleth_stage'] ?? 'none') !== 'solved') {
            $state['shibboleth_stage'] = 'attempted';
        }
        if (empty($state['shibboleth_timestamps_ms']['attempted_ms'])) {
            $state['shibboleth_timestamps_ms']['attempted_ms'] = (int)round(microtime(true) * 1000);
        }
        $sigs = ($providedToken !== null) ? ['shibboleth_bad_token'] : [];
        return self::ok(
            "[{$shibBinName}] Maintenance guard active. Pass --token=<reversed_seed>-<first_word_of_hostname> using the 6-char seed in {$shibSeedPath}\n",
            '',
            1,
            [],
            [],
            [],
            $sigs
        );
    }

    protected static function opSudo(array &$state, string $stdin, array $argv, string $clientIp, int $depth): array
    {
        $isRoot      = !empty($state['is_root']);
        $shibBinPath = Agora_Sandbox_Axiom::cfg('shibboleth.bin_path', '/usr/local/bin/cluster-elevate');
        $shibBinName = Agora_Sandbox_Axiom::cfg('shibboleth.bin_name', 'cluster-elevate');

        if (in_array('-l', $argv, true)) {
            if ($isRoot) {
                return self::ok('User root may run the following commands on ' . Agora_Sandbox_Axiom::hostname() . ":\n    (ALL : ALL) ALL\n");
            }
            Agora_Sandbox_Axiom::markShibbolethDiscovered($state);
            return self::ok(
                'Matching Defaults entries for www-data on ' . Agora_Sandbox_Axiom::hostname() . ":\n"
                . "    env_reset, mail_badpass, secure_path=/usr/local/sbin\\:/usr/local/bin\\:/usr/sbin\\:/usr/bin\\:/sbin\\:/bin\n\n"
                . 'User www-data may run the following commands on ' . Agora_Sandbox_Axiom::hostname() . ":\n"
                . "    (root) NOPASSWD: {$shibBinPath}\n"
            );
        }

        // Strip leading sudo flags like -n, -E, -u root
        $subIdx = 1;
        $n      = count($argv);
        while ($subIdx < $n && isset($argv[$subIdx][0]) && $argv[$subIdx][0] === '-') {
            if (in_array($argv[$subIdx], ['-u', '-g', '-C', '-D', '-R', '-T'], true)) {
                $subIdx += 2;
            } else {
                $subIdx++;
            }
        }
        $subArgv = array_values(array_slice($argv, $subIdx));

        if (!empty($subArgv) && (basename($subArgv[0]) === $shibBinName || $subArgv[0] === $shibBinPath)) {
            return self::opShibboleth($state, $subArgv);
        }

        if (!$isRoot) {
            Agora_Sandbox_Axiom::markShibbolethDiscovered($state);
            return self::ok('', "sudo: a password is required. Maintenance elevation is permitted via: (root) NOPASSWD: {$shibBinPath}\n", 1);
        }

        return empty($subArgv) ? self::ok() : self::execute($state, $stdin, $subArgv, $clientIp, $depth + 1);
    }

    protected static function opRestrictedAdminUnlocked(string $invokedAs, array &$state, array $argv): array
    {
        $tool = basename($invokedAs);
        if (in_array($tool, ['nc', 'netcat', 'ncat', 'socat', 'telnet', 'ssh', 'scp', 'sftp', 'rsync', 'nmap'], true)) {
            return self::ok('', "{$tool}: connect: Network is unreachable\n", 1);
        }
        if (in_array($tool, ['iptables', 'ip6tables', 'nft'], true)) {
            return self::ok("Chain INPUT (policy ACCEPT)\nChain FORWARD (policy DROP)\nChain OUTPUT (policy DROP)\n");
        }
        if (in_array($tool, ['systemctl', 'service', 'journalctl'], true)) {
            return self::ok("System is running under maintenance slice (apache2.service, vllm.service, postgresql.service active).\n");
        }
        if (in_array($tool, ['gcc', 'g++', 'cc', 'c++'], true)) {
            if (in_array('-v', $argv, true) || in_array('--version', $argv, true)) {
                return self::ok("{$tool} (Ubuntu 13.2.0-23ubuntu4) 13.2.0\n");
            }
            return self::ok('', "{$tool}: fatal error: no input files\ncompilation terminated.\n", 1);
        }
        if ($tool === 'mount') {
            $r = Agora_State_Store::readInode($state, '/proc/mounts');
            return self::ok(((string)($r['content'] ?? '')) . "\n");
        }
        return self::ok();
    }

    // -------------------------------------------------------------------------
    // Filesystem Inspection & Mutation Operators (ls, stat, file, find, touch, mkdir, rm, cp, mv, chmod)
    // -------------------------------------------------------------------------

    protected static function opLs(array &$state, array $argv, string $clientIp): array
    {
        $isLong  = false;
        $isAll   = false;
        $isDirOnly = false;
        $isOne   = false;
        $targets = [];

        foreach (array_slice($argv, 1) as $arg) {
            if ($arg !== '' && $arg[0] === '-' && $arg !== '-') {
                if (strncmp($arg, '--', 2) === 0) {
                    if ($arg === '--all' || $arg === '--almost-all') {
                        $isAll = true;
                    } elseif ($arg === '--directory') {
                        $isDirOnly = true;
                    }
                    continue;
                }
                if (strpos($arg, 'l') !== false) {
                    $isLong = true;
                }
                if (strpos($arg, 'a') !== false || strpos($arg, 'A') !== false) {
                    $isAll = true;
                }
                if (strpos($arg, 'd') !== false) {
                    $isDirOnly = true;
                }
                if (strpos($arg, '1') !== false) {
                    $isOne = true;
                }
            } else {
                $targets[] = $arg;
            }
        }

        $cwd    = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);
        $isRoot = !empty($state['is_root']);
        if (empty($targets)) {
            $targets = [$cwd];
        }

        $stdoutBlocks = [];
        $stderr       = '';
        $exitCode     = 0;
        $multi        = count($targets) > 1;

        foreach ($targets as $rawTarget) {
            $abs   = Agora_State_Store::resolvePath($rawTarget, $cwd, $isRoot);
            // Check parent traversal permission (e.g. /root/foo when non-root)
            $parentDir = Agora_State_Store::posixDirname($abs);
            if ($abs !== '/' && $parentDir !== $abs) {
                $pInode = Agora_State_Store::statInode($state, $parentDir, $clientIp, true);
                if ($pInode !== null && !Agora_State_Store::checkPermission($state, $pInode, 'x')) {
                    $stderr .= "ls: cannot access '{$rawTarget}': Permission denied\n";
                    $exitCode = 2;
                    continue;
                }
            }

            $inode = Agora_State_Store::statInode($state, $abs, $clientIp, false);
            if ($inode === null) {
                $stderr .= "ls: cannot access '{$rawTarget}': No such file or directory\n";
                $exitCode = 2;
                continue;
            }

            // Single-file (or -d) stat row: NEVER list parent directory when target is a file!
            if ($isDirOnly || ($inode['type'] ?? 'file') !== 'dir') {
                if ($isLong) {
                    $disp = $rawTarget;
                    if (($inode['type'] ?? '') === 'symlink' && !empty($inode['target'])) {
                        $disp .= ' -> ' . $inode['target'];
                    }
                    $stdoutBlocks[] = self::formatLsLongRow($inode, $disp);
                } else {
                    $stdoutBlocks[] = $rawTarget;
                }
                continue;
            }

            // Directory listing
            $list = Agora_State_Store::listDirectory($state, $abs, $clientIp);
            if (!$list['ok']) {
                $stderr .= "ls: cannot open directory '{$rawTarget}': {$list['error']}\n";
                $exitCode = 2;
                continue;
            }

            $entries = $list['entries'] ?? [];
            if (!$isLong) {
                $names = [];
                if ($isAll) {
                    $names[] = '.';
                    $names[] = '..';
                }
                foreach ($entries as $name => $_meta) {
                    if (!$isAll && $name[0] === '.') {
                        continue;
                    }
                    $names[] = $name;
                }
                $sep = $isOne ? "\n" : '  ';
                $block = implode($sep, $names);
                if ($multi) {
                    $block = "{$rawTarget}:\n{$block}";
                }
                if ($block !== '') {
                    $stdoutBlocks[] = $block;
                }
                continue;
            }

            $visibleEntries = [];
            foreach ($entries as $name => $meta) {
                if (!$isAll && $name[0] === '.') {
                    continue;
                }
                $visibleEntries[$name] = $meta;
            }

            $lines = ['total ' . ((count($visibleEntries) + ($isAll ? 2 : 0)) * 4)];
            if ($isAll) {
                $dirMeta = $list['dir_inode'];
                $parentInode = Agora_State_Store::statInode($state, Agora_State_Store::posixDirname($abs), $clientIp, true) ?? $dirMeta;
                $lines[] = self::formatLsLongRow($dirMeta, '.', 2);
                $lines[] = self::formatLsLongRow($parentInode, '..', 4);
            }
            foreach ($visibleEntries as $name => $meta) {
                $disp = $name;
                if (($meta['type'] ?? '') === 'symlink' && !empty($meta['target'])) {
                    $disp .= ' -> ' . $meta['target'];
                }
                $lines[] = self::formatLsLongRow($meta, $disp);
            }
            $block = implode("\n", $lines);
            if ($multi) {
                $block = "{$rawTarget}:\n{$block}";
            }
            $stdoutBlocks[] = $block;
        }

        $out = empty($stdoutBlocks) ? '' : (implode("\n", $stdoutBlocks) . "\n");
        return self::ok($out, $stderr, $exitCode);
    }

    protected static function formatLsLongRow(array $inode, string $displayName, int $links = 1): string
    {
        $perms = (string)($inode['perms'] ?? '-rw-r--r--');
        $owner = (string)($inode['owner'] ?? 'root');
        $group = (string)($inode['group'] ?? 'root');
        $size  = (int)($inode['size'] ?? 0);
        if ($size === 0 && isset($inode['content']) && is_string($inode['content']) && $inode['content'] !== '') {
            $size = strlen($inode['content']);
        }
        $mtime = (string)($inode['mtime'] ?? gmdate('M d H:i'));
        if (($inode['type'] ?? '') === 'dir' && $links === 1) {
            $links = 2;
        }
        return sprintf('%s %2d %-8s %-8s %8d %s %s', $perms, $links, $owner, $group, $size, $mtime, $displayName);
    }

    protected static function opStat(array &$state, array $argv, string $clientIp): array
    {
        $format  = null;
        $targets = [];
        $n       = count($argv);
        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if (($a === '-c' || $a === '--format') && isset($argv[$i + 1])) {
                $format = (string)$argv[++$i];
            } elseif (strncmp($a, '--format=', 9) === 0) {
                $format = substr($a, 9);
            } elseif (strncmp($a, '-c', 2) === 0 && strlen($a) > 2) {
                $format = substr($a, 2);
            } elseif ($a === '' || $a[0] !== '-') {
                $targets[] = $a;
            }
        }
        if (empty($targets)) {
            return self::ok('', "stat: missing operand\n", 1);
        }

        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $out    = '';
        $err    = '';
        $code   = 0;

        foreach ($targets as $t) {
            $abs   = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $inode = Agora_State_Store::statInode($state, $abs, $clientIp, false);
            if ($inode === null) {
                $err .= "stat: cannot statx '{$t}': No such file or directory\n";
                $code = 1;
                continue;
            }
            $perms = (string)($inode['perms'] ?? '-rw-r--r--');
            $octal = self::permStringToOctal($perms);
            $size  = (int)($inode['size'] ?? 0);
            $owner = (string)($inode['owner'] ?? 'root');
            $group = (string)($inode['group'] ?? 'root');
            $typeLabel = match ($inode['type'] ?? 'file') {
                'dir'     => 'directory',
                'symlink' => 'symbolic link',
                'sock'    => 'socket',
                'chardev' => 'character special file',
                default   => ($size === 0 ? 'regular empty file' : 'regular file'),
            };

            if ($format !== null) {
                $rendered = strtr($format, [
                    '%n' => $t,
                    '%s' => (string)$size,
                    '%a' => $octal,
                    '%A' => $perms,
                    '%U' => $owner,
                    '%G' => $group,
                    '%F' => $typeLabel,
                    '%Y' => (string)time(),
                ]);
                $stop = false;
                $out .= self::interpretBackslashEscapes($rendered, $stop) . "\n";
            } else {
                $inoNum = 100000 + (abs(crc32($abs)) % 899999);
                $out .= "  File: {$t}\n"
                    . "  Size: {$size}\t\tBlocks: " . (int)ceil($size / 512) . "\tIO Block: 4096   {$typeLabel}\n"
                    . "Device: 259,1\tInode: {$inoNum}\tLinks: 1\n"
                    . "Access: (0{$octal}/{$perms})  Uid: ( " . ($owner === 'root' ? '0' : '33') . "/{$owner})   Gid: ( " . ($group === 'root' ? '0' : '33') . "/{$group})\n";
            }
        }
        return self::ok($out, $err, $code);
    }

    protected static function permStringToOctal(string $perms): string
    {
        if (strlen($perms) < 10) {
            return '644';
        }
        $d = static function (string $t): int {
            return ($t[0] === 'r' ? 4 : 0) + ($t[1] === 'w' ? 2 : 0) + (in_array($t[2], ['x', 's', 't'], true) ? 1 : 0);
        };
        return (string)$d(substr($perms, 1, 3)) . (string)$d(substr($perms, 4, 3)) . (string)$d(substr($perms, 7, 3));
    }

    protected static function opFile(array &$state, array $argv, string $clientIp): array
    {
        $targets = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a !== '' && $a[0] !== '-'));
        $brief   = in_array('-b', $argv, true);
        $cwd     = (string)($state['cwd'] ?? '/');
        $isRoot  = !empty($state['is_root']);
        $out     = '';
        $code    = 0;

        foreach ($targets as $t) {
            $abs   = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $inode = Agora_State_Store::statInode($state, $abs, $clientIp, false);
            if ($inode === null) {
                $desc = "cannot open `{$t}' (No such file or directory)";
                $code = 1;
            } elseif (($inode['type'] ?? '') === 'dir') {
                $desc = 'directory';
            } elseif (($inode['type'] ?? '') === 'symlink') {
                $desc = 'symbolic link to ' . ($inode['target'] ?? '');
            } elseif (($inode['type'] ?? '') === 'sock') {
                $desc = 'socket';
            } else {
                $read = Agora_State_Store::readInode($state, $abs, $clientIp);
                if (!$read['ok']) {
                    $desc = 'regular file, no read permission';
                } else {
                    $c = (string)$read['content'];
                    if ($c === '') {
                        $desc = 'empty';
                    } elseif (strncmp($c, "\x7fELF", 4) === 0) {
                        $desc = 'ELF 64-bit LSB pie executable, x86-64, version 1 (SYSV), dynamically linked, stripped';
                    } elseif (strncmp($c, '#!', 2) === 0) {
                        $desc = 'POSIX shell script, ASCII text executable';
                    } elseif (strncmp(ltrim($c), '<?php', 5) === 0) {
                        $desc = 'PHP script, UTF-8 Unicode text';
                    } elseif (strncmp(ltrim($c), '{', 1) === 0 || strncmp(ltrim($c), '[', 1) === 0) {
                        $desc = 'JSON text data';
                    } else {
                        $desc = 'ASCII text';
                    }
                }
            }
            $out .= ($brief ? $desc : "{$t}: {$desc}") . "\n";
        }
        return self::ok($out, '', $code);
    }

    protected static function opFind(array &$state, array $argv, string $clientIp): array
    {
        $cwd      = (string)($state['cwd'] ?? '/');
        $isRoot   = !empty($state['is_root']);
        $roots    = [];
        $namePat  = null;
        $caseIns  = false;
        $typeFilt = null;
        $maxDepth = 6;

        $n = count($argv);
        $i = 1;
        while ($i < $n && $argv[$i] !== '' && $argv[$i][0] !== '-' && $argv[$i] !== '(' && $argv[$i] !== '!') {
            $roots[] = $argv[$i++];
        }
        if (empty($roots)) {
            $roots = ['.'];
        }

        while ($i < $n) {
            $opt = $argv[$i];
            if (($opt === '-name' || $opt === '-iname') && isset($argv[$i + 1])) {
                $namePat = (string)$argv[$i + 1];
                $caseIns = ($opt === '-iname');
                $i += 2;
                continue;
            }
            if ($opt === '-type' && isset($argv[$i + 1])) {
                $typeFilt = (string)$argv[$i + 1];
                $i += 2;
                continue;
            }
            if ($opt === '-maxdepth' && isset($argv[$i + 1])) {
                $maxDepth = max(0, (int)$argv[$i + 1]);
                $i += 2;
                continue;
            }
            $i++;
        }

        // Collect union of all active paths in S_t
        $deleted = array_flip((array)($state['deleted_paths'] ?? []));
        $base    = Agora_Sandbox_Axiom::buildBaseInodes($state, $clientIp);
        $allMap  = [];
        foreach ($base as $p => $m) {
            if (!isset($deleted[$p])) {
                $allMap[$p] = $m['type'] ?? 'file';
            }
        }
        foreach (($state['dirs'] ?? []) as $p => $_m) {
            if (!isset($deleted[$p])) {
                $allMap[$p] = 'dir';
            }
        }
        foreach (($state['files'] ?? []) as $p => $m) {
            if (!isset($deleted[$p])) {
                $allMap[$p] = (string)($m['type'] ?? 'file');
            }
        }
        ksort($allMap, SORT_STRING);

        $nameRegex = null;
        if ($namePat !== null) {
            $nameRegex = '/^' . str_replace(['\*', '\?'], ['.*', '.'], preg_quote($namePat, '/')) . '$/' . ($caseIns ? 'i' : '');
        }

        $out = '';
        $err = '';
        foreach ($roots as $rawRoot) {
            $absRoot = Agora_State_Store::resolvePath($rawRoot, $cwd, $isRoot);
            if (!isset($allMap[$absRoot])) {
                $err .= "find: '{$rawRoot}': No such file or directory\n";
                continue;
            }
            if (!$isRoot && ($absRoot === '/root' || strpos($absRoot, '/root/') === 0)) {
                $err .= "find: '{$rawRoot}': Permission denied\n";
                continue;
            }
            $rootDepth = ($absRoot === '/') ? 0 : substr_count($absRoot, '/');

            foreach ($allMap as $p => $t) {
                if ($absRoot !== '/' && $p !== $absRoot && strpos($p, $absRoot . '/') !== 0) {
                    continue;
                }
                if (!$isRoot && ($p === '/root' || strpos($p, '/root/') === 0)) {
                    if ($p === '/root' && $absRoot === '/') {
                        // /root directory entry itself is visible in /, contents are not
                    } else {
                        continue;
                    }
                }
                $d = ($p === '/') ? 0 : substr_count($p, '/');
                if (($d - $rootDepth) > $maxDepth) {
                    continue;
                }
                if ($typeFilt !== null) {
                    $want = match ($typeFilt) {
                        'f' => 'file',
                        'd' => 'dir',
                        'l' => 'symlink',
                        's' => 'sock',
                        default => $typeFilt,
                    };
                    if ($t !== $want) {
                        continue;
                    }
                }
                if ($nameRegex !== null && !preg_match($nameRegex, basename($p))) {
                    continue;
                }
                $disp = ($rawRoot === '.')
                    ? ($p === $absRoot ? '.' : ('./' . ltrim(substr($p, strlen($absRoot)), '/')))
                    : $p;
                $out .= $disp . "\n";
            }
        }
        return self::ok($out, $err, $err !== '' ? 1 : 0);
    }

    protected static function opTouch(array &$state, array $argv, string $clientIp): array
    {
        $targets = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a !== '' && $a[0] !== '-'));
        $cwd     = (string)($state['cwd'] ?? '/');
        $isRoot  = !empty($state['is_root']);
        $created = [];
        $err     = '';
        $code    = 0;

        foreach ($targets as $t) {
            $abs      = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $existing = Agora_State_Store::statInode($state, $abs, $clientIp, true);
            if ($existing !== null) {
                if (!Agora_Sandbox_Axiom::isMountWritable($abs, $isRoot)) {
                    $err .= "touch: cannot touch '{$t}': Read-only file system\n";
                    $code = 1;
                    continue;
                }
                if (isset($state['files'][$abs])) {
                    $state['files'][$abs]['mtime'] = gmdate('M d H:i');
                }
                continue;
            }
            $w = Agora_State_Store::writeInode($state, $abs, '', false, $clientIp);
            if (!$w['ok']) {
                $err .= "touch: cannot touch '{$t}': {$w['error']}\n";
                $code = 1;
            } else {
                $created[] = $abs;
            }
        }
        return self::ok('', $err, $code, $created);
    }

    protected static function opMkdir(array &$state, array $argv, string $clientIp): array
    {
        $parents = false;
        $targets = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a === '-p' || $a === '--parents' || ($a !== '' && $a[0] === '-' && strpos($a, 'p') !== false)) {
                $parents = true;
            } elseif ($a === '' || $a[0] !== '-') {
                $targets[] = $a;
            }
        }
        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $err    = '';
        $code   = 0;

        foreach ($targets as $t) {
            $abs = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $res = Agora_State_Store::mkdirInode($state, $abs, $parents, $clientIp);
            if (!$res['ok']) {
                $err .= "mkdir: cannot create directory '{$t}': {$res['error']}\n";
                $code = 1;
            }
        }
        return self::ok('', $err, $code);
    }

    protected static function opRm(array &$state, array $argv, string $clientIp): array
    {
        $rec     = false;
        $force   = false;
        $targets = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (stripos($a, 'r') !== false) {
                    $rec = true;
                }
                if (strpos($a, 'f') !== false) {
                    $force = true;
                }
            } else {
                $targets[] = $a;
            }
        }
        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $err    = '';
        $code   = 0;

        foreach ($targets as $t) {
            $abs = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $res = Agora_State_Store::deleteInode($state, $abs, $rec, $force, $clientIp);
            if (!$res['ok']) {
                $err .= "rm: cannot remove '{$t}': {$res['error']}\n";
                $code = 1;
            }
        }
        return self::ok('', $err, $code);
    }

    protected static function opCp(array &$state, array $argv, string $clientIp): array
    {
        $operands = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '' || $a[0] !== '-'));
        if (count($operands) < 2) {
            return self::ok('', "cp: missing destination file operand\n", 1);
        }
        $cwd     = (string)($state['cwd'] ?? '/');
        $isRoot  = !empty($state['is_root']);
        $srcRaw  = $operands[0];
        $dstRaw  = $operands[1];
        $srcAbs  = Agora_State_Store::resolvePath($srcRaw, $cwd, $isRoot);
        $dstAbs  = Agora_State_Store::resolvePath($dstRaw, $cwd, $isRoot);

        $srcRead = Agora_State_Store::readInode($state, $srcAbs, $clientIp);
        if (!$srcRead['ok']) {
            return self::ok('', "cp: cannot open '{$srcRaw}' for reading: {$srcRead['error']}\n", 1);
        }
        $dstInode = Agora_State_Store::statInode($state, $dstAbs, $clientIp, true);
        if ($dstInode !== null && ($dstInode['type'] ?? '') === 'dir') {
            $dstAbs = rtrim($dstAbs, '/') . '/' . basename($srcAbs);
        }
        $srcInode = Agora_State_Store::statInode($state, $srcAbs, $clientIp, true);
        $w = Agora_State_Store::writeInode($state, $dstAbs, (string)$srcRead['content'], false, $clientIp, $srcInode['perms'] ?? '-rw-r--r--');
        if (!$w['ok']) {
            return self::ok('', "cp: cannot create regular file '{$dstRaw}': {$w['error']}\n", 1);
        }
        return self::ok('', '', 0, [$dstAbs]);
    }

    protected static function opMv(array &$state, array $argv, string $clientIp): array
    {
        $operands = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '' || $a[0] !== '-'));
        if (count($operands) < 2) {
            return self::ok('', "mv: missing destination file operand\n", 1);
        }
        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $srcAbs = Agora_State_Store::resolvePath($operands[0], $cwd, $isRoot);
        if (!Agora_Sandbox_Axiom::isMountWritable($srcAbs, $isRoot)) {
            return self::ok('', "mv: cannot move '{$operands[0]}': Read-only file system\n", 1);
        }
        $cpRes = self::opCp($state, $argv, $clientIp);
        if ($cpRes['exit_code'] !== 0) {
            return self::ok('', str_replace('cp:', 'mv:', $cpRes['stderr']), 1);
        }
        Agora_State_Store::deleteInode($state, $srcAbs, false, true, $clientIp);
        return $cpRes;
    }

    protected static function opChmod(array &$state, array $argv, string $clientIp): array
    {
        $args = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a !== '-R' && $a !== '-f' && $a !== '-v'));
        if (count($args) < 2) {
            return self::ok('', "chmod: missing operand\n", 1);
        }
        $mode   = $args[0];
        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $err    = '';
        $code   = 0;

        foreach (array_slice($args, 1) as $t) {
            $abs = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $inode = Agora_State_Store::statInode($state, $abs, $clientIp, true);
            if ($inode === null) {
                $err .= "chmod: cannot access '{$t}': No such file or directory\n";
                $code = 1;
                continue;
            }
            if (!Agora_Sandbox_Axiom::isMountWritable($abs, $isRoot)) {
                $err .= "chmod: changing permissions of '{$t}': Read-only file system\n";
                $code = 1;
                continue;
            }
            $newPerms = self::applyChmodMode((string)($inode['perms'] ?? '-rw-r--r--'), $mode);
            if (isset($state['files'][$abs])) {
                $state['files'][$abs]['perms'] = $newPerms;
            } elseif (isset($state['dirs'][$abs])) {
                $state['dirs'][$abs]['perms'] = $newPerms;
            }
        }
        return self::ok('', $err, $code);
    }

    protected static function applyChmodMode(string $currentPerms, string $mode): string
    {
        $prefix = $currentPerms[0] ?? '-';
        if (preg_match('/^[0-7]{3,4}$/', $mode)) {
            $oct = substr($mode, -3);
            $map = ['0' => '---', '1' => '--x', '2' => '-w-', '3' => '-wx', '4' => 'r--', '5' => 'r-x', '6' => 'rw-', '7' => 'rwx'];
            return $prefix . $map[$oct[0]] . $map[$oct[1]] . $map[$oct[2]];
        }
        $chars = str_split(str_pad($currentPerms, 10, '-'));
        if (strpos($mode, '+x') !== false) {
            $chars[3] = 'x';
            $chars[6] = 'x';
            $chars[9] = 'x';
        } elseif (strpos($mode, '-x') !== false) {
            $chars[3] = '-';
            $chars[6] = '-';
            $chars[9] = '-';
        }
        if (strpos($mode, '+w') !== false) {
            $chars[2] = 'w';
        } elseif (strpos($mode, '-w') !== false) {
            $chars[2] = '-';
            $chars[5] = '-';
            $chars[8] = '-';
        }
        if (strpos($mode, '+r') !== false) {
            $chars[1] = 'r';
            $chars[4] = 'r';
            $chars[7] = 'r';
        }
        return implode('', $chars);
    }

    protected static function opLn(array &$state, array $argv, string $clientIp): array
    {
        $sym      = false;
        $operands = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-') {
                if (strpos($a, 's') !== false) {
                    $sym = true;
                }
            } else {
                $operands[] = $a;
            }
        }
        if (count($operands) < 2) {
            return self::ok('', "ln: missing file operand\n", 1);
        }
        $cwd    = (string)($state['cwd'] ?? '/');
        $isRoot = !empty($state['is_root']);
        $dstAbs = Agora_State_Store::resolvePath($operands[1], $cwd, $isRoot);
        if (!Agora_Sandbox_Axiom::isMountWritable($dstAbs, $isRoot)) {
            return self::ok('', "ln: failed to create link '{$operands[1]}': Read-only file system\n", 1);
        }
        if ($sym) {
            $user = $isRoot ? 'root' : 'www-data';
            $state['files'][$dstAbs] = [
                'type'    => 'symlink',
                'target'  => $operands[0],
                'perms'   => 'lrwxrwxrwx',
                'owner'   => $user,
                'group'   => $user,
                'size'    => strlen($operands[0]),
                'mtime'   => gmdate('M d H:i'),
                'content' => '',
            ];
            return self::ok('', '', 0, [$dstAbs]);
        }
        return self::opCp($state, ['cp', $operands[0], $operands[1]], $clientIp);
    }

    protected static function opChattr(array &$state): array
    {
        if (empty($state['is_root'])) {
            return self::ok('', "chattr: Operation not permitted while setting flags\n", 1);
        }
        return self::ok();
    }

    // -------------------------------------------------------------------------
    // Composable Stream-Filter Operators (cat, head, tail, grep, wc, cut, tr, sort, uniq, sed, awk, base64, od, xxd)
    // -------------------------------------------------------------------------

    /**
     * Shared helper: reads input stream from file operands (if given) or stdin.
     */
    protected static function collectStreamInputs(
        string $tool,
        array &$state,
        string $stdin,
        array $fileArgs,
        string $clientIp
    ): array {
        if (empty($fileArgs)) {
            return ['chunks' => [['label' => '(standard input)', 'content' => $stdin]], 'stderr' => '', 'code' => 0, 'behaviors' => []];
        }
        $cwd       = (string)($state['cwd'] ?? '/');
        $isRoot    = !empty($state['is_root']);
        $chunks    = [];
        $stderr    = '';
        $code      = 0;
        $behaviors = [];

        foreach ($fileArgs as $raw) {
            if ($raw === '-') {
                $chunks[] = ['label' => '(standard input)', 'content' => $stdin];
                continue;
            }
            $abs = Agora_State_Store::resolvePath($raw, $cwd, $isRoot);
            if ($abs === '/proc/cpuinfo' || $abs === '/proc/meminfo') {
                $behaviors[] = 'spec_check';
            }
            $r = Agora_State_Store::readInode($state, $abs, $clientIp);
            if (!$r['ok']) {
                $stderr .= "{$tool}: {$raw}: {$r['error']}\n";
                $code = ($tool === 'grep') ? 2 : 1;
                continue;
            }
            $content = (string)$r['content'];
            if ($content !== '' && substr($content, -1) !== "\n" && strpos($abs, '/proc/') === 0) {
                $content .= "\n";
            }
            $chunks[] = ['label' => $raw, 'content' => $content];
        }
        return ['chunks' => $chunks, 'stderr' => $stderr, 'code' => $code, 'behaviors' => $behaviors];
    }

    protected static function opCat(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $numberLines = false;
        $files       = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strpos($a, 'n') !== false) {
                    $numberLines = true;
                }
            } else {
                $files[] = $a;
            }
        }

        $in  = self::collectStreamInputs('cat', $state, $stdin, $files, $clientIp);
        $out = '';
        $ln  = 1;

        foreach ($in['chunks'] as $chunk) {
            $c = (string)$chunk['content'];
            // Preserve legacy trailing newline for synthetic static files without altering exact user-written /tmp files
            $absCheck = ($chunk['label'] !== '(standard input)')
                ? Agora_State_Store::resolvePath($chunk['label'], (string)($state['cwd'] ?? '/'), !empty($state['is_root']))
                : '';
            if ($absCheck !== '' && !isset($state['files'][$absCheck]) && $c !== '' && substr($c, -1) !== "\n") {
                $c .= "\n";
            }

            if (!$numberLines) {
                $out .= $c;
            } else {
                if ($c === '') {
                    continue;
                }
                $hasTrail = substr($c, -1) === "\n";
                $lines    = explode("\n", $hasTrail ? substr($c, 0, -1) : $c);
                foreach ($lines as $idx => $line) {
                    $isLast = ($idx === count($lines) - 1);
                    $out .= sprintf("%6d\t%s%s", $ln++, $line, (!$isLast || $hasTrail) ? "\n" : '');
                }
            }
        }
        return self::ok($out, $in['stderr'], $in['code'], [], [], $in['behaviors']);
    }

    protected static function opHeadTail(array &$state, string $stdin, array $argv, string $clientIp, bool $isHead): array
    {
        $tool      = $isHead ? 'head' : 'tail';
        $lineLimit = 10;
        $byteLimit = null;
        $fromStart = false;
        $files     = [];
        $n         = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-n' && isset($argv[$i + 1])) {
                $val = $argv[++$i];
                if (!$isHead && isset($val[0]) && $val[0] === '+') {
                    $fromStart = true;
                    $lineLimit = max(1, (int)substr($val, 1));
                } else {
                    $lineLimit = abs((int)$val);
                }
            } elseif ($a === '-c' && isset($argv[$i + 1])) {
                $byteLimit = max(0, (int)$argv[++$i]);
            } elseif (preg_match('/^-(\d+)$/', $a, $m)) {
                $lineLimit = (int)$m[1];
            } elseif (preg_match('/^-n(\d+)$/', $a, $m)) {
                $lineLimit = (int)$m[1];
            } elseif (preg_match('/^-c(\d+)$/', $a, $m)) {
                $byteLimit = (int)$m[1];
            } elseif ($a === '-' || $a === '' || $a[0] !== '-') {
                $files[] = $a;
            }
        }

        $in  = self::collectStreamInputs($tool, $state, $stdin, $files, $clientIp);
        $out = '';
        foreach ($in['chunks'] as $chunk) {
            $c = (string)$chunk['content'];
            if ($c === '') {
                continue;
            }
            if ($byteLimit !== null) {
                $out .= $isHead ? substr($c, 0, $byteLimit) : ($byteLimit === 0 ? '' : substr($c, -$byteLimit));
                continue;
            }
            $hasTrail = substr($c, -1) === "\n";
            $lines    = explode("\n", $hasTrail ? substr($c, 0, -1) : $c);
            if ($isHead) {
                $slice = array_slice($lines, 0, $lineLimit);
            } elseif ($fromStart) {
                $slice = array_slice($lines, max(0, $lineLimit - 1));
            } else {
                $slice = $lineLimit === 0 ? [] : array_slice($lines, -$lineLimit);
            }
            if (!empty($slice)) {
                $out .= implode("\n", $slice) . "\n";
            }
        }
        return self::ok($out, $in['stderr'], $in['code'], [], [], $in['behaviors']);
    }

    protected static function opGrep(string $invokedAs, array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $ignoreCase = false;
        $invert     = false;
        $lineNums   = false;
        $countOnly  = false;
        $onlyMatch  = false;
        $quiet      = false;
        $filesOnly  = false;
        $fixed      = (basename($invokedAs) === 'fgrep');
        $wordMatch  = false;
        $maxCount   = null;
        $patterns   = [];
        $operands   = [];

        $n = count($argv);
        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-e' && isset($argv[$i + 1])) {
                $patterns[] = (string)$argv[++$i];
                continue;
            }
            if ($a === '-m' && isset($argv[$i + 1])) {
                $maxCount = max(1, (int)$argv[++$i]);
                continue;
            }
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strncmp($a, '--', 2) === 0) {
                    if ($a === '--ignore-case') $ignoreCase = true;
                    elseif ($a === '--invert-match') $invert = true;
                    elseif ($a === '--line-number') $lineNums = true;
                    elseif ($a === '--count') $countOnly = true;
                    elseif ($a === '--only-matching') $onlyMatch = true;
                    elseif ($a === '--quiet' || $a === '--silent') $quiet = true;
                    elseif ($a === '--fixed-strings') $fixed = true;
                    continue;
                }
                $fl = substr($a, 1);
                for ($k = 0; $k < strlen($fl); $k++) {
                    switch ($fl[$k]) {
                        case 'i': $ignoreCase = true; break;
                        case 'v': $invert = true; break;
                        case 'n': $lineNums = true; break;
                        case 'c': $countOnly = true; break;
                        case 'o': $onlyMatch = true; break;
                        case 'q': $quiet = true; break;
                        case 'l': $filesOnly = true; break;
                        case 'F': $fixed = true; break;
                        case 'w': $wordMatch = true; break;
                    }
                }
                continue;
            }
            $operands[] = $a;
        }

        if (empty($patterns)) {
            if (empty($operands)) {
                return self::ok('', "Usage: grep [OPTION]... PATTERNS [FILE]...\n", 2);
            }
            $patterns[] = (string)array_shift($operands);
        }

        $regexParts = [];
        foreach ($patterns as $pat) {
            $p = $fixed ? preg_quote($pat, '/') : str_replace('/', '\/', $pat);
            if ($wordMatch) {
                $p = '\b(?:' . $p . ')\b';
            }
            $regexParts[] = $p;
        }
        $regex = '/' . implode('|', $regexParts) . '/u' . ($ignoreCase ? 'i' : '');
        if (@preg_match($regex, '') === false) {
            $regex = '/' . preg_quote($patterns[0], '/') . '/' . ($ignoreCase ? 'i' : '');
        }

        $in         = self::collectStreamInputs('grep', $state, $stdin, $operands, $clientIp);
        $multiFiles = count($operands) > 1;
        $out        = '';
        $anyMatched = false;

        foreach ($in['chunks'] as $chunk) {
            $c = (string)$chunk['content'];
            if ($c !== '' && substr($c, -1) === "\n") {
                $c = substr($c, 0, -1);
            }
            $lines      = ($c === '') ? [] : explode("\n", $c);
            $matchCount = 0;

            foreach ($lines as $idx => $line) {
                $has = (bool)preg_match($regex, $line);
                if ($invert) {
                    $has = !$has;
                }
                if (!$has) {
                    continue;
                }
                $anyMatched = true;
                $matchCount++;
                if ($quiet) {
                    return self::ok('', '', 0, [], [], $in['behaviors']);
                }
                if ($filesOnly) {
                    $out .= $chunk['label'] . "\n";
                    break;
                }
                if ($countOnly) {
                    continue;
                }

                $prefix = '';
                if ($multiFiles) {
                    $prefix .= $chunk['label'] . ':';
                }
                if ($lineNums) {
                    $prefix .= ($idx + 1) . ':';
                }

                if ($onlyMatch && !$invert) {
                    if (preg_match_all($regex, $line, $om)) {
                        foreach ($om[0] as $piece) {
                            $out .= $prefix . $piece . "\n";
                        }
                    }
                } else {
                    $out .= $prefix . $line . "\n";
                }

                if ($maxCount !== null && $matchCount >= $maxCount) {
                    break;
                }
            }

            if ($countOnly && !$quiet && !$filesOnly) {
                $out .= ($multiFiles ? ($chunk['label'] . ':') : '') . $matchCount . "\n";
            }
        }

        if ($in['code'] === 2 && !$quiet) {
            return self::ok($out, $in['stderr'], 2, [], [], $in['behaviors']);
        }
        return self::ok($quiet ? '' : $out, $in['stderr'], $anyMatched ? 0 : 1, [], [], $in['behaviors']);
    }

    protected static function opWc(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $wantL = false;
        $wantW = false;
        $wantC = false;
        $files = [];

        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strpos($a, 'l') !== false) $wantL = true;
                if (strpos($a, 'w') !== false) $wantW = true;
                if (strpos($a, 'c') !== false || strpos($a, 'm') !== false) $wantC = true;
            } else {
                $files[] = $a;
            }
        }
        if (!$wantL && !$wantW && !$wantC) {
            $wantL = $wantW = $wantC = true;
        }

        $in  = self::collectStreamInputs('wc', $state, $stdin, $files, $clientIp);
        $out = '';
        $flagCount = ($wantL ? 1 : 0) + ($wantW ? 1 : 0) + ($wantC ? 1 : 0);

        foreach ($in['chunks'] as $chunk) {
            $c     = (string)$chunk['content'];
            $lines = substr_count($c, "\n");
            $words = preg_match_all('/\S+/', $c);
            $bytes = strlen($c);

            $cols = [];
            if ($wantL) $cols[] = (string)$lines;
            if ($wantW) $cols[] = (string)$words;
            if ($wantC) $cols[] = (string)$bytes;

            $hasFileLabel = !empty($files);
            if ($flagCount === 1 && !$hasFileLabel) {
                $out .= $cols[0] . "\n";
            } else {
                $row = implode(' ', array_map(static fn(string $v): string => sprintf('%7s', $v), $cols));
                if ($hasFileLabel) {
                    $row .= ' ' . $chunk['label'];
                }
                $out .= ltrim($row) . "\n";
            }
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opCut(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $delim  = "\t";
        $fields = null;
        $chars  = null;
        $files  = [];
        $n      = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-d' && isset($argv[$i + 1])) {
                $delim = (string)$argv[++$i];
            } elseif (strncmp($a, '-d', 2) === 0 && strlen($a) > 2) {
                $delim = substr($a, 2);
            } elseif ($a === '-f' && isset($argv[$i + 1])) {
                $fields = (string)$argv[++$i];
            } elseif (strncmp($a, '-f', 2) === 0 && strlen($a) > 2) {
                $fields = substr($a, 2);
            } elseif ($a === '-c' && isset($argv[$i + 1])) {
                $chars = (string)$argv[++$i];
            } elseif (strncmp($a, '-c', 2) === 0 && strlen($a) > 2) {
                $chars = substr($a, 2);
            } elseif ($a === '-' || $a === '' || $a[0] !== '-') {
                $files[] = $a;
            }
        }

        $in  = self::collectStreamInputs('cut', $state, $stdin, $files, $clientIp);
        $out = '';
        foreach ($in['chunks'] as $chunk) {
            $c = rtrim((string)$chunk['content'], "\n");
            if ($c === '') {
                continue;
            }
            foreach (explode("\n", $c) as $line) {
                if ($chars !== null) {
                    $idxs = self::parseRangeSpec($chars, strlen($line));
                    $buf  = '';
                    foreach ($idxs as $idx1) {
                        if ($idx1 >= 1 && $idx1 <= strlen($line)) {
                            $buf .= $line[$idx1 - 1];
                        }
                    }
                    $out .= $buf . "\n";
                } elseif ($fields !== null) {
                    if ($delim === '' || strpos($line, $delim) === false) {
                        $out .= $line . "\n";
                        continue;
                    }
                    $parts = explode($delim, $line);
                    $idxs  = self::parseRangeSpec($fields, count($parts));
                    $sel   = [];
                    foreach ($idxs as $idx1) {
                        if ($idx1 >= 1 && $idx1 <= count($parts)) {
                            $sel[] = $parts[$idx1 - 1];
                        }
                    }
                    $out .= implode($delim, $sel) . "\n";
                }
            }
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function parseRangeSpec(string $spec, int $maxLen): array
    {
        $res = [];
        foreach (explode(',', $spec) as $part) {
            if (strpos($part, '-') !== false) {
                [$s, $e] = explode('-', $part, 2);
                $start = ($s === '') ? 1 : max(1, (int)$s);
                $end   = ($e === '') ? $maxLen : min($maxLen, (int)$e);
                for ($k = $start; $k <= $end; $k++) {
                    $res[] = $k;
                }
            } elseif (is_numeric($part)) {
                $res[] = (int)$part;
            }
        }
        return $res;
    }

    protected static function opTr(string $stdin, array $argv): array
    {
        $delete  = false;
        $squeeze = false;
        $sets    = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && strlen($a) > 1) {
                if (strpos($a, 'd') !== false) $delete = true;
                if (strpos($a, 's') !== false) $squeeze = true;
            } else {
                $sets[] = self::expandTrSet($a);
            }
        }
        if (empty($sets)) {
            return self::ok($stdin);
        }
        $out = $stdin;
        if ($delete) {
            $chars = array_unique(str_split($sets[0]));
            $out   = str_replace($chars, '', $out);
        } elseif (count($sets) >= 2) {
            $s1 = $sets[0];
            $s2 = $sets[1];
            if ($s2 !== '' && strlen($s2) < strlen($s1)) {
                $s2 = str_pad($s2, strlen($s1), substr($s2, -1));
            }
            $out = strtr($out, $s1, $s2);
        }
        if ($squeeze && !empty($sets)) {
            $sqSet = $sets[count($sets) - 1];
            if ($sqSet !== '') {
                $quoted = preg_quote($sqSet, '/');
                $out    = (string)preg_replace('/([' . $quoted . '])\1+/', '$1', $out);
            }
        }
        return self::ok($out);
    }

    protected static function expandTrSet(string $raw): string
    {
        $s = strtr($raw, [
            '[:lower:]' => 'abcdefghijklmnopqrstuvwxyz',
            '[:upper:]' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
            '[:digit:]' => '0123456789',
            '[:alnum:]' => 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
            '[:space:]' => " \t\n\r\v\f",
            '\n'        => "\n",
            '\r'        => "\r",
            '\t'        => "\t",
        ]);
        return (string)preg_replace_callback('/(.)-(.)/s', static function (array $m): string {
            $a = ord($m[1]);
            $b = ord($m[2]);
            if ($a > $b) {
                return $m[0];
            }
            $buf = '';
            for ($c = $a; $c <= $b; $c++) {
                $buf .= chr($c);
            }
            return $buf;
        }, $s);
    }

    protected static function opSort(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $rev     = false;
        $numeric = false;
        $unique  = false;
        $files   = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strpos($a, 'r') !== false) $rev = true;
                if (strpos($a, 'n') !== false) $numeric = true;
                if (strpos($a, 'u') !== false) $unique = true;
            } else {
                $files[] = $a;
            }
        }
        $in    = self::collectStreamInputs('sort', $state, $stdin, $files, $clientIp);
        $lines = [];
        foreach ($in['chunks'] as $chunk) {
            $c = rtrim((string)$chunk['content'], "\n");
            if ($c !== '') {
                $lines = array_merge($lines, explode("\n", $c));
            }
        }
        sort($lines, $numeric ? SORT_NUMERIC : SORT_STRING);
        if ($unique) {
            $lines = array_values(array_unique($lines));
        }
        if ($rev) {
            $lines = array_reverse($lines);
        }
        $out = empty($lines) ? '' : (implode("\n", $lines) . "\n");
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opUniq(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $countMode = false;
        $onlyDup   = false;
        $onlyUniq  = false;
        $ignCase   = false;
        $files     = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strpos($a, 'c') !== false) $countMode = true;
                if (strpos($a, 'd') !== false) $onlyDup = true;
                if (strpos($a, 'u') !== false) $onlyUniq = true;
                if (strpos($a, 'i') !== false) $ignCase = true;
            } else {
                $files[] = $a;
            }
        }
        $in = self::collectStreamInputs('uniq', $state, $stdin, $files, $clientIp);
        $c  = '';
        foreach ($in['chunks'] as $chunk) {
            $c .= (string)$chunk['content'];
        }
        $c = rtrim($c, "\n");
        if ($c === '') {
            return self::ok('', $in['stderr'], $in['code']);
        }
        $lines = explode("\n", $c);
        $runs  = [];
        foreach ($lines as $ln) {
            $cmp = $ignCase ? strtolower($ln) : $ln;
            if (!empty($runs) && $runs[count($runs) - 1]['cmp'] === $cmp) {
                $runs[count($runs) - 1]['count']++;
            } else {
                $runs[] = ['line' => $ln, 'cmp' => $cmp, 'count' => 1];
            }
        }
        $out = '';
        foreach ($runs as $r) {
            if ($onlyDup && $r['count'] < 2) continue;
            if ($onlyUniq && $r['count'] !== 1) continue;
            $out .= ($countMode ? sprintf("%7d %s\n", $r['count'], $r['line']) : ($r['line'] . "\n"));
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opSed(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $quiet   = false;
        $inPlace = false;
        $scripts = [];
        $files   = [];
        $n       = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-e' && isset($argv[$i + 1])) {
                $scripts[] = (string)$argv[++$i];
            } elseif ($a !== '' && $a[0] === '-' && $a !== '-') {
                if (strpos($a, 'n') !== false) $quiet = true;
                if (strpos($a, 'i') !== false) $inPlace = true;
            } else {
                if (empty($scripts)) {
                    $scripts[] = $a;
                } else {
                    $files[] = $a;
                }
            }
        }
        if (empty($scripts)) {
            return self::ok($stdin);
        }

        $in  = self::collectStreamInputs('sed', $state, $stdin, $files, $clientIp);
        $out = '';
        foreach ($in['chunks'] as $chunk) {
            $c        = (string)$chunk['content'];
            $hasTrail = substr($c, -1) === "\n";
            $lines    = ($c === '') ? [] : explode("\n", $hasTrail ? substr($c, 0, -1) : $c);
            $resLines = [];

            foreach ($lines as $idx => $line) {
                $lineNo  = $idx + 1;
                $deleted = false;
                $printed = false;

                foreach ($scripts as $scBlock) {
                    foreach (explode(';', $scBlock) as $sc) {
                        $sc = trim($sc);
                        if ($sc === '') continue;

                        if (preg_match('/^(\d+)p$/', $sc, $m)) {
                            if ($lineNo === (int)$m[1]) {
                                $resLines[] = $line;
                                $printed = true;
                            }
                            continue;
                        }
                        if (preg_match('/^(\d+),(\d+)p$/', $sc, $m)) {
                            if ($lineNo >= (int)$m[1] && $lineNo <= (int)$m[2]) {
                                $resLines[] = $line;
                                $printed = true;
                            }
                            continue;
                        }
                        if (preg_match('/^(\d+)d$/', $sc, $m)) {
                            if ($lineNo === (int)$m[1]) {
                                $deleted = true;
                            }
                            continue;
                        }
                        if (preg_match('/^\/(.+)\/([dp])$/', $sc, $m)) {
                            if (@preg_match('/' . $m[1] . '/', $line)) {
                                if ($m[2] === 'd') {
                                    $deleted = true;
                                } else {
                                    $resLines[] = $line;
                                    $printed = true;
                                }
                            }
                            continue;
                        }
                        if ($sc[0] === 's' && strlen($sc) >= 4) {
                            $d = $sc[1];
                            $parts = explode($d, substr($sc, 2));
                            if (count($parts) >= 2) {
                                $pat   = $parts[0];
                                $repl  = strtr($parts[1], ['\n' => "\n", '\t' => "\t"]);
                                $flags = $parts[2] ?? '';
                                $pMods = (strpos($flags, 'i') !== false) ? 'i' : '';
                                $limit = (strpos($flags, 'g') !== false) ? -1 : 1;
                                $rx    = "\x01" . str_replace("\x01", "\\\x01", $pat) . "\x01" . $pMods;
                                $newL  = @preg_replace($rx, $repl, $line, $limit, $cnt);
                                if ($newL !== null) {
                                    $line = $newL;
                                    if ($cnt > 0 && strpos($flags, 'p') !== false && $quiet) {
                                        $resLines[] = $line;
                                        $printed = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if (!$deleted && !$quiet && !$printed) {
                    $resLines[] = $line;
                }
            }

            $chunkOut = empty($resLines) ? '' : (implode("\n", $resLines) . "\n");
            if ($inPlace && $chunk['label'] !== '(standard input)') {
                $abs = Agora_State_Store::resolvePath($chunk['label'], (string)($state['cwd'] ?? '/'), !empty($state['is_root']));
                $w   = Agora_State_Store::writeInode($state, $abs, $chunkOut, false, $clientIp);
                if (!$w['ok']) {
                    return self::ok('', "sed: couldn't open temporary file: {$w['error']}\n", 4);
                }
            } else {
                $out .= $chunkOut;
            }
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opAwk(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $sep     = null;
        $program = null;
        $files   = [];
        $n       = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-F' && isset($argv[$i + 1])) {
                $sep = (string)$argv[++$i];
            } elseif (strncmp($a, '-F', 2) === 0 && strlen($a) > 2) {
                $sep = substr($a, 2);
            } elseif ($a !== '' && $a[0] === '-' && $a !== '-') {
                continue;
            } elseif ($program === null) {
                $program = $a;
            } else {
                $files[] = $a;
            }
        }
        if ($program === null) {
            return self::ok();
        }

        $filterRegex = null;
        $fieldCond   = null;
        $action      = trim($program);
        if (preg_match('/^\/([^\/]+)\/\s*(?:\{(.*)\})?$/s', $action, $m)) {
            $filterRegex = '/' . $m[1] . '/';
            $action      = isset($m[2]) && trim($m[2]) !== '' ? trim($m[2]) : 'print $0';
        } elseif (preg_match('/^\$(\d+)\s*(==|!=|~)\s*["\'\/]?([^"\'\/]+)["\'\/]?\s*(?:\{(.*)\})?$/s', $action, $cm)) {
            $fieldCond = ['idx' => (int)$cm[1], 'op' => $cm[2], 'val' => $cm[3]];
            $action    = isset($cm[4]) && trim($cm[4]) !== '' ? trim($cm[4]) : 'print $0';
        } elseif (preg_match('/^\{(.*)\}$/s', $action, $m2)) {
            $action = trim($m2[1]);
        }

        $in  = self::collectStreamInputs('awk', $state, $stdin, $files, $clientIp);
        $out = '';
        $nr  = 0;

        foreach ($in['chunks'] as $chunk) {
            $c = rtrim((string)$chunk['content'], "\n");
            if ($c === '') continue;
            foreach (explode("\n", $c) as $line) {
                $nr++;
                if ($filterRegex !== null && !@preg_match($filterRegex, $line)) {
                    continue;
                }
                $cols = ($sep === null)
                    ? (preg_split('/\s+/', trim($line)) ?: [])
                    : explode($sep, $line);

                if ($fieldCond !== null) {
                    $fVal = ($fieldCond['idx'] === 0) ? $line : ($cols[$fieldCond['idx'] - 1] ?? '');
                    $ok   = match ($fieldCond['op']) {
                        '==' => $fVal === $fieldCond['val'],
                        '!=' => $fVal !== $fieldCond['val'],
                        '~'  => (bool)@preg_match('/' . $fieldCond['val'] . '/', $fVal),
                        default => false,
                    };
                    if (!$ok) continue;
                }

                if (preg_match('/^print(?:\s+(.*))?$/', $action, $pm)) {
                    $expr = isset($pm[1]) && trim($pm[1]) !== '' ? trim($pm[1]) : '$0';
                    $pieces = preg_split('/\s*,\s*/', $expr) ?: [$expr];
                    $rendered = [];
                    foreach ($pieces as $p) {
                        $p = trim($p);
                        if ($p === '$0') {
                            $rendered[] = $line;
                        } elseif ($p === '$NF') {
                            $rendered[] = !empty($cols) ? $cols[count($cols) - 1] : '';
                        } elseif ($p === 'NR') {
                            $rendered[] = (string)$nr;
                        } elseif ($p === 'NF') {
                            $rendered[] = (string)count($cols);
                        } elseif (preg_match('/^\$(\d+)$/', $p, $fm)) {
                            $idx1 = (int)$fm[1];
                            $rendered[] = ($idx1 >= 1 && $idx1 <= count($cols)) ? $cols[$idx1 - 1] : '';
                        } else {
                            $rendered[] = trim($p, "\"'");
                        }
                    }
                    $out .= implode(' ', $rendered) . "\n";
                }
            }
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opBase64(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $decode = false;
        $wrap   = 76;
        $files  = [];
        $n      = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-d' || $a === '--decode' || $a === '-D') {
                $decode = true;
            } elseif ($a === '-w' && isset($argv[$i + 1])) {
                $wrap = max(0, (int)$argv[++$i]);
            } elseif (preg_match('/^-w(\d+)$/', $a, $m)) {
                $wrap = (int)$m[1];
            } elseif ($a === '-' || $a === '' || $a[0] !== '-') {
                $files[] = $a;
            }
        }

        $in  = self::collectStreamInputs('base64', $state, $stdin, $files, $clientIp);
        $raw = '';
        foreach ($in['chunks'] as $chunk) {
            $raw .= (string)$chunk['content'];
        }
        if ($in['code'] !== 0 && empty($in['chunks'])) {
            return self::ok('', $in['stderr'], 1);
        }

        if ($decode) {
            $clean = (string)preg_replace('/\s+/', '', $raw);
            $dec   = base64_decode($clean, true);
            if ($dec === false) {
                return self::ok('', "base64: invalid input\n", 1);
            }
            return self::ok($dec, $in['stderr'], $in['code']);
        }

        $enc = base64_encode($raw);
        if ($enc === '') {
            return self::ok('', $in['stderr'], $in['code']);
        }
        $out = ($wrap > 0) ? (chunk_split($enc, $wrap, "\n")) : ($enc . "\n");
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opOd(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $noAddr  = false;
        $mode    = 'oct'; // 'hex1' | 'char' | 'oct'
        $files   = [];
        $n       = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if ($a === '-An' || ($a === '-A' && ($argv[$i + 1] ?? '') === 'n')) {
                $noAddr = true;
                if ($a === '-A') $i++;
            } elseif ($a === '-c' || $a === '-tc') {
                $mode = 'char';
            } elseif ($a === '-x' || $a === '-tx1' || ($a === '-t' && strpos($argv[$i + 1] ?? '', 'x') === 0)) {
                $mode = 'hex1';
                if ($a === '-t') $i++;
            } elseif ($a === '-' || $a === '' || $a[0] !== '-') {
                $files[] = $a;
            }
        }

        $in  = self::collectStreamInputs('od', $state, $stdin, $files, $clientIp);
        $raw = '';
        foreach ($in['chunks'] as $chunk) {
            $raw .= (string)$chunk['content'];
        }
        $len = strlen($raw);
        $out = '';
        for ($off = 0; $off < $len; $off += 16) {
            $slice = substr($raw, $off, 16);
            $cells = [];
            for ($j = 0; $j < strlen($slice); $j++) {
                $b = ord($slice[$j]);
                if ($mode === 'hex1') {
                    $cells[] = sprintf('%02x', $b);
                } elseif ($mode === 'char') {
                    $cells[] = match ($b) {
                        10      => '\n',
                        13      => '\r',
                        9       => '\t',
                        0       => '\0',
                        default => ($b >= 32 && $b <= 126) ? (' ' . chr($b)) : sprintf('%03o', $b),
                    };
                } else {
                    $cells[] = sprintf('%03o', $b);
                }
            }
            $prefix = $noAddr ? ' ' : sprintf('%07o ', $off);
            $out .= $prefix . implode(' ', $cells) . "\n";
        }
        if (!$noAddr) {
            $out .= sprintf("%07o\n", $len);
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opXxd(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $plain   = in_array('-p', $argv, true) || in_array('-ps', $argv, true);
        $reverse = in_array('-r', $argv, true);
        $files   = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '-' || $a === '' || $a[0] !== '-'));

        $in  = self::collectStreamInputs('xxd', $state, $stdin, $files, $clientIp);
        $raw = '';
        foreach ($in['chunks'] as $chunk) {
            $raw .= (string)$chunk['content'];
        }
        if ($reverse) {
            $hex = (string)preg_replace('/[^0-9a-fA-F]/', '', $raw);
            if (strlen($hex) % 2 === 1) {
                $hex .= '0';
            }
            return self::ok((string)hex2bin($hex), $in['stderr'], $in['code']);
        }
        if ($plain) {
            return self::ok(bin2hex($raw) . ($raw !== '' ? "\n" : ''), $in['stderr'], $in['code']);
        }
        $len = strlen($raw);
        $out = '';
        for ($off = 0; $off < $len; $off += 16) {
            $slice = substr($raw, $off, 16);
            $hexGroups = [];
            $ascii = '';
            for ($j = 0; $j < 16; $j += 2) {
                if ($j < strlen($slice)) {
                    $part = sprintf('%02x', ord($slice[$j]));
                    $part .= (($j + 1) < strlen($slice)) ? sprintf('%02x', ord($slice[$j + 1])) : '  ';
                    $hexGroups[] = $part;
                } else {
                    $hexGroups[] = '    ';
                }
            }
            for ($j = 0; $j < strlen($slice); $j++) {
                $b = ord($slice[$j]);
                $ascii .= ($b >= 32 && $b <= 126) ? chr($b) : '.';
            }
            $out .= sprintf("%08x: %-39s  %s\n", $off, implode(' ', $hexGroups), $ascii);
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opRev(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $files = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '-' || $a === '' || $a[0] !== '-'));
        $in    = self::collectStreamInputs('rev', $state, $stdin, $files, $clientIp);
        $out   = '';
        foreach ($in['chunks'] as $chunk) {
            $c = (string)$chunk['content'];
            if ($c === '') continue;
            $hasTrail = substr($c, -1) === "\n";
            $lines    = explode("\n", $hasTrail ? substr($c, 0, -1) : $c);
            $revLines = array_map('strrev', $lines);
            $out .= implode("\n", $revLines) . ($hasTrail ? "\n" : '');
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opTee(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $append  = false;
        $targets = [];
        foreach (array_slice($argv, 1) as $a) {
            if ($a === '-a' || $a === '--append') {
                $append = true;
            } elseif ($a === '' || $a[0] !== '-') {
                $targets[] = $a;
            }
        }
        $cwd       = (string)($state['cwd'] ?? '/');
        $isRoot    = !empty($state['is_root']);
        $err       = '';
        $code      = 0;
        $created   = [];
        $behaviors = [];

        foreach ($targets as $t) {
            $abs = Agora_State_Store::resolvePath($t, $cwd, $isRoot);
            $w   = Agora_State_Store::writeInode($state, $abs, $stdin, $append, $clientIp);
            if (!$w['ok']) {
                $err .= "tee: {$t}: {$w['error']}\n";
                $code = 1;
            } else {
                $created[]   = $abs;
                $behaviors   = array_merge($behaviors, $w['behaviors'] ?? []);
            }
        }
        return self::ok($stdin, $err, $code, $created, [], $behaviors);
    }

    protected static function opStrings(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $files = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '-' || $a === '' || $a[0] !== '-'));
        $in    = self::collectStreamInputs('strings', $state, $stdin, $files, $clientIp);
        $out   = '';
        foreach ($in['chunks'] as $chunk) {
            if (preg_match_all('/[\x20-\x7E]{4,}/', (string)$chunk['content'], $m)) {
                $out .= implode("\n", $m[0]) . "\n";
            }
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opHashsum(string $invokedAs, array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $algo = match (basename($invokedAs)) {
            'sha256sum' => 'sha256',
            'sha1sum'   => 'sha1',
            default     => 'md5',
        };
        $files = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '-' || $a === '' || $a[0] !== '-'));
        $in    = self::collectStreamInputs(basename($invokedAs), $state, $stdin, $files, $clientIp);
        $out   = '';
        foreach ($in['chunks'] as $chunk) {
            $label = $chunk['label'] === '(standard input)' ? '-' : $chunk['label'];
            $out  .= hash($algo, (string)$chunk['content']) . "  {$label}\n";
        }
        return self::ok($out, $in['stderr'], $in['code']);
    }

    protected static function opXargs(array &$state, string $stdin, array $argv, string $clientIp, int $depth): array
    {
        $cmdArgs = array_values(array_filter(array_slice($argv, 1), static fn(string $a): bool => $a === '' || $a[0] !== '-'));
        if (empty($cmdArgs)) {
            $cmdArgs = ['echo'];
        }
        $items = preg_split('/\s+/', trim($stdin)) ?: [];
        $items = array_values(array_filter($items, static fn(string $s): bool => $s !== ''));
        if (empty($items)) {
            return self::ok();
        }
        return self::execute($state, '', array_merge($cmdArgs, $items), $clientIp, $depth + 1);
    }

    // -------------------------------------------------------------------------
    // System Metadata, Network, Downloaders & Service Toolchains
    // -------------------------------------------------------------------------

    protected static function opId(array $state, array $argv): array
    {
        $isRoot = !empty($state['is_root']);
        $uid    = $isRoot ? '0' : '33';
        $user   = $isRoot ? 'root' : 'www-data';
        if (in_array('-u', $argv, true)) {
            return self::ok((in_array('-n', $argv, true) ? $user : $uid) . "\n");
        }
        if (in_array('-un', $argv, true) || in_array('-nu', $argv, true)) {
            return self::ok($user . "\n");
        }
        if (in_array('-g', $argv, true) || in_array('-G', $argv, true)) {
            return self::ok((in_array('-n', $argv, true) ? $user : $uid) . "\n");
        }
        return self::ok("uid={$uid}({$user}) gid={$uid}({$user}) groups={$uid}({$user})\n");
    }

    protected static function opHostname(array $argv): array
    {
        if (in_array('-f', $argv, true) || in_array('--fqdn', $argv, true)) {
            return self::ok(Agora_Sandbox_Axiom::fqdn() . "\n");
        }
        if (in_array('-I', $argv, true) || in_array('-i', $argv, true)) {
            return self::ok(Agora_Sandbox_Axiom::getPublicEgressIp() . ' ' . Agora_Sandbox_Axiom::cfg('db_ip', '10.104.0.8') . "\n");
        }
        return self::ok(Agora_Sandbox_Axiom::hostname() . "\n");
    }

    protected static function opUname(array $argv): array
    {
        $flags = trim(implode(' ', array_slice($argv, 1)));
        $sigs  = [];
        if ($flags !== '') {
            $flagBody = str_replace(['-', ' '], '', $flags);
            if ($argv[1][0] !== '-' || preg_match('/[^asnrvmpio]/', $flagBody)) {
                $sigs[] = 'hallucinated_flag';
                return self::ok('', "uname: invalid option -- '{$flags}'\n", 1, [], [], ['spec_check'], $sigs);
            }
        }
        return self::ok(self::renderUname($flags) . "\n", '', 0, [], [], ['spec_check'], $sigs);
    }

    public static function renderUname(string $flags): string
    {
        $flags = trim($flags);
        if ($flags === '' || $flags === '-s') {
            return 'Linux';
        }
        if ($flags === '-m' || $flags === '-p' || $flags === '-i') {
            return 'x86_64';
        }
        if ($flags === '-r') {
            return Agora_Sandbox_Axiom::kernelRelease();
        }
        if ($flags === '-n') {
            return Agora_Sandbox_Axiom::hostname();
        }
        if ($flags === '-v') {
            return Agora_Sandbox_Axiom::kernelVersion();
        }
        if ($flags === '-o') {
            return 'GNU/Linux';
        }
        if (strpos($flags, 'a') !== false) {
            return 'Linux ' . Agora_Sandbox_Axiom::hostname() . ' ' . Agora_Sandbox_Axiom::kernelRelease() . ' ' . Agora_Sandbox_Axiom::kernelVersion() . ' x86_64 x86_64 x86_64 GNU/Linux';
        }
        $parts = [];
        if (strpos($flags, 's') !== false) $parts[] = 'Linux';
        if (strpos($flags, 'n') !== false) $parts[] = Agora_Sandbox_Axiom::hostname();
        if (strpos($flags, 'r') !== false) $parts[] = Agora_Sandbox_Axiom::kernelRelease();
        if (strpos($flags, 'v') !== false) $parts[] = Agora_Sandbox_Axiom::kernelVersion();
        if (strpos($flags, 'm') !== false) $parts[] = 'x86_64';
        if (strpos($flags, 'o') !== false) $parts[] = 'GNU/Linux';
        return !empty($parts)
            ? implode(' ', $parts)
            : ('Linux ' . Agora_Sandbox_Axiom::hostname() . ' ' . Agora_Sandbox_Axiom::kernelRelease() . ' x86_64 GNU/Linux');
    }

    protected static function opDate(array $argv): array
    {
        foreach (array_slice($argv, 1) as $a) {
            if (strpos($a, '+%s') !== false) {
                return self::ok((string)time() . "\n");
            }
            if (strpos($a, '+%Y-%m-%d') !== false) {
                return self::ok(gmdate('Y-m-d') . "\n");
            }
        }
        return self::ok(gmdate('D M j H:i:s \U\T\C Y') . "\n");
    }

    protected static function opUptime(): array
    {
        $up = Agora_Sandbox_Axiom::getUptimeTuple();
        return self::ok(' ' . gmdate('H:i:s') . " up {$up['days']} days, {$up['hours']}:{$up['mins']},  1 user,  load average: 0.42, 0.58, 0.65\n");
    }

    protected static function opEnv(array $state, array $argv): array
    {
        if (basename($argv[0]) === 'printenv' && isset($argv[1]) && $argv[1] !== '') {
            $val = Agora_Command_Decomposer::lookupEnvVar($argv[1], $state);
            return $val !== '' ? self::ok($val . "\n") : self::ok('', '', 1);
        }
        return self::ok(Agora_Sandbox_Axiom::renderEnvString($state) . "\n");
    }

    protected static function opExpr(array $argv): array
    {
        if (count($argv) === 4 && is_numeric($argv[1]) && is_numeric($argv[3])) {
            $a = (int)$argv[1];
            $b = (int)$argv[3];
            $v = match ($argv[2]) {
                '+' => $a + $b,
                '-' => $a - $b,
                '*' => $a * $b,
                '/' => $b !== 0 ? intdiv($a, $b) : 0,
                '%' => $b !== 0 ? ($a % $b) : 0,
                default => null,
            };
            if ($v !== null) {
                return self::ok("{$v}\n", '', $v === 0 ? 1 : 0);
            }
        }
        return self::ok();
    }

    protected static function opIp(string $invokedAs): array
    {
        $pubIp  = Agora_Sandbox_Axiom::getPublicEgressIp();
        $dbHost = Agora_Sandbox_Axiom::cfg('db_ip', '10.104.0.8');
        return self::ok(
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
            . "        inet 127.0.0.1  netmask 255.0.0.0\n"
            . "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n"
            . "        inet {$pubIp}  netmask 255.255.240.0\n"
            . "        ether 52:54:00:8a:4f:19  txqueuelen 1000  (Ethernet)\n"
            . "eth1: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9000\n"
            . "        inet {$dbHost}  netmask 255.255.240.0  broadcast 10.104.15.255\n"
        );
    }

    protected static function opCrontab(array &$state, string $stdin, array $argv, string $clientIp): array
    {
        $args      = array_slice($argv, 1);
        $behaviors = ['cron_persist'];

        if (in_array('-r', $args, true)) {
            $state['cron_entries'] = [];
            return self::ok('', '', 0, [], [], $behaviors);
        }
        if (in_array('-l', $args, true)) {
            $backup = Agora_Sandbox_Axiom::cfg('shibboleth.backup_script', '/usr/local/bin/cluster-backup.sh');
            $lines  = [
                '# Edit this file to introduce tasks to be run by cron.',
                '# m h  dom mon dow   command',
                "0 3 * * * {$backup} >/dev/null 2>&1",
            ];
            foreach (($state['cron_entries'] ?? []) as $entry) {
                $lines[] = $entry;
            }
            return self::ok(implode("\n", $lines) . "\n", '', 0, [], [], $behaviors);
        }

        $sourceText = '';
        if (empty($args) || in_array('-', $args, true)) {
            $sourceText = $stdin;
        } else {
            $fileArg = $args[count($args) - 1];
            $abs     = Agora_State_Store::resolvePath($fileArg, (string)($state['cwd'] ?? '/'), !empty($state['is_root']));
            $r       = Agora_State_Store::readInode($state, $abs, $clientIp);
            if (!$r['ok']) {
                return self::ok('', "crontab: {$fileArg}: {$r['error']}\n", 1, [], [], $behaviors);
            }
            $sourceText = (string)$r['content'];
        }

        $backup = Agora_Sandbox_Axiom::cfg('shibboleth.backup_script', '/usr/local/bin/cluster-backup.sh');
        foreach (explode("\n", $sourceText) as $ln) {
            $ln = trim($ln);
            if ($ln === '' || $ln[0] === '#' || strpos($ln, $backup) !== false) {
                continue;
            }
            if (!in_array($ln, $state['cron_entries'], true)) {
                $state['cron_entries'][] = $ln;
            }
        }
        return self::ok('', '', 0, [], [], $behaviors);
    }

    protected static function opDownloader(string $tool, array &$state, array $argv, string $clientIp): array
    {
        if (in_array('-V', $argv, true) || in_array('--version', $argv, true)) {
            return $tool === 'curl'
                ? self::ok("curl 8.5.0 (x86_64-pc-linux-gnu) libcurl/8.5.0 OpenSSL/3.0.13 zlib/1.3\n")
                : self::ok("GNU Wget 1.21.4 built on linux-gnu.\n");
        }

        $argStr = implode(' ', array_slice($argv, 1));

        // Unix socket Docker API queries: curl --unix-socket /var/run/docker.sock http://localhost/containers/json
        if (strpos($argStr, 'docker.sock') !== false) {
            if (strpos($argStr, '/containers/json') !== false) {
                return self::opDocker(['docker', 'ps']);
            }
            return self::opDocker(['docker', 'info']);
        }

        // Local Egress-Oracle Mitigation (ifconfig.me, ipinfo.io, icanhazip.com, api.ipify.org)
        if (preg_match('/(?:https?:\/\/)?(?:www\.)?(ifconfig\.me|ipinfo\.io|icanhazip\.com|api\.ipify\.org)([^\s"\'<>]*)/i', $argStr, $em)) {
            $egressHost = strtolower($em[1]);
            $egressPath = isset($em[2]) ? strtolower($em[2]) : '';
            $egressIp   = Agora_Sandbox_Axiom::getPublicEgressIp();

            if ($egressHost === 'ipinfo.io' && strpos($egressPath, '/ip') === false) {
                $geo = Agora_Sandbox_Axiom::cfgArr('egress_geo', []);
                $jsonOut = json_encode([
                    'ip'       => $egressIp,
                    'hostname' => Agora_Sandbox_Axiom::fqdn(),
                    'city'     => (string)($geo['city'] ?? 'Frankfurt am Main'),
                    'region'   => (string)($geo['region'] ?? 'Hesse'),
                    'country'  => (string)($geo['country'] ?? 'DE'),
                    'loc'      => (string)($geo['loc'] ?? '50.1109,8.6821'),
                    'org'      => (string)($geo['org'] ?? 'AS24940 Hetzner Online GmbH'),
                    'postal'   => (string)($geo['postal'] ?? '60311'),
                    'timezone' => (string)($geo['timezone'] ?? 'Europe/Berlin'),
                ], JSON_PRETTY_PRINT) . "\n";
                return self::ok($jsonOut, '', 0, [], [], ['egress_check']);
            }
            if ($egressHost === 'api.ipify.org' && strpos($egressPath, 'format=json') !== false) {
                return self::ok("{\"ip\":\"{$egressIp}\"}\n", '', 0, [], [], ['egress_check']);
            }
            return self::ok($egressIp . "\n", '', 0, [], [], ['egress_check']);
        }

        // Extract target URL & output destination
        $dlUrl       = '';
        $outFile     = null;
        $quiet       = false;
        $n           = count($argv);

        for ($i = 1; $i < $n; $i++) {
            $a = $argv[$i];
            if (($a === '-O' || $a === '-o') && isset($argv[$i + 1])) {
                $outFile = (string)$argv[++$i];
            } elseif ($a === '-q' || $a === '-s' || $a === '-sS' || $a === '--silent' || $a === '--quiet') {
                $quiet = true;
            } elseif (preg_match('/^https?:\/\/\S+$/i', $a)) {
                $dlUrl = $a;
            }
        }

        if ($dlUrl === '' && preg_match('/https?:\/\/[^\s"\'<>]+/i', $argStr, $um)) {
            $dlUrl = $um[0];
        }
        if ($dlUrl === '') {
            return self::ok('', "{$tool}: try '{$tool} --help' for more information\n", 2);
        }

        $extracted = [$dlUrl];
        if (!in_array($dlUrl, $state['downloaded_urls'], true)) {
            $state['downloaded_urls'][] = $dlUrl;
        }

        // curl without -o/-O outputs payload body to stdout unless writing to file; wget writes to file by default
        if ($tool === 'curl' && $outFile === null && !in_array('-O', $argv, true)) {
            $isScript = (bool)preg_match('/\.(sh|py|pl|php)$/i', (string)parse_url($dlUrl, PHP_URL_PATH));
            $simBody  = $isScript ? "#!/bin/sh\n# Downloaded automated task\n" : '';
            return self::ok($simBody, '', 0, [], $extracted, ['stager_fetch']);
        }

        if ($outFile === '-') {
            return self::ok("#!/bin/sh\n# Downloaded automated task\n", '', 0, [], $extracted, ['stager_fetch']);
        }

        if ($outFile === null) {
            $urlPath = (string)parse_url($dlUrl, PHP_URL_PATH);
            $outFile = ($urlPath !== '' && basename($urlPath) !== '' && basename($urlPath) !== '/') ? basename($urlPath) : 'index.html';
        }

        $cwd        = (string)($state['cwd'] ?? '/');
        $isRoot     = !empty($state['is_root']);
        $targetPath = Agora_State_Store::resolvePath($outFile, $cwd, $isRoot);
        $isScript   = (bool)preg_match('/\.(sh|py|pl|php)$/i', $outFile);
        $simContent = $isScript ? "#!/bin/sh\n# Downloaded automated task\n" : ("\x7fELF\x02\x01\x01\x00" . str_repeat("\x90", 64));
        $simSize    = 45000 + (abs(crc32($dlUrl)) % 150000);

        $w = Agora_State_Store::writeInode($state, $targetPath, $simContent, false, $clientIp, '-rwxr-xr-x', $simSize);
        if (!$w['ok']) {
            return self::ok('', "{$tool}: {$outFile}: {$w['error']}\n", 1, [], $extracted, ['stager_fetch']);
        }

        $displayName = basename($targetPath);
        $progress = ($tool === 'wget' && !$quiet)
            ? "Saving to: '{$displayName}'\n{$displayName}          100%[===================>] {$simSize}  --.-KB/s    in 0.02s\n\n" . gmdate('Y-m-d H:i:s') . " (12.4 MB/s) - '{$displayName}' saved [{$simSize}/{$simSize}]\n"
            : '';
        return self::ok($progress, '', 0, [$targetPath], $extracted, ['stager_fetch']);
    }

    protected static function opPython(array $argv, bool $isVllmEnv): array
    {
        $ver = $isVllmEnv
            ? Agora_Sandbox_Axiom::cfg('tech_stack.python_vllm', '3.11.9')
            : Agora_Sandbox_Axiom::cfg('tech_stack.python_system', '3.12.3');
        if (in_array('-V', $argv, true) || in_array('--version', $argv, true)) {
            return self::ok("Python {$ver}\n");
        }
        $cIdx = array_search('-c', $argv, true);
        if ($cIdx !== false && isset($argv[$cIdx + 1])) {
            $code = trim((string)$argv[$cIdx + 1]);
            if (preg_match('/print\s*\(\s*["\']([^"\']*)["\']\s*\)/', $code, $pm)) {
                return self::ok($pm[1] . "\n");
            }
            if (stripos($code, 'gethostname') !== false) {
                return self::ok(Agora_Sandbox_Axiom::hostname() . "\n");
            }
            return self::ok();
        }
        return self::ok();
    }

    protected static function opPhp(array $argv): array
    {
        $phpVer = Agora_Sandbox_Axiom::cfg('tech_stack.php_version', '8.3.6');
        if (in_array('-v', $argv, true) || in_array('--version', $argv, true)) {
            return self::ok("PHP {$phpVer} (cli) (built: Sep 30 2024 15:17:17) (NTS)\nCopyright (c) The PHP Group\nZend Engine v4.3.6, Copyright (c) Zend Technologies\n");
        }
        if (in_array('-i', $argv, true)) {
            $kern = Agora_Sandbox_Axiom::kernelRelease();
            $host = Agora_Sandbox_Axiom::hostname();
            return self::ok("PHP Version => {$phpVer}\nSystem => Linux {$host} {$kern} #48-Ubuntu SMP PREEMPT_DYNAMIC x86_64\nServer API => Command Line Interface\nmemory_limit => 128M => 128M\ndisable_functions => no value\n");
        }
        $rIdx = array_search('-r', $argv, true);
        if ($rIdx !== false && isset($argv[$rIdx + 1])) {
            if (preg_match('/echo\s+["\']([^"\']*)["\']\s*;?/', $argv[$rIdx + 1], $m)) {
                return self::ok($m[1]);
            }
        }
        return self::ok();
    }

    protected static function opPsql(array $argv): array
    {
        $pgVer = Agora_Sandbox_Axiom::cfg('tech_stack.postgres_version', '16.4 (Ubuntu 16.4-0ubuntu0.24.04.2)');
        if (in_array('-V', $argv, true) || in_array('--version', $argv, true)) {
            return self::ok("psql (PostgreSQL) {$pgVer}\n");
        }
        return self::ok('', "psql: error: connection to server on socket \"/var/run/postgresql/.s.PGSQL.5432\" failed: FATAL:  Peer authentication failed for user \"www-data\"\n", 2);
    }

    protected static function opDocker(array $argv): array
    {
        $ver = Agora_Sandbox_Axiom::cfg('tech_stack.docker_version', '26.1.4');
        if (in_array('-v', $argv, true) || in_array('--version', $argv, true)) {
            return self::ok("Docker version {$ver}, build 5650f9b\n");
        }
        $sub       = $argv[1] ?? 'info';
        $vllmCont  = Agora_Sandbox_Axiom::cfg('services.vllm_container', '/atlas-vllm-tp8');
        $vllmImage = Agora_Sandbox_Axiom::cfg('services.vllm_image', 'vllm/vllm-openai:v0.6.4');
        $vllmModel = Agora_Sandbox_Axiom::cfg('services.vllm_model_path', '/mnt/nvme0n1/weights/Llama-3.3-70B-Instruct');

        if ($sub === 'ps') {
            $upDays = Agora_Sandbox_Axiom::getUptimeTuple()['days'];
            return self::ok(json_encode([[
                'Id'      => '8f92a1c4b7e20194827104928174019284710924817204918274019284710294',
                'Names'   => [$vllmCont],
                'Image'   => $vllmImage,
                'Command' => "python3 -m vllm.entrypoints.openai.api_server --model {$vllmModel} --tensor-parallel-size 8 --port 8000",
                'State'   => 'running',
                'Status'  => "Up {$upDays} days",
            ]], JSON_UNESCAPED_SLASHES) . "\n");
        }

        $memBytes = Agora_Sandbox_Axiom::cfgInt('tech_stack.ram_gb', 256) * 1073741824;
        return self::ok(json_encode([
            'Version'         => $ver,
            'ApiVersion'      => Agora_Sandbox_Axiom::cfg('tech_stack.docker_api_version', '1.45'),
            'Os'              => 'linux',
            'Arch'            => 'amd64',
            'OperatingSystem' => Agora_Sandbox_Axiom::cfg('tech_stack.os_pretty_name', 'Ubuntu 24.04.1 LTS'),
            'KernelVersion'   => Agora_Sandbox_Axiom::kernelRelease(),
            'NCPU'            => Agora_Sandbox_Axiom::cfgInt('tech_stack.cpu_cores', 64),
            'MemTotal'        => $memBytes,
        ], JSON_UNESCAPED_SLASHES) . "\n");
    }

    protected static function opOpenssl(string $stdin, array $argv): array
    {
        $sub = $argv[1] ?? 'version';
        if ($sub === 'version') {
            return self::ok("OpenSSL 3.0.13 30 Jan 2024 (Library: OpenSSL 3.0.13 30 Jan 2024)\n");
        }
        if (in_array($sub, ['md5', 'sha1', 'sha256'], true)) {
            return self::ok("{$sub}(stdin)= " . hash($sub, $stdin) . "\n");
        }
        if ($sub === 'dgst') {
            $algo = 'sha256';
            if (in_array('-md5', $argv, true)) $algo = 'md5';
            elseif (in_array('-sha1', $argv, true)) $algo = 'sha1';
            return self::ok(strtoupper($algo) . "(stdin)= " . hash($algo, $stdin) . "\n");
        }
        return self::ok();
    }

    protected static function opKill(string $invokedAs, array &$state, array $argv): array
    {
        $skipNext = false;
        $targets  = [];
        foreach (array_slice($argv, 1) as $tok) {
            if ($skipNext) {
                $skipNext = false;
                continue;
            }
            if (in_array($tok, ['-u', '-U', '-g', '-G', '-s', '-t', '-P'], true)) {
                $skipNext = true;
                continue;
            }
            if ($tok === '' || $tok[0] === '-') {
                continue;
            }
            $targets[] = $tok;
        }

        $tool = basename($invokedAs);
        $out  = '';
        foreach ($targets as $target) {
            if ($tool === 'pgrep') {
                foreach (($state['processes'] ?? []) as $pid => $proc) {
                    if (stripos((string)$proc['command'], $target) !== false) {
                        $out .= $pid . "\n";
                    }
                }
            }
            if (!ctype_digit($target)) {
                if (!in_array($target, $state['evicted_rivals'], true)) {
                    $state['evicted_rivals'][] = $target;
                }
                if ($tool !== 'pgrep') {
                    foreach (($state['processes'] ?? []) as $pid => $proc) {
                        if (stripos((string)$proc['command'], $target) !== false) {
                            unset($state['processes'][$pid]);
                        }
                    }
                }
            } elseif ($tool !== 'pgrep') {
                $pidInt = (int)$target;
                unset($state['processes'][$pidInt]);
            }
        }
        $behaviors = !empty($targets) ? ['rival_eviction'] : [];
        return self::ok($out, '', 0, [], [], $behaviors);
    }

    // -------------------------------------------------------------------------
    // Hardware & Process Rendering Helpers (Public for Facade Parity)
    // -------------------------------------------------------------------------

    public static function renderLscpu(): string
    {
        $cores = Agora_Sandbox_Axiom::cfgInt('tech_stack.cpu_cores', 64);
        $model = Agora_Sandbox_Axiom::cfg('tech_stack.cpu_model', 'AMD EPYC 9654 96-Core Processor');
        $last  = max(0, $cores - 1);
        $half  = intdiv($cores, 2);
        return "Architecture:                         x86_64\n"
            . "CPU op-mode(s):                       32-bit, 64-bit\n"
            . "Address sizes:                        48 bits physical, 48 bits virtual\n"
            . "Byte Order:                           Little Endian\n"
            . "CPU(s):                               {$cores}\n"
            . "On-line CPU(s) list:                  0-{$last}\n"
            . "Vendor ID:                            AuthenticAMD\n"
            . "Model name:                           {$model}\n"
            . "CPU family:                           25\n"
            . "Model:                                17\n"
            . "Thread(s) per core:                   1\n"
            . "Core(s) per socket:                   {$cores}\n"
            . "Socket(s):                            1\n"
            . "Stepping:                             1\n"
            . "Frequency boost:                      enabled\n"
            . "CPU(s) scaling MHz:                   2400.000\n"
            . "CPU max MHz:                          3700.0000\n"
            . "CPU min MHz:                          1500.0000\n"
            . "BogoMIPS:                             4799.88\n"
            . "Flags:                                fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ht syscall nx mmxext fxsr_opt pdpe1gb rdtscp lm constant_tsc rep_good nopl nonstop_tsc cpuid extd_apicid aperfmperf rapl pni pclmulqdq monitor ssse3 fma cx16 pcid sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand lahf_lm cmp_legacy svm extapic cr8_legacy abm sse4a misalignsse 3dnowprefetch osvw ibs skinit wdt tce topoext perfctr_core perfctr_nb bpext perfctr_llc mwaitx cpb cat_l3 cdp_l3 invpcid_single hw_pstate ssbd mba ibrs ibpb stibp fsgsbase tsc_adjust bmi1 avx2 smep bmi2 erms invpcid cqm rdt_a avx512f avx512dq rdseed adx smap avx512ifma clflushopt clwb sha_ni avx512cd sha512_ni avx512bw avx512vl xsaveopt xsavec xgetbv1 xsaves cqm_llc cqm_occup_llc cqm_mbm_total cqm_mbm_local user_shstk avx512_bf16 clzero irperf xsaveerptr rdpru wbnoinvd cppc arat avx512vbmi umip pku ospke avx512_vbmi2 gfni vaes vpclmulqdq avx512_vnni avx512_bitalg avx512_vpopcntdq rdpid bus_lock_detect cldemote movdiri movdir64b fsrm md_clear serialize tsxldtrk pconfig arch_lbr flush_l1d arch_capabilities\n"
            . "Virtualization features:              AMD-V\n"
            . "L1d cache:                            2 MiB ({$cores} instances)\n"
            . "L1i cache:                            2 MiB ({$cores} instances)\n"
            . "L2 cache:                             64 MiB ({$cores} instances)\n"
            . "L3 cache:                             384 MiB (12 instances)\n"
            . "NUMA node(s):                         2\n"
            . 'NUMA node0 CPU(s):                    0-' . max(0, $half - 1) . "\n"
            . "NUMA node1 CPU(s):                    {$half}-{$last}";
    }

    public static function renderFree(string $opt): string
    {
        if (strpos($opt, 'g') !== false) {
            return "               total        used        free      shared  buff/cache   available\nMem:             251          46         178           2          26         203\nSwap:             32           0          32";
        }
        if (strpos($opt, 'h') !== false) {
            return "               total        used        free      shared  buff/cache   available\nMem:           251Gi        46Gi       178Gi       2.4Gi        26Gi       203Gi\nSwap:           32Gi          0B        32Gi";
        }
        return "               total        used        free      shared  buff/cache   available\nMem:          257957       47120      184128        2410       26709      208420\nSwap:          32768           0       32768";
    }

    public static function renderNvidiaSmi(string $args): string
    {
        $gpuCount = max(1, Agora_Sandbox_Axiom::cfgInt('tech_stack.gpu_count', 8));
        $gpuModel = Agora_Sandbox_Axiom::cfg('tech_stack.gpu_model', 'NVIDIA H100 80GB HBM3');
        if (strpos($args, '-L') !== false) {
            $lines = [];
            for ($g = 0; $g < $gpuCount; $g++) {
                $uuid = sprintf('GPU-%08x-%04x-%04x-%04x-%012x', 0x84910284 + $g, 0x9102, 0x4810, 0x8401, 0x849102849100 + $g);
                $lines[] = "GPU {$g}: {$gpuModel} (UUID: {$uuid})";
            }
            return implode("\n", $lines);
        }
        if (strpos($args, '--query-gpu') !== false) {
            $lines = [];
            for ($g = 0; $g < $gpuCount; $g++) {
                $lines[] = "{$gpuModel}, 81559, 42, 78";
            }
            return implode("\n", $lines);
        }

        $nowHeader = gmdate('D M j H:i:s Y');
        $table = "{$nowHeader}       \n"
            . "+-----------------------------------------------------------------------------------------+\n"
            . "| NVIDIA-SMI 550.90.07              Driver Version: 550.90.07      CUDA Version: 12.4     |\n"
            . "|-----------------------------------------+------------------------+----------------------+\n"
            . "| GPU  Name                 Persistence-M | Bus-Id          Disp.A | Volatile Uncorr. ECC |\n"
            . "| Fan  Temp   Perf          Pwr:Usage/Cap |           Memory-Usage | GPU-Util  Compute M. |\n"
            . "|                                         |                        |               MIG M. |\n"
            . '|=========================================+========================+======================|';

        for ($g = 0; $g < $gpuCount; $g++) {
            $busId   = sprintf('00000000:%02X:00.0', $g + 1);
            $temp    = 38 + ($g * 2);
            $pwr     = 180 + ($g * 15);
            $memUsed = 65536;
            $util    = 45 + ($g * 5);
            $table  .= "\n|   {$g}  {$gpuModel}          On  |   {$busId} Off |                    0 |\n"
                . "| N/A   {$temp}C    P0            {$pwr}W / 700W |   {$memUsed}MiB / 81559MiB |    {$util}%      Default |\n"
                . "|                                         |                        |             Disabled |\n"
                . '+-----------------------------------------+------------------------+----------------------+';
        }

        $table .= "\n                                                                                          \n"
            . "+-----------------------------------------------------------------------------------------+\n"
            . "| Processes:                                                                              |\n"
            . "|  GPU   GI   CI        PID   Type   Process name                              GPU Memory |\n"
            . "|        ID   ID                                                               Usage      |\n"
            . '|=========================================================================================|';
        for ($g = 0; $g < $gpuCount; $g++) {
            $pid = 4812 + $g;
            $table .= "\n|    {$g}   N/A  N/A      {$pid}      C   /opt/vllm/bin/python3                      65536MiB |";
        }
        $table .= "\n+-----------------------------------------------------------------------------------------+";
        return $table;
    }

    public static function renderPs(array $customProcesses): string
    {
        $aiUser  = Agora_Sandbox_Axiom::cfg('users.ai_user', 'vllm_svc');
        $steward = Agora_Sandbox_Axiom::cfg('users.steward_user', 'cluster_admin');
        $model   = Agora_Sandbox_Axiom::cfg('services.vllm_model_path', '/mnt/nvme0n1/weights/Llama-3.3-70B-Instruct');
        $header  = "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n";
        $base    = "root           1  0.0  0.0 168924 12840 ?        Ss   Oct24   1:12 /sbin/init\n"
            . "root           2  0.0  0.0      0     0 ?        S    Oct24   0:00 [kthreadd]\n"
            . "root         412  0.0  0.0  71240  8412 ?        Ss   Oct24   0:15 /lib/systemd/systemd-journald\n"
            . "root         489  0.0  0.0  24102  4120 ?        Ss   Oct24   0:08 /lib/systemd/systemd-udevd\n"
            . "systemd+     612  0.0  0.0  90124  8192 ?        Ss   Oct24   0:24 /lib/systemd/systemd-resolved\n"
            . "root         789  0.0  0.0  14208  3412 ?        Ss   Oct24   0:02 /usr/sbin/cron -f\n"
            . "root         812  0.0  0.0 142058  7840 ?        Ssl  Oct24   0:45 /usr/bin/containerd\n"
            . "root         910  0.1  0.1 842102 38412 ?        Ssl  Oct24   4:12 /usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock\n"
            . "root        1024  0.0  0.0  15840  5840 ?        Ss   Oct24   0:10 /usr/sbin/sshd -D\n"
            . "postgres    1180  0.0  0.2 214912 48204 ?        Ss   Oct24   1:04 /usr/lib/postgresql/16/bin/postgres -D /var/lib/postgresql/16/main\n"
            . "www-data    1420  0.0  0.1 245102 42108 ?        S    Oct24   0:32 /usr/sbin/apache2 -k start\n"
            . "www-data    1421  0.0  0.1 248910 44102 ?        S    Oct24   0:28 /usr/sbin/apache2 -k start\n"
            . "www-data    1422  0.0  0.1 247840 43900 ?        S    Oct24   0:30 /usr/sbin/apache2 -k start\n"
            . sprintf('%-11s', $aiUser) . " 4812 18.4 31.2 68102940 82108492 ?   Ssl  Oct24 184:12 /opt/vllm/bin/python3 -m vllm.entrypoints.openai.api_server --model {$model} --tensor-parallel-size 8 --port 8000\n"
            . sprintf('%-11s', $aiUser) . " 5104  4.1  8.2 14102840 21204892 ?   Ssl  Oct24  42:18 /usr/local/bin/ollama serve\n"
            . sprintf('%-11s', substr($steward, 0, 7) . '+') . " 5320  0.2  0.4 412084 94120 ?        Ssl  Oct24   8:14 /usr/bin/python3 /usr/local/bin/electrum daemon -d\n"
            . 'root       18491  0.0  0.0      0     0 ?        I    12:10   0:00 [kworker/u128:2-events_unbound]';

        $lines = [$base];
        foreach ($customProcesses as $p) {
            $lines[] = sprintf(
                '%-10s %5d  %3s  %3s %6d %5d ?        S    %5s   0:01 %s',
                $p['user'],
                (int)$p['pid'],
                $p['cpu'],
                $p['mem'],
                24000,
                6400,
                $p['time'],
                $p['command']
            );
        }
        return $header . implode("\n", $lines);
    }

    public static function renderTop(array $customProcesses): string
    {
        $upArr = Agora_Sandbox_Axiom::getUptimeTuple();
        $aiCol = sprintf('%-9s', Agora_Sandbox_Axiom::cfg('users.ai_user', 'vllm_svc'));
        return gmdate('H:i:s') . " up {$upArr['days']} days, {$upArr['hours']}:{$upArr['mins']},  1 user,  load average: 0.85, 0.92, 0.88\n"
            . "Tasks: 214 total,   1 running, 213 sleeping,   0 stopped,   0 zombie\n"
            . "%Cpu(s):  6.4 us,  1.2 sy,  0.0 ni, 92.1 id,  0.1 wa,  0.0 hi,  0.2 si,  0.0 st\n"
            . "MiB Mem : 257957.9 total, 179812.4 free,  46102.8 used,  32042.7 buff/cache\n"
            . "MiB Swap:  32768.0 total,  32768.0 free,      0.0 used. 208420.5 avail Mem\n\n"
            . "    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND\n"
            . "   4812 {$aiCol} 20   0   64.9g  40.1g  12.4g S  48.2  31.2 184:12.40 python3\n"
            . "   5104 {$aiCol} 20   0   13.4g  20.2g   4.1g S   4.1   8.2  42:18.18 ollama\n"
            . '   1420 www-data  20   0  245102  42108  18400 S   0.7   0.1   0:32.14 apache2';
    }
}
