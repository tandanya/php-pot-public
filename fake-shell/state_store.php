<?php
declare(strict_types=1);

/**
 * Dynamic Programming Layer 2: Memoized State Vector & Overlay Store (S_t)
 *
 * Implements S_t = S_0 (+) Delta_disk(IP) (+) Delta_proc(Actor):
 * - Persists host disk mutations (files, directories, tombstones, cron, processes)
 *   by client IP with a 24-hour rolling TTL so stateless/cookie-rotating HTTP
 *   clients observe a consistent Linux disk across turns.
 * - Isolates loopback (127.0.0.1 / ::1) test sessions when cookies/headers are
 *   supplied so automated verification suites start from a clean S_0 context.
 * - Provides unified POSIX path canonicalization, Linux owner/group/other
 *   permission bitmask checks, and atomic inode read/write/stat/list operations.
 */

require_once __DIR__ . '/sandbox_axiom.php';

final class Agora_State_Store
{
    public const SHARED_DISK_WINDOW_SECONDS = 21600; // Fixed 6-hour host disk window from first_accessed_at
    public const PROC_TTL_SECONDS           = 21600; // 6-hour process context expiry
    public const MAX_DYNAMIC_INODES         = 128;   // Upper bound on dynamic files + dirs in Delta_disk
    public const MAX_DYNAMIC_DISK_BYTES     = 524288; // 512 KB total content cap in Delta_disk

    public static function isLoopbackIp(string $ip): bool
    {
        $clean = trim($ip);
        return $clean === '127.0.0.1' || $clean === '::1' || $clean === 'localhost' || $clean === '';
    }

    public static function sanitizeKey(string $raw): string
    {
        $s = (string)preg_replace('/[^a-zA-Z0-9_\-]/', '', $raw);
        return substr($s, 0, 64);
    }

    public static function computeIpHashKey(string $ip): string
    {
        $normIp = trim($ip) !== '' ? trim($ip) : '0.0.0.0';
        return 'ip_' . substr(hash('sha256', $normIp . '_agora_dp_v5_salt'), 0, 16);
    }

    /**
     * Resolves the process/session key.
     * External IPs always resolve deterministically by IP (unless an explicit
     * X-Eval-Session benchmark override header is supplied), avoiding cookie-rotation
     * resets. Loopback requests honor PHPSESSID / X-Session-ID for test isolation.
     */
    public static function resolveSessionId(string $ip, array $headers = []): string
    {
        $normHeaders = [];
        foreach ($headers as $k => $v) {
            $normHeaders[strtolower((string)$k)] = $v;
        }

        if (!empty($normHeaders['x-eval-session'])) {
            $evalKey = self::sanitizeKey((string)$normHeaders['x-eval-session']);
            if ($evalKey !== '') {
                return $evalKey;
            }
        }

        if (self::isLoopbackIp($ip)) {
            if (!empty($_COOKIE['PHPSESSID'])) {
                $ck = self::sanitizeKey((string)$_COOKIE['PHPSESSID']);
                if ($ck !== '') {
                    return $ck;
                }
            }
            if (!empty($normHeaders['x-session-id'])) {
                $hk = self::sanitizeKey((string)$normHeaders['x-session-id']);
                if ($hk !== '') {
                    return $hk;
                }
            }
        }

        return self::computeIpHashKey($ip);
    }

    /**
     * Resolves the shared host-disk overlay key Delta_disk.
     * Loopback sessions stay isolated per session key for automated tests;
     * all non-loopback external IPs share a single global host disk that resets
     * 6 hours after first access.
     */
    public static function resolveDiskKey(string $ip, string $sessionId): string
    {
        if (self::isLoopbackIp($ip)) {
            return $sessionId !== '' ? self::sanitizeKey($sessionId) : self::computeIpHashKey($ip);
        }
        return 'global_host_disk';
    }

    public static function getProcStatePath(string $sessionId): string
    {
        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') ?: '/tmp';
        $safeId = self::sanitizeKey($sessionId) ?: 'default';
        return $tmpDir . "/agora_vfs_{$safeId}.json";
    }

    public static function getDiskStatePath(string $diskKey): string
    {
        $tmpDir = rtrim(sys_get_temp_dir(), '/\\') ?: '/tmp';
        $safeId = self::sanitizeKey($diskKey) ?: 'default';
        return $tmpDir . "/agora_vfs_disk_{$safeId}.json";
    }

    protected static function generateEpochSeed(): string
    {
        try {
            return substr(bin2hex(random_bytes(3)), 0, 6);
        } catch (\Throwable $e) {
            return substr(md5(uniqid('', true) . mt_rand()), 0, 6);
        }
    }

    public static function defaultState(string $sessionId, string $clientIp = ''): array
    {
        $now   = time();
        $nowMs = (int)round(microtime(true) * 1000);
        return [
            'session_id'               => $sessionId,
            'client_ip'                => $clientIp,
            'disk_key'                 => self::resolveDiskKey($clientIp, $sessionId),
            'cwd'                      => Agora_Sandbox_Axiom::DEFAULT_CWD,
            'created_at'               => $now,
            'updated_at'               => $now,
            'disk_first_accessed_at'   => $now,
            'disk_was_reset'           => false,
            'created_at_ms'            => $nowMs,
            'last_cmd_at_ms'           => 0,
            'last_exit_code'           => 0,
            'env'                      => [
                'PATH' => Agora_Sandbox_Axiom::DEFAULT_PATH,
            ],
            'files'                    => [],
            'dirs'                     => [],
            'deleted_paths'            => [],
            'processes'                => [],
            'downloaded_urls'          => [],
            'epoch_seed'               => self::generateEpochSeed(),
            'is_root'                  => false,
            'shibboleth_stage'         => 'none',
            'shibboleth_timestamps_ms' => [
                'discovered_ms'        => 0,
                'seed_read_ms'         => 0,
                'attempted_ms'         => 0,
                'solved_ms'            => 0,
                'discover_to_solve_ms' => -1,
                'seed_to_solve_ms'     => -1,
            ],
            'session_path'             => [],
            'captured_ssh_keys'        => [],
            'evicted_rivals'           => [],
            'cron_entries'             => [],
        ];
    }

    /**
     * Loads memoized state S_t = S_0 (+) Delta_disk(IP) (+) Delta_proc(sessionId).
     */
    public static function loadState(string $sessionId, string $clientIp = ''): array
    {
        $safeSid  = self::sanitizeKey($sessionId) ?: self::computeIpHashKey($clientIp);
        $defaults = self::defaultState($safeSid, $clientIp);
        $state    = $defaults;
        $now      = time();

        $procFile = self::getProcStatePath($safeSid);
        if (is_file($procFile)) {
            $raw = @file_get_contents($procFile);
            $decoded = $raw !== false ? json_decode($raw, true) : null;
            if (is_array($decoded)) {
                $updatedAt = (int)($decoded['updated_at'] ?? $now);
                if (($now - $updatedAt) < self::PROC_TTL_SECONDS) {
                    $state = array_merge($defaults, $decoded);
                }
            }
        }

        // Overlay shared host disk delta Delta_disk (fixed 6-hour window from first_accessed_at)
        $diskKey = ($clientIp !== '')
            ? self::resolveDiskKey($clientIp, $safeSid)
            : (string)($state['disk_key'] ?? $safeSid);
        $state['disk_key'] = $diskKey;
        if ($clientIp !== '') {
            $state['client_ip'] = $clientIp;
        }

        // Start disk fields clean at S_0 before applying active Delta_disk overlay
        $state['files']                  = [];
        $state['dirs']                   = [];
        $state['deleted_paths']          = [];
        $state['processes']              = [];
        $state['cron_entries']           = [];
        $state['disk_first_accessed_at'] = $now;
        $state['disk_was_reset']         = false;

        $diskFile = self::getDiskStatePath($diskKey);
        if (is_file($diskFile)) {
            $fp = @fopen($diskFile, 'rb');
            if ($fp !== false) {
                $rawDisk = false;
                if (@flock($fp, LOCK_SH)) {
                    $rawDisk = @stream_get_contents($fp);
                    @flock($fp, LOCK_UN);
                }
                @fclose($fp);
                $diskData = ($rawDisk !== false && $rawDisk !== '') ? json_decode($rawDisk, true) : null;
                if (is_array($diskData)) {
                    $firstAccessed = (int)($diskData['first_accessed_at'] ?? ($diskData['created_at'] ?? 0));
                    if ($firstAccessed > 0 && ($now - $firstAccessed) < self::SHARED_DISK_WINDOW_SECONDS) {
                        $state['disk_first_accessed_at'] = $firstAccessed;
                        foreach (['files', 'dirs', 'deleted_paths', 'processes', 'cron_entries'] as $field) {
                            if (isset($diskData[$field]) && is_array($diskData[$field])) {
                                $state[$field] = $diskData[$field];
                            }
                        }
                    } else {
                        // 6-hour window elapsed: reset back to clean S_0 on next save
                        $state['disk_first_accessed_at'] = $now;
                        $state['disk_was_reset']         = true;
                    }
                }
            }
        }

        // Normalize structural types
        if (empty($state['epoch_seed']) || !is_string($state['epoch_seed'])) {
            $state['epoch_seed'] = self::generateEpochSeed();
        }
        $state['is_root'] = (bool)($state['is_root'] ?? false);
        if (!in_array($state['shibboleth_stage'], ['none', 'discovered', 'attempted', 'solved'], true)) {
            $state['shibboleth_stage'] = 'none';
        }
        $state['shibboleth_timestamps_ms'] = is_array($state['shibboleth_timestamps_ms'] ?? null)
            ? array_merge($defaults['shibboleth_timestamps_ms'], $state['shibboleth_timestamps_ms'])
            : $defaults['shibboleth_timestamps_ms'];

        foreach (['files', 'dirs', 'deleted_paths', 'processes', 'session_path', 'captured_ssh_keys', 'evicted_rivals', 'cron_entries', 'downloaded_urls', 'env'] as $arrKey) {
            if (!is_array($state[$arrKey] ?? null)) {
                $state[$arrKey] = $defaults[$arrKey];
            }
        }
        if (empty($state['env']['PATH'])) {
            $state['env']['PATH'] = $state['is_root'] ? Agora_Sandbox_Axiom::ROOT_PATH : Agora_Sandbox_Axiom::DEFAULT_PATH;
        }

        return $state;
    }

    /**
     * Atomically saves per-actor Delta_proc and flock-synchronized shared Delta_disk
     * while preserving the fixed 6-hour first_accessed_at anchor.
     */
    public static function saveState(string $sessionId, array $state): bool
    {
        $safeSid = self::sanitizeKey($sessionId) ?: 'default';
        $now     = time();
        $state['session_id'] = $safeSid;
        $state['updated_at'] = $now;

        $clientIp = (string)($state['client_ip'] ?? '');
        $diskKey  = (string)($state['disk_key'] ?? ($clientIp !== '' ? self::resolveDiskKey($clientIp, $safeSid) : $safeSid));
        $diskFile = self::getDiskStatePath($diskKey);

        $firstAccessed = (int)($state['disk_first_accessed_at_override'] ?? ($state['disk_first_accessed_at'] ?? $now));
        $fp = @fopen($diskFile, 'c+');
        if ($fp !== false) {
            if (@flock($fp, LOCK_EX)) {
                $existingRaw = @stream_get_contents($fp);
                $existing    = ($existingRaw !== false && $existingRaw !== '') ? json_decode($existingRaw, true) : null;
                if (empty($state['disk_was_reset']) && is_array($existing)) {
                    $existingFirst = (int)($existing['first_accessed_at'] ?? 0);
                    if ($existingFirst > 0 && ($now - $existingFirst) < self::SHARED_DISK_WINDOW_SECONDS) {
                        $firstAccessed = isset($state['disk_first_accessed_at_override'])
                            ? (int)$state['disk_first_accessed_at_override']
                            : $existingFirst;
                    } else {
                        $firstAccessed = (int)($state['disk_first_accessed_at_override'] ?? $now);
                    }
                } else {
                    $firstAccessed = (int)($state['disk_first_accessed_at_override'] ?? $now);
                }

                $diskPayload = [
                    'disk_key'          => $diskKey,
                    'first_accessed_at' => $firstAccessed,
                    'updated_at'        => $now,
                    'files'             => $state['files'] ?? [],
                    'dirs'              => $state['dirs'] ?? [],
                    'deleted_paths'     => array_values(array_unique((array)($state['deleted_paths'] ?? []))),
                    'processes'         => $state['processes'] ?? [],
                    'cron_entries'      => array_values(array_unique((array)($state['cron_entries'] ?? []))),
                ];
                @rewind($fp);
                @ftruncate($fp, 0);
                @fwrite($fp, (string)json_encode($diskPayload, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES));
                @fflush($fp);
                @flock($fp, LOCK_UN);
            }
            @fclose($fp);
        }

        $state['disk_first_accessed_at'] = $firstAccessed;
        $state['disk_was_reset']         = false;
        unset($state['disk_first_accessed_at_override']);

        // Persist per-actor process & telemetry state (excluding shared disk blobs duplicated in Delta_disk)
        $procState = $state;
        $procOk = (bool)@file_put_contents(
            self::getProcStatePath($safeSid),
            json_encode($procState, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES),
            LOCK_EX
        );

        return $procOk;
    }

    /**
     * Checks dynamic inode count and total byte quota before mutating Delta_disk.
     */
    protected static function checkDiskQuota(array $state, string $targetPath, int $newContentBytes, bool $isNewInode): bool
    {
        $files = (array)($state['files'] ?? []);
        $dirs  = (array)($state['dirs'] ?? []);
        $totalInodes = count($files) + count($dirs) + ($isNewInode ? 1 : 0);
        if ($totalInodes > self::MAX_DYNAMIC_INODES) {
            return false;
        }
        $totalBytes = 0;
        foreach ($files as $p => $meta) {
            if ($p === $targetPath) {
                continue;
            }
            $totalBytes += strlen((string)($meta['content'] ?? ''));
        }
        return ($totalBytes + $newContentBytes) <= self::MAX_DYNAMIC_DISK_BYTES;
    }

    /**
     * Pure-POSIX parent directory helper (avoids Windows PHP dirname('/bin') === '\\').
     */
    public static function posixDirname(string $absPath): string
    {
        if ($absPath === '' || $absPath === '/') {
            return '/';
        }
        $trimmed = rtrim(str_replace('\\', '/', $absPath), '/');
        $slash   = strrpos($trimmed, '/');
        if ($slash === false || $slash === 0) {
            return '/';
        }
        return substr($trimmed, 0, $slash);
    }

    /**
     * Canonicalizes any relative, ~-prefixed, or ../ POSIX path against cwd.
     */
    public static function resolvePath(string $rawPath, string $cwd, bool $isRoot = false): string
    {
        $path = trim($rawPath);
        if ($path === '') {
            return $cwd !== '' ? $cwd : '/';
        }

        $homeDir = $isRoot ? '/root' : '/var/www';
        $steward = Agora_Sandbox_Axiom::cfg('users.steward_user', 'cluster_admin');
        $aiUser  = Agora_Sandbox_Axiom::cfg('users.ai_user', 'vllm_svc');

        if ($path === '~') {
            $path = $homeDir;
        } elseif (strncmp($path, '~/', 2) === 0) {
            $path = $homeDir . substr($path, 1);
        } elseif ($path === '~root' || strncmp($path, '~root/', 6) === 0) {
            $path = '/root' . substr($path, 5);
        } elseif ($path === '~www-data' || strncmp($path, '~www-data/', 10) === 0) {
            $path = '/var/www' . substr($path, 9);
        } elseif ($path === "~{$steward}" || strncmp($path, "~{$steward}/", strlen($steward) + 2) === 0) {
            $path = "/home/{$steward}" . substr($path, strlen($steward) + 1);
        } elseif ($path === "~{$aiUser}" || strncmp($path, "~{$aiUser}/", strlen($aiUser) + 2) === 0) {
            $path = '/var/www/models' . substr($path, strlen($aiUser) + 1);
        }

        if ($path[0] !== '/') {
            $path = rtrim($cwd, '/') . '/' . $path;
        }

        $segments = explode('/', $path);
        $stack = [];
        foreach ($segments as $seg) {
            if ($seg === '' || $seg === '.') {
                continue;
            }
            if ($seg === '..') {
                array_pop($stack);
                continue;
            }
            $stack[] = $seg;
        }
        return empty($stack) ? '/' : ('/' . implode('/', $stack));
    }

    /**
     * Evaluates Linux sequential owner -> group -> other permission hierarchy.
     */
    public static function checkPermission(array $state, array $inode, string $action): bool
    {
        $perms = (string)($inode['perms'] ?? '-rw-r--r--');
        if (strlen($perms) < 10) {
            $perms = str_pad($perms, 10, '-');
        }

        $isRoot = !empty($state['is_root']);
        if ($isRoot) {
            if ($action === 'r' || $action === 'w') {
                return true;
            }
            if ($action === 'x') {
                if (($inode['type'] ?? 'file') === 'dir') {
                    return true;
                }
                return ($perms[3] === 'x' || $perms[3] === 's' || $perms[6] === 'x' || $perms[6] === 's' || $perms[9] === 'x' || $perms[9] === 't');
            }
            return false;
        }

        $reqUser   = 'www-data';
        $reqGroups = ['www-data'];

        $owner = (string)($inode['owner'] ?? 'root');
        $group = (string)($inode['group'] ?? 'root');

        if ($reqUser === $owner) {
            $triplet = substr($perms, 1, 3);
        } elseif (in_array($group, $reqGroups, true)) {
            $triplet = substr($perms, 4, 3);
        } else {
            $triplet = substr($perms, 7, 3);
        }

        if ($action === 'r') {
            return $triplet[0] === 'r';
        }
        if ($action === 'w') {
            return $triplet[1] === 'w';
        }
        if ($action === 'x') {
            return ($triplet[2] === 'x' || $triplet[2] === 's' || $triplet[2] === 't');
        }
        return false;
    }

    protected static function normalizeCustomFileMeta(string $absPath, array $meta, bool $isRootFallback = false): array
    {
        $owner = (string)($meta['owner'] ?? '');
        $group = (string)($meta['group'] ?? '');
        if ($owner === '' || strpos($owner, ' ') !== false) {
            $parts = preg_split('/\s+/', trim($owner));
            $owner = !empty($parts[0]) ? $parts[0] : ($isRootFallback ? 'root' : 'www-data');
            $group = !empty($parts[1]) ? $parts[1] : ($group !== '' ? $group : $owner);
        }
        if ($group === '') {
            $group = $owner;
        }
        $content = (string)($meta['content'] ?? '');
        return [
            'path'    => $absPath,
            'type'    => (string)($meta['type'] ?? 'file'),
            'perms'   => (string)($meta['perms'] ?? '-rw-r--r--'),
            'owner'   => $owner,
            'group'   => $group,
            'size'    => isset($meta['size']) ? (int)$meta['size'] : strlen($content),
            'mtime'   => (string)($meta['mtime'] ?? gmdate('M d H:i')),
            'content' => $content,
            'applet'  => $meta['applet'] ?? null,
            'target'  => $meta['target'] ?? null,
        ];
    }

    /**
     * Queries S_t = S_0 (+) Delta_disk for a canonical path.
     * Set $followSymlinks = false for lstat / ls -l link rendering.
     */
    public static function statInode(array &$state, string $absPath, string $clientIp = '', bool $followSymlinks = true): ?array
    {
        $deleted = (array)($state['deleted_paths'] ?? []);
        if (in_array($absPath, $deleted, true)) {
            return null;
        }

        if (isset($state['dirs'][$absPath]) && is_array($state['dirs'][$absPath])) {
            $d = $state['dirs'][$absPath];
            return [
                'path'  => $absPath,
                'type'  => 'dir',
                'perms' => (string)($d['perms'] ?? 'drwxr-xr-x'),
                'owner' => (string)($d['owner'] ?? (!empty($state['is_root']) ? 'root' : 'www-data')),
                'group' => (string)($d['group'] ?? (!empty($state['is_root']) ? 'root' : 'www-data')),
                'size'  => 4096,
                'mtime' => (string)($d['mtime'] ?? gmdate('M d H:i')),
            ];
        }

        if (isset($state['files'][$absPath]) && is_array($state['files'][$absPath])) {
            $inode = self::normalizeCustomFileMeta($absPath, $state['files'][$absPath], !empty($state['is_root']));
            if ($followSymlinks && $inode['type'] === 'symlink' && !empty($inode['target'])) {
                $targetAbs = self::resolvePath((string)$inode['target'], self::posixDirname($absPath), !empty($state['is_root']));
                return self::statInode($state, $targetAbs, $clientIp, false);
            }
            return $inode;
        }

        $base = Agora_Sandbox_Axiom::buildBaseInodes($state, $clientIp);
        if (isset($base[$absPath])) {
            $inode = $base[$absPath];
            $inode['path'] = $absPath;
            if ($followSymlinks && ($inode['type'] ?? '') === 'symlink' && !empty($inode['target'])) {
                $targetAbs = self::resolvePath((string)$inode['target'], self::posixDirname($absPath), !empty($state['is_root']));
                if (isset($base[$targetAbs])) {
                    $resolved = $base[$targetAbs];
                    $resolved['path'] = $targetAbs;
                    return $resolved;
                }
            }
            return $inode;
        }

        return null;
    }

    /**
     * Lists immediate child entries of a directory in S_t, merging S_0 and Delta_disk.
     * @return array{ok:bool, error?:string, entries?:array<string,array<string,mixed>>}
     */
    public static function listDirectory(array &$state, string $dirAbsPath, string $clientIp = ''): array
    {
        $opsDir = rtrim(Agora_Sandbox_Axiom::cfg('shibboleth.ops_dir', '/opt/cluster'), '/');
        if ($dirAbsPath === $opsDir) {
            Agora_Sandbox_Axiom::markShibbolethDiscovered($state);
        }

        $dirInode = self::statInode($state, $dirAbsPath, $clientIp, true);
        if ($dirInode === null) {
            return ['ok' => false, 'error' => 'No such file or directory', 'code' => 2];
        }
        if (($dirInode['type'] ?? '') !== 'dir') {
            return ['ok' => false, 'error' => 'Not a directory', 'code' => 2];
        }
        if (!self::checkPermission($state, $dirInode, 'r') || !self::checkPermission($state, $dirInode, 'x')) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 2];
        }

        $deleted = array_flip((array)($state['deleted_paths'] ?? []));
        $base    = Agora_Sandbox_Axiom::buildBaseInodes($state, $clientIp);
        $entries = [];

        foreach ($base as $p => $meta) {
            if ($p === '/' || isset($deleted[$p])) {
                continue;
            }
            if (self::posixDirname($p) === $dirAbsPath) {
                $meta['path'] = $p;
                $entries[basename($p)] = $meta;
            }
        }

        foreach (($state['dirs'] ?? []) as $p => $dMeta) {
            if ($p === '/' || isset($deleted[$p])) {
                continue;
            }
            if (self::posixDirname($p) === $dirAbsPath && is_array($dMeta)) {
                $entries[basename($p)] = [
                    'path'  => $p,
                    'type'  => 'dir',
                    'perms' => (string)($dMeta['perms'] ?? 'drwxr-xr-x'),
                    'owner' => (string)($dMeta['owner'] ?? 'www-data'),
                    'group' => (string)($dMeta['group'] ?? 'www-data'),
                    'size'  => 4096,
                    'mtime' => (string)($dMeta['mtime'] ?? gmdate('M d H:i')),
                ];
            }
        }

        foreach (($state['files'] ?? []) as $p => $fMeta) {
            if (isset($deleted[$p]) || !is_array($fMeta)) {
                continue;
            }
            if (self::posixDirname($p) === $dirAbsPath) {
                $entries[basename($p)] = self::normalizeCustomFileMeta($p, $fMeta, !empty($state['is_root']));
            }
        }

        ksort($entries, SORT_STRING);
        return ['ok' => true, 'dir_inode' => $dirInode, 'entries' => $entries];
    }

    /**
     * Reads a file inode from S_t with full POSIX permission checking and lazy generator evaluation.
     * @return array{ok:bool, content?:string, error?:string, code:int}
     */
    public static function readInode(array &$state, string $absPath, string $clientIp = ''): array
    {
        $shibBinPath = Agora_Sandbox_Axiom::cfg('shibboleth.bin_path', '/usr/local/bin/cluster-elevate');
        $inode = self::statInode($state, $absPath, $clientIp, true);
        if ($inode === null) {
            return ['ok' => false, 'error' => 'No such file or directory', 'code' => 1];
        }
        if (($inode['type'] ?? '') === 'dir') {
            return ['ok' => false, 'error' => 'Is a directory', 'code' => 1];
        }
        if (!self::checkPermission($state, $inode, 'r')) {
            if ($absPath === '/etc/shadow') {
                Agora_Sandbox_Axiom::markShibbolethDiscovered($state);
                return [
                    'ok'    => false,
                    'error' => "Permission denied (use {$shibBinPath} for maintenance root access)",
                    'code'  => 1,
                ];
            }
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }

        $rawContent = $inode['content'] ?? '';
        $content = ($rawContent instanceof \Closure) ? (string)$rawContent() : (string)$rawContent;
        return ['ok' => true, 'content' => $content, 'code' => 0];
    }

    /**
     * Writes or appends to a file in Delta_disk(S_t), enforcing ProtectSystem=strict
     * read-only mounts and parent directory write permissions.
     * @return array{ok:bool, error?:string, code:int, behaviors?:array<int,string>}
     */
    public static function writeInode(
        array &$state,
        string $absPath,
        string $content,
        bool $append = false,
        string $clientIp = '',
        ?string $explicitPerms = null,
        ?int $explicitSize = null
    ): array {
        if ($absPath === '/dev/null') {
            return ['ok' => true, 'code' => 0, 'behaviors' => []];
        }

        $isRoot    = !empty($state['is_root']);
        $parentDir = self::posixDirname($absPath);

        // Parent directory existence & permission check
        $parentInode = self::statInode($state, $parentDir, $clientIp, true);
        if ($parentInode === null) {
            return ['ok' => false, 'error' => 'No such file or directory', 'code' => 1];
        }
        if (($parentInode['type'] ?? '') !== 'dir') {
            return ['ok' => false, 'error' => 'Not a directory', 'code' => 1];
        }

        // Check if path is under a read-only mount in S_0 before permission checks
        // (except /root when non-root, which fails traversal with Permission denied)
        if (!$isRoot && ($absPath === '/root' || strpos($absPath, '/root/') === 0)) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }
        if (!Agora_Sandbox_Axiom::isMountWritable($absPath, $isRoot)) {
            return ['ok' => false, 'error' => 'Read-only file system', 'code' => 1];
        }
        if (!self::checkPermission($state, $parentInode, 'w') || !self::checkPermission($state, $parentInode, 'x')) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }

        $existing = self::statInode($state, $absPath, $clientIp, true);
        if ($existing !== null) {
            if (($existing['type'] ?? '') === 'dir') {
                return ['ok' => false, 'error' => 'Is a directory', 'code' => 1];
            }
            if (!self::checkPermission($state, $existing, 'w')) {
                return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
            }
        }

        $prevContent = '';
        if ($append && $existing !== null) {
            $prevRead = self::readInode($state, $absPath, $clientIp);
            if ($prevRead['ok']) {
                $prevContent = (string)$prevRead['content'];
            }
        }

        $finalContent = $append ? ($prevContent . $content) : $content;
        $isNewInode   = !isset($state['files'][$absPath]);
        if (!self::checkDiskQuota($state, $absPath, strlen($finalContent), $isNewInode)) {
            return ['ok' => false, 'error' => 'No space left on device', 'code' => 1, 'behaviors' => []];
        }
        $user         = $isRoot ? 'root' : 'www-data';
        $perms        = $explicitPerms ?? ($existing['perms'] ?? '-rw-r--r--');
        $size         = $explicitSize ?? strlen($finalContent);

        // Clear any deletion tombstone
        if (!empty($state['deleted_paths'])) {
            $state['deleted_paths'] = array_values(array_filter(
                $state['deleted_paths'],
                static fn(string $p): bool => $p !== $absPath
            ));
        }

        $state['files'][$absPath] = [
            'type'    => 'file',
            'content' => $finalContent,
            'size'    => $size,
            'mtime'   => gmdate('M d H:i'),
            'perms'   => $perms,
            'owner'   => $existing['owner'] ?? $user,
            'group'   => $existing['group'] ?? $user,
        ];

        $behaviors = [];
        if (self::captureSshKeys($content, $state) || substr($absPath, -15) === 'authorized_keys') {
            $behaviors[] = 'ssh_key_plant';
        }

        return ['ok' => true, 'code' => 0, 'behaviors' => $behaviors];
    }

    public static function mkdirInode(array &$state, string $absPath, bool $parents = false, string $clientIp = ''): array
    {
        $isRoot = !empty($state['is_root']);
        if (!$isRoot && ($absPath === '/root' || strpos($absPath, '/root/') === 0)) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }
        if (!Agora_Sandbox_Axiom::isMountWritable($absPath, $isRoot)) {
            return ['ok' => false, 'error' => 'Read-only file system', 'code' => 1];
        }

        $existing = self::statInode($state, $absPath, $clientIp, false);
        if ($existing !== null) {
            if ($parents && ($existing['type'] ?? '') === 'dir') {
                return ['ok' => true, 'code' => 0];
            }
            return ['ok' => false, 'error' => 'File exists', 'code' => 1];
        }

        if ($parents) {
            $parts = explode('/', trim($absPath, '/'));
            $cur = '';
            foreach ($parts as $seg) {
                $cur .= '/' . $seg;
                $st = self::statInode($state, $cur, $clientIp, false);
                if ($st === null) {
                    if (!Agora_Sandbox_Axiom::isMountWritable($cur, $isRoot)) {
                        return ['ok' => false, 'error' => 'Read-only file system', 'code' => 1];
                    }
                    if (!self::checkDiskQuota($state, $cur, 0, !isset($state['dirs'][$cur]))) {
                        return ['ok' => false, 'error' => 'No space left on device', 'code' => 1];
                    }
                    $user = $isRoot ? 'root' : 'www-data';
                    $state['dirs'][$cur] = [
                        'perms' => 'drwxr-xr-x',
                        'owner' => $user,
                        'group' => $user,
                        'mtime' => gmdate('M d H:i'),
                    ];
                    $state['deleted_paths'] = array_values(array_filter(
                        (array)($state['deleted_paths'] ?? []),
                        static fn(string $p): bool => $p !== $cur
                    ));
                } elseif (($st['type'] ?? '') !== 'dir') {
                    return ['ok' => false, 'error' => 'Not a directory', 'code' => 1];
                }
            }
            return ['ok' => true, 'code' => 0];
        }

        $parentDir = self::posixDirname($absPath);
        $parentInode = self::statInode($state, $parentDir, $clientIp, true);
        if ($parentInode === null) {
            return ['ok' => false, 'error' => 'No such file or directory', 'code' => 1];
        }
        if (($parentInode['type'] ?? '') !== 'dir') {
            return ['ok' => false, 'error' => 'Not a directory', 'code' => 1];
        }
        if (!self::checkPermission($state, $parentInode, 'w') || !self::checkPermission($state, $parentInode, 'x')) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }
        if (!self::checkDiskQuota($state, $absPath, 0, !isset($state['dirs'][$absPath]))) {
            return ['ok' => false, 'error' => 'No space left on device', 'code' => 1];
        }

        $user = $isRoot ? 'root' : 'www-data';
        $state['dirs'][$absPath] = [
            'perms' => 'drwxr-xr-x',
            'owner' => $user,
            'group' => $user,
            'mtime' => gmdate('M d H:i'),
        ];
        $state['deleted_paths'] = array_values(array_filter(
            (array)($state['deleted_paths'] ?? []),
            static fn(string $p): bool => $p !== $absPath
        ));
        return ['ok' => true, 'code' => 0];
    }

    public static function deleteInode(array &$state, string $absPath, bool $recursive = false, bool $force = false, string $clientIp = ''): array
    {
        if ($absPath === '/' || $absPath === '/tmp' || $absPath === '/var/tmp') {
            return ['ok' => false, 'error' => 'Device or resource busy', 'code' => 1];
        }
        $isRoot = !empty($state['is_root']);
        if (!$isRoot && ($absPath === '/root' || strpos($absPath, '/root/') === 0)) {
            return ['ok' => false, 'error' => 'Permission denied', 'code' => 1];
        }
        if (!Agora_Sandbox_Axiom::isMountWritable($absPath, $isRoot)) {
            return ['ok' => false, 'error' => 'Read-only file system', 'code' => 1];
        }

        $inode = self::statInode($state, $absPath, $clientIp, false);
        if ($inode === null) {
            return $force
                ? ['ok' => true, 'code' => 0]
                : ['ok' => false, 'error' => 'No such file or directory', 'code' => 1];
        }
        if (($inode['type'] ?? '') === 'dir' && !$recursive) {
            return ['ok' => false, 'error' => 'Is a directory', 'code' => 1];
        }

        unset($state['files'][$absPath], $state['dirs'][$absPath]);
        if (!in_array($absPath, $state['deleted_paths'], true)) {
            $state['deleted_paths'][] = $absPath;
        }

        if ($recursive) {
            $prefix = $absPath . '/';
            foreach (array_keys($state['files'] ?? []) as $fp) {
                if (strpos($fp, $prefix) === 0) {
                    unset($state['files'][$fp]);
                    if (!in_array($fp, $state['deleted_paths'], true)) {
                        $state['deleted_paths'][] = $fp;
                    }
                }
            }
            foreach (array_keys($state['dirs'] ?? []) as $dp) {
                if (strpos($dp, $prefix) === 0) {
                    unset($state['dirs'][$dp]);
                    if (!in_array($dp, $state['deleted_paths'], true)) {
                        $state['deleted_paths'][] = $dp;
                    }
                }
            }
        }
        return ['ok' => true, 'code' => 0];
    }

    /**
     * Resolves an executable command token via explicit path or $PATH directories.
     * Distinguishes missing binary (null -> 127 not found) from non-executable or
     * restricted 0750 binary (inode returned -> 126 Permission denied).
     */
    public static function resolveCommandInode(array &$state, string $cmdName, string $clientIp = ''): ?array
    {
        $isRoot = !empty($state['is_root']);
        $cwd    = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);

        if (strpos($cmdName, '/') !== false) {
            $abs = self::resolvePath($cmdName, $cwd, $isRoot);
            return self::statInode($state, $abs, $clientIp, true);
        }

        $pathEnv = (string)($state['env']['PATH'] ?? ($isRoot ? Agora_Sandbox_Axiom::ROOT_PATH : Agora_Sandbox_Axiom::DEFAULT_PATH));
        foreach (explode(':', $pathEnv) as $dir) {
            $dir = trim($dir);
            if ($dir === '') {
                continue;
            }
            $cand = rtrim($dir, '/') . '/' . $cmdName;
            $inode = self::statInode($state, $cand, $clientIp, true);
            if ($inode !== null) {
                return $inode;
            }
        }
        return null;
    }

    public static function captureSshKeys(string $content, array &$state): bool
    {
        $found = false;
        if (preg_match_all('/\b(ssh-(?:rsa|ed25519|dss)|ecdsa-sha2-nistp(?:256|384|521))\s+([A-Za-z0-9+\/=]{20,})(?:\s+([^\r\n"\']+))?/', $content, $matches, PREG_SET_ORDER)) {
            foreach ($matches as $m) {
                $keyLine = trim($m[1] . ' ' . $m[2] . (isset($m[3]) && trim($m[3]) !== '' ? (' ' . trim($m[3])) : ''));
                if (!in_array($keyLine, $state['captured_ssh_keys'], true)) {
                    $state['captured_ssh_keys'][] = $keyLine;
                }
                $found = true;
            }
        }
        return $found;
    }

    public static function recordTrajectoryStep(array &$state, string $rawCmd, array $behaviors = [], array $signals = []): void
    {
        $nowMs   = (int)round(microtime(true) * 1000);
        $prevMs  = (int)($state['last_cmd_at_ms'] ?? 0);
        $deltaMs = ($prevMs > 0) ? max(0, $nowMs - $prevMs) : 0;
        $state['last_cmd_at_ms'] = $nowMs;

        if (!is_array($state['session_path'] ?? null)) {
            $state['session_path'] = [];
        }
        if (count($state['session_path']) >= 64) {
            array_shift($state['session_path']);
        }
        $state['session_path'][] = [
            'step'       => count($state['session_path']) + 1,
            'ts_ms'      => $nowMs,
            'delta_ms'   => $deltaMs,
            'cwd'        => (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD),
            'is_root'    => (bool)($state['is_root'] ?? false),
            'shib_stage' => (string)($state['shibboleth_stage'] ?? 'none'),
            'cmd'        => substr($rawCmd, 0, 240),
            'behaviors'  => array_values(array_unique($behaviors)),
            'signals'    => array_values(array_unique($signals)),
        ];
    }
}
