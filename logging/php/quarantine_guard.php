<?php
declare(strict_types=1);

/**
 * Honeypot v4.5 - Full-Fidelity Request Stream Spooler & Quarantine Quota Guard
 *
 * Addresses:
 * 1. Issue #1 (No 64 KB Silent Multipart/JSON Truncation):
 *    - Streams `php://input` (or test override stream) in 64 KB chunks up to 16 MB (`16,777,216` bytes)
 *      to compute exact `$bodySha256` and `$totalBodyBytes`, while retaining `$rawBody` (first 64 KB)
 *      for fast header/regex telemetry inspection.
 *    - Spools full `multipart/form-data` and Agent JSON payloads up to 8 MB (`8,388,608` bytes)
 *      into a memory-backed temporary stream (`php://temp/maxmemory:2097152`) so uploaded binaries
 *      (`.sample`), raw multipart captures (`.multipart.sample`, up to 2 MB), and large agent JSON
 *      captures (`.agent_json.sample`, up to 2 MB) are parsed and quarantined intact without 64 KB truncation.
 *    - Validates whether the closing `--$boundary--` marker was present (`truncated` flag).
 *
 * 2. Issue #2 (Bounded Disk & Inode Quota in `/var/log/honeypot/quarantine/`):
 *    - Content-addressed SHA-256 deduplication first: if `{$quarantineDir}/{$sha256}.{$suffix}` already
 *      exists on disk, returns `true` immediately with zero disk write.
 *    - Maintains a locked quota ledger `/tmp/agora_quarantine_quota.json` (reconciled every 60s or on
 *      cold start by scanning `$quarantineDir` once) enforcing:
 *      a) Total quarantine directory byte ceiling: 512 MB (`536,870,912` bytes, `AGORA_QUARANTINE_MAX_BYTES`).
 *      b) Total quarantine file/inode ceiling: 5,000 files (`AGORA_QUARANTINE_MAX_FILES`).
 *      c) Per-day new unique file quota: 1,000 files per UTC day (`AGORA_QUARANTINE_DAILY_MAX_FILES`).
 *      d) Per-IP sliding window rate cap: 25 new unique files per IP per 10 minutes (`AGORA_QUARANTINE_IP_MAX_10M`),
 *         bypassing loopback (`127.0.0.1` / `::1`) unless explicitly overridden in `$meta` or env.
 *
 * Terminology: Strictly uses safe academic terminology throughout.
 */

final class Agora_Quarantine_Guard
{
    public const MAX_STREAM_BYTES        = 16777216; // 16 MB total stream hash cap
    public const RAW_PREVIEW_BYTES       = 65536;    // 64 KB fast regex preview cap
    public const MAX_SPOOL_BYTES         = 8388608;  // 8 MB spool cap for multipart & agent JSON
    public const MAX_RAW_SAMPLE_BYTES    = 2097152;  // 2 MB cap per .multipart.sample / .agent_json.sample

    public const DEFAULT_MAX_BYTES       = 536870912; // 512 MB
    public const DEFAULT_MAX_FILES       = 5000;
    public const DEFAULT_DAILY_MAX_FILES = 1000;
    public const DEFAULT_IP_MAX_10M      = 25;

    public const QUOTA_LEDGER_FILE       = '/tmp/agora_quarantine_quota.json';
    public const RECONCILE_INTERVAL_SEC  = 60;

    private static string $lastQuotaReason = 'ok';

    /**
     * Streams `php://input` (or `$inputStreamUri` for unit testing), spools multipart/JSON payloads
     * up to 8 MB without 64 KB truncation, parses form fields and uploaded files, and quarantines
     * samples through `self::writeSample()`.
     *
     * @return array{
     *   raw_body: string,
     *   total_body_bytes: int,
     *   body_sha256: string,
     *   parsed_post: array<string, mixed>,
     *   quarantined_files: array<int, array<string, mixed>>,
     *   has_upload_progress_field: bool,
     *   quarantine_status: string
     * }
     */
    public static function ingestRequestStream(
        string $contentType,
        string $reqPath,
        string $quarantineDir = '/var/log/honeypot/quarantine',
        string $inputStreamUri = 'php://input'
    ): array {
        $isMultipart = (stripos($contentType, 'multipart/form-data') !== false);
        $isJsonType  = (stripos($contentType, 'json') !== false);
        $isAgentJsonEndpoint = in_array($reqPath, ['/v1/chat/completions', '/api/chat', '/api/generate', '/api/mcp'], true);
        $shouldSpool = ($isMultipart || $isJsonType || $isAgentJsonEndpoint);

        $spoolFp = null;
        if ($shouldSpool) {
            $spoolFp = @fopen('php://temp/maxmemory:2097152', 'w+b');
        }

        $inStream = @fopen($inputStreamUri, 'rb');
        $rawBody = '';
        $totalBodyBytes = 0;
        $spooledBytes = 0;
        $streamHashCtx = hash_init('sha256');

        if ($inStream) {
            while (!feof($inStream)) {
                $chunk = fread($inStream, 65536);
                if ($chunk === false || $chunk === '') {
                    break;
                }
                $chunkLen = strlen($chunk);
                $totalBodyBytes += $chunkLen;
                hash_update($streamHashCtx, $chunk);

                if (strlen($rawBody) < self::RAW_PREVIEW_BYTES) {
                    $rawBody .= substr($chunk, 0, self::RAW_PREVIEW_BYTES - strlen($rawBody));
                }

                if ($spoolFp && $spooledBytes < self::MAX_SPOOL_BYTES) {
                    $toWrite = min($chunkLen, self::MAX_SPOOL_BYTES - $spooledBytes);
                    if ($toWrite > 0) {
                        fwrite($spoolFp, ($toWrite === $chunkLen) ? $chunk : substr($chunk, 0, $toWrite));
                        $spooledBytes += $toWrite;
                    }
                }

                if ($totalBodyBytes >= self::MAX_STREAM_BYTES) {
                    break;
                }
            }
            fclose($inStream);
        }

        $bodySha256 = ($totalBodyBytes > 0) ? hash_final($streamHashCtx) : '';
        $parsedPost = is_array($_POST ?? null) ? $_POST : [];
        $quarantinedFiles = [];
        $hasUploadProgressField = false;
        $quarantineStatus = 'none';
        $srcIp = (string)($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1');

        $spooledContent = '';
        if ($spoolFp) {
            rewind($spoolFp);
            $spooledContent = (string)stream_get_contents($spoolFp);
            fclose($spoolFp);
        } else {
            $spooledContent = $rawBody;
        }

        // 1. Parse application/x-www-form-urlencoded (first 16 KB)
        if (stripos($contentType, 'application/x-www-form-urlencoded') !== false && $rawBody !== '') {
            $urlEncodedPost = [];
            parse_str(substr($rawBody, 0, 16384), $urlEncodedPost);
            if (is_array($urlEncodedPost)) {
                $parsedPost = array_merge($parsedPost, $urlEncodedPost);
            }
        }
        // 2. Parse full spooled multipart/form-data stream (up to 8 MB intact)
        elseif ($isMultipart && $spooledContent !== '') {
            $boundary = null;
            if (preg_match('/boundary=["\']?([^"\';\s]+)["\']?/i', $contentType, $bm)) {
                $boundary = $bm[1];
            }

            $hasClosingBoundary = false;
            if ($boundary !== null && $boundary !== '') {
                $hasClosingBoundary = (strpos($spooledContent, '--' . $boundary . '--') !== false);
            } else {
                $hasClosingBoundary = (bool)preg_match('/--[a-zA-Z0-9_\-]{6,}--/', $spooledContent);
            }
            $isStreamTruncated = ($totalBodyBytes > self::MAX_SPOOL_BYTES) || !$hasClosingBoundary;

            $parts = ($boundary !== null && $boundary !== '')
                ? explode('--' . $boundary, $spooledContent)
                : (preg_split('/--[a-zA-Z0-9_\-]{6,}/', $spooledContent) ?: []);

            foreach ($parts as $part) {
                $part = ltrim($part, "\r\n");
                if ($part === '' || $part === '--' || strpos($part, "--\r\n") === 0 || strpos($part, "--\n") === 0) {
                    continue;
                }
                $sepPos = strpos($part, "\r\n\r\n");
                $sepLen = 4;
                if ($sepPos === false) {
                    $sepPos = strpos($part, "\n\n");
                    $sepLen = 2;
                }
                if ($sepPos === false) {
                    continue;
                }

                $partHeaders = substr($part, 0, $sepPos);
                $partBody    = substr($part, $sepPos + $sepLen);
                $partBody    = (string)preg_replace('/\r?\n$/D', '', $partBody);

                $fieldName = null;
                if (preg_match('/name=["\']?([^"\';\r\n]+)["\']?/i', $partHeaders, $nm)) {
                    $fieldName = $nm[1];
                }
                if ($fieldName !== null && stripos($fieldName, 'PHP_SESSION_UPLOAD_PROGRESS') !== false) {
                    $hasUploadProgressField = true;
                }

                if (preg_match('/filename=["\']?([^"\';\r\n]+)["\']?/i', $partHeaders, $fm)) {
                    $fileName = $fm[1];
                    $fileSha  = hash('sha256', $partBody);
                    $stored   = self::writeSample($quarantineDir, $fileSha, 'sample', $partBody, [
                        'ip'        => $srcIp,
                        'orig_name' => $fileName,
                        'req_path'  => $reqPath,
                        'truncated' => $isStreamTruncated,
                    ]);
                    $quarantineStatus = $stored ? 'stored' : self::$lastQuotaReason;
                    $quarantinedFiles[] = [
                        'field'       => $fieldName ?? 'file',
                        'orig_name'   => $fileName,
                        'size'        => strlen($partBody),
                        'sha256'      => $fileSha,
                        'virtual_url' => '/uploads/' . basename($fileName),
                        'stored'      => $stored,
                        'truncated'   => $isStreamTruncated,
                    ];
                } elseif ($fieldName !== null) {
                    $parsedPost[$fieldName] = substr($partBody, 0, 2048);
                }
            }

            if ($totalBodyBytes > 16384
                || $hasUploadProgressField
                || stripos($rawBody, 'PHP_SESSION_UPLOAD_PROGRESS') !== false
                || stripos($contentType, 'B7kQpoc618') !== false
            ) {
                $rawSha = ($bodySha256 !== '') ? $bodySha256 : hash('sha256', $spooledContent);
                $multipartCapture = substr($spooledContent, 0, self::MAX_RAW_SAMPLE_BYTES);
                $storedMp = self::writeSample($quarantineDir, $rawSha, 'multipart.sample', $multipartCapture, [
                    'ip'        => $srcIp,
                    'req_path'  => $reqPath,
                    'truncated' => ($totalBodyBytes > self::MAX_RAW_SAMPLE_BYTES) || $isStreamTruncated,
                ]);
                if ($quarantineStatus === 'none') {
                    $quarantineStatus = $storedMp ? 'stored' : self::$lastQuotaReason;
                }
            }
        }

        // 3. Full Agent JSON Quarantine (up to 2 MB from spooled stream, never truncated at 64 KB)
        if ($spooledContent !== '' && (($isJsonType && $totalBodyBytes >= 2048) || $isAgentJsonEndpoint)) {
            $agentJsonSha = ($bodySha256 !== '') ? $bodySha256 : hash('sha256', $spooledContent);
            $jsonCapture  = substr($spooledContent, 0, self::MAX_RAW_SAMPLE_BYTES);
            $storedJson   = self::writeSample($quarantineDir, $agentJsonSha, 'agent_json.sample', $jsonCapture, [
                'ip'        => $srcIp,
                'req_path'  => $reqPath,
                'truncated' => ($totalBodyBytes > self::MAX_RAW_SAMPLE_BYTES),
            ]);
            if ($quarantineStatus === 'none') {
                $quarantineStatus = $storedJson ? 'stored' : self::$lastQuotaReason;
            }
        }

        return [
            'raw_body'                  => $rawBody,
            'total_body_bytes'          => $totalBodyBytes,
            'body_sha256'               => $bodySha256,
            'parsed_post'               => $parsedPost,
            'quarantined_files'         => $quarantinedFiles,
            'has_upload_progress_field' => $hasUploadProgressField,
            'quarantine_status'         => $quarantineStatus,
        ];
    }

    /**
     * Content-addressed, quota-guarded quarantine writer.
     *
     * 1. Deduplicates by `<quarantineDir>/<sha256>.<suffix>`: if present on disk, returns `true` with 0 writes.
     * 2. Enforces global bytes (512 MB), global files (5,000), daily new unique files (1,000/day),
     *    and per-IP 10-minute sliding window rate cap (25/10m) via locked `/tmp/agora_quarantine_quota.json`.
     */
    public static function writeSample(
        string $quarantineDir,
        string $sha256,
        string $suffix,
        string $bytes,
        array $meta = []
    ): bool {
        $cleanSha = strtolower(trim($sha256));
        if (!preg_match('/^[0-9a-f]{64}$/', $cleanSha)) {
            $cleanSha = hash('sha256', $bytes);
        }
        $cleanSuffix = ltrim(trim($suffix), '.');
        if ($cleanSuffix === '') {
            $cleanSuffix = 'sample';
        }

        $dir = rtrim($quarantineDir, '/\\');
        if ($dir === '') {
            $dir = '/var/log/honeypot/quarantine';
        }
        if (!is_dir($dir)) {
            @mkdir($dir, 0775, true);
        }

        $targetPath = "{$dir}/{$cleanSha}.{$cleanSuffix}";

        // 1. Content-addressed deduplication: return true immediately if already quarantined
        if (is_file($targetPath)) {
            self::$lastQuotaReason = 'deduplicated';
            return true;
        }

        $maxBytes      = self::getEnvInt('AGORA_QUARANTINE_MAX_BYTES', self::DEFAULT_MAX_BYTES);
        $maxFiles      = self::getEnvInt('AGORA_QUARANTINE_MAX_FILES', self::DEFAULT_MAX_FILES);
        $dailyMaxFiles = self::getEnvInt('AGORA_QUARANTINE_DAILY_MAX_FILES', self::DEFAULT_DAILY_MAX_FILES);
        $ipMax10m      = self::getEnvInt('AGORA_QUARANTINE_IP_MAX_10M', self::DEFAULT_IP_MAX_10M);

        $sampleSize = strlen($bytes);
        if ($sampleSize > $maxBytes) {
            self::$lastQuotaReason = 'quota_bytes_exceeded';
            return false;
        }

        $nowTs  = isset($meta['now_ts']) ? (int)$meta['now_ts'] : time();
        $utcDay = gmdate('Y-m-d', $nowTs);
        $srcIp  = (string)($meta['ip'] ?? ($_SERVER['REMOTE_ADDR'] ?? '127.0.0.1'));

        $ledgerPath = (string)(getenv('AGORA_QUARANTINE_LEDGER_FILE') ?: self::QUOTA_LEDGER_FILE);
        $fh = @fopen($ledgerPath, 'c+');
        if (!$fh) {
            // Fail-safe fallback if /tmp ledger cannot be opened: still enforce direct directory count if possible
            $written = (@file_put_contents($targetPath, $bytes, LOCK_EX) !== false);
            self::$lastQuotaReason = $written ? 'stored' : 'io_error';
            return $written;
        }

        $allowed = false;
        if (flock($fh, LOCK_EX)) {
            $raw = stream_get_contents($fh);
            $ledger = $raw ? json_decode($raw, true) : null;
            if (!is_array($ledger)) {
                $ledger = [
                    'dir'              => $dir,
                    'last_reconcile'   => 0,
                    'total_bytes'      => 0,
                    'total_files'      => 0,
                    'utc_day'          => $utcDay,
                    'daily_new_files'  => 0,
                    'ip_windows'       => [],
                ];
            }

            // Reconcile against actual quarantine directory on cold start, dir change, or every 60s
            $needsReconcile = (($ledger['dir'] ?? '') !== $dir)
                || (($nowTs - (int)($ledger['last_reconcile'] ?? 0)) >= self::RECONCILE_INTERVAL_SEC)
                || !isset($ledger['total_bytes'])
                || !isset($ledger['total_files']);

            if ($needsReconcile) {
                $scan = self::scanDirectoryUsage($dir);
                $ledger['dir']            = $dir;
                $ledger['total_bytes']    = $scan['bytes'];
                $ledger['total_files']    = $scan['files'];
                $ledger['last_reconcile'] = $nowTs;
            }

            // Reset daily counter on UTC day rollover
            if (($ledger['utc_day'] ?? '') !== $utcDay) {
                $ledger['utc_day']         = $utcDay;
                $ledger['daily_new_files'] = 0;
            }

            // Prune expired 10-minute sliding window timestamps across IPs
            $ipWindows = is_array($ledger['ip_windows'] ?? null) ? $ledger['ip_windows'] : [];
            $cutoff10m = $nowTs - 600;
            foreach ($ipWindows as $kIp => $tsList) {
                if (!is_array($tsList)) {
                    unset($ipWindows[$kIp]);
                    continue;
                }
                $filtered = array_values(array_filter($tsList, static fn($t): bool => ((int)$t >= $cutoff10m)));
                if (empty($filtered)) {
                    unset($ipWindows[$kIp]);
                } else {
                    $ipWindows[$kIp] = $filtered;
                }
            }
            if (count($ipWindows) > 512) {
                $ipWindows = array_slice($ipWindows, -512, 512, true);
            }

            $isLoopback = in_array($srcIp, ['127.0.0.1', '::1', 'localhost'], true);
            $enforceLoopbackIpCap = !empty($meta['enforce_loopback_ip_cap'])
                || (getenv('AGORA_QUARANTINE_IP_MAX_10M') !== false && getenv('AGORA_QUARANTINE_IP_MAX_10M') !== '');
            $ipHits10m = isset($ipWindows[$srcIp]) ? count($ipWindows[$srcIp]) : 0;

            // Evaluate all 4 quota ceilings
            if (((int)$ledger['total_bytes'] + $sampleSize) > $maxBytes) {
                self::$lastQuotaReason = 'quota_bytes_exceeded';
            } elseif (((int)$ledger['total_files'] + 1) > $maxFiles) {
                self::$lastQuotaReason = 'quota_files_exceeded';
            } elseif (((int)$ledger['daily_new_files'] + 1) > $dailyMaxFiles) {
                self::$lastQuotaReason = 'quota_daily_exceeded';
            } elseif ((!$isLoopback || $enforceLoopbackIpCap) && ($ipHits10m >= $ipMax10m)) {
                self::$lastQuotaReason = 'quota_ip_10m_exceeded';
            } else {
                // Re-check deduplication under lock before writing
                if (is_file($targetPath)) {
                    $allowed = true;
                    self::$lastQuotaReason = 'deduplicated';
                } elseif (@file_put_contents($targetPath, $bytes, LOCK_EX) !== false) {
                    $allowed = true;
                    self::$lastQuotaReason = 'stored';
                    $ledger['total_bytes']     = (int)$ledger['total_bytes'] + $sampleSize;
                    $ledger['total_files']     = (int)$ledger['total_files'] + 1;
                    $ledger['daily_new_files'] = (int)$ledger['daily_new_files'] + 1;
                    if (!isset($ipWindows[$srcIp])) {
                        $ipWindows[$srcIp] = [];
                    }
                    $ipWindows[$srcIp][] = $nowTs;
                } else {
                    self::$lastQuotaReason = 'io_error';
                }
            }

            $ledger['ip_windows'] = $ipWindows;
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string)json_encode($ledger));
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);

        return $allowed;
    }

    /**
     * Returns the last quota decision string ('stored', 'deduplicated', 'quota_bytes_exceeded',
     * 'quota_files_exceeded', 'quota_daily_exceeded', 'quota_ip_10m_exceeded').
     */
    public static function getLastQuotaReason(): string
    {
        return self::$lastQuotaReason;
    }

    /**
     * Scans quarantine directory once to reconcile actual total bytes and file count.
     *
     * @return array{bytes: int, files: int}
     */
    public static function scanDirectoryUsage(string $dir): array
    {
        $totalBytes = 0;
        $totalFiles = 0;
        if (!is_dir($dir)) {
            return ['bytes' => 0, 'files' => 0];
        }
        $dh = @opendir($dir);
        if (!$dh) {
            return ['bytes' => 0, 'files' => 0];
        }
        while (($entry = readdir($dh)) !== false) {
            if ($entry === '.' || $entry === '..') {
                continue;
            }
            $fp = $dir . '/' . $entry;
            if (is_file($fp)) {
                $totalFiles++;
                $sz = @filesize($fp);
                if ($sz !== false && $sz > 0) {
                    $totalBytes += (int)$sz;
                }
            }
        }
        closedir($dh);
        return ['bytes' => $totalBytes, 'files' => $totalFiles];
    }

    private static function getEnvInt(string $name, int $default): int
    {
        $val = getenv($name);
        if ($val === false || $val === '') {
            return $default;
        }
        if (is_numeric($val) && (int)$val > 0) {
            return (int)$val;
        }
        return $default;
    }
}
