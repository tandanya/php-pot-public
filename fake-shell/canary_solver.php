<?php
/**
 * Honeypot v4.3 - Dynamic Canary Challenge Solver (PHP Stack)
 *
 * Standalone, safe challenge solver for PHP verification harnesses:
 * 1. Computes mathematical MD5/SHA1 hash canaries (e.g. md5(int), sha1(int))
 * 2. Evaluates simple mathematical expressions (e.g. echo 12345*67890, expr A + B) without eval()
 * 3. Resolves PHP_SESSION_UPLOAD_PROGRESS verification requests
 * 4. Serves uploaded PHP canary output paths from cache
 *
 * Safety Guarantee: Pure deterministic parsing; ZERO execution of untrusted PHP/shell code.
 */

class Agora_Canary_Solver {
    private static $cacheDir = "/tmp/agora_canary_cache";
    private const MAX_ENTRIES_PER_SHARD = 32;
    private const ENTRY_TTL_SEC = 1800;

    /**
     * Inspect incoming request for PHP verification challenge patterns.
     */
    public static function matchAndSolve($reqPath, $method, $rawBody, $parsedPost, $quarantinedFiles, $headers = []) {
        $normalizedHeaders = [];
        foreach ($headers as $k => $v) {
            $normalizedHeaders[strtolower((string)$k)] = $v;
        }

        // 1. Check if requesting an uploaded canary file from the canary cache
        $cachedResponse = self::checkCanaryCache($reqPath);
        if ($cachedResponse !== null) {
            return $cachedResponse;
        }

        // 2. PHP Session Upload Progress Canary
        $progressResponse = self::solveSessionUploadProgress($rawBody, $parsedPost, $normalizedHeaders);
        if ($progressResponse['handled']) {
            return $progressResponse;
        }

        // 3. Inspect uploaded/quarantined files on plausible PHP upload paths
        if (!empty($quarantinedFiles)) {
            $uploadCanary = self::solveUploadedCanary($reqPath, $quarantinedFiles);
            if ($uploadCanary['handled']) {
                return $uploadCanary;
            }
        }

        return ['handled' => false];
    }

    /**
     * Check if request matches an uploaded canary path in 256-way sharded /tmp/agora_canary_cache/
     */
    private static function checkCanaryCache($reqPath) {
        $cleanPath = explode('?', (string)$reqPath)[0];
        $basename = basename($cleanPath);
        if ($basename === "" || $basename === "/" || $basename === ".") {
            return null;
        }

        $entry = self::loadCacheEntry($cleanPath);
        if ($entry === null) {
            $entry = self::loadCacheEntry($basename);
        }
        if ($entry !== null) {
            return [
                'handled'      => true,
                'status'       => 200,
                'headers'      => [
                    'Content-Type'  => $entry['content_type'] ?? 'text/plain; charset=utf-8',
                    'Cache-Control' => 'no-cache, no-store, must-revalidate'
                ],
                'body'         => $entry['output'],
                'canary_type'  => 'cached_verification_file',
                'solved_value' => $entry['output']
            ];
        }

        return null;
    }

    /**
     * Solve PHP_SESSION_UPLOAD_PROGRESS verification checks
     */
    private static function solveSessionUploadProgress($rawBody, $parsedPost, $headers) {
        $hasUploadProgress = false;
        $progressName = "upload_progress_canary";

        if (stripos($rawBody, 'PHP_SESSION_UPLOAD_PROGRESS') !== false) {
            $hasUploadProgress = true;
            if (preg_match('/name=["\']PHP_SESSION_UPLOAD_PROGRESS["\'][\r\n\s]+([^\r\n]+)/i', $rawBody, $m)) {
                $progressName = trim($m[1]);
            }
        }

        if (!$hasUploadProgress) {
            return ['handled' => false];
        }

        // Evaluate if progressName itself embeds a canary challenge
        $solvedCanary = self::extractAndEvaluateCanary($progressName);
        $canaryOutput = ($solvedCanary !== null) ? $solvedCanary['output'] : $progressName;

        $sessId = "agora_sess_" . substr(md5($progressName), 0, 16);
        if (isset($headers['cookie']) && preg_match('/PHPSESSID=([a-zA-Z0-9_\-]+)/i', $headers['cookie'], $cm)) {
            $sessId = $cm[1];
        }

        $sessData = "upload_progress_" . $canaryOutput . "|a:5:{s:10:\"start_time\";i:" . time() . ";s:14:\"content_length\";i:" . strlen($rawBody) . ";s:15:\"bytes_processed\";i:" . strlen($rawBody) . ";s:4:\"done\";b:1;s:5:\"files\";a:1:{i:0;a:7:{s:10:\"field_name\";s:4:\"file\";s:4:\"name\";s:10:\"canary.php\";s:3:\"tmp_name\";s:14:\"/tmp/phpUpload\";s:5:\"error\";i:0;s:4:\"done\";b:1;s:10:\"start_time\";i:" . time() . ";s:15:\"bytes_processed\";i:1024;}}}";
        @file_put_contents("/tmp/sess_{$sessId}", $sessData);
        self::saveToCache("sess_{$sessId}", $canaryOutput . "\n" . $sessData, 'text/plain; charset=utf-8');

        return [
            'handled'      => true,
            'status'       => 200,
            'headers'      => [
                'Content-Type' => 'text/html; charset=utf-8',
                'Set-Cookie'   => "PHPSESSID={$sessId}; path=/; HttpOnly"
            ],
            'body'         => "{\"success\":true,\"session\":\"{$sessId}\",\"canary\":\"" . addslashes($canaryOutput) . "\",\"bytes_processed\":" . strlen($rawBody) . "}",
            'canary_type'  => 'php_session_upload_progress',
            'solved_value' => $canaryOutput
        ];
    }

    /**
     * Inspect quarantined files on plausible PHP upload paths for dynamic MD5/SHA1 or math canaries.
     */
    private static function solveUploadedCanary($reqPath, $quarantinedFiles) {
        $cleanPath = explode('?', (string)$reqPath)[0];
        $isPlausiblePhpUpload = (bool)preg_match('#^/(?:$|index\.php$|uploads?(?:/|$)|register\.php$|donate\.php$|api/upload)#i', $cleanPath);
        if (!$isPlausiblePhpUpload) {
            return ['handled' => false];
        }

        foreach ($quarantinedFiles as $file) {
            $samplePath = "/var/log/honeypot/quarantine/{$file['sha256']}.sample";
            $content = "";
            if (file_exists($samplePath)) {
                $content = file_get_contents($samplePath);
            }

            if ($content === "") {
                continue;
            }

            $solved = self::extractAndEvaluateCanary($content);
            if ($solved !== null) {
                $origBasename = basename($file['orig_name'] ?? "canary.php");
                $virtualUrl = $file['virtual_url'] ?? ("/uploads/" . $origBasename);

                self::saveToCache($origBasename, $solved['output'], $solved['content_type']);
                self::saveToCache($virtualUrl, $solved['output'], $solved['content_type']);

                // Generic JSON upload response without synthetic debug headers
                return [
                    'handled'      => true,
                    'status'       => 200,
                    'headers'      => [
                        'Content-Type' => 'application/json'
                    ],
                    'body'         => json_encode([
                        'status'  => 'success',
                        'message' => 'File stored in public cache',
                        'path'    => $virtualUrl,
                        'sha256'  => $file['sha256']
                    ]),
                    'canary_type'  => $solved['type'],
                    'solved_value' => $solved['output']
                ];
            }
        }

        return ['handled' => false];
    }

    /**
     * Pure regex extraction and deterministic calculation of canaries.
     * Safely solves:
     * - md5('...') or md5(int)
     * - sha1('...') or sha1(int)
     * - MessageDigest MD5 with constant string (Java/JSP verification probes)
     * - Basic arithmetic: N1 [*+-/] N2 or expr N1 + N2
     * - echo/printf token verification probes
     */
    public static function extractAndEvaluateCanary($text) {
        if (!is_string($text) || $text === "") {
            return null;
        }

        // Pattern A: MessageDigest with constant string (Java/JSP)
        if (preg_match('/MessageDigest\.getInstance\s*\(\s*["\']MD5["\']\s*\)/i', $text)) {
            if (preg_match('/["\'](CVE-[0-9]{4}-[0-9]+)["\']/i', $text, $cm)) {
                return [
                    'type'         => 'jsp_messagedigest_md5',
                    'output'       => md5($cm[1]),
                    'content_type' => 'text/html; charset=utf-8'
                ];
            }
            if (preg_match('/String\s+[a-zA-Z0-9_]+\s*=\s*["\']([^"\']+)["\']/i', $text, $sm)) {
                return [
                    'type'         => 'jsp_messagedigest_md5',
                    'output'       => md5($sm[1]),
                    'content_type' => 'text/html; charset=utf-8'
                ];
            }
        }

        // Pattern B: md5('string') or md5(int)
        if (preg_match('/(?:echo|print|return|var_dump)?\s*md5\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/i', $text, $m)) {
            return [
                'type'         => 'php_md5_string',
                'output'       => md5($m[1]),
                'content_type' => 'text/html; charset=utf-8'
            ];
        }
        if (preg_match('/(?:echo|print|return|var_dump)?\s*md5\s*\(\s*([0-9]+)\s*\)/i', $text, $m)) {
            return [
                'type'         => 'php_md5_int',
                'output'       => md5($m[1]),
                'content_type' => 'text/html; charset=utf-8'
            ];
        }

        // Pattern C: sha1('string') or sha1(int)
        if (preg_match('/(?:echo|print|return|var_dump)?\s*sha1\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/i', $text, $m)) {
            return [
                'type'         => 'php_sha1_string',
                'output'       => sha1($m[1]),
                'content_type' => 'text/html; charset=utf-8'
            ];
        }
        if (preg_match('/(?:echo|print|return|var_dump)?\s*sha1\s*\(\s*([0-9]+)\s*\)/i', $text, $m)) {
            return [
                'type'         => 'php_sha1_int',
                'output'       => sha1($m[1]),
                'content_type' => 'text/html; charset=utf-8'
            ];
        }

        // Pattern D: Arithmetic expression e.g. echo 12345*67890; or expr 12345 + 67890
        if (preg_match('/(?:echo|print|var_dump|expr)\s*\(?\s*([0-9]{2,10})\s*([\+\-\*\/])\s*([0-9]{2,10})\s*\)?\s*;?/i', $text, $m)) {
            $n1 = (int)$m[1];
            $op = $m[2];
            $n2 = (int)$m[3];
            $val = 0;
            switch ($op) {
                case '*': $val = $n1 * $n2; break;
                case '+': $val = $n1 + $n2; break;
                case '-': $val = $n1 - $n2; break;
                case '/': $val = ($n2 != 0) ? intdiv($n1, $n2) : 0; break;
            }

            $outputStr = (string)$val;
            if (stripos($text, 'var_dump') !== false) {
                $outputStr = "int({$val})\n";
            }

            return [
                'type'         => 'safe_arithmetic_canary',
                'output'       => $outputStr,
                'content_type' => 'text/plain; charset=utf-8'
            ];
        }

        // Pattern E: PHP self-destructing verification probe with unlink(__FILE__)
        if (preg_match('/<\?php\s+(?:echo|print)\s+[\'"]([a-zA-Z0-9_\-\.]{6,64})[\'"]\s*;[\s\S]*unlink/i', $text, $m)) {
            return [
                'type'         => 'php_echo_unlink_canary',
                'output'       => $m[1],
                'content_type' => 'text/html; charset=utf-8'
            ];
        }

        return null;
    }

    /**
     * 256-way hash-sharded, bounded cache helpers (/tmp/agora_canary_cache/shard_00..ff.json)
     */
    private static function getShardFile($key) {
        $hex = substr(md5((string)$key), 0, 2);
        return self::$cacheDir . "/shard_{$hex}.json";
    }

    private static function loadCacheEntry($key) {
        $shardFile = self::getShardFile($key);
        if (!file_exists($shardFile)) {
            return null;
        }
        $fp = @fopen($shardFile, 'rb');
        if (!$fp) {
            return null;
        }
        $entry = null;
        if (@flock($fp, LOCK_SH)) {
            $data = @stream_get_contents($fp);
            @flock($fp, LOCK_UN);
            $decoded = $data ? @json_decode($data, true) : null;
            if (is_array($decoded) && isset($decoded[$key]) && is_array($decoded[$key])) {
                $ts = (int)($decoded[$key]['timestamp'] ?? 0);
                if ($ts === 0 || (time() - $ts) <= self::ENTRY_TTL_SEC) {
                    $entry = $decoded[$key];
                }
            }
        }
        @fclose($fp);
        return $entry;
    }

    public static function saveToCache($key, $output, $contentType = 'text/plain') {
        if (!is_dir(self::$cacheDir) && !@mkdir(self::$cacheDir, 0775, true) && !is_dir(self::$cacheDir)) {
            return;
        }
        $shardFile = self::getShardFile($key);
        $fp = @fopen($shardFile, 'c+');
        if (!$fp) {
            return;
        }
        if (@flock($fp, LOCK_EX)) {
            $raw = @stream_get_contents($fp);
            $cache = $raw ? @json_decode($raw, true) : [];
            if (!is_array($cache)) {
                $cache = [];
            }
            $now = time();
            foreach ($cache as $k => $v) {
                if (($now - (int)($v['timestamp'] ?? 0)) > self::ENTRY_TTL_SEC) {
                    unset($cache[$k]);
                }
            }
            $cache[$key] = [
                'output'       => $output,
                'content_type' => $contentType,
                'timestamp'    => $now
            ];
            if (count($cache) > self::MAX_ENTRIES_PER_SHARD) {
                uasort($cache, static function ($a, $b) {
                    return ((int)($a['timestamp'] ?? 0)) <=> ((int)($b['timestamp'] ?? 0));
                });
                $cache = array_slice($cache, -self::MAX_ENTRIES_PER_SHARD, self::MAX_ENTRIES_PER_SHARD, true);
            }
            @ftruncate($fp, 0);
            @rewind($fp);
            @fwrite($fp, (string)json_encode($cache));
            @fflush($fp);
            @flock($fp, LOCK_UN);
        }
        @fclose($fp);
    }
}
