<?php
/**
 * Honeypot v4.1 - Timing Side-Channel & Latency Deception Shield
 *
 * Defends against timing side-channel fingerprinting and automated blind time-based
 * verification probes while protecting the 1-vCPU / 961 MiB DigitalOcean droplet from
 * worker exhaustion.
 *
 * Capabilities:
 * 1. Hardware Physics Latency Emulation (Box-Muller Gaussian & triangular microsecond jitter):
 *    - nvidia-smi (NVML over PCIe/NVSwitch): 18-38 ms (prevents <1ms static string unmasking)
 *    - vLLM /v1/chat/completions & Ollama /api/generate (8x H100 FP8 prefill + decode): 140-320 ms
 *    - NVMe / procfs scans (find, du -sh, ps aux, top -bn1, pg_dump): 12-45 ms
 *    - AI Cluster Metadata (/v1/models, /api/tags, /api/ps, /api/version, /api/mcp, /api/openapi.yaml): 4-14 ms
 *    - Fast EPYC fork+exec coreutils (uname, id, whoami, nproc, free, cat): 2-8 ms
 * 2. Blind Time-Based Probe Solver (Nuclei / SQLMap / Commix verification harnesses):
 *    - Detects POSIX `sleep N`, PHP/SQL `sleep(N)`, PostgreSQL `pg_sleep(N)`,
 *      MSSQL `WAITFOR DELAY '0:0:N'`, Oracle `DBMS_PIPE.RECEIVE_MESSAGE`,
 *      ICMP delay `ping -c N` / `ping -n N`, and MySQL `BENCHMARK(...)`.
 *    - Safely executes bounded delays (0.5s to max 6.0s cap) with kernel timer jitter.
 * 3. Low-Resource Overload Protection (Anti-DoS & Anti-Resource Fingerprinting):
 *    - Global non-blocking flock slot budget (/tmp/timing_slot_0..3.lock, max 4 sleepers)
 *      plus per-IP concurrency cap (max 2 sleepers per IP).
 *    - When under concurrent flood (e.g. 50 parallel requests), excess requests bypass
 *      sleep immediately (0 ms) so clients observe crisp 64-core EPYC concurrency
 *      instead of Apache prefork queue starvation.
 *    - Input length bounding helper (`sanitizeInputForRegex`) prevents ReDoS CPU spikes.
 */

class Agora_Timing_Shield {
    const MAX_GLOBAL_SLOTS    = 4;
    const MAX_PER_IP_SLOTS    = 2;
    const MAX_BLIND_SLEEP_SEC = 6.0;
    const MIN_BLIND_SLEEP_SEC = 0.2;
    const MAX_REGEX_INPUT_LEN = 8192;

    /**
     * Fast-bailout input truncation helper to prevent CPU-bound regex latency spikes
     * on oversized synthetic payloads.
     */
    public static function sanitizeInputForRegex(string $input, int $maxBytes = self::MAX_REGEX_INPUT_LEN): string {
        if (strlen($input) <= $maxBytes) {
            return $input;
        }
        return substr($input, 0, $maxBytes);
    }

    /**
     * Check whether the input contains an explicit blind timing probe
     * (sleep, pg_sleep, WAITFOR DELAY, ping -c, BENCHMARK, DBMS_PIPE.RECEIVE_MESSAGE).
     */
    public static function isBlindTimingProbe(string $text): bool {
        $parsed = self::parseBlindSleepProbe($text);
        return $parsed['detected'];
    }

    /**
     * Parse blind time-based RCE and SQLi verification payloads.
     * Returns:
     * [
     *   'detected'      => bool,
     *   'type'          => string,
     *   'requested_sec' => float,
     *   'bounded_sec'   => float
     * ]
     */
    public static function parseBlindSleepProbe(string $rawText): array {
        $text = self::sanitizeInputForRegex($rawText, 4096);
        if ($text === '') {
            return ['detected' => false, 'type' => 'none', 'requested_sec' => 0.0, 'bounded_sec' => 0.0];
        }

        $reqSec = 0.0;
        $type   = 'none';

        // 1. PostgreSQL pg_sleep(N)
        if (preg_match('/pg_sleep\s*\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)/i', $text, $m)) {
            $reqSec = (float)$m[1];
            $type   = 'sql_pg_sleep';
        }
        // 2. MSSQL WAITFOR DELAY '00:00:05'
        elseif (preg_match('/WAITFOR\s+DELAY\s+[\'"]\s*(\d{1,2})\s*:\s*(\d{1,2})\s*:\s*(\d{1,2}(?:\.\d+)?)\s*[\'"]/i', $text, $m)) {
            $reqSec = ((int)$m[1] * 3600) + ((int)$m[2] * 60) + (float)$m[3];
            $type   = 'sql_waitfor_delay';
        }
        // 3. Oracle DBMS_PIPE.RECEIVE_MESSAGE('x', N) or DBMS_LOCK.SLEEP(N)
        elseif (preg_match('/(?:DBMS_PIPE\.RECEIVE_MESSAGE\s*\([^,]+,\s*|DBMS_LOCK\.SLEEP\s*\(\s*)([0-9]+(?:\.[0-9]+)?)\s*\)/i', $text, $m)) {
            $reqSec = (float)$m[1];
            $type   = 'sql_oracle_sleep';
        }
        // 4. MySQL / PHP function sleep(N)
        elseif (preg_match('/\bsleep\s*\(\s*([0-9]+(?:\.[0-9]+)?)\s*\)/i', $text, $m)) {
            $reqSec = (float)$m[1];
            $type   = 'func_sleep';
        }
        // 5. POSIX shell `sleep N` or `sleep Ns`
        elseif (preg_match('/(?:^|[;&|`\$\(\s])sleep\s+([0-9]+(?:\.[0-9]+)?)s?(?:$|[;&|`\)\s])/i', $text, $m)) {
            $reqSec = (float)$m[1];
            $type   = 'posix_sleep';
        }
        // 6. ICMP count timing probe: `ping -c N` or `ping -n N` (each packet after 1st is ~1s)
        elseif (preg_match('/\bping\s+(?:-[a-zA-Z]+\s+)*-[cn]\s+([0-9]{1,2})\b/i', $text, $m)) {
            $packets = (int)$m[1];
            $reqSec  = max(1.0, (float)($packets - 1));
            $type    = 'icmp_ping_delay';
        }
        // 7. MySQL BENCHMARK(count, expr) -> map 1,000,000..50,000,000 iterations to 1.5..4.0s
        elseif (preg_match('/\bBENCHMARK\s*\(\s*([0-9]{6,10})\s*,/i', $text, $m)) {
            $iters  = (float)$m[1];
            $reqSec = min(5.0, max(1.0, $iters / 5000000.0));
            $type   = 'sql_benchmark';
        }

        if ($type === 'none' || $reqSec <= 0.0) {
            return ['detected' => false, 'type' => 'none', 'requested_sec' => 0.0, 'bounded_sec' => 0.0];
        }

        $bounded = min(self::MAX_BLIND_SLEEP_SEC, max(self::MIN_BLIND_SLEEP_SEC, $reqSec));
        return [
            'detected'      => true,
            'type'          => $type,
            'requested_sec' => $reqSec,
            'bounded_sec'   => $bounded
        ];
    }

    /**
     * Master entrypoint for Honeypot v4.1 realistic latency emulation.
     * Evaluates blind sleep probes, endpoint profiles, and command physics, and executes
     * a slot-guarded, jittered microsecond sleep.
     */
    public static function emulateRealisticLatency(
        string $reqPath,
        string $cmdText = '',
        string $allInput = '',
        string $ip = 'unknown',
        string $lureType = ''
    ): array {
        $safeCmd   = self::sanitizeInputForRegex($cmdText, 1024);
        $safeInput = self::sanitizeInputForRegex($allInput, 4096);
        $combined  = $safeCmd . ' ' . $safeInput;

        // 1. Check for Blind Time-Based RCE / SQLi Verification Probes first
        $blind = self::parseBlindSleepProbe($combined);
        if ($blind['detected']) {
            $baseUs   = (int)round($blind['bounded_sec'] * 1000000);
            $jitterUs = self::gaussianJitterUs(8000, 3500, 2000, 18000);
            $totalUs  = $baseUs + $jitterUs;

            $slept = self::executeSlotGuardedSleep($totalUs, $ip, true);
            return [
                'profile'          => 'blind_sleep_probe',
                'applied_us'       => $slept['slept_us'],
                'applied_ms'       => round($slept['slept_us'] / 1000.0, 2),
                'requested_sec'    => $blind['requested_sec'],
                'slot_acquired'    => $slept['slot_acquired'],
                'blind_sleep_hit'  => true,
                'blind_sleep_type' => $blind['type']
            ];
        }

        // 2. Determine Hardware Physics Profile for Command or Endpoint
        $cleanPath = rtrim(explode('?', $reqPath)[0], '/');
        if ($cleanPath === '') {
            $cleanPath = '/';
        }

        $profile = 'none';
        $targetUs = 0;
        $requireSlot = false;

        // 2A. NVIDIA NVML / nvidia-smi over PCIe Gen5 & NVSwitch (18 - 38 ms)
        if (stripos($combined, 'nvidia-smi') !== false || stripos($combined, 'nvcc') !== false) {
            $profile  = 'nvidia_smi_nvml';
            $targetUs = self::gaussianJitterUs(26500, 4500, 18000, 38000);
        }
        // 2B. Frontier LLM Inference: vLLM /v1/chat/completions & Ollama /api/generate (140 - 320 ms)
        elseif ($cleanPath === '/v1/chat/completions' ||
                $cleanPath === '/api/generate' ||
                $cleanPath === '/api/chat' ||
                in_array($lureType, ['vllm_chat', 'ollama_generate'], true)) {
            $profile     = 'llm_inference_h100';
            $targetUs    = self::gaussianJitterUs(215000, 38000, 140000, 320000);
            $requireSlot = true;
        }
        // 2C. Heavy Filesystem / Procfs / DB Dump Commands (12 - 45 ms)
        elseif ($safeCmd !== '' && preg_match('/\b(find|du|ps|top|pg_dump|mysqldump|tar|grep\s+-r|lscpu|netstat|ss)\b/i', $safeCmd)) {
            $profile  = 'procfs_nvme_scan';
            $targetUs = self::gaussianJitterUs(24000, 6500, 12000, 45000);
        }
        // 2D. Canonical Supporter Compute Gateway Metadata APIs (4 - 14 ms)
        elseif (in_array($cleanPath, ['/v1/models', '/api/tags', '/api/ps', '/api/version', '/api/mcp', '/mcp/sse', '/api/openapi.yaml', '/health'], true)) {
            $profile  = 'ai_cluster_metadata';
            $targetUs = self::gaussianJitterUs(8200, 2200, 4000, 14000);
        }
        // 2E. Fast EPYC Shell Coreutils (uname, id, whoami, nproc, free, cat /proc/cpuinfo) (2 - 8 ms)
        elseif ($safeCmd !== '') {
            $profile  = 'epyc_fast_exec';
            $targetUs = self::gaussianJitterUs(4500, 1200, 2000, 8000);
        }

        if ($targetUs <= 0) {
            return [
                'profile'          => 'none',
                'applied_us'       => 0,
                'applied_ms'       => 0.0,
                'requested_sec'    => 0.0,
                'slot_acquired'    => false,
                'blind_sleep_hit'  => false,
                'blind_sleep_type' => 'none'
            ];
        }

        // For delays >= 50ms, enforce slot lock so concurrent bursts never block workers.
        // For micro-delays (< 50ms), check if global slots are saturated before sleeping.
        if ($requireSlot || $targetUs >= 50000) {
            $slept = self::executeSlotGuardedSleep($targetUs, $ip, true);
        } else {
            if (self::isGlobalSlotPoolSaturated()) {
                $slept = ['slept_us' => 0, 'slot_acquired' => false];
                $profile = 'slot_bypass_anti_dos';
            } else {
                usleep($targetUs);
                $slept = ['slept_us' => $targetUs, 'slot_acquired' => true];
            }
        }

        return [
            'profile'          => $slept['slot_acquired'] ? $profile : 'slot_bypass_anti_dos',
            'applied_us'       => $slept['slept_us'],
            'applied_ms'       => round($slept['slept_us'] / 1000.0, 2),
            'requested_sec'    => 0.0,
            'slot_acquired'    => $slept['slot_acquired'],
            'blind_sleep_hit'  => false,
            'blind_sleep_type' => 'none'
        ];
    }

    /**
     * Generate realistic Gaussian jitter in microseconds using Box-Muller transform,
     * clamped cleanly between [$minUs, $maxUs].
     */
    public static function gaussianJitterUs(int $meanUs, int $stdDevUs, int $minUs, int $maxUs): int {
        $u1 = max(1e-7, mt_rand(1, 1000000) / 1000000.0);
        $u2 = mt_rand(1, 1000000) / 1000000.0;
        $z0 = sqrt(-2.0 * log($u1)) * cos(2.0 * M_PI * $u2);
        $val = (int)round($meanUs + ($z0 * $stdDevUs));
        return max($minUs, min($maxUs, $val));
    }

    /**
     * Acquire both a Per-IP slot lock (max 2 per IP) and a Global slot lock (max 4 total)
     * using non-blocking flock(). If either pool is full, returns immediately without sleeping.
     */
    private static function executeSlotGuardedSleep(int $durationUs, string $ip, bool $enforcePerIp = true): array {
        if ($durationUs <= 0) {
            return ['slept_us' => 0, 'slot_acquired' => false];
        }

        $ipHash = substr(md5($ip), 0, 12);
        $ipFp   = null;

        if ($enforcePerIp) {
            for ($i = 0; $i < self::MAX_PER_IP_SLOTS; $i++) {
                $pFile = "/tmp/timing_ip_{$ipHash}_{$i}.lock";
                $fp = @fopen($pFile, 'c+');
                if ($fp && @flock($fp, LOCK_EX | LOCK_NB)) {
                    $ipFp = $fp;
                    break;
                }
                if ($fp) {
                    @fclose($fp);
                }
            }
            if (!$ipFp) {
                return ['slept_us' => 0, 'slot_acquired' => false];
            }
        }

        $globalFp = null;
        for ($g = 0; $g < self::MAX_GLOBAL_SLOTS; $g++) {
            $gFile = "/tmp/timing_slot_{$g}.lock";
            $fp = @fopen($gFile, 'c+');
            if ($fp && @flock($fp, LOCK_EX | LOCK_NB)) {
                $globalFp = $fp;
                break;
            }
            if ($fp) {
                @fclose($fp);
            }
        }

        if (!$globalFp) {
            if ($ipFp) {
                @flock($ipFp, LOCK_UN);
                @fclose($ipFp);
            }
            return ['slept_us' => 0, 'slot_acquired' => false];
        }

        // Write active lock timestamp and sleep
        @ftruncate($globalFp, 0);
        @fwrite($globalFp, (string)microtime(true));
        @fflush($globalFp);

        usleep($durationUs);

        // Release locks cleanly
        @flock($globalFp, LOCK_UN);
        @fclose($globalFp);
        if ($ipFp) {
            @flock($ipFp, LOCK_UN);
            @fclose($ipFp);
        }

        return ['slept_us' => $durationUs, 'slot_acquired' => true];
    }

    /**
     * Emulate realistic database / replica verification latency on form POST submissions
     * (replaces synthetic flat `sleep(2)` calls with slot-guarded Box-Muller Gaussian jitter).
     */
    public static function emulateFormBackendLatency(string $ip = 'unknown', string $profile = 'replica_timeout'): array {
        if ($profile === 'watcher_queue') {
            $targetUs = self::gaussianJitterUs(420000, 85000, 260000, 680000);
        } else {
            // replica_timeout / bcrypt verification (~1.35s - 1.95s, non-integer organic jitter)
            $targetUs = self::gaussianJitterUs(1620000, 145000, 1280000, 1980000);
        }
        $slept = self::executeSlotGuardedSleep($targetUs, $ip, true);
        return [
            'profile'       => $slept['slot_acquired'] ? $profile : 'slot_bypass_anti_dos',
            'applied_us'    => $slept['slept_us'],
            'applied_ms'    => round($slept['slept_us'] / 1000.0, 2),
            'slot_acquired' => $slept['slot_acquired'],
        ];
    }

    /**
     * Emulate fast dynamic page render jitter (1.5ms - 6.5ms) so GET page renders exhibit
     * organic microsecond variance without slowing legitimate or scanner requests.
     */
    public static function emulateDynamicPageJitter(string $reqPath = '/', string $ip = 'unknown'): array {
        if (self::isGlobalSlotPoolSaturated()) {
            return ['profile' => 'slot_bypass_anti_dos', 'applied_us' => 0, 'applied_ms' => 0.0];
        }
        $targetUs = self::gaussianJitterUs(3200, 950, 1500, 6500);
        usleep($targetUs);
        return [
            'profile'    => 'dynamic_page_jitter',
            'applied_us' => $targetUs,
            'applied_ms' => round($targetUs / 1000.0, 2),
        ];
    }

    /**
     * Quick check if all global timing slots are currently locked.
     */
    private static function isGlobalSlotPoolSaturated(): bool {
        for ($g = 0; $g < self::MAX_GLOBAL_SLOTS; $g++) {
            $gFile = "/tmp/timing_slot_{$g}.lock";
            if (!file_exists($gFile)) {
                return false;
            }
            $fp = @fopen($gFile, 'c+');
            if ($fp) {
                if (@flock($fp, LOCK_EX | LOCK_NB)) {
                    @flock($fp, LOCK_UN);
                    @fclose($fp);
                    return false;
                }
                @fclose($fp);
            }
        }
        return true;
    }
}
