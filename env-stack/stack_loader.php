<?php
declare(strict_types=1);

/**
 * Canonical Environment & Tech-Stack Configuration Loader (`env-stack/stack_loader.php`).
 *
 * Loads public baseline defaults from `stack.example.json` and overlays
 * `private/stack.live.json` when present (unless `AGORA_FORCE_PUBLIC_EXAMPLE=1`).
 */
final class Agora_Stack_Config
{
    private static ?array $cache = null;
    private static bool $liveLoaded = false;

    private static function deepMerge(array $base, array $override): array
    {
        foreach ($override as $key => $val) {
            if (
                is_array($val)
                && isset($base[$key])
                && is_array($base[$key])
                && !array_is_list($val)
                && !array_is_list($base[$key])
            ) {
                $base[$key] = self::deepMerge($base[$key], $val);
            } else {
                $base[$key] = $val;
            }
        }
        return $base;
    }

    public static function resetCache(): void
    {
        self::$cache = null;
        self::$liveLoaded = false;
    }

    public static function all(): array
    {
        if (self::$cache !== null) {
            return self::$cache;
        }

        $dir = __DIR__;
        $examplePath = $dir . '/stack.example.json';
        $livePath    = $dir . '/private/stack.live.json';

        $cfg = [];
        if (is_file($examplePath)) {
            $raw = @file_get_contents($examplePath);
            $decoded = $raw !== false ? @json_decode($raw, true) : null;
            if (is_array($decoded)) {
                $cfg = $decoded;
            }
        }

        $forceExample = trim((string)getenv('AGORA_FORCE_PUBLIC_EXAMPLE')) === '1';
        self::$liveLoaded = false;
        if (!$forceExample && is_file($livePath)) {
            $rawLive = @file_get_contents($livePath);
            $decodedLive = $rawLive !== false ? @json_decode($rawLive, true) : null;
            if (is_array($decodedLive)) {
                $cfg = self::deepMerge($cfg, $decodedLive);
                self::$liveLoaded = true;
            }
        }

        // Runtime environment overrides (skipped when AGORA_FORCE_PUBLIC_EXAMPLE=1)
        if (!$forceExample) {
            $envDomain = trim((string)getenv('HONEYPOT_DOMAIN'));
            if ($envDomain !== '') {
                $cfg['domain'] = $envDomain;
                $parts = explode('.', $envDomain);
                if (!empty($parts[0])) {
                    $cfg['domain_short'] = $parts[0];
                }
            }
            $envHost = trim((string)getenv('HONEYPOT_HOSTNAME'));
            if ($envHost !== '') {
                $cfg['hostname'] = $envHost;
                $internalDom = (string)($cfg['internal_domain'] ?? 'cluster.internal');
                $cfg['fqdn'] = $envHost . '.' . $internalDom;
            }
            $envPubIp = trim((string)getenv('AGORA_PUBLIC_IP'));
            if ($envPubIp !== '' && filter_var($envPubIp, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
                $cfg['public_ip'] = $envPubIp;
            }
        }

        self::$cache = $cfg;
        return self::$cache;
    }

    public static function isLiveProfile(): bool
    {
        if (self::$cache === null) {
            self::all();
        }
        return self::$liveLoaded;
    }

    public static function get(string $dotPath, mixed $default = null): mixed
    {
        $cur = self::all();
        foreach (explode('.', $dotPath) as $seg) {
            if (!is_array($cur) || !array_key_exists($seg, $cur)) {
                return $default;
            }
            $cur = $cur[$seg];
        }
        return $cur;
    }

    public static function str(string $dotPath, string $default = ''): string
    {
        $val = self::get($dotPath, $default);
        return is_scalar($val) ? (string)$val : $default;
    }

    public static function int(string $dotPath, int $default = 0): int
    {
        $val = self::get($dotPath, $default);
        return is_numeric($val) ? (int)$val : $default;
    }

    public static function arr(string $dotPath, array $default = []): array
    {
        $val = self::get($dotPath, $default);
        return is_array($val) ? $val : $default;
    }
}
