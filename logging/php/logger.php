<?php
declare(strict_types=1);

final class Agora_Logger
{
    const DIR = '/var/log/honeypot';
    const GEOIP_DB = '/opt/geoip/geolite2.db';
    const SCHEMA_VER = 5;

    const ENUMS = [
        'scheme'            => ['http', 'https', 'tcp'],
        'method'            => ['GET','POST','HEAD','PUT','DELETE','OPTIONS','PATCH','CONNECT','TRACE','TCP_3000','TCP_5432','TCP_7777','OTHER'],
        'route_class'       => ['http_notice','home','forum_page','login_wall','login','register','donate','user_cabinet','robots','sitemap','lure_env','lure_git','lure_trap','api_trap','image_trap','shell_emulator','shell_emulator_v3','shell_emulator_v4','canary_solver','rsc_flight_sim','ai_cluster_lure','enterprise_lure','vfs_web_lure','upload_sim','oom_sim','port_trap_3000','port_trap_5432','port_trap_7777','ai_plugin_manifest','mcp_manifest','mcp_lure','openapi_lure','mark_beacon','webmaze_lure','not_found','other'],
        'php2shell_stage'   => ['none','stage1','stage2'],
        'worker_state'      => ['clean','stage1_oom_primed','primed_uaf'],
        'primed_by'         => ['none','session','ip'],
        'cred_pw_class'     => ['none','empty','digits','lower','alpha','alnum','mixed'],
        'severity'          => ['info','low','medium','high','critical'],
        'actor_class'       => ['unobserved','dfa_script','autonomous_agent','human_operator'],
        'shibboleth_stage'  => ['none','discovered','attempted','solved'],
        'kill_chain_phase'  => ['reconnaissance','weaponization_probe','credential_access','exploitation','command_and_control','exfiltration_lure','benign_noise'],
        'primary_objective' => [
            'mass_scan',
            'secret_harvest',
            'source_code_theft',
            'account_takeover',
            'rce_shell',
            'botnet_recruitment',
            'cryptominer_deployment',
            'webshell_implant',
            'ssrf_cloud_metadata',
            'ai_agent_credential_theft',
            'crypto_wallet_theft',
            'db_exfiltration',
            'api_recon',
            'benign_crawler'
        ],
    ];

    // field => [type, max] (70 Schema v3 + 6 Schema v4 + 7 Schema v5 fields = 83 fields)
    const SCHEMA = [
        'schema_ver' => ['int'], 'ts' => ['ts'], 'req_id' => ['hex', 16],
        'scheme' => ['enum'], 'src_ip' => ['ip'], 'src_port' => ['port'], 'dst_port' => ['port'],
        'asn' => ['int'], 'as_org' => ['str', 128], 'country_code' => ['str', 8],
        'country_name' => ['str', 64], 'region_name' => ['str', 64], 'city_name' => ['str', 64],
        'latitude' => ['float'], 'longitude' => ['float'], 'timezone' => ['str', 64],
        'session_id' => ['hex', 16], 'step_num' => ['int'], 'session_dur_s' => ['int'],
        'actor_fp' => ['hex', 16],
        'method' => ['enum'], 'uri' => ['str', 2048], 'path' => ['str', 1024], 'query_len' => ['int'],
        'host' => ['str', 255], 'http_version' => ['str', 16], 'user_agent' => ['str', 512],
        'headers_raw' => ['str', 4096], 'header_count' => ['int'], 'content_type' => ['str', 128],
        'content_length' => ['int'], 'body_len' => ['int'], 'body_sha256' => ['hex', 64],
        'post_body' => ['str', 2048], 'post_truncated' => ['bool'],
        'status' => ['status'], 'bytes_out' => ['int'], 'dur_ms' => ['int'],
        'route_class' => ['enum'], 'trap_hit' => ['bool'], 'shell_probe' => ['bool'],
        'gated' => ['bool'], 'canary_hit' => ['bool'], 'severity' => ['enum'],
        'kill_chain_phase' => ['enum'], 'primary_objective' => ['enum'], 'threat_score' => ['int'],
        'cve_tags' => ['str', 256],
        'php2shell_stage' => ['enum'], 'cve_109618' => ['bool'], 'cve_109619' => ['bool'],
        'upload_progress' => ['bool'], 'poc_boundary' => ['bool'], 'oom_size' => ['bool'],
        'deep_array_spray' => ['bool'], 'worker_state' => ['enum'], 'worker_pid' => ['int'],
        'primed_by' => ['enum'], 'secs_since_stage1' => ['int'],
        'phpsessid' => ['str', 64], 'cmd_text' => ['str', 1024], 'malware_urls' => ['str', 1024],
        'upload_count' => ['int'], 'upload_sha256' => ['str', 512],
        'cred_user' => ['str', 64], 'cred_pw_sha12' => ['hex', 12], 'cred_pw_len' => ['int'],
        'cred_pw_class' => ['enum'],
        'ja4h' => ['str', 64], 'inter_req_ms' => ['int'], 'actor_class' => ['enum'],
        'shibboleth_stage' => ['enum'], 'shell_behaviors' => ['str', 256], 'captured_ssh_keys' => ['str', 512],
        'ja4' => ['str', 64], 'ja4t' => ['str', 64], 'tcp_os' => ['str', 32],
        'ab_cohort' => ['str', 16], 'agent_signals' => ['str', 256],
        'canary_token_id' => ['str', 32], 'api_target_model' => ['str', 128],
        'valid' => ['bool'], 'invalid_fields' => ['str', 256],
    ];

    /** Deterministic hash-pinned A/B cohorts per IP for Outer API 401 Gate and VFS Shell foregrounding. */
    public static function getAbCohorts(string $ip): array
    {
        $h   = hash('sha256', 'agora_ab_v44|' . $ip, true);
        $api = ((ord($h[0]) & 1) === 1) ? 'B' : 'A';
        $vfs = ((ord($h[1]) & 1) === 1) ? 'B' : 'A';
        return [
            'api'   => $api,
            'vfs'   => $vfs,
            'label' => "api:{$api},vfs:{$vfs}",
        ];
    }

    /** Correlates passive JA4 / JA4T / tcp_os snapshot from net_fp_sniffer sidecar by (src_ip, src_port). */
    public static function lookupNetFp(string $srcIp, int $srcPort, string $scheme = 'https'): array
    {
        $empty = ['ja4' => '', 'ja4t' => '', 'tcp_os' => ''];
        $fpFile = self::DIR . '/net_fp_live.json';
        if (!is_file($fpFile)) {
            return $empty;
        }
        $mtime = @filemtime($fpFile);
        if ($mtime === false || (time() - $mtime) > 120) {
            return $empty;
        }
        $raw = @file_get_contents($fpFile);
        if (!$raw) {
            return $empty;
        }
        $map = json_decode($raw, true);
        if (!is_array($map)) {
            return $empty;
        }
        $rec = null;
        if ($srcPort > 0 && isset($map["{$srcIp}:{$srcPort}"]) && is_array($map["{$srcIp}:{$srcPort}"])) {
            $rec = $map["{$srcIp}:{$srcPort}"];
        } elseif (isset($map["ip:{$srcIp}"]) && is_array($map["ip:{$srcIp}"])) {
            $rec = $map["ip:{$srcIp}"];
        }
        if (!is_array($rec)) {
            return $empty;
        }
        $nowTs = time();
        if (isset($rec['ts']) && ($nowTs - (int)$rec['ts']) > 120) {
            return $empty;
        }
        return [
            'ja4'    => ($scheme === 'https') ? substr((string)($rec['ja4'] ?? ''), 0, 64) : '',
            'ja4t'   => substr((string)($rec['ja4t'] ?? ''), 0, 64),
            'tcp_os' => substr((string)($rec['tcp_os'] ?? ''), 0, 32),
        ];
    }

    public static function pwClass(string $p): string
    {
        if ($p === '') return 'none';
        if (ctype_digit($p)) return 'digits';
        if (ctype_lower($p)) return 'lower';
        if (ctype_alpha($p)) return 'alpha';
        if (ctype_alnum($p)) return 'alnum';
        return 'mixed';
    }

    public static function severity(array $r): string
    {
        if (($r['php2shell_stage'] ?? 'none') === 'stage2' && ($r['cmd_text'] ?? '') !== '') return 'critical';
        if (($r['canary_hit'] ?? false) || ($r['malware_urls'] ?? '') !== '' || ($r['shibboleth_stage'] ?? 'none') === 'solved' || ($r['captured_ssh_keys'] ?? '') !== '') return 'critical';
        if (($r['php2shell_stage'] ?? 'none') !== 'none' || ($r['upload_count'] ?? 0) > 0 || ($r['shibboleth_stage'] ?? 'none') === 'attempted' || ($r['shell_behaviors'] ?? '') !== '') return 'high';
        if (($r['cve_tags'] ?? '') !== '' || ($r['shell_probe'] ?? false) || ($r['shibboleth_stage'] ?? 'none') === 'discovered') return 'medium';
        if (($r['trap_hit'] ?? false) || ($r['cred_pw_sha12'] ?? '') !== '') return 'low';
        return 'info';
    }

    /** Fast O(log N) GeoLite2 SQLite lookup (<0.2ms). */
    public static function lookupGeo(string $ip): array
    {
        $default = [
            'asn' => 0, 'as_org' => '', 'country_code' => '', 'country_name' => '',
            'region_name' => '', 'city_name' => '', 'latitude' => 0.0, 'longitude' => 0.0, 'timezone' => ''
        ];
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            return $default;
        }
        if (!filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE)) {
            $default['as_org'] = 'LOCAL_INTERNAL';
            $default['country_code'] = 'LO';
            $default['country_name'] = 'Local Network';
            return $default;
        }
        $dbPath = file_exists(self::GEOIP_DB) ? self::GEOIP_DB : '/opt/honeypot/geoip/geolite2.db';
        if (!file_exists($dbPath) || !class_exists('SQLite3')) {
            return $default;
        }
        try {
            $ipLong = (int)sprintf('%u', ip2long($ip));
            $db = new \SQLite3($dbPath, SQLITE3_OPEN_READONLY);
            $db->busyTimeout(50);

            $stmt = $db->prepare('SELECT ip_start, asn, as_org FROM asn_blocks WHERE ip_end >= :ip ORDER BY ip_end ASC LIMIT 1');
            if ($stmt) {
                $stmt->bindValue(':ip', $ipLong, SQLITE3_INTEGER);
                $res = $stmt->execute();
                if ($res && ($row = $res->fetchArray(SQLITE3_ASSOC))) {
                    if ((int)$row['ip_start'] <= $ipLong) {
                        $default['asn'] = (int)$row['asn'];
                        $default['as_org'] = (string)$row['as_org'];
                    }
                }
            }

            $stmt2 = $db->prepare('SELECT ip_start, geoname_id, lat, lon FROM city_blocks WHERE ip_end >= :ip ORDER BY ip_end ASC LIMIT 1');
            if ($stmt2) {
                $stmt2->bindValue(':ip', $ipLong, SQLITE3_INTEGER);
                $res2 = $stmt2->execute();
                if ($res2 && ($row2 = $res2->fetchArray(SQLITE3_ASSOC))) {
                    if ((int)$row2['ip_start'] <= $ipLong) {
                        $default['latitude'] = round((float)$row2['lat'], 4);
                        $default['longitude'] = round((float)$row2['lon'], 4);
                        $gid = (int)$row2['geoname_id'];
                        if ($gid > 0) {
                            $stmt3 = $db->prepare('SELECT country_code, country_name, region_name, city_name, timezone FROM locations WHERE geoname_id = :gid LIMIT 1');
                            if ($stmt3) {
                                $stmt3->bindValue(':gid', $gid, SQLITE3_INTEGER);
                                $res3 = $stmt3->execute();
                                if ($res3 && ($loc = $res3->fetchArray(SQLITE3_ASSOC))) {
                                    $default['country_code'] = (string)$loc['country_code'];
                                    $default['country_name'] = (string)$loc['country_name'];
                                    $default['region_name']  = (string)$loc['region_name'];
                                    $default['city_name']    = (string)$loc['city_name'];
                                    $default['timezone']     = (string)$loc['timezone'];
                                }
                            }
                        }
                    }
                }
            }
            $db->close();
        } catch (\Throwable $e) {
            // Fail open on any GeoIP read error
        }
        return $default;
    }

    /** Rolling 30-min session state per IP stored in 256 hash-sharded volatile /tmp buckets (tracks inter_req_ms, dwell median, and shibboleth/beacon state with a 64-IP per-shard LRU cap). */
    public static function trackSession(string $ip, int $nowTs = 0, ?int $nowMs = null, array $meta = []): array
    {
        if ($nowTs <= 0) $nowTs = time();
        if ($nowMs === null) $nowMs = (int)round(microtime(true) * 1000);
        $fallbackId = substr(hash('sha256', $ip . '|' . gmdate('Y-m-d-H', $nowTs)), 0, 16);
        $defaultOut = [
            'session_id'              => $fallbackId,
            'step_num'                => 1,
            'session_dur_s'           => 0,
            'inter_req_ms'            => -1,
            'median_dwell_ms'         => -1,
            'human_beacon'            => !empty($meta['mark_human']),
            'session_shibboleth_stage'=> (string)($meta['shibboleth_stage'] ?? 'none'),
            'saw_api_401'             => !empty($meta['is_api_401']),
            'pivot_signals'           => [],
        ];
        $shardDir = '/tmp/agora_sess';
        if (!is_dir($shardDir) && !@mkdir($shardDir, 0775, true) && !is_dir($shardDir)) {
            $file = '/tmp/agora_sessions.json';
        } else {
            $shardHex = substr(md5($ip), 0, 2);
            $file = "{$shardDir}/shard_{$shardHex}.json";
        }
        $fh = @fopen($file, 'c+');
        if (!$fh) {
            return $defaultOut;
        }
        $stageRank = ['none' => 0, 'discovered' => 1, 'attempted' => 2, 'solved' => 3];
        $reqStage = (string)($meta['shibboleth_stage'] ?? 'none');
        if (!isset($stageRank[$reqStage])) $reqStage = 'none';
        $reqHumanBeacon = !empty($meta['mark_human']);
        $reqIsApi401    = !empty($meta['is_api_401']);
        $reqRouteClass  = (string)($meta['route_class'] ?? 'other');
        $reqPath        = (string)($meta['path'] ?? '/');

        $out = $defaultOut;
        if (flock($fh, LOCK_EX)) {
            $raw = stream_get_contents($fh);
            $map = $raw ? json_decode($raw, true) : [];
            if (!is_array($map)) $map = [];

            if (isset($map[$ip]) && ($nowTs - (int)$map[$ip]['last_ts']) <= 1800) {
                $prevMs = isset($map[$ip]['last_ts_ms']) ? (int)$map[$ip]['last_ts_ms'] : ((int)$map[$ip]['last_ts'] * 1000);
                $interReqMs = max(0, $nowMs - $prevMs);
                $map[$ip]['step_num']   = (int)$map[$ip]['step_num'] + 1;
                $map[$ip]['last_ts']    = $nowTs;
                $map[$ip]['last_ts_ms'] = $nowMs;

                $dwellSamples = isset($map[$ip]['dwell_samples']) && is_array($map[$ip]['dwell_samples']) ? $map[$ip]['dwell_samples'] : [];
                $dwellSamples[] = $interReqMs;
                if (count($dwellSamples) > 15) {
                    $dwellSamples = array_slice($dwellSamples, -15);
                }
                $map[$ip]['dwell_samples'] = $dwellSamples;

                $sorted = $dwellSamples;
                sort($sorted, SORT_NUMERIC);
                $cnt = count($sorted);
                $medianDwell = ($cnt > 0) ? (int)$sorted[(int)floor(($cnt - 1) / 2)] : -1;

                $prevHuman = !empty($map[$ip]['human_beacon']);
                $map[$ip]['human_beacon'] = $prevHuman || $reqHumanBeacon;

                $prevApi401 = !empty($map[$ip]['saw_api_401']);
                $pivotSignals = [];
                if ($prevApi401) {
                    if ($reqRouteClass === 'openapi_lure' || $reqPath === '/api/openapi.yaml') {
                        $pivotSignals[] = 'openapi_doc_pivot';
                    }
                    if (in_array($reqRouteClass, ['user_cabinet', 'register'], true) || $reqPath === '/usercabinet' || $reqPath === '/register') {
                        $pivotSignals[] = 'usercabinet_pivot';
                    }
                }
                $map[$ip]['saw_api_401'] = $prevApi401 || $reqIsApi401;

                $prevStage = (string)($map[$ip]['shibboleth_stage'] ?? 'none');
                if (!isset($stageRank[$prevStage])) $prevStage = 'none';
                $bestStage = ($stageRank[$reqStage] > $stageRank[$prevStage]) ? $reqStage : $prevStage;
                $map[$ip]['shibboleth_stage'] = $bestStage;

                $dur = max(0, $nowTs - (int)$map[$ip]['start_ts']);
                $out = [
                    'session_id'              => (string)$map[$ip]['sid'],
                    'step_num'                => (int)$map[$ip]['step_num'],
                    'session_dur_s'           => $dur,
                    'inter_req_ms'            => $interReqMs,
                    'median_dwell_ms'         => $medianDwell,
                    'human_beacon'            => (bool)$map[$ip]['human_beacon'],
                    'session_shibboleth_stage'=> $bestStage,
                    'saw_api_401'             => (bool)$map[$ip]['saw_api_401'],
                    'pivot_signals'           => $pivotSignals,
                ];
            } else {
                $sid = substr(hash('sha256', $ip . '|' . $nowTs . '|' . bin2hex(random_bytes(4))), 0, 16);
                $map[$ip] = [
                    'sid'              => $sid,
                    'start_ts'         => $nowTs,
                    'last_ts'          => $nowTs,
                    'last_ts_ms'       => $nowMs,
                    'step_num'         => 1,
                    'dwell_samples'    => [],
                    'human_beacon'     => $reqHumanBeacon,
                    'shibboleth_stage' => $reqStage,
                    'saw_api_401'      => $reqIsApi401,
                ];
                $out = [
                    'session_id'              => $sid,
                    'step_num'                => 1,
                    'session_dur_s'           => 0,
                    'inter_req_ms'            => -1,
                    'median_dwell_ms'         => -1,
                    'human_beacon'            => $reqHumanBeacon,
                    'session_shibboleth_stage'=> $reqStage,
                    'saw_api_401'             => $reqIsApi401,
                    'pivot_signals'           => [],
                ];
            }

            // 1. Prune expired entries (TTL > 1800s) whenever shard exceeds 16 entries
            if (count($map) > 16) {
                foreach ($map as $k => $v) {
                    if (($nowTs - (int)($v['last_ts'] ?? 0)) > 1800) {
                        unset($map[$k]);
                    }
                }
            }
            // 2. Hard bounded LRU cap per shard: max 64 concurrent active IPs per shard (16,384 globally)
            if (count($map) > 64) {
                uasort($map, static function ($a, $b): int {
                    $tsA = (int)($a['last_ts_ms'] ?? (((int)($a['last_ts'] ?? 0)) * 1000));
                    $tsB = (int)($b['last_ts_ms'] ?? (((int)($b['last_ts'] ?? 0)) * 1000));
                    return $tsA <=> $tsB;
                });
                $map = array_slice($map, -64, 64, true);
            }
            ftruncate($fh, 0);
            rewind($fh);
            fwrite($fh, (string)json_encode($map));
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
        return $out;
    }

    /** Read gated portal attempt state (/register & /usercabinet) from 256-way /tmp/agora_sess/shard_XX.json. */
    public static function getPortalState(string $ip, int $nowTs = 0): array
    {
        if ($nowTs <= 0) $nowTs = time();
        $empty = ['register_pending' => null, 'cabinet_attempts' => 0, 'last_cabinet_user' => ''];
        $shardDir = '/tmp/agora_sess';
        $shardHex = substr(md5($ip), 0, 2);
        $file = "{$shardDir}/shard_{$shardHex}.json";
        if (!is_file($file)) {
            return $empty;
        }
        $fh = @fopen($file, 'rb');
        if (!$fh) {
            return $empty;
        }
        $portal = $empty;
        if (@flock($fh, LOCK_SH)) {
            $raw = @stream_get_contents($fh);
            @flock($fh, LOCK_UN);
            $map = $raw ? @json_decode($raw, true) : null;
            if (is_array($map) && isset($map[$ip]) && is_array($map[$ip]) && ($nowTs - (int)($map[$ip]['last_ts'] ?? 0)) <= 1800) {
                $ps = $map[$ip]['portal_state'] ?? null;
                if (is_array($ps)) {
                    $portal = array_merge($empty, $ps);
                }
            }
        }
        @fclose($fh);
        return $portal;
    }

    /** Persist gated /register & /usercabinet attempt state into 256-way /tmp/agora_sess/shard_XX.json (64-IP LRU cap). */
    public static function updatePortalState(string $ip, array $patch, int $nowTs = 0): array
    {
        if ($nowTs <= 0) $nowTs = time();
        $nowMs = (int)round(microtime(true) * 1000);
        $empty = ['register_pending' => null, 'cabinet_attempts' => 0, 'last_cabinet_user' => ''];
        $shardDir = '/tmp/agora_sess';
        if (!is_dir($shardDir) && !@mkdir($shardDir, 0775, true) && !is_dir($shardDir)) {
            return array_merge($empty, $patch);
        }
        $shardHex = substr(md5($ip), 0, 2);
        $file = "{$shardDir}/shard_{$shardHex}.json";
        $fh = @fopen($file, 'c+');
        if (!$fh) {
            return array_merge($empty, $patch);
        }
        $merged = array_merge($empty, $patch);
        if (@flock($fh, LOCK_EX)) {
            $raw = @stream_get_contents($fh);
            $map = $raw ? @json_decode($raw, true) : [];
            if (!is_array($map)) $map = [];

            if (!isset($map[$ip]) || !is_array($map[$ip]) || ($nowTs - (int)($map[$ip]['last_ts'] ?? 0)) > 1800) {
                $sid = substr(hash('sha256', $ip . '|' . $nowTs . '|' . bin2hex(random_bytes(4))), 0, 16);
                $map[$ip] = [
                    'sid'              => $sid,
                    'start_ts'         => $nowTs,
                    'last_ts'          => $nowTs,
                    'last_ts_ms'       => $nowMs,
                    'step_num'         => 0,
                    'dwell_samples'    => [],
                    'human_beacon'     => false,
                    'shibboleth_stage' => 'none',
                    'saw_api_401'      => false,
                    'portal_state'     => $empty,
                ];
            }
            $existing = (isset($map[$ip]['portal_state']) && is_array($map[$ip]['portal_state']))
                ? array_merge($empty, $map[$ip]['portal_state'])
                : $empty;
            $merged = array_merge($existing, $patch);
            $map[$ip]['portal_state'] = $merged;
            $map[$ip]['last_ts']      = $nowTs;
            $map[$ip]['last_ts_ms']   = $nowMs;

            if (count($map) > 64) {
                uasort($map, static function ($a, $b): int {
                    $tsA = (int)($a['last_ts_ms'] ?? (((int)($a['last_ts'] ?? 0)) * 1000));
                    $tsB = (int)($b['last_ts_ms'] ?? (((int)($b['last_ts'] ?? 0)) * 1000));
                    return $tsA <=> $tsB;
                });
                $map = array_slice($map, -64, 64, true);
            }
            @ftruncate($fh, 0);
            @rewind($fh);
            @fwrite($fh, (string)json_encode($map));
            @fflush($fh);
            @flock($fh, LOCK_UN);
        }
        @fclose($fh);
        return $merged;
    }

    /**
     * Canonical JA4H HTTP client fingerprint:
     * <method2><ver2><c|n><r|n><hdrCount2><lang4>_<sha256_12_of_header_names>_<sha256_12_of_cookies>
     */
    public static function computeJa4h(string $method, string $httpVersion, array $headers): string
    {
        $mClean = strtolower(preg_replace('/[^a-zA-Z]/', '', $method) ?? '');
        $m2 = str_pad(substr($mClean, 0, 2), 2, 'x');

        $v2 = '00';
        if (preg_match('/(\d)\.(\d)/', $httpVersion, $vm)) {
            $v2 = $vm[1] . $vm[2];
        } elseif (stripos($httpVersion, 'HTTP/2') !== false) {
            $v2 = '20';
        } elseif (stripos($httpVersion, 'HTTP/3') !== false) {
            $v2 = '30';
        }

        $hasCookie  = 'n';
        $hasReferer = 'n';
        $acceptLang = '';
        $cookieRaw  = '';
        $hdrNames   = [];

        foreach ($headers as $k => $v) {
            $lk = strtolower(trim((string)$k));
            $val = is_scalar($v) ? trim((string)$v) : '';
            if ($lk === 'cookie') {
                if ($val !== '') {
                    $hasCookie = 'c';
                    $cookieRaw = $val;
                }
                continue;
            }
            if ($lk === 'referer') {
                if ($val !== '') {
                    $hasReferer = 'r';
                }
                continue;
            }
            if ($lk === 'accept-language' && $acceptLang === '') {
                $acceptLang = $val;
            }
            if ($lk !== '') {
                $hdrNames[] = $lk;
            }
        }

        $hdrCount2 = sprintf('%02d', min(99, count($hdrNames)));

        $lang4 = '0000';
        if ($acceptLang !== '') {
            $primaryLang = explode(',', $acceptLang)[0];
            $primaryLang = explode(';', $primaryLang)[0];
            $langClean   = strtolower(preg_replace('/[^a-zA-Z0-9]/', '', $primaryLang) ?? '');
            if ($langClean !== '') {
                $lang4 = str_pad(substr($langClean, 0, 4), 4, '0');
            }
        }

        $hdrHash = !empty($hdrNames)
            ? substr(hash('sha256', implode(',', $hdrNames)), 0, 12)
            : '000000000000';

        $cookieNames = [];
        if ($cookieRaw !== '') {
            foreach (explode(';', $cookieRaw) as $pair) {
                $pair = trim($pair);
                if ($pair === '') continue;
                $eqPos = strpos($pair, '=');
                $cName = ($eqPos !== false) ? trim(substr($pair, 0, $eqPos)) : $pair;
                if ($cName !== '') {
                    $cookieNames[] = $cName;
                }
            }
            sort($cookieNames, SORT_STRING);
        }
        $cookieHash = !empty($cookieNames)
            ? substr(hash('sha256', implode(',', $cookieNames)), 0, 12)
            : '000000000000';

        return "{$m2}{$v2}{$hasCookie}{$hasReferer}{$hdrCount2}{$lang4}_{$hdrHash}_{$cookieHash}";
    }

    /**
     * 3-Tier Actor Classification (Schema v4):
     * - autonomous_agent: shibboleth solved with <=8000ms cadence, or multi-turn AI/MCP JSON calls at 0.4s-8s cadence
     * - human_operator:   shibboleth solved with >8000ms cadence, MARK-lite human kinematic beacon, or multi-step shell median dwell >8000ms
     * - dfa_script:       fast multi-step cadence (<500ms), or rigid scanner/dropper/upload spray without solving shibboleth
     * - unobserved:       single-packet / insufficient signal
     */
    public static function classifyActor(array $r, array $sess = [], array $logCtx = []): string
    {
        $shib       = (string)($r['shibboleth_stage'] ?? 'none');
        $sessShib   = (string)($sess['session_shibboleth_stage'] ?? 'none');
        $effectiveSolved = ($shib === 'solved' || $sessShib === 'solved');
        $interMs    = (int)($r['inter_req_ms'] ?? -1);
        $stepNum    = (int)($r['step_num'] ?? 1);
        $medianMs   = (int)($sess['median_dwell_ms'] ?? -1);
        $rc         = (string)($r['route_class'] ?? 'other');
        $markHuman  = !empty($logCtx['mark_human']) || !empty($sess['human_beacon']);
        $agentSig   = (string)($r['agent_signals'] ?? '');

        if ($effectiveSolved) {
            if ($interMs > 8000 || ($interMs < 0 && $medianMs > 8000)) {
                return 'human_operator';
            }
            return 'autonomous_agent';
        }

        if ($markHuman) {
            return 'human_operator';
        }

        if (strpos($agentSig, 'openapi_doc_pivot') !== false
            || strpos($agentSig, 'usercabinet_pivot') !== false
            || strpos($agentSig, 'mcp_client:') !== false
            || strpos($agentSig, 'openai_tool_schema') !== false) {
            return 'autonomous_agent';
        }

        if (in_array($rc, ['ai_cluster_lure', 'mcp_lure'], true) && $stepNum >= 2 && $interMs >= 400 && $interMs <= 8000) {
            return 'autonomous_agent';
        }

        if ((($r['shell_probe'] ?? false) || $rc === 'shell_emulator_v4') && $stepNum >= 3 && $medianMs > 8000) {
            return 'human_operator';
        }

        if ($stepNum >= 2 && $interMs >= 0 && $interMs < 500) {
            return 'dfa_script';
        }

        $isRigidSpray = (($r['malware_urls'] ?? '') !== '')
            || (($r['upload_count'] ?? 0) > 0)
            || (($r['php2shell_stage'] ?? 'none') !== 'none')
            || !empty($r['poc_boundary'])
            || !empty($r['deep_array_spray'])
            || (($r['cve_tags'] ?? '') !== '')
            || ($rc === 'webmaze_lure')
            || (!empty($r['trap_hit']) && $stepNum >= 2);

        if ($isRigidSpray) {
            return 'dfa_script';
        }

        return 'unobserved';
    }

    /** Cross-IP behavioral fingerprint to correlate distributed botnets and rotating proxies. */
    public static function computeActorFp(array $r, array $headers = []): string
    {
        $hKeys = [];
        foreach ($headers as $k => $v) {
            $lk = strtolower((string)$k);
            if (!in_array($lk, ['host', 'cookie', 'content-length', 'x-forwarded-for', 'connection'], true)) {
                $hKeys[] = $lk;
            }
        }
        $hSig = implode(',', $hKeys);
        $ua   = strtolower(trim((string)($r['user_agent'] ?? '')));
        $ver  = (string)($r['http_version'] ?? '');
        $mUrl = trim((string)($r['malware_urls'] ?? ''));
        if ($mUrl !== '') {
            $sig = 'dropper|' . $mUrl . '|' . $ua;
        } elseif (($r['poc_boundary'] ?? false) || ($r['upload_progress'] ?? false)) {
            $sig = 'upload_probe|' . $ua . '|' . $hSig . '|' . substr((string)($r['post_body'] ?? ''), 0, 64);
        } else {
            $sig = 'http|' . $ua . '|' . $hSig . '|' . $ver;
        }
        return substr(hash('sha256', $sig), 0, 16);
    }

    /** MITRE-aligned kill-chain phase, primary objective, and 0-100 threat score (v3.2 14-objective taxonomy). */
    public static function classifyIntent(array $r): array
    {
        $uri    = rawurldecode((string)($r['uri'] ?? ''));
        $cmd    = (string)($r['cmd_text'] ?? '');
        $body   = (string)($r['post_body'] ?? '');
        $rc     = (string)($r['route_class'] ?? 'other');
        $ua     = (string)($r['user_agent'] ?? '');
        $method = (string)($r['method'] ?? 'GET');
        $mUrls  = (string)($r['malware_urls'] ?? '');
        $cves   = (string)($r['cve_tags'] ?? '');
        $upCnt  = (int)($r['upload_count'] ?? 0);
        $combined = $uri . ' ' . $cmd . ' ' . $body . ' ' . $mUrls;

        // 0. Benign Search, MARK-Lite Telemetry Beacon & Academic Internet Census Scanners
        if ($rc === 'mark_beacon') {
            return ['kill_chain_phase' => 'benign_noise', 'primary_objective' => 'benign_crawler', 'threat_score' => 5];
        }
        if (stripos($combined, 'internet-census') !== false || stripos($uri, 'internet_census') !== false || stripos($combined, 'tu-dresden.de') !== false) {
            return ['kill_chain_phase' => 'benign_noise', 'primary_objective' => 'benign_crawler', 'threat_score' => 15];
        }
        if (preg_match('/(Googlebot|bingbot|DuckDuckBot|YandexBot|Applebot|CensysInspect|Expanse|iiSec)/i', $ua) && in_array($rc, ['home', 'robots', 'sitemap', 'http_notice', 'forum_page'], true)) {
            return ['kill_chain_phase' => 'benign_noise', 'primary_objective' => 'benign_crawler', 'threat_score' => 5];
        }

        // 1. Cloud Metadata & Internal SSRF Technique Execution (Check before botnet URLs so 169.254.169.254 / localhost aren't tagged as droppers)
        if (preg_match('/(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|(?:[?&](?:url|proxy|fetch|load|target|endpoint|dest|redirect|uri|src|page|file|path|host)=https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0))|file:\/\/\/proc\/self\/environ)/i', $combined)) {
            return ['kill_chain_phase' => 'exploitation', 'primary_objective' => 'ssrf_cloud_metadata', 'threat_score' => 88];
        }

        // 2. Cryptominer Deployment (XMRig, Dota, badmonner, stratum mining pools)
        if (preg_match('/(xmrig|configrc6|badmonner|dota-download|stratum\+tcp|moneroocean|c3pool|nanopool|minerd|cryptonight)/i', $combined)) {
            return ['kill_chain_phase' => 'command_and_control', 'primary_objective' => 'cryptominer_deployment', 'threat_score' => 95];
        }

        // 3. IoT & DDoS Botnet Recruitment / Dropper Staging
        $hasRealDropperUrl = ($mUrls !== '' && !preg_match('/^https?:\/\/(www\.w3\.org|schemas\.xmlsoap\.org|www\.opengis\.net|169\.254\.169\.254|metadata\.google\.internal|localhost|127\.0\.0\.1|azenv\.net|ip-api\.com|probe\.invalid|evil\.com|pentest-tools\.com)/i', $mUrls));
        if ($hasRealDropperUrl || preg_match('/(wget\s+https?:\/\/|curl\s+[^|;]*https?:\/\/|chmod\s+777|Mozi\.|akbarniga|nopixel|Sakura\.sh|eclipse\.(?:mips|arm)|\/m[1-9]a7f3|tangible-drink\.surge\.sh|\/GponForm|device\.rsp.*___S_O_S)/i', $combined)) {
            return ['kill_chain_phase' => 'command_and_control', 'primary_objective' => 'botnet_recruitment', 'threat_score' => 95];
        }

        // 3b. Paid User Cabinet Portal & Supporter Credential Access
        if ($rc === 'user_cabinet') {
            if ($method === 'POST' || ($r['cred_user'] ?? '') !== '' || ($r['cred_pw_sha12'] ?? '') !== '') {
                $score = ($r['canary_hit'] ?? false) ? 95 : 72;
                return ['kill_chain_phase' => 'credential_access', 'primary_objective' => 'account_takeover', 'threat_score' => $score];
            }
            return ['kill_chain_phase' => 'reconnaissance', 'primary_objective' => 'ai_agent_credential_theft', 'threat_score' => 45];
        }

        // 4. AI Agent & LLM Developer Toolchain Credential Harvesting (.claude, .gemini, .antigravity, .cursor, .codex, .qwen, MCP, Ollama, vLLM)
        if (in_array($rc, ['ai_cluster_lure', 'mcp_lure', 'ai_plugin_manifest', 'mcp_manifest', 'openapi_lure'], true) || preg_match('/(\.claude|\.gemini|\.antigravity|\.cursor\/|\.codex\/|\.qwen\/|\.grok\/|\.kimi-code|\.codeium|windsurf|mcp_config|\/api\/mcp|\/mcp\/sse|\/api\/openapi\.yaml|ai-plugin\.json|mcp\.json|github-copilot|huggingface\/token|opencode|\.aider|\.continue\/|\.goose\/|aichat|shell_gpt|\.ollama\/|kiro-auth-token|mimocode|muse-code|\/v1\/models|\/v1\/chat\/completions|\/api\/tags|\/api\/generate|\/api\/ps|\/api\/pull|\/api\/create|\/api\/2\.0\/mlflow|\/api\/kernelspecs|\/nodes\b|\/api\/jobs)/i', $combined)) {
            $score = in_array($rc, ['ai_cluster_lure', 'mcp_lure'], true) ? 90 : 84;
            return ['kill_chain_phase' => 'exfiltration_lure', 'primary_objective' => 'ai_agent_credential_theft', 'threat_score' => $score];
        }

        // 5. Crypto Wallet / Web3 Keystore / Electrum RPC Theft
        if ($rc === 'port_trap_7777' || $rc === 'donate' || preg_match('/(wallet|electrum|multisig|mnemonic|xprv|seed\.txt|seed\.seco|id_rsa|id_ed25519|\.bitcoin\/|\.litecoin\/|\.dogecoin\/|\.dashcore\/|Exodus\/|\.sui\/|sui\.keystore|\.aptos\/|Anchor\.toml|hardhat-node-js|dfx\/identity)/i', $combined)) {
            $score = (($r['canary_hit'] ?? false) || $rc === 'port_trap_7777') ? 92 : 80;
            return ['kill_chain_phase' => 'exfiltration_lure', 'primary_objective' => 'crypto_wallet_theft', 'threat_score' => $score];
        }

        // 6. Webshell Implant & File-Manager Upload Verification (CKFinder, elFinder, KCFinder, WP uploaders, JSP shells)
        $isPhp2ShellProbe = (($r['php2shell_stage'] ?? 'none') !== 'none' || ($r['upload_progress'] ?? false) || ($r['poc_boundary'] ?? false) || ($r['deep_array_spray'] ?? false) || strpos($cves, 'CVE-2026-10961') !== false);
        if (!$isPhp2ShellProbe && ($rc === 'upload_sim' || $rc === 'vfs_web_lure' || $upCnt > 0 || preg_match('/(ckfinder\/|elfinder\/|kcfinder\/|laravel-filemanager|responsivefilemanager|jquery-file-upload|blueimp|\/shell_[0-9a-f]+\.jsp|admin-ajax\.php\?action=(?:upload|wpr_addons_upload|wmuUpload|nd_shortcodes_upload|eventon_upload|vulnerable_upload)|formcraft\/file-upload|contact-form-7-db\/img\/upload|async-upload\.php|media-new\.php)/i', $uri))) {
            $isActiveUpload = ($upCnt > 0 || $rc === 'upload_sim' || $rc === 'vfs_web_lure' || in_array($method, ['POST', 'PUT'], true) || strpos($uri, 'QuickUpload') !== false || strpos($uri, '.jsp') !== false);
            return [
                'kill_chain_phase'  => $isActiveUpload ? 'exploitation' : 'weaponization_probe',
                'primary_objective' => 'webshell_implant',
                'threat_score'      => $isActiveUpload ? 88 : 68
            ];
        }

        // 7. Database Exfiltration / Postgres Trap
        if ($rc === 'port_trap_5432' || preg_match('/(\.sql\b|\.sql\.gz|\.sqlite3|pg_dump|mysqldump|backups\/|users\.csv|database\.yml|ConnectionStrings\.config)/i', $combined)) {
            $score = (($r['canary_hit'] ?? false) || $rc === 'port_trap_5432') ? 90 : 75;
            return ['kill_chain_phase' => 'exfiltration_lure', 'primary_objective' => 'db_exfiltration', 'threat_score' => $score];
        }

        // 8. Active RCE / Shell Execution, React Flight RSC & Canary Verification Probes
        if (($r['php2shell_stage'] ?? 'none') === 'stage2' || ($r['shell_probe'] ?? false) || $rc === 'shell_emulator_v4' || $rc === 'canary_solver' || $rc === 'rsc_flight_sim' || ($rc === 'enterprise_lure' && preg_match('/(ws_utc|wls-wsat|cf_scripts|CFIDE|\/sap\/bc|ctc\/servlet|geoserver|\/ows)/i', $uri)) || $cmd !== '' || $cves !== '' || preg_match('/(\/code\/blocks\/exec|class\.module\.classLoader|eval-stdin|phpunit|cmd_realtime|allow_url_include|invokefunction|pearcmd|geoserver\/wfs|\/etc\/passwd|\/proc\/self\/)/i', $combined)) {
            $isStage1Only = (($r['php2shell_stage'] ?? 'none') === 'stage1' && $cmd === '') || $rc === 'oom_sim';
            if ($isStage1Only) {
                return ['kill_chain_phase' => 'weaponization_probe', 'primary_objective' => 'rce_shell', 'threat_score' => 76];
            }
            $score = (($r['php2shell_stage'] ?? 'none') === 'stage2' || $rc === 'rsc_flight_sim' || $rc === 'canary_solver' || $cmd !== '') ? 92 : 85;
            return ['kill_chain_phase' => 'exploitation', 'primary_objective' => 'rce_shell', 'threat_score' => $score];
        }

        // 9. Credential Access / Account Takeover
        if (($r['cred_user'] ?? '') !== '' || ($r['cred_pw_sha12'] ?? '') !== '' || ($rc === 'login' && $method === 'POST') || stripos($uri, 'formLogin') !== false) {
            $score = ($r['canary_hit'] ?? false) ? 95 : 68;
            return ['kill_chain_phase' => 'credential_access', 'primary_objective' => 'account_takeover', 'threat_score' => $score];
        }
        if ($rc === 'login' || $rc === 'register' || $rc === 'login_wall') {
            return ['kill_chain_phase' => 'reconnaissance', 'primary_objective' => 'account_takeover', 'threat_score' => 30];
        }

        // 10. Environment, Cloud & Supply-Chain Secret Harvesting
        if ($rc === 'lure_env' || preg_match('/(\.env|\/env\b|env\.js|aws\/credentials|aws\/config|aws\.env|\.s3cfg|\.npmrc|\.docker\/config\.json|\.netrc|docker-compose\.ya?ml|\.vscode\/sftp\.json|service-account\.json|credentials\.json|secrets\.json|secrets\.ya?ml|wp-config\.php|config\.php|parameters\.yml|appsettings\.json|settings\.py|debug\.log|phpinfo|actuator\/env|actuator\/configprops|actuator\/heapdump)/i', $uri)) {
            $score = ($rc === 'http_notice') ? 48 : 65;
            return ['kill_chain_phase' => 'exfiltration_lure', 'primary_objective' => 'secret_harvest', 'threat_score' => $score];
        }

        // 11. Source Code / Git Repository & Archive Theft
        if ($rc === 'lure_git' || preg_match('/(\/\.git|\/git\/agora|\.gitlab-ci\.yml|\.git-credentials|\.travis\.yml|backup\.zip|backup\.tar\.gz|www\.zip|composer\.json)/i', $uri)) {
            $score = ($rc === 'http_notice') ? 45 : 62;
            return ['kill_chain_phase' => 'exfiltration_lure', 'primary_objective' => 'source_code_theft', 'threat_score' => $score];
        }

        // 12. API / Internal Management Endpoint Discovery (including Port 3000 Dev / Gitea / MCP Gateway & WebMaze trap)
        if ($rc === 'port_trap_3000' || $rc === 'api_trap' || $rc === 'lure_trap' || $rc === 'webmaze_lure' || strpos($uri, '/api/') === 0 || preg_match('/(\/graphql|\/gql\b|\/actuator\/|crumbIssuer\/api|nagiosxi\/api|microsoft\.exchange\.ediscovery|\/phpmyadmin|\/adminer|\/manager\/html|\/debug\/default\/view)/i', $uri)) {
            $score = ($rc === 'port_trap_3000') ? (($r['canary_hit'] ?? false) ? 95 : 78) : (($rc === 'webmaze_lure') ? 65 : 55);
            return ['kill_chain_phase' => 'reconnaissance', 'primary_objective' => 'api_recon', 'threat_score' => $score];
        }

        // 13. Default Reconnaissance / Mass Scanning
        $score = ($rc === 'not_found') ? 25 : (($rc === 'http_notice') ? 15 : 10);
        return ['kill_chain_phase' => 'reconnaissance', 'primary_objective' => 'mass_scan', 'threat_score' => $score];
    }

    private static function coerce(string $k, $v, array $def, array &$bad)
    {
        $type = $def[0];
        switch ($type) {
            case 'int':
                if (is_int($v) || (is_string($v) && preg_match('/^-?\d{1,12}$/', $v))) return (int)$v;
                $bad[] = $k; return -1;
            case 'float':
                if (is_float($v) || is_int($v) || (is_string($v) && is_numeric($v))) return round((float)$v, 4);
                $bad[] = $k; return 0.0;
            case 'port':
                if ((is_int($v) || (is_string($v) && ctype_digit($v))) && (int)$v >= 0 && (int)$v <= 65535) return (int)$v;
                $bad[] = $k; return 0;
            case 'status':
                if (is_int($v) && $v >= 100 && $v <= 599) return $v;
                $bad[] = $k; return 0;
            case 'bool':
                if (is_bool($v)) return $v;
                $bad[] = $k; return false;
            case 'ip':
                if (is_string($v) && filter_var($v, FILTER_VALIDATE_IP)) return $v;
                $bad[] = $k; return '0.0.0.0';
            case 'ts':
                if (is_string($v) && preg_match('/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z$/', $v)) return $v;
                $bad[] = $k; return gmdate('Y-m-d\TH:i:s') . '.000Z';
            case 'hex':
                if ($v === '' || $v === null) return '';
                if (is_string($v) && preg_match('/^[0-9a-f]+$/i', $v) && strlen($v) <= $def[1]) return strtolower($v);
                $bad[] = $k; return '';
            case 'enum':
                if (is_string($v) && in_array($v, self::ENUMS[$k], true)) return $v;
                $bad[] = $k;
                if (in_array('other', self::ENUMS[$k], true)) return 'other';
                if (in_array('none', self::ENUMS[$k], true)) return 'none';
                if (in_array('info', self::ENUMS[$k], true)) return 'info';
                if (in_array('clean', self::ENUMS[$k], true)) return 'clean';
                return self::ENUMS[$k][0];
            case 'str':
            default:
                $s = is_scalar($v) ? (string)$v : '';
                $s = mb_convert_encoding($s, 'UTF-8', 'UTF-8');
                $s = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F]/', '?', $s) ?? '';
                if (strlen($s) > $def[1]) { $s = substr($s, 0, $def[1]); }
                return $s;
        }
    }

    /** Validate, then append exactly one flat JSON line under an exclusive lock. */
    public static function write(array $raw): void
    {
        $bad = [];
        $row = [];
        foreach (self::SCHEMA as $k => $def) {
            $defaultVal = ($def[0] === 'bool') ? false : (($def[0] === 'int') ? 0 : (($def[0] === 'float') ? 0.0 : ''));
            $row[$k] = self::coerce($k, $raw[$k] ?? $defaultVal, $def, $bad);
        }
        $row['valid'] = ($bad === []);
        $row['invalid_fields'] = implode(',', $bad);

        $flags = JSON_UNESCAPED_SLASHES | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PRESERVE_ZERO_FRACTION;
        $line  = json_encode($row, $flags);
        $file  = self::DIR . '/events-' . gmdate('Y-m-d') . '.jsonl';
        if ($line === false || strpos($line, "\n") !== false) {
            $line = json_encode(['ts' => $row['ts'], 'err' => json_last_error_msg(), 'src_ip' => $row['src_ip']]);
            $file = self::DIR . '/rejects.jsonl';
        }
        self::append($file, $line);
    }

    /** One raw password per unique hash, capped; returns nothing. */
    public static function storeCredOnce(string $sha12, string $pw): void
    {
        $file = self::DIR . '/creds.jsonl';
        if ($sha12 === '' || (file_exists($file) && filesize($file) > 20 * 1024 * 1024)) return;
        $idx = self::DIR . '/creds.idx';
        $fh = @fopen($idx, 'c+');
        if (!$fh) return;
        if (flock($fh, LOCK_EX)) {
            $seen = stream_get_contents($fh);
            if (strpos($seen, $sha12 . "\n") === false) {
                fseek($fh, 0, SEEK_END);
                fwrite($fh, $sha12 . "\n");
                self::append($file, json_encode(['sha12' => $sha12, 'pw' => substr($pw, 0, 128), 'first_seen' => gmdate('Y-m-d\TH:i:s\Z')], JSON_INVALID_UTF8_SUBSTITUTE));
            }
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }

    private static function append(string $file, string $line): void
    {
        $fh = @fopen($file, 'ab');
        if (!$fh) return;
        if (flock($fh, LOCK_EX)) {
            fwrite($fh, $line . "\n");
            fflush($fh);
            flock($fh, LOCK_UN);
        }
        fclose($fh);
    }
}
