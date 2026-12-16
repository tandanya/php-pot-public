<?php
declare(strict_types=1);

require_once __DIR__ . '/logger.php';

@header_remove('X-Powered-By');
@ini_set('display_errors', '0');
@ini_set('log_errors', '1');

$GLOBALS['__t0']    = microtime(true);
$GLOBALS['__log']   = [];
$GLOBALS['__bytes'] = 0;

function agora_add_bytes(int $n): void
{
    $GLOBALS['__bytes'] = ($GLOBALS['__bytes'] ?? 0) + $n;
}

ob_start(function ($buf) {
    $GLOBALS['__bytes'] = ($GLOBALS['__bytes'] ?? 0) + strlen($buf);
    return $buf;
}, 4096);

register_shutdown_function(function () {
    $L = $GLOBALS['__log'] ?? [];
    $h = function_exists('getallheaders') ? getallheaders() : [];
    if (!is_array($h)) $h = [];
    $rawHeaders = '';
    foreach ($h as $n => $v) {
        $rawHeaders .= $n . ': ' . $v . "\n";
    }

    $body = (string)($L['raw_body'] ?? '');
    $pw   = (string)($L['pw'] ?? '');
    $sha  = ($pw === '') ? '' : substr(hash('sha256', $pw), 0, 12);
    if ($sha !== '') {
        Agora_Logger::storeCredOnce($sha, $pw);
    }

    $isHttps = (isset($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] === 'on' || $_SERVER['HTTPS'] === 1))
            || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443)
            || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

    $uri   = (string)($_SERVER['REQUEST_URI'] ?? '/');
    $path  = parse_url($uri, PHP_URL_PATH) ?: '/';
    $srcIp = (string)($_SERVER['REMOTE_ADDR'] ?? '0.0.0.0');
    $srcPort = (int)($_SERVER['REMOTE_PORT'] ?? 0);
    $statusCode = http_response_code() ?: 200;
    $routeClass = (string)($L['route_class'] ?? 'other');

    // Enrich GeoIP + ASN, passive JA4/JA4T network fingerprint, A/B cohort, and Session State
    $nowMs = (int)round(microtime(true) * 1000);
    $geo   = Agora_Logger::lookupGeo($srcIp);
    $netFp = Agora_Logger::lookupNetFp($srcIp, $srcPort, $isHttps ? 'https' : 'http');
    $abCohorts = Agora_Logger::getAbCohorts($srcIp);
    $sess  = Agora_Logger::trackSession($srcIp, time(), $nowMs, [
        'mark_human'       => !empty($L['mark_human']),
        'shibboleth_stage' => (string)($L['shibboleth_stage'] ?? 'none'),
        'is_api_401'       => ($statusCode === 401 && in_array($routeClass, ['ai_cluster_lure', 'mcp_lure'], true)),
        'route_class'      => $routeClass,
        'path'             => $path,
    ]);

    $reqMethod  = in_array($_SERVER['REQUEST_METHOD'] ?? '', Agora_Logger::ENUMS['method'], true) ? $_SERVER['REQUEST_METHOD'] : 'OTHER';
    $httpVer    = (string)($_SERVER['SERVER_PROTOCOL'] ?? 'HTTP/1.1');
    $ja4h       = Agora_Logger::computeJa4h((string)($_SERVER['REQUEST_METHOD'] ?? 'GET'), $httpVer, $h);
    $shellBehav = is_array($L['shell_behaviors'] ?? null)
        ? implode(',', array_values(array_unique(array_filter(array_map('strval', $L['shell_behaviors'])))))
        : (string)($L['shell_behaviors'] ?? '');
    $capKeys    = is_array($L['captured_ssh_keys'] ?? null)
        ? implode(' | ', array_values(array_unique(array_filter(array_map('strval', $L['captured_ssh_keys'])))))
        : (string)($L['captured_ssh_keys'] ?? '');
    $rawAgentSigs = is_array($L['agent_signals'] ?? null) ? $L['agent_signals'] : (empty($L['agent_signals']) ? [] : [(string)$L['agent_signals']]);
    $mergedAgentSigs = array_values(array_unique(array_filter(array_merge(
        array_map('strval', $rawAgentSigs),
        array_map('strval', (array)($sess['pivot_signals'] ?? []))
    ))));
    $agentSignalsStr = implode(',', $mergedAgentSigs);

    $row = [
        'schema_ver'       => Agora_Logger::SCHEMA_VER,
        'ts'               => gmdate('Y-m-d\TH:i:s') . sprintf('.%03dZ', (int)(fmod(microtime(true), 1) * 1000)),
        'req_id'           => bin2hex(random_bytes(8)),
        'scheme'           => $isHttps ? 'https' : 'http',
        'src_ip'           => $srcIp,
        'src_port'         => (int)($_SERVER['REMOTE_PORT'] ?? 0),
        'dst_port'         => (int)($_SERVER['SERVER_PORT'] ?? ($isHttps ? 443 : 80)),
        'asn'              => $geo['asn'],
        'as_org'           => $geo['as_org'],
        'country_code'     => $geo['country_code'],
        'country_name'     => $geo['country_name'],
        'region_name'      => $geo['region_name'],
        'city_name'        => $geo['city_name'],
        'latitude'         => $geo['latitude'],
        'longitude'        => $geo['longitude'],
        'timezone'         => $geo['timezone'],
        'session_id'       => $sess['session_id'],
        'step_num'         => $sess['step_num'],
        'session_dur_s'    => $sess['session_dur_s'],
        'actor_fp'         => '',
        'method'           => $reqMethod,
        'uri'              => $uri,
        'path'             => $path,
        'query_len'        => strlen((string)($_SERVER['QUERY_STRING'] ?? '')),
        'host'             => (string)($_SERVER['HTTP_HOST'] ?? ''),
        'http_version'     => $httpVer,
        'user_agent'       => (string)($_SERVER['HTTP_USER_AGENT'] ?? ''),
        'headers_raw'      => $rawHeaders,
        'header_count'     => count($h),
        'content_type'     => (string)($_SERVER['CONTENT_TYPE'] ?? ($_SERVER['HTTP_CONTENT_TYPE'] ?? '')),
        'content_length'   => (int)($_SERVER['CONTENT_LENGTH'] ?? 0),
        'body_len'         => (int)($L['body_bytes'] ?? strlen($body)),
        'body_sha256'      => (string)($L['body_sha256'] ?? ($body !== '' ? hash('sha256', $body) : '')),
        'post_body'        => substr($body, 0, 2048),
        'post_truncated'   => strlen($body) > 2048,
        'status'           => http_response_code() ?: 200,
        'bytes_out'        => (int)($GLOBALS['__bytes'] ?? 0) + (int)@ob_get_length(),
        'dur_ms'           => (int)((microtime(true) - $GLOBALS['__t0']) * 1000),
        'route_class'      => (string)($L['route_class'] ?? 'other'),
        'trap_hit'         => (bool)($L['trap_hit'] ?? false),
        'shell_probe'      => (bool)($L['shell_probe'] ?? false),
        'gated'            => (bool)($L['gated'] ?? false),
        'canary_hit'       => (bool)($L['canary_hit'] ?? false),
        'severity'         => 'info',
        'kill_chain_phase' => 'reconnaissance',
        'primary_objective'=> 'mass_scan',
        'threat_score'     => 10,
        'cve_tags'         => is_array($L['cve_tags'] ?? null) ? implode(',', $L['cve_tags']) : (string)($L['cve_tags'] ?? ''),
        'php2shell_stage'  => (string)($L['php2shell_stage'] ?? 'none'),
        'cve_109618'       => (bool)($L['cve_109618'] ?? false),
        'cve_109619'       => (bool)($L['cve_109619'] ?? false),
        'upload_progress'  => (bool)($L['upload_progress'] ?? false),
        'poc_boundary'     => (bool)($L['poc_boundary'] ?? false),
        'oom_size'         => (bool)($L['oom_size'] ?? false),
        'deep_array_spray' => (bool)($L['deep_array_spray'] ?? false),
        'worker_state'     => (string)($L['worker_state'] ?? 'clean'),
        'worker_pid'       => (int)($L['worker_pid'] ?? getmypid()),
        'primed_by'        => (string)($L['primed_by'] ?? 'none'),
        'secs_since_stage1'=> (int)($L['secs_since_stage1'] ?? -1),
        'phpsessid'        => (string)($L['phpsessid'] ?? ''),
        'cmd_text'         => (string)($L['cmd_text'] ?? ''),
        'malware_urls'     => is_array($L['malware_urls'] ?? null) ? implode(' ', $L['malware_urls']) : (string)($L['malware_urls'] ?? ''),
        'upload_count'     => (int)($L['upload_count'] ?? 0),
        'upload_sha256'    => is_array($L['upload_sha256'] ?? null) ? implode(',', $L['upload_sha256']) : (string)($L['upload_sha256'] ?? ''),
        'cred_user'        => (string)($L['cred_user'] ?? ''),
        'cred_pw_sha12'    => $sha,
        'cred_pw_len'      => strlen($pw),
        'cred_pw_class'    => ($pw === '') ? 'none' : Agora_Logger::pwClass($pw),
        'ja4h'             => $ja4h,
        'inter_req_ms'     => (int)($sess['inter_req_ms'] ?? -1),
        'actor_class'      => 'unobserved',
        'shibboleth_stage' => (string)($L['shibboleth_stage'] ?? 'none'),
        'shell_behaviors'  => $shellBehav,
        'captured_ssh_keys'=> $capKeys,
        'ja4'              => $netFp['ja4'],
        'ja4t'             => $netFp['ja4t'],
        'tcp_os'           => $netFp['tcp_os'],
        'ab_cohort'        => $abCohorts['label'],
        'agent_signals'    => $agentSignalsStr,
        'canary_token_id'  => (string)($L['canary_token_id'] ?? ''),
        'api_target_model' => (string)($L['api_target_model'] ?? ''),
        'valid'            => true,
        'invalid_fields'   => '',
    ];

    $row['actor_fp']    = Agora_Logger::computeActorFp($row, $h);
    $row['actor_class'] = Agora_Logger::classifyActor($row, $sess, $L);
    $intent = Agora_Logger::classifyIntent($row);
    $row['kill_chain_phase']  = $intent['kill_chain_phase'];
    $row['primary_objective'] = $intent['primary_objective'];
    $row['threat_score']      = $intent['threat_score'];
    $row['severity']          = Agora_Logger::severity($row);

    Agora_Logger::write($row);
});
