<?php
declare(strict_types=1);

$appRoot = is_dir('/opt/honeypot_app') ? '/opt/honeypot_app' : dirname(__DIR__, 2);

require_once $appRoot . '/env-stack/stack_loader.php';
require_once $appRoot . '/logging/php/bootstrap.php';
require_once $appRoot . '/logging/php/quarantine_guard.php';
require_once $appRoot . '/fake-shell/canary_solver.php';
require_once $appRoot . '/fake-shell/hvt_vfs_engine.php';
require_once $appRoot . '/fake-shell/timing_shield_v41.php';
require_once $appRoot . '/fake-shell/shell_controller.php';

$forceExample = trim((string)getenv('AGORA_FORCE_PUBLIC_EXAMPLE')) === '1';
$usePrivateFrontend = !$forceExample
    && is_file($appRoot . '/frontend/private/site_router.php')
    && is_file($appRoot . '/frontend/private/ai_enterprise_lures.php');

if ($usePrivateFrontend) {
    require_once $appRoot . '/frontend/private/ai_enterprise_lures.php';
    require_once $appRoot . '/frontend/private/site_router.php';
    $apiLureClass   = 'Agora_AI_Enterprise_Lures';
    $frontendClass  = 'Agora_Private_Site_Router';
} else {
    require_once $appRoot . '/frontend/example/api_lures_example.php';
    require_once $appRoot . '/frontend/example/site_router.php';
    $apiLureClass   = 'Agora_Example_Api_Lures';
    $frontendClass  = 'Agora_Example_Site_Router';
}

header_remove('X-Powered-By');

$uri         = $_SERVER['REQUEST_URI'] ?? '/';
$reqPath     = parse_url($uri, PHP_URL_PATH) ?: '/';
$queryString = $_SERVER['QUERY_STRING'] ?? '';
$method      = $_SERVER['REQUEST_METHOD'] ?? 'GET';
$ip          = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
$contentType = $_SERVER['CONTENT_TYPE'] ?? ($_SERVER['HTTP_CONTENT_TYPE'] ?? '');
$headers     = function_exists('getallheaders') ? getallheaders() : [];

$isHttps = (isset($_SERVER['HTTPS']) && ($_SERVER['HTTPS'] === 'on' || $_SERVER['HTTPS'] === 1))
        || (isset($_SERVER['SERVER_PORT']) && $_SERVER['SERVER_PORT'] == 443)
        || (isset($_SERVER['HTTP_X_FORWARDED_PROTO']) && $_SERVER['HTTP_X_FORWARDED_PROTO'] === 'https');

$qStream = Agora_Quarantine_Guard::ingestRequestStream($contentType, $reqPath, '/var/log/honeypot/quarantine');

$ctx = Agora_Shell_Controller::analyzeRequest(
    $uri,
    $reqPath,
    $queryString,
    $method,
    $ip,
    $contentType,
    is_array($headers) ? $headers : [],
    $qStream
);

$frontendClass::handlePreTlsAndDiscovery($ctx);

header('Strict-Transport-Security: max-age=63072000; includeSubDomains');

Agora_Shell_Controller::handleBackendGatesAndShell($ctx, $apiLureClass);

$frontendClass::handleWebRoutes($ctx);
