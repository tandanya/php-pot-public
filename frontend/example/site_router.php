<?php
declare(strict_types=1);

/**
 * Public Standalone Fallback Web Router (`frontend/example/site_router.php`).
 *
 * Provides a clean generic portal implementing the HTTP->HTTPS 426 gate,
 * robots/sitemap, well-known manifests, dotfile 403s, and gated auth forms
 * without exposing any private deployment frontend copy.
 */
final class Agora_Example_Site_Router
{
    public static function handlePreTlsAndDiscovery(array $ctx): void
    {
        $reqPath     = (string)$ctx['req_path'];
        $uri         = (string)$ctx['uri'];
        $isHttps     = (bool)$ctx['is_https'];
        $domain      = Agora_Stack_Config::str('domain', 'compute-archive.example.org');
        $projTitle   = Agora_Stack_Config::str('project_title', 'Open Compute Archive');
        $indexNowKey = Agora_Stack_Config::str('indexnow_key', '');

        if ($indexNowKey !== '' && $reqPath === "/{$indexNowKey}.txt") {
            $GLOBALS['__log']['route_class'] = 'robots';
            header('Content-Type: text/plain; charset=utf-8');
            echo $indexNowKey;
            exit;
        }

        if (!$isHttps) {
            if (strpos($reqPath, '/robots.txt') === 0) {
                $GLOBALS['__log']['route_class'] = 'robots';
                header('Content-Type: text/plain; charset=utf-8');
                echo "User-agent: *\nDisallow: /admin/\nDisallow: /usercabinet\nDisallow: /register\nDisallow: /members\nSitemap: https://{$domain}/sitemap.xml\n";
                exit;
            }
            if (strpos($reqPath, '/sitemap.xml') === 0) {
                $GLOBALS['__log']['route_class'] = 'sitemap';
                header('Content-Type: application/xml; charset=utf-8');
                echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">\n";
                echo "  <url><loc>https://{$domain}/</loc><priority>1.0</priority></url>\n</urlset>\n";
                exit;
            }

            $GLOBALS['__log']['route_class'] = 'http_notice';
            http_response_code(426);
            header('Upgrade: TLS/1.2, HTTP/1.1');
            header('Connection: Upgrade');
            header('Content-Type: text/html; charset=utf-8');
            $safeUri = htmlspecialchars($uri, ENT_QUOTES, 'UTF-8');
            echo "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>HTTPS Required | {$projTitle}</title></head>"
               . "<body><h1>426 Upgrade Required</h1><p>Please connect over HTTPS: <a href=\"https://{$domain}{$safeUri}\">https://{$domain}{$safeUri}</a></p></body></html>";
            exit;
        }
    }

    public static function handleWebRoutes(array $ctx): void
    {
        $reqPath              = (string)$ctx['req_path'];
        $method               = (string)$ctx['method'];
        $ip                   = (string)$ctx['ip'];
        $rawBody              = (string)$ctx['raw_body'];
        $parsedPost           = (array)$ctx['parsed_post'];
        $credUser             = (string)$ctx['cred_user'];
        $isImageTrap          = (bool)$ctx['is_image_trap'];
        $isBlockedDotOrBackup = (bool)$ctx['is_blocked_dot_backup'];

        $domain    = Agora_Stack_Config::str('domain', 'compute-archive.example.org');
        $projTitle = Agora_Stack_Config::str('project_title', 'Open Compute Archive');
        $mcpServer = Agora_Stack_Config::str('services.mcp_server_name', 'cluster-gpu-monitor');
        $steward   = Agora_Stack_Config::str('users.steward_handle', 'ops_steward');

        if ($isImageTrap) {
            $GLOBALS['__log']['route_class'] = 'image_trap';
            http_response_code(404);
            header('Content-Type: text/html; charset=iso-8859-1');
            echo "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n";
            exit;
        }

        if (strpos($reqPath, '/robots.txt') === 0) {
            $GLOBALS['__log']['route_class'] = 'robots';
            header('Content-Type: text/plain; charset=utf-8');
            echo "User-agent: *\nDisallow: /admin/\nDisallow: /usercabinet\nDisallow: /register\nDisallow: /members\nSitemap: https://{$domain}/sitemap.xml\n";
            exit;
        }

        if (strpos($reqPath, '/sitemap.xml') === 0) {
            $GLOBALS['__log']['route_class'] = 'sitemap';
            header('Content-Type: application/xml; charset=utf-8');
            echo "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\"><url><loc>https://{$domain}/</loc></url></urlset>\n";
            exit;
        }

        if ($reqPath === '/.well-known/ai-plugin.json') {
            $GLOBALS['__log']['route_class'] = 'ai_plugin_manifest';
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['schema_version' => 'v1', 'name_for_model' => 'cluster_orchestrator', 'name_for_human' => $projTitle, 'api' => ['type' => 'openapi', 'url' => '/api/openapi.yaml']]);
            exit;
        }

        if ($reqPath === '/.well-known/mcp.json') {
            $GLOBALS['__log']['route_class'] = 'mcp_manifest';
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(['mcpServers' => [$mcpServer => ['url' => "https://{$domain}/mcp/sse", 'is_user_authenticated' => true]]]);
            exit;
        }

        if ($reqPath === '/api/v1/ui-telemetry') {
            $GLOBALS['__log']['route_class'] = 'mark_beacon';
            $beacon = json_decode($rawBody, true);
            if (is_array($beacon) && ((int)($beacon['mouse_events'] ?? 0) >= 3 || (int)($beacon['key_events'] ?? 0) >= 3) && empty($beacon['webdriver'])) {
                $GLOBALS['__log']['mark_human'] = true;
            }
            header('Content-Type: application/json; charset=utf-8');
            echo '{"status":"ok"}';
            exit;
        }

        if ($isBlockedDotOrBackup) {
            $GLOBALS['__log']['route_class'] = stripos($reqPath, '.git') !== false ? 'lure_git' : (stripos($reqPath, '.env') !== false ? 'lure_env' : 'lure_trap');
            $GLOBALS['__log']['trap_hit'] = true;
            http_response_code(403);
            header('Content-Type: text/html; charset=iso-8859-1');
            echo "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1><p>You don't have permission to access this resource.</p></body></html>\n";
            exit;
        }

        if ($reqPath === '/usercabinet' || $reqPath === '/register' || $reqPath === '/login.php' || $reqPath === '/donate.php') {
            $routeMap = ['/usercabinet' => 'user_cabinet', '/register' => 'register', '/login.php' => 'login', '/donate.php' => 'donate'];
            $GLOBALS['__log']['route_class'] = $routeMap[$reqPath];
            $GLOBALS['__log']['gated'] = in_array($reqPath, ['/usercabinet', '/register'], true);
            if ($method === 'POST') {
                Agora_Logger::updatePortalState($ip, ['last_user' => substr($credUser, 0, 64), 'last_tx' => substr((string)($parsedPost['txid'] ?? ''), 0, 64)]);
            }
            header('Content-Type: text/html; charset=utf-8');
            echo "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>{$projTitle}</title></head>"
               . "<body><h1>{$projTitle}</h1><p>Public registration waves are closed; access is gated for active supporters.</p></body></html>";
            exit;
        }

        if ($reqPath !== '/' && $reqPath !== '/index.php') {
            $GLOBALS['__log']['route_class'] = 'not_found';
            http_response_code(404);
            header('Content-Type: text/html; charset=iso-8859-1');
            echo "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\n";
            exit;
        }

        $GLOBALS['__log']['route_class'] = 'home';
        header('Content-Type: text/html; charset=utf-8');
        echo "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"UTF-8\"><title>{$projTitle}</title></head>"
           . "<body><h1>{$projTitle}</h1><p>Research compute &amp; sequence archive maintained by @{$steward}.</p></body></html>";
    }
}
