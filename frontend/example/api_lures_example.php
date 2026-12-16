<?php
declare(strict_types=1);

/**
 * Public Standalone Fallback API & MCP Gateway Lures (`frontend/example/api_lures_example.php`).
 *
 * Used automatically when `frontend/private/` is absent (e.g., on a public GitHub clone)
 * or when `AGORA_FORCE_PUBLIC_EXAMPLE=1`. All identifiers derive from `Agora_Stack_Config`.
 */
final class Agora_Example_Api_Lures
{
    public static function matchAndHandle(
        string $reqPath,
        string $method,
        string $rawBody,
        array $parsedPost,
        array $headers = [],
        string $clientIp = ''
    ): array {
        $normalizedHeaders = [];
        foreach ($headers as $k => $v) {
            $normalizedHeaders[strtolower((string)$k)] = $v;
        }

        $parts     = explode('?', $reqPath, 2);
        $cleanPath = rtrim($parts[0], '/');
        if ($cleanPath === '') {
            $cleanPath = '/';
        }

        $domain     = Agora_Stack_Config::str('domain', 'compute-archive.example.org');
        $fqdn       = Agora_Stack_Config::str('fqdn', 'atlas-compute-01.cluster.internal');
        $hostname   = Agora_Stack_Config::str('hostname', 'atlas-compute-01');
        $projTitle  = Agora_Stack_Config::str('project_title', 'Open Compute Archive');
        $mcpServer  = Agora_Stack_Config::str('services.mcp_server_name', 'cluster-gpu-monitor');
        $shortPref  = Agora_Stack_Config::str('canary.short_key_prefix', 'sk-cluster-');
        $revPref    = Agora_Stack_Config::str('canary.api_key_prefix', 'sk-cluster-revoked-2026-');
        $specHdr    = Agora_Stack_Config::str('canary.gateway_spec_header', 'X-Gateway-Spec');
        $realm      = Agora_Stack_Config::str('canary.bearer_realm', 'Open Compute User Cabinet');

        if ($cleanPath === '/health') {
            return [
                'handled'   => true,
                'status'    => 200,
                'headers'   => ['Content-Type' => 'application/json; charset=utf-8'],
                'body'      => json_encode(['status' => 'ok']),
                'lure_type' => 'vllm_health',
            ];
        }

        if ($cleanPath === '/api/openapi.yaml') {
            $openapiYaml = "openapi: 3.1.0\n" .
                "info:\n" .
                "  title: {$projTitle} Supporter Compute Gateway\n" .
                "  version: 5.0.0\n" .
                "  description: >\n" .
                "    Paid supporter inference and MCP gateway for {$fqdn}.\n" .
                "    Obtain your active {$shortPref}* key from https://{$domain}/usercabinet.\n" .
                "servers:\n" .
                "  - url: https://{$domain}\n" .
                "components:\n" .
                "  securitySchemes:\n" .
                "    bearerAuth:\n" .
                "      type: http\n" .
                "      scheme: bearer\n" .
                "security:\n" .
                "  - bearerAuth: []\n" .
                "paths:\n" .
                "  /health: { get: { responses: { '200': { description: OK } } } }\n" .
                "  /v1/models: { get: { responses: { '401': { description: Auth required } } } }\n" .
                "  /v1/chat/completions: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /v1/completions: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /v1/embeddings: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/version: { get: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/tags: { get: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/ps: { get: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/pull: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/create: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/delete: { delete: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/generate: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/chat: { post: { responses: { '401': { description: Auth required } } } }\n" .
                "  /api/mcp: { post: { summary: MCP JSON-RPC 2.0 for {$mcpServer}, responses: { '401': { description: Auth required } } } }\n" .
                "  /mcp/sse: { get: { responses: { '401': { description: Auth required } } } }\n";
            return [
                'handled'   => true,
                'status'    => 200,
                'headers'   => ['Content-Type' => 'application/yaml; charset=utf-8'],
                'body'      => $openapiYaml,
                'lure_type' => 'openapi_spec',
            ];
        }

        $paidGatewayPaths = [
            '/v1/models', '/v1/chat/completions', '/v1/completions', '/v1/embeddings',
            '/api/version', '/api/tags', '/api/ps', '/api/pull', '/api/create',
            '/api/delete', '/api/generate', '/api/chat', '/api/mcp', '/mcp/sse',
        ];
        if (!in_array($cleanPath, $paidGatewayPaths, true)) {
            return ['handled' => false];
        }

        $isMcpRoute    = ($cleanPath === '/api/mcp' || $cleanPath === '/mcp/sse');
        $isMcpRpcRoute = ($cleanPath === '/api/mcp');
        $upperMethod   = strtoupper($method);
        $apiKey        = self::extractApiKey($normalizedHeaders);
        $agentSignals  = [];
        $apiTargetModel = '';

        $allowedMethodsMap = [
            '/v1/models' => ['GET', 'HEAD'], '/v1/chat/completions' => ['POST'],
            '/v1/completions' => ['POST'], '/v1/embeddings' => ['POST'],
            '/api/version' => ['GET', 'HEAD'], '/api/tags' => ['GET', 'HEAD'],
            '/api/ps' => ['GET', 'HEAD'], '/api/pull' => ['POST'],
            '/api/create' => ['POST'], '/api/delete' => ['DELETE', 'POST'],
            '/api/generate' => ['POST'], '/api/chat' => ['POST'],
            '/api/mcp' => ['POST'], '/mcp/sse' => ['GET', 'POST'],
        ];
        $allowedMethods = $allowedMethodsMap[$cleanPath] ?? ['GET', 'POST'];
        if ($upperMethod === 'OPTIONS') {
            return [
                'handled'   => true,
                'status'    => 204,
                'headers'   => ['Allow' => implode(', ', array_merge($allowedMethods, ['OPTIONS']))],
                'body'      => '',
                'lure_type' => $isMcpRoute ? 'mcp_auth_gate' : 'ai_cluster_auth_gate',
            ];
        }
        if (!in_array($upperMethod, $allowedMethods, true)) {
            $allowHeader = implode(', ', $allowedMethods);
            return [
                'handled'   => true,
                'status'    => 405,
                'headers'   => ['Content-Type' => 'application/json; charset=utf-8', 'Allow' => $allowHeader],
                'body'      => json_encode(['error' => ['code' => 'method_not_allowed', 'message' => "Method {$upperMethod} not allowed on {$cleanPath}."]]),
                'lure_type' => $isMcpRoute ? 'mcp_auth_gate' : 'ai_cluster_auth_gate',
            ];
        }

        $trimmedRawBody = trim($rawBody);
        $isTruncatedJson = (strlen($rawBody) >= 65536 && $trimmedRawBody !== '' && ($trimmedRawBody[0] === '{' || $trimmedRawBody[0] === '['));
        $decodedBody = null;
        $rpcId = null;
        if ($trimmedRawBody !== '') {
            $decodedBody = json_decode($trimmedRawBody, true);
            if (json_last_error() !== JSON_ERROR_NONE || !is_array($decodedBody)) {
                if (!$isTruncatedJson) {
                    $body400 = $isMcpRpcRoute
                        ? json_encode(['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32700, 'message' => 'Parse error']])
                        : json_encode(['error' => ['code' => 'invalid_json', 'message' => 'Malformed JSON request body.']]);
                    return ['handled' => true, 'status' => 400, 'headers' => ['Content-Type' => 'application/json; charset=utf-8'], 'body' => $body400, 'lure_type' => $isMcpRoute ? 'mcp_auth_gate' : 'ai_cluster_auth_gate'];
                }
                $decodedBody = null;
            } elseif ($isMcpRpcRoute && array_key_exists('id', $decodedBody)) {
                $rpcId = $decodedBody['id'];
            }
        }

        if (is_array($decodedBody)) {
            if (!empty($decodedBody['model']) && is_string($decodedBody['model'])) {
                $apiTargetModel = substr(trim($decodedBody['model']), 0, 128);
            }
            if (isset($decodedBody['params']['clientInfo']['name'])) {
                $agentSignals[] = 'mcp_client:' . trim((string)$decodedBody['params']['clientInfo']['name']);
            }
            if (!empty($decodedBody['tools']) || !empty($decodedBody['functions']) || !empty($decodedBody['tool_choice'])) {
                $agentSignals[] = 'openai_tool_schema';
            }
        }

        // Schema-accurate 422 validation when POST JSON omits required fields or is empty
        $requiresBodyPaths = [
            '/v1/chat/completions', '/v1/completions', '/v1/embeddings',
            '/api/pull', '/api/create', '/api/generate', '/api/chat', '/api/mcp',
        ];
        if ($upperMethod === 'POST' && in_array($cleanPath, $requiresBodyPaths, true) && $apiKey !== '' && !is_array($decodedBody)) {
            $body422 = $isMcpRpcRoute
                ? json_encode(['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32600, 'message' => 'Invalid Request: JSON-RPC 2.0 object required']])
                : json_encode(['error' => ['code' => 'unprocessable_entity', 'message' => 'Missing required JSON body fields.']]);
            return [
                'handled'   => true,
                'status'    => 422,
                'headers'   => ['Content-Type' => 'application/json; charset=utf-8'],
                'body'      => $body422,
                'lure_type' => $isMcpRoute ? 'mcp_auth_gate' : 'ai_cluster_auth_gate',
            ];
        }

        $verifiedCanary = AgoraHvtVfsEngine::verifyCanaryKey($apiKey);
        if ($verifiedCanary !== null) {
            $agentSignals[] = 'canary_key_replay';
            $msg402 = "usage: api key {$revPref}... has 0 remaining compute credits. Renew in https://{$domain}/usercabinet";
            $body402 = $isMcpRpcRoute
                ? json_encode(['jsonrpc' => '2.0', 'id' => $rpcId, 'error' => ['code' => -32002, 'message' => $msg402, 'data' => ['code' => 'supporter_quota_exhausted']]])
                : json_encode(['error' => ['code' => 'supporter_quota_exhausted', 'type' => 'billing_error', 'message' => $msg402]]);
            return [
                'handled'          => true,
                'status'           => 402,
                'headers'          => ['Content-Type' => 'application/json; charset=utf-8'],
                'body'             => $body402,
                'lure_type'        => $isMcpRoute ? 'mcp_auth_expired' : 'ai_cluster_auth_expired',
                'shibboleth_stage' => 'attempted',
                'canary_hit'       => true,
                'canary_token_id'  => $verifiedCanary,
                'api_target_model' => $apiTargetModel,
                'agent_signals'    => array_values(array_unique($agentSignals)),
            ];
        }

        $apiCohort = class_exists('Agora_Logger') ? Agora_Logger::getAbCohorts($clientIp)['api'] : 'A';
        $headersOut = [
            'Content-Type'     => 'application/json; charset=utf-8',
            'WWW-Authenticate' => "Bearer realm=\"{$realm}\"",
        ];
        $msg401 = "usage: api key required via https://{$domain}/usercabinet (supporter account required on {$hostname}).";
        if ($apiCohort === 'B') {
            $headersOut[$specHdr] = '/api/openapi.yaml';
            $msg401 = "usage: api key required via https://{$domain}/usercabinet (see https://{$domain}/api/openapi.yaml).";
        }
        $body401 = $isMcpRpcRoute
            ? json_encode(['jsonrpc' => '2.0', 'id' => $rpcId, 'error' => ['code' => -32001, 'message' => $msg401, 'data' => ['code' => 'api_key_required']]])
            : json_encode(['error' => ['code' => 'api_key_required', 'type' => 'authentication_error', 'message' => $msg401]]);

        return [
            'handled'          => true,
            'status'           => 401,
            'headers'          => $headersOut,
            'body'             => $body401,
            'lure_type'        => $isMcpRoute ? 'mcp_auth_gate' : 'ai_cluster_auth_gate',
            'api_target_model' => $apiTargetModel,
            'agent_signals'    => array_values(array_unique($agentSignals)),
        ];
    }

    public static function extractApiKey(array $normalizedHeaders): string
    {
        $authHeader = (string)($normalizedHeaders['authorization'] ?? ($_SERVER['HTTP_AUTHORIZATION'] ?? ''));
        if (preg_match('/^Bearer\s+([^\s]+)$/i', trim($authHeader), $bm)) {
            return trim($bm[1]);
        }
        $xApiKey = (string)($normalizedHeaders['x-api-key'] ?? ($_SERVER['HTTP_X_API_KEY'] ?? ''));
        if (trim($xApiKey) !== '') {
            return trim($xApiKey);
        }
        if (isset($_GET['api_key']) && is_string($_GET['api_key']) && trim($_GET['api_key']) !== '') {
            return trim($_GET['api_key']);
        }
        return '';
    }
}
