<?php
declare(strict_types=1);

/**
 * Dynamic Programming VFS & Shell Compatibility Facade (`AgoraHvtVfsEngine` v5.0.0)
 *
 * Thin top-level facade delegating command execution, state persistence, and
 * synthetic projections to the four single-responsibility DP modules:
 *   1. `sandbox_axiom.php`      — Initial hardened service environment S_0 & base inode catalog
 *   2. `state_store.php`        — Memoized state S_t = S_0 (+) Delta_disk(IP) (+) Delta_proc
 *   3. `command_decomposer.php` — Quote-aware POSIX lexer, AST builder & sequence/pipe recurrence
 *   4. `transition_ops.php`     — Universal bitmask permission gate & pure command operators
 *
 * Preserves all public static method signatures required by `Agora_Shell_Controller`,
 * `Agora_AI_Enterprise_Lures`, `Agora_Example_Api_Lures`, and `logging/tests/`.
 */

require_once __DIR__ . '/sandbox_axiom.php';
require_once __DIR__ . '/state_store.php';
require_once __DIR__ . '/command_decomposer.php';
require_once __DIR__ . '/transition_ops.php';

class AgoraHvtVfsEngine
{
    public const VFS_VERSION = '5.0.0-dp';
    public const DEFAULT_CWD = Agora_Sandbox_Axiom::DEFAULT_CWD;

    public static function hostname(): string
    {
        return Agora_Sandbox_Axiom::hostname();
    }

    public static function fqdn(): string
    {
        return Agora_Sandbox_Axiom::fqdn();
    }

    public static function kernelRelease(): string
    {
        return Agora_Sandbox_Axiom::kernelRelease();
    }

    public static function kernelVersion(): string
    {
        return Agora_Sandbox_Axiom::kernelVersion();
    }

    public static function bootEpoch(): int
    {
        return Agora_Sandbox_Axiom::bootEpoch();
    }

    public static function canaryHmacSecret(): string
    {
        return Agora_Sandbox_Axiom::canaryHmacSecret();
    }

    public static function getPublicEgressIp(): string
    {
        return Agora_Sandbox_Axiom::getPublicEgressIp();
    }

    public static function getUptimeTuple(?int $now = null): array
    {
        return Agora_Sandbox_Axiom::getUptimeTuple($now);
    }

    public static function mintSessionCanaryKeys(string $sessionId): array
    {
        return Agora_Sandbox_Axiom::mintSessionCanaryKeys($sessionId);
    }

    public static function verifyCanaryKey(string $candidateKey): ?string
    {
        return Agora_Sandbox_Axiom::verifyCanaryKey($candidateKey);
    }

    public static function resolveSessionId(string $ip, array $headers = []): string
    {
        return Agora_State_Store::resolveSessionId($ip, $headers);
    }

    public static function loadState(string $sessionId, string $clientIp = ''): array
    {
        return Agora_State_Store::loadState($sessionId, $clientIp);
    }

    public static function saveState(string $sessionId, array $state): bool
    {
        return Agora_State_Store::saveState($sessionId, $state);
    }

    /**
     * Evaluates a single or compound POSIX command line over S_t via DP recurrence,
     * records trajectory telemetry, and atomically persists Delta_proc & Delta_disk(IP).
     */
    public static function executeCommandLine(string $commandLine, string $clientIp, string $sessionId = ''): array
    {
        if ($sessionId === '') {
            $sessionId = self::resolveSessionId($clientIp);
        }

        $state  = self::loadState($sessionId, $clientIp);
        $rawCmd = trim($commandLine);

        if ($rawCmd === '') {
            return [
                'handled'                  => false,
                'output'                   => '',
                'exit_code'                => 0,
                'cwd'                      => $state['cwd'],
                'files_created'            => [],
                'extracted_urls'           => [],
                'session_id'               => $state['session_id'],
                'shell_behaviors'          => [],
                'agent_signals'            => [],
                'shibboleth_stage'         => $state['shibboleth_stage'],
                'shibboleth_timestamps_ms' => $state['shibboleth_timestamps_ms'],
                'session_path'             => $state['session_path'],
                'is_root'                  => (bool)$state['is_root'],
                'captured_ssh_keys'        => array_values(array_unique((array)$state['captured_ssh_keys'])),
                'evicted_rivals'           => array_values(array_unique((array)$state['evicted_rivals'])),
            ];
        }

        $evalRes = Agora_Command_Decomposer::evaluate($rawCmd, $state, $clientIp, 0);

        Agora_State_Store::recordTrajectoryStep(
            $state,
            $rawCmd,
            $evalRes['behaviors'] ?? [],
            $evalRes['agent_signals'] ?? []
        );
        self::saveState((string)$state['session_id'], $state);

        return [
            'handled'                  => true,
            'output'                   => (string)$evalRes['output'],
            'stdout'                   => (string)$evalRes['stdout'],
            'stderr'                   => (string)$evalRes['stderr'],
            'exit_code'                => (int)$evalRes['exit_code'],
            'cwd'                      => (string)$state['cwd'],
            'files_created'            => $evalRes['files_created'] ?? [],
            'extracted_urls'           => $evalRes['extracted_urls'] ?? [],
            'session_id'               => (string)$state['session_id'],
            'shell_behaviors'          => $evalRes['behaviors'] ?? [],
            'agent_signals'            => $evalRes['agent_signals'] ?? [],
            'shibboleth_stage'         => (string)$state['shibboleth_stage'],
            'shibboleth_timestamps_ms' => $state['shibboleth_timestamps_ms'],
            'session_path'             => $state['session_path'],
            'is_root'                  => (bool)$state['is_root'],
            'captured_ssh_keys'        => array_values(array_unique((array)$state['captured_ssh_keys'])),
            'evicted_rivals'           => array_values(array_unique((array)$state['evicted_rivals'])),
        ];
    }

    // -------------------------------------------------------------------------
    // Backward-Compatible Projection Helpers
    // -------------------------------------------------------------------------

    public static function getSyntheticUname(string $flags): string
    {
        return Agora_Transition_Ops::renderUname($flags);
    }

    public static function getSyntheticProcCpuinfo(): string
    {
        return Agora_Sandbox_Axiom::renderProcCpuinfo();
    }

    public static function getSyntheticProcMeminfo(): string
    {
        return Agora_Sandbox_Axiom::renderProcMeminfo();
    }

    public static function getSyntheticLscpu(): string
    {
        return Agora_Transition_Ops::renderLscpu();
    }

    public static function getSyntheticFree(string $opt): string
    {
        return Agora_Transition_Ops::renderFree($opt);
    }

    public static function getSyntheticNvidiaSmi(string $args): string
    {
        return Agora_Transition_Ops::renderNvidiaSmi($args);
    }

    public static function getSyntheticPs(string $opt, array $customProcesses): string
    {
        return Agora_Transition_Ops::renderPs($customProcesses);
    }

    public static function getSyntheticTop(array $customProcesses): string
    {
        return Agora_Transition_Ops::renderTop($customProcesses);
    }

    public static function getSyntheticLs(string $args, array &$state, string $cwd): string
    {
        $state['cwd'] = $cwd;
        $cmd = 'ls' . (trim($args) !== '' ? (' ' . $args) : '');
        $res = Agora_Command_Decomposer::evaluate($cmd, $state, (string)($state['client_ip'] ?? ''), 0);
        return rtrim((string)$res['output'], "\n");
    }

    public static function getSyntheticFileContent(string $path, array &$state, string $cwd, string $clientIp = ''): string
    {
        $isRoot  = !empty($state['is_root']);
        $absPath = Agora_State_Store::resolvePath($path, $cwd, $isRoot);
        $res     = Agora_State_Store::readInode($state, $absPath, $clientIp);
        if (!$res['ok']) {
            return "cat: {$path}: {$res['error']}";
        }
        return rtrim((string)$res['content'], "\n");
    }

    public static function getSyntheticEnvString(array $state = []): string
    {
        return Agora_Sandbox_Axiom::renderEnvString($state);
    }
}
