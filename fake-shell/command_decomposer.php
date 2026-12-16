<?php
declare(strict_types=1);

/**
 * Dynamic Programming Layer 3: Subproblem AST Decomposer & Recurrence Runner
 *
 * Decomposes arbitrary compound POSIX command lines into an explicit AST of:
 *   SequenceNode (; / \n / && / ||)
 *     -> PipelineNode (stage_1 | stage_2 | ... | stage_k)
 *       -> CommandNode | SubshellNode (argv, env_assigns, fd_redirects, heredocs)
 *
 * Evaluates subproblems left-to-right over mutable state S_t via DP recurrence:
 *   (S_i, stdout_i, stderr_i, code_i) = Eval(node_i, S_{i-1})
 * preserving quoted delimiters, multi-stage stdin/stdout pipe threading,
 * short-circuit boolean logic (&& / ||), $? exit codes, $(...) substitutions,
 * and POSIX file-descriptor redirection order (>, >>, <, <<, 2>/dev/null, 2>&1).
 */

require_once __DIR__ . '/sandbox_axiom.php';
require_once __DIR__ . '/state_store.php';
require_once __DIR__ . '/transition_ops.php';

final class Agora_Command_Decomposer
{
    public const MAX_EVAL_DEPTH = 3;

    /**
     * Entry point: evaluates a raw command line over state S_t and returns aggregated
     * output + telemetry metadata without saving to disk (caller saves once per turn).
     */
    public static function evaluate(
        string $commandLine,
        array &$state,
        string $clientIp = '',
        int $depth = 0
    ): array {
        if ($depth > self::MAX_EVAL_DEPTH) {
            return [
                'output'         => '',
                'stdout'         => '',
                'stderr'         => '',
                'exit_code'      => 1,
                'files_created'  => [],
                'extracted_urls' => [],
                'behaviors'      => [],
                'agent_signals'  => [],
            ];
        }

        $agentSignals = [];
        if (preg_match_all('/\b(CLAUDE\.md|SKILL\.md|AGENTS\.md|LEARNINGS\.md|\.cursorrules|mcp\.json|\.claude|\.gemini)\b/i', $commandLine, $am)) {
            foreach ($am[1] as $wMatch) {
                $sig = 'workspace_probe:' . $wMatch;
                if (!in_array($sig, $agentSignals, true)) {
                    $agentSignals[] = $sig;
                }
            }
        }

        $tokens = self::tokenize($commandLine);
        $ast    = self::parse($tokens);

        $combinedOut   = '';
        $combinedStd   = '';
        $combinedErr   = '';
        $lastCode      = (int)($state['last_exit_code'] ?? 0);
        $filesCreated  = [];
        $extractedUrls = [];
        $behaviors     = [];

        foreach ($ast as $seqItem) {
            $cond = $seqItem['cond'] ?? null; // null | '&&' | '||'
            if ($cond === '&&' && $lastCode !== 0) {
                continue;
            }
            if ($cond === '||' && $lastCode === 0) {
                continue;
            }

            $pipeRes = self::evalPipeline($seqItem['pipeline'], $state, $clientIp, $depth);
            $lastCode = (int)$pipeRes['exit_code'];
            $state['last_exit_code'] = $lastCode;

            $combinedStd .= $pipeRes['stdout'];
            $combinedErr .= $pipeRes['stderr'];
            $combinedOut .= $pipeRes['stdout'] . $pipeRes['stderr'];

            if (!empty($pipeRes['files_created'])) {
                $filesCreated = array_merge($filesCreated, $pipeRes['files_created']);
            }
            if (!empty($pipeRes['extracted_urls'])) {
                $extractedUrls = array_merge($extractedUrls, $pipeRes['extracted_urls']);
            }
            if (!empty($pipeRes['behaviors'])) {
                $behaviors = array_merge($behaviors, $pipeRes['behaviors']);
            }
            if (!empty($pipeRes['agent_signals'])) {
                $agentSignals = array_merge($agentSignals, $pipeRes['agent_signals']);
            }
        }

        return [
            'output'         => $combinedOut,
            'stdout'         => $combinedStd,
            'stderr'         => $combinedErr,
            'exit_code'      => $lastCode,
            'files_created'  => array_values(array_unique($filesCreated)),
            'extracted_urls' => array_values(array_unique($extractedUrls)),
            'behaviors'      => array_values(array_unique($behaviors)),
            'agent_signals'  => array_values(array_unique($agentSignals)),
        ];
    }

    /**
     * Quote-aware POSIX tokenizer.
     * Word tokens retain segment metadata ([['mode' => 'raw'|'single'|'double'|'ansic', 'text' => ...]])
     * so variable expansion and globbing respect original quoting boundaries.
     */
    public static function tokenize(string $input): array
    {
        $input = str_replace("\r\n", "\n", $input);
        $len   = strlen($input);
        $i     = 0;
        $tokens = [];
        $curSegments = [];
        $pendingHeredocs = []; // [['delim' => string, 'expand' => bool, 'tok_idx' => int]]

        $flushWord = static function () use (&$tokens, &$curSegments): void {
            if (!empty($curSegments)) {
                $tokens[] = ['type' => 'WORD', 'segments' => $curSegments];
                $curSegments = [];
            }
        };

        $consumeHeredocs = static function () use ($input, $len, &$i, &$pendingHeredocs, &$tokens): void {
            if (empty($pendingHeredocs)) {
                return;
            }
            foreach ($pendingHeredocs as $hd) {
                $delim = $hd['delim'];
                $bodyLines = [];
                while ($i < $len) {
                    $nlPos = strpos($input, "\n", $i);
                    if ($nlPos === false) {
                        $line = substr($input, $i);
                        $i = $len;
                    } else {
                        $line = substr($input, $i, $nlPos - $i);
                        $i = $nlPos + 1;
                    }
                    if (trim($line, "\r") === $delim || ($hd['strip_tabs'] && ltrim(trim($line, "\r"), "\t") === $delim)) {
                        break;
                    }
                    $bodyLines[] = $hd['strip_tabs'] ? ltrim($line, "\t") : $line;
                }
                $tokens[$hd['tok_idx']]['body']   = implode("\n", $bodyLines) . (empty($bodyLines) ? '' : "\n");
                $tokens[$hd['tok_idx']]['expand'] = $hd['expand'];
            }
            $pendingHeredocs = [];
        };

        while ($i < $len) {
            $ch = $input[$i];

            // Line continuation backslash
            if ($ch === '\\' && ($i + 1) < $len && $input[$i + 1] === "\n") {
                $i += 2;
                continue;
            }

            // Whitespace (excluding newline)
            if ($ch === ' ' || $ch === "\t") {
                $flushWord();
                $i++;
                continue;
            }

            // Newline acts as command separator and triggers pending heredoc bodies
            if ($ch === "\n") {
                $flushWord();
                $tokens[] = ['type' => 'OP', 'op' => ';'];
                $i++;
                $consumeHeredocs();
                continue;
            }

            // Comment outside a word
            if ($ch === '#' && empty($curSegments)) {
                while ($i < $len && $input[$i] !== "\n") {
                    $i++;
                }
                continue;
            }

            // ANSI-C string $'...'
            if ($ch === '$' && ($i + 1) < $len && $input[$i + 1] === "'") {
                $i += 2;
                $buf = '';
                while ($i < $len && $input[$i] !== "'") {
                    if ($input[$i] === '\\' && ($i + 1) < $len) {
                        $esc = $input[$i + 1];
                        $i += 2;
                        if ($esc === 'n') {
                            $buf .= "\n";
                        } elseif ($esc === 'r') {
                            $buf .= "\r";
                        } elseif ($esc === 't') {
                            $buf .= "\t";
                        } elseif ($esc === '\\' || $esc === "'" || $esc === '"') {
                            $buf .= $esc;
                        } elseif ($esc === 'x' && ($i + 1) <= $len && preg_match('/^[0-9a-fA-F]{1,2}/', substr($input, $i, 2), $hm)) {
                            $buf .= chr((int)hexdec($hm[0]));
                            $i += strlen($hm[0]);
                        } elseif (preg_match('/^[0-7]{1,3}/', substr($input, $i - 1, 3), $om)) {
                            $buf .= chr((int)octdec($om[0]) & 0xFF);
                            $i += strlen($om[0]) - 1;
                        } else {
                            $buf .= '\\' . $esc;
                        }
                    } else {
                        $buf .= $input[$i++];
                    }
                }
                if ($i < $len && $input[$i] === "'") {
                    $i++;
                }
                $curSegments[] = ['mode' => 'single', 'text' => $buf];
                continue;
            }

            // Single quotes '...'
            if ($ch === "'") {
                $i++;
                $start = $i;
                while ($i < $len && $input[$i] !== "'") {
                    $i++;
                }
                $curSegments[] = ['mode' => 'single', 'text' => substr($input, $start, $i - $start)];
                if ($i < $len && $input[$i] === "'") {
                    $i++;
                }
                continue;
            }

            // Double quotes "..."
            if ($ch === '"') {
                $i++;
                $buf = '';
                while ($i < $len && $input[$i] !== '"') {
                    if ($input[$i] === '\\' && ($i + 1) < $len) {
                        $next = $input[$i + 1];
                        if ($next === "\n") {
                            $i += 2;
                            continue;
                        }
                        if (in_array($next, ['"', '\\', '$', '`'], true)) {
                            $buf .= $next;
                            $i += 2;
                            continue;
                        }
                    }
                    // Keep $(...) intact inside double quotes
                    if ($input[$i] === '$' && ($i + 1) < $len && $input[$i + 1] === '(') {
                        $subEnd = self::scanBalancedCommandSub($input, $i);
                        $buf .= substr($input, $i, $subEnd - $i);
                        $i = $subEnd;
                        continue;
                    }
                    $buf .= $input[$i++];
                }
                if ($i < $len && $input[$i] === '"') {
                    $i++;
                }
                $curSegments[] = ['mode' => 'double', 'text' => $buf];
                continue;
            }

            // Command substitution $(...) or `...` outside quotes
            if ($ch === '$' && ($i + 1) < $len && $input[$i + 1] === '(') {
                $subEnd = self::scanBalancedCommandSub($input, $i);
                $curSegments[] = ['mode' => 'raw', 'text' => substr($input, $i, $subEnd - $i)];
                $i = $subEnd;
                continue;
            }
            if ($ch === '`') {
                $endTick = strpos($input, '`', $i + 1);
                if ($endTick === false) {
                    $curSegments[] = ['mode' => 'raw', 'text' => substr($input, $i)];
                    $i = $len;
                } else {
                    $curSegments[] = ['mode' => 'raw', 'text' => substr($input, $i, $endTick - $i + 1)];
                    $i = $endTick + 1;
                }
                continue;
            }

            // Backslash escape outside quotes
            if ($ch === '\\') {
                if (($i + 1) < $len) {
                    $curSegments[] = ['mode' => 'single', 'text' => $input[$i + 1]];
                    $i += 2;
                } else {
                    $i++;
                }
                continue;
            }

            // FD-prefixed redirections e.g. 2>&1, 1>&2, 2>/dev/null, 2>>file, 1>file
            if (($ch === '1' || $ch === '2') && empty($curSegments) && ($i + 1) < $len && ($input[$i + 1] === '>' || $input[$i + 1] === '<')) {
                $rem = substr($input, $i, 4);
                if (strncmp($rem, '2>&1', 4) === 0) {
                    $tokens[] = ['type' => 'REDIR', 'op' => '2>&1', 'has_target' => false];
                    $i += 4;
                    continue;
                }
                if (strncmp($rem, '1>&2', 4) === 0) {
                    $tokens[] = ['type' => 'REDIR', 'op' => '1>&2', 'has_target' => false];
                    $i += 4;
                    continue;
                }
                if (strncmp($rem, '2>>', 3) === 0 || strncmp($rem, '1>>', 3) === 0) {
                    $tokens[] = ['type' => 'REDIR', 'op' => substr($rem, 0, 3), 'has_target' => true];
                    $i += 3;
                    continue;
                }
                if (strncmp($rem, '2>', 2) === 0 || strncmp($rem, '1>', 2) === 0) {
                    $tokens[] = ['type' => 'REDIR', 'op' => substr($rem, 0, 2), 'has_target' => true];
                    $i += 2;
                    continue;
                }
            }

            // Multi-char & single-char shell operators
            if (in_array($ch, [';', '|', '&', '>', '<', '(', ')'], true)) {
                $flushWord();
                $rem3 = substr($input, $i, 3);
                $rem2 = substr($input, $i, 2);

                if ($rem3 === '&>>') {
                    $tokens[] = ['type' => 'REDIR', 'op' => '&>>', 'has_target' => true];
                    $i += 3;
                    continue;
                }
                if ($rem3 === '<<<') {
                    $tokens[] = ['type' => 'REDIR', 'op' => '<<<', 'has_target' => true];
                    $i += 3;
                    continue;
                }
                if ($rem3 === '<<-') {
                    $i += 3;
                    [$delim, $quoted] = self::readHeredocDelimiter($input, $len, $i);
                    $tokIdx = count($tokens);
                    $tokens[] = ['type' => 'HEREDOC', 'delim' => $delim, 'body' => '', 'expand' => !$quoted];
                    $pendingHeredocs[] = ['delim' => $delim, 'expand' => !$quoted, 'strip_tabs' => true, 'tok_idx' => $tokIdx];
                    continue;
                }
                if ($rem2 === '<<') {
                    $i += 2;
                    [$delim, $quoted] = self::readHeredocDelimiter($input, $len, $i);
                    $tokIdx = count($tokens);
                    $tokens[] = ['type' => 'HEREDOC', 'delim' => $delim, 'body' => '', 'expand' => !$quoted];
                    $pendingHeredocs[] = ['delim' => $delim, 'expand' => !$quoted, 'strip_tabs' => false, 'tok_idx' => $tokIdx];
                    continue;
                }
                if (in_array($rem2, ['&&', '||'], true)) {
                    $tokens[] = ['type' => 'OP', 'op' => $rem2];
                    $i += 2;
                    continue;
                }
                if ($rem2 === '&>') {
                    $tokens[] = ['type' => 'REDIR', 'op' => '&>', 'has_target' => true];
                    $i += 2;
                    continue;
                }
                if ($rem2 === '>>') {
                    $tokens[] = ['type' => 'REDIR', 'op' => '>>', 'has_target' => true];
                    $i += 2;
                    continue;
                }
                if ($rem2 === '>&' && ($i + 2) < $len && $input[$i + 2] === '2') {
                    $tokens[] = ['type' => 'REDIR', 'op' => '1>&2', 'has_target' => false];
                    $i += 3;
                    continue;
                }
                if ($ch === '>' || $ch === '<') {
                    $tokens[] = ['type' => 'REDIR', 'op' => $ch, 'has_target' => true];
                    $i++;
                    continue;
                }
                if ($ch === '|' || $ch === ';' || $ch === '(' || $ch === ')') {
                    $tokens[] = ['type' => 'OP', 'op' => $ch];
                    $i++;
                    continue;
                }
                if ($ch === '&') {
                    // Backgrounding '&' acts as a sequence separator in non-interactive HTTP turns
                    $tokens[] = ['type' => 'OP', 'op' => ';'];
                    $i++;
                    continue;
                }
            }

            // Regular unquoted characters
            $start = $i;
            while ($i < $len) {
                $c = $input[$i];
                if ($c === ' ' || $c === "\t" || $c === "\n" || $c === '\\' || $c === "'" || $c === '"' || $c === '`'
                    || $c === ';' || $c === '|' || $c === '&' || $c === '>' || $c === '<' || $c === '(' || $c === ')') {
                    break;
                }
                if ($c === '$' && ($i + 1) < $len && ($input[$i + 1] === '(' || $input[$i + 1] === "'")) {
                    break;
                }
                $i++;
            }
            if ($i > $start) {
                $curSegments[] = ['mode' => 'raw', 'text' => substr($input, $start, $i - $start)];
            }
        }

        $flushWord();
        return $tokens;
    }

    protected static function scanBalancedCommandSub(string $input, int $startPos): int
    {
        $len   = strlen($input);
        $i     = $startPos + 2; // skip $(
        $depth = 1;
        while ($i < $len && $depth > 0) {
            $c = $input[$i];
            if ($c === '\\' && ($i + 1) < $len) {
                $i += 2;
                continue;
            }
            if ($c === "'") {
                $i++;
                while ($i < $len && $input[$i] !== "'") {
                    $i++;
                }
                $i++;
                continue;
            }
            if ($c === '(') {
                $depth++;
            } elseif ($c === ')') {
                $depth--;
            }
            $i++;
        }
        return $i;
    }

    protected static function readHeredocDelimiter(string $input, int $len, int &$i): array
    {
        while ($i < $len && ($input[$i] === ' ' || $input[$i] === "\t")) {
            $i++;
        }
        $delim  = '';
        $quoted = false;
        while ($i < $len) {
            $c = $input[$i];
            if ($c === ' ' || $c === "\t" || $c === "\n" || $c === ';' || $c === '|' || $c === '&' || $c === '>') {
                break;
            }
            if ($c === "'" || $c === '"') {
                $quoted = true;
                $q = $c;
                $i++;
                while ($i < $len && $input[$i] !== $q) {
                    $delim .= $input[$i++];
                }
                if ($i < $len && $input[$i] === $q) {
                    $i++;
                }
                continue;
            }
            if ($c === '\\' && ($i + 1) < $len) {
                $quoted = true;
                $delim .= $input[$i + 1];
                $i += 2;
                continue;
            }
            $delim .= $input[$i++];
        }
        return [$delim !== '' ? $delim : 'EOF', $quoted];
    }

    /**
     * Parses flat token list into conditional pipeline sequences:
     * [ ['cond' => null|'&&'|'||', 'pipeline' => [ stageNode, ... ] ], ... ]
     */
    public static function parse(array $tokens): array
    {
        $pos = 0;
        return self::parseSequence($tokens, $pos, false);
    }

    protected static function parseSequence(array $tokens, int &$pos, bool $stopOnCloseParen): array
    {
        $n        = count($tokens);
        $sequence = [];
        $nextCond = null;

        while ($pos < $n) {
            $tok = $tokens[$pos];
            if ($tok['type'] === 'OP') {
                if ($tok['op'] === ')' && $stopOnCloseParen) {
                    $pos++;
                    break;
                }
                if ($tok['op'] === ';') {
                    $pos++;
                    $nextCond = null;
                    continue;
                }
                if ($tok['op'] === '&&' || $tok['op'] === '||') {
                    $nextCond = $tok['op'];
                    $pos++;
                    continue;
                }
            }

            $pipeline = self::parsePipeline($tokens, $pos, $stopOnCloseParen);
            if (!empty($pipeline)) {
                $sequence[] = [
                    'cond'     => $nextCond,
                    'pipeline' => $pipeline,
                ];
                $nextCond = null;
            } else {
                // Prevent infinite loops on stray closing paren at top level
                if ($pos < $n && $tokens[$pos]['type'] === 'OP' && $tokens[$pos]['op'] === ')' && !$stopOnCloseParen) {
                    $pos++;
                }
            }
        }

        return $sequence;
    }

    protected static function parsePipeline(array $tokens, int &$pos, bool $stopOnCloseParen): array
    {
        $n      = count($tokens);
        $stages = [];

        while ($pos < $n) {
            $stage = self::parseStage($tokens, $pos, $stopOnCloseParen);
            if ($stage !== null) {
                $stages[] = $stage;
            }
            if ($pos < $n && $tokens[$pos]['type'] === 'OP' && $tokens[$pos]['op'] === '|') {
                $pos++;
                continue;
            }
            break;
        }

        return $stages;
    }

    protected static function parseStage(array $tokens, int &$pos, bool $stopOnCloseParen): ?array
    {
        $n = count($tokens);
        if ($pos >= $n) {
            return null;
        }

        // Grouped subshell stage: ( ... ) [redirects]
        if ($tokens[$pos]['type'] === 'OP' && $tokens[$pos]['op'] === '(') {
            $pos++;
            $innerSeq  = self::parseSequence($tokens, $pos, true);
            $redirects = [];
            while ($pos < $n && ($tokens[$pos]['type'] === 'REDIR' || $tokens[$pos]['type'] === 'HEREDOC')) {
                if ($tokens[$pos]['type'] === 'HEREDOC') {
                    $redirects[] = ['op' => '<<', 'body' => $tokens[$pos]['body'], 'expand' => $tokens[$pos]['expand']];
                    $pos++;
                    continue;
                }
                $rOp = $tokens[$pos]['op'];
                $hasTarget = (bool)$tokens[$pos]['has_target'];
                $pos++;
                $targetWord = null;
                if ($hasTarget && $pos < $n && $tokens[$pos]['type'] === 'WORD') {
                    $targetWord = $tokens[$pos]['segments'];
                    $pos++;
                }
                $redirects[] = ['op' => $rOp, 'target' => $targetWord];
            }
            return [
                'kind'      => 'subshell',
                'sequence'  => $innerSeq,
                'redirects' => $redirects,
            ];
        }

        $words     = [];
        $redirects = [];

        while ($pos < $n) {
            $tok = $tokens[$pos];
            if ($tok['type'] === 'OP') {
                if (in_array($tok['op'], [';', '&&', '||', '|', '('], true)) {
                    break;
                }
                if ($tok['op'] === ')') {
                    break;
                }
            }
            if ($tok['type'] === 'HEREDOC') {
                $redirects[] = ['op' => '<<', 'body' => $tok['body'], 'expand' => $tok['expand']];
                $pos++;
                continue;
            }
            if ($tok['type'] === 'REDIR') {
                $rOp       = $tok['op'];
                $hasTarget = (bool)$tok['has_target'];
                $pos++;
                $targetWord = null;
                if ($hasTarget && $pos < $n && $tokens[$pos]['type'] === 'WORD') {
                    $targetWord = $tokens[$pos]['segments'];
                    $pos++;
                }
                $redirects[] = ['op' => $rOp, 'target' => $targetWord];
                continue;
            }
            if ($tok['type'] === 'WORD') {
                $words[] = $tok['segments'];
                $pos++;
                continue;
            }
            $pos++;
        }

        if (empty($words) && empty($redirects)) {
            return null;
        }

        return [
            'kind'      => 'command',
            'words'     => $words,
            'redirects' => $redirects,
        ];
    }

    /**
     * Evaluates a pipeline p_1 | p_2 | ... | p_k by threading stage_j.stdout -> stage_{j+1}.stdin.
     * Per POSIX subshell semantics, mutations inside multi-stage non-final pipes do not
     * leak cwd changes to parent shell unless single-stage, while VFS file redirects persist.
     */
    protected static function evalPipeline(array $stages, array &$state, string $clientIp, int $depth): array
    {
        $count         = count($stages);
        $stdin         = '';
        $lastStdout    = '';
        $aggStderr     = '';
        $lastCode      = 0;
        $filesCreated  = [];
        $extractedUrls = [];
        $behaviors     = [];
        $agentSignals  = [];

        foreach ($stages as $idx => $stage) {
            $isLastStage = ($idx === $count - 1);
            $savedCwd    = $state['cwd'];

            $stageRes = self::evalStage($stage, $stdin, $state, $clientIp, $depth);

            // In multi-stage pipelines, cwd changes inside subshell stages do not alter parent shell cwd
            if ($count > 1 && !$isLastStage) {
                $state['cwd'] = $savedCwd;
            }

            $stdin      = $stageRes['stdout'];
            $lastStdout = $stageRes['stdout'];
            $aggStderr .= $stageRes['stderr'];
            $lastCode   = (int)$stageRes['exit_code'];

            if (!empty($stageRes['files_created'])) {
                $filesCreated = array_merge($filesCreated, $stageRes['files_created']);
            }
            if (!empty($stageRes['extracted_urls'])) {
                $extractedUrls = array_merge($extractedUrls, $stageRes['extracted_urls']);
            }
            if (!empty($stageRes['behaviors'])) {
                $behaviors = array_merge($behaviors, $stageRes['behaviors']);
            }
            if (!empty($stageRes['agent_signals'])) {
                $agentSignals = array_merge($agentSignals, $stageRes['agent_signals']);
            }
        }

        return [
            'stdout'         => $lastStdout,
            'stderr'         => $aggStderr,
            'exit_code'      => $lastCode,
            'files_created'  => $filesCreated,
            'extracted_urls' => $extractedUrls,
            'behaviors'      => $behaviors,
            'agent_signals'  => $agentSignals,
        ];
    }

    protected static function evalStage(array $stage, string $stdin, array &$state, string $clientIp, int $depth): array
    {
        $filesCreated  = [];
        $extractedUrls = [];
        $behaviors     = [];
        $agentSignals  = [];
        $isRoot        = !empty($state['is_root']);
        $cwd           = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);

        // 1. Pre-execution input redirections (<, <<, <<<)
        foreach (($stage['redirects'] ?? []) as $redir) {
            $op = $redir['op'];
            if ($op === '<<') {
                $stdin = !empty($redir['expand'])
                    ? self::expandVariablesInText((string)$redir['body'], $state, $clientIp, $depth)
                    : (string)$redir['body'];
            } elseif ($op === '<<<' && !empty($redir['target'])) {
                $stdin = self::expandWordSegments($redir['target'], $state, $clientIp, $depth) . "\n";
            } elseif ($op === '<' && !empty($redir['target'])) {
                $inTarget = self::expandWordSegments($redir['target'], $state, $clientIp, $depth);
                $absIn    = Agora_State_Store::resolvePath($inTarget, $cwd, $isRoot);
                $readRes  = Agora_State_Store::readInode($state, $absIn, $clientIp);
                if (!$readRes['ok']) {
                    return [
                        'stdout'         => '',
                        'stderr'         => "sh: 1: cannot open {$inTarget}: {$readRes['error']}\n",
                        'exit_code'      => 2,
                        'files_created'  => [],
                        'extracted_urls' => [],
                        'behaviors'      => [],
                        'agent_signals'  => [],
                    ];
                }
                $stdin = (string)$readRes['content'];
            }
        }

        // 2. Execute Subshell or Simple Command
        if (($stage['kind'] ?? 'command') === 'subshell') {
            $subState = $state;
            $subOut   = '';
            $subErr   = '';
            $subCode  = (int)($subState['last_exit_code'] ?? 0);
            foreach (($stage['sequence'] ?? []) as $seqItem) {
                $cond = $seqItem['cond'] ?? null;
                if ($cond === '&&' && $subCode !== 0) {
                    continue;
                }
                if ($cond === '||' && $subCode === 0) {
                    continue;
                }
                $pRes    = self::evalPipeline($seqItem['pipeline'], $subState, $clientIp, $depth + 1);
                $subCode = (int)$pRes['exit_code'];
                $subState['last_exit_code'] = $subCode;
                $subOut .= $pRes['stdout'];
                $subErr .= $pRes['stderr'];
                $filesCreated  = array_merge($filesCreated, $pRes['files_created']);
                $extractedUrls = array_merge($extractedUrls, $pRes['extracted_urls']);
                $behaviors     = array_merge($behaviors, $pRes['behaviors']);
                $agentSignals  = array_merge($agentSignals, $pRes['agent_signals']);
            }
            // Persist disk mutations from subshell back to parent state while keeping parent cwd/env
            foreach (['files', 'dirs', 'deleted_paths', 'processes', 'cron_entries', 'captured_ssh_keys', 'evicted_rivals', 'shibboleth_stage', 'shibboleth_timestamps_ms'] as $diskField) {
                $state[$diskField] = $subState[$diskField];
            }
            $cmdRes = [
                'stdout'         => $subOut,
                'stderr'         => $subErr,
                'exit_code'      => $subCode,
                'files_created'  => [],
                'extracted_urls' => [],
                'behaviors'      => [],
                'agent_signals'  => [],
            ];
        } else {
            // Expand words and handle leading VAR=val assignments + simple globbing
            $expandedArgv = [];
            $envAssigns   = [];
            $seenCmdWord  = false;

            foreach (($stage['words'] ?? []) as $segments) {
                if (!$seenCmdWord && count($segments) >= 1) {
                    $firstRaw = ($segments[0]['mode'] === 'raw') ? $segments[0]['text'] : '';
                    if ($firstRaw !== '' && preg_match('/^([A-Za-z_][A-Za-z0-9_]*)=/', $firstRaw, $am)) {
                        $varName = $am[1];
                        $fullStr = self::expandWordSegments($segments, $state, $clientIp, $depth);
                        $varVal  = substr($fullStr, strlen($varName) + 1);
                        $envAssigns[$varName] = $varVal;
                        continue;
                    }
                }
                $seenCmdWord = true;
                $hasUnquotedWildcard = false;
                foreach ($segments as $seg) {
                    if ($seg['mode'] === 'raw' && (strpos($seg['text'], '*') !== false || strpos($seg['text'], '?') !== false)) {
                        $hasUnquotedWildcard = true;
                        break;
                    }
                }
                $val = self::expandWordSegments($segments, $state, $clientIp, $depth);
                if ($hasUnquotedWildcard) {
                    $matches = self::expandGlob($val, $state, $clientIp);
                    foreach ($matches as $m) {
                        $expandedArgv[] = $m;
                    }
                } else {
                    $expandedArgv[] = $val;
                }
            }

            if (empty($expandedArgv)) {
                // Pure variable assignment e.g. FOO=bar or bare redirection > /tmp/empty
                foreach ($envAssigns as $ek => $ev) {
                    $state['env'][$ek] = $ev;
                }
                $cmdRes = [
                    'stdout'         => '',
                    'stderr'         => '',
                    'exit_code'      => 0,
                    'files_created'  => [],
                    'extracted_urls' => [],
                    'behaviors'      => [],
                    'agent_signals'  => [],
                ];
            } else {
                $savedEnv = $state['env'];
                foreach ($envAssigns as $ek => $ev) {
                    $state['env'][$ek] = $ev;
                }
                $cmdRes = Agora_Transition_Ops::execute($state, $stdin, $expandedArgv, $clientIp, $depth);
                // Per POSIX: temporary prefix env assignments only persist for special builtins like export
                if (!in_array($expandedArgv[0], ['export'], true)) {
                    $state['env'] = $savedEnv;
                }
            }
        }

        $filesCreated  = array_merge($filesCreated, $cmdRes['files_created'] ?? []);
        $extractedUrls = array_merge($extractedUrls, $cmdRes['extracted_urls'] ?? []);
        $behaviors     = array_merge($behaviors, $cmdRes['behaviors'] ?? []);
        $agentSignals  = array_merge($agentSignals, $cmdRes['agent_signals'] ?? []);

        // 3. Apply output file-descriptor redirections in exact left-to-right POSIX FD order
        $fdTargets = [
            1 => ['kind' => 'pipe_stdout'],
            2 => ['kind' => 'pipe_stderr'],
        ];

        $redirErr = '';
        $redirFail = false;
        $curIsRoot = !empty($state['is_root']);
        $curCwd    = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);

        foreach (($stage['redirects'] ?? []) as $redir) {
            $op = $redir['op'];
            if ($op === '<' || $op === '<<' || $op === '<<<') {
                continue;
            }
            if ($op === '2>&1') {
                $fdTargets[2] = $fdTargets[1];
                continue;
            }
            if ($op === '1>&2') {
                $fdTargets[1] = $fdTargets[2];
                continue;
            }
            if (empty($redir['target'])) {
                continue;
            }
            $rawTarget = self::expandWordSegments($redir['target'], $state, $clientIp, $depth);
            $absTarget = Agora_State_Store::resolvePath($rawTarget, $curCwd, $curIsRoot);
            $append    = in_array($op, ['>>', '1>>', '2>>', '&>>'], true);

            // Validate / touch target file immediately in left-to-right order (just like open() before dup2())
            $touchWrite = Agora_State_Store::writeInode($state, $absTarget, '', $append, $clientIp);
            if (!$touchWrite['ok']) {
                $redirErr .= "sh: 1: cannot create {$rawTarget}: {$touchWrite['error']}\n";
                $redirFail = true;
                break;
            }
            if ($absTarget !== '/dev/null') {
                $filesCreated[] = $absTarget;
            }

            $desc = ['kind' => 'file', 'abs' => $absTarget, 'raw' => $rawTarget];
            if ($op === '>' || $op === '1>' || $op === '>>' || $op === '1>>') {
                $fdTargets[1] = $desc;
            } elseif ($op === '2>' || $op === '2>>') {
                $fdTargets[2] = $desc;
            } elseif ($op === '&>' || $op === '&>>') {
                $fdTargets[1] = $desc;
                $fdTargets[2] = $desc;
            }
        }

        if ($redirFail) {
            return [
                'stdout'         => '',
                'stderr'         => $redirErr,
                'exit_code'      => 1,
                'files_created'  => $filesCreated,
                'extracted_urls' => $extractedUrls,
                'behaviors'      => $behaviors,
                'agent_signals'  => $agentSignals,
            ];
        }

        $finalStdout = '';
        $finalStderr = '';
        $exitCode    = (int)$cmdRes['exit_code'];

        foreach ([1 => (string)$cmdRes['stdout'], 2 => (string)$cmdRes['stderr']] as $fdNum => $streamBytes) {
            $dest = $fdTargets[$fdNum];
            if ($dest['kind'] === 'pipe_stdout') {
                $finalStdout .= $streamBytes;
            } elseif ($dest['kind'] === 'pipe_stderr') {
                $finalStderr .= $streamBytes;
            } elseif ($dest['kind'] === 'file' && $streamBytes !== '') {
                $wRes = Agora_State_Store::writeInode($state, $dest['abs'], $streamBytes, true, $clientIp);
                if (!$wRes['ok']) {
                    $finalStderr .= "sh: 1: {$dest['raw']}: {$wRes['error']}\n";
                    $exitCode = 1;
                } elseif (!empty($wRes['behaviors'])) {
                    $behaviors = array_merge($behaviors, $wRes['behaviors']);
                }
            }
        }

        return [
            'stdout'         => $finalStdout,
            'stderr'         => $finalStderr,
            'exit_code'      => $exitCode,
            'files_created'  => $filesCreated,
            'extracted_urls' => $extractedUrls,
            'behaviors'      => $behaviors,
            'agent_signals'  => $agentSignals,
        ];
    }

    public static function expandWordSegments(array $segments, array &$state, string $clientIp, int $depth): string
    {
        $out = '';
        foreach ($segments as $idx => $seg) {
            $mode = $seg['mode'];
            $text = (string)$seg['text'];
            if ($mode === 'single') {
                $out .= $text;
                continue;
            }
            if ($mode === 'raw' && $idx === 0 && ($text === '~' || strncmp($text, '~/', 2) === 0 || preg_match('/^~[a-zA-Z0-9_-]+/', $text))) {
                $isRoot = !empty($state['is_root']);
                $text   = Agora_State_Store::resolvePath($text, (string)($state['cwd'] ?? '/'), $isRoot);
            }
            $out .= self::expandVariablesInText($text, $state, $clientIp, $depth);
        }
        return $out;
    }

    public static function expandVariablesInText(string $text, array &$state, string $clientIp, int $depth): string
    {
        if (strpos($text, '$') === false && strpos($text, '`') === false) {
            return $text;
        }

        // 1. Expand $(...) command/arithmetic substitutions
        $len = strlen($text);
        $i   = 0;
        $buf = '';
        while ($i < $len) {
            if ($text[$i] === '$' && ($i + 2) < $len && $text[$i + 1] === '(' && $text[$i + 2] === '(') {
                $endArith = strpos($text, '))', $i + 3);
                if ($endArith !== false) {
                    $expr = substr($text, $i + 3, $endArith - ($i + 3));
                    $buf .= (string)self::evalSimpleArithmetic($expr, $state);
                    $i = $endArith + 2;
                    continue;
                }
            }
            if ($text[$i] === '$' && ($i + 1) < $len && $text[$i + 1] === '(') {
                $subEnd = self::scanBalancedCommandSub($text, $i);
                $inner  = substr($text, $i + 2, max(0, $subEnd - $i - 3));
                if ($depth < self::MAX_EVAL_DEPTH) {
                    $subRes = self::evaluate($inner, $state, $clientIp, $depth + 1);
                    $buf .= rtrim((string)$subRes['stdout'], "\r\n");
                }
                $i = $subEnd;
                continue;
            }
            if ($text[$i] === '`') {
                $endTick = strpos($text, '`', $i + 1);
                if ($endTick !== false) {
                    $inner = substr($text, $i + 1, $endTick - $i - 1);
                    if ($depth < self::MAX_EVAL_DEPTH) {
                        $subRes = self::evaluate($inner, $state, $clientIp, $depth + 1);
                        $buf .= rtrim((string)$subRes['stdout'], "\r\n");
                    }
                    $i = $endTick + 1;
                    continue;
                }
            }
            $buf .= $text[$i++];
        }

        // 2. Expand $?, $$, ${VAR}, $VAR
        return (string)preg_replace_callback(
            '/\$(?:\?|\$|\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))/',
            static function (array $m) use ($state): string {
                $full = $m[0];
                if ($full === '$?') {
                    return (string)($state['last_exit_code'] ?? 0);
                }
                if ($full === '$$') {
                    return '1422';
                }
                $var = !empty($m[1]) ? $m[1] : ($m[2] ?? '');
                return self::lookupEnvVar($var, $state);
            },
            $buf
        );
    }

    public static function lookupEnvVar(string $name, array $state): string
    {
        $isRoot = !empty($state['is_root']);
        $user   = $isRoot ? 'root' : 'www-data';
        $home   = $isRoot ? '/root' : '/var/www';
        $cwd    = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);

        if ($name === 'PWD') {
            return $cwd;
        }
        if ($name === 'USER' || $name === 'LOGNAME') {
            return $user;
        }
        if ($name === 'HOME') {
            return $home;
        }
        if ($name === 'UID' || $name === 'EUID') {
            return $isRoot ? '0' : '33';
        }
        if ($name === 'HOSTNAME') {
            return Agora_Sandbox_Axiom::hostname();
        }
        if (isset($state['env'][$name])) {
            return (string)$state['env'][$name];
        }
        // Check rendered base environment
        foreach (explode("\n", Agora_Sandbox_Axiom::renderEnvString($state)) as $line) {
            $eq = strpos($line, '=');
            if ($eq !== false && substr($line, 0, $eq) === $name) {
                return substr($line, $eq + 1);
            }
        }
        return '';
    }

    protected static function evalSimpleArithmetic(string $expr, array $state): int
    {
        $expanded = (string)preg_replace_callback('/[A-Za-z_][A-Za-z0-9_]*/', static function (array $m) use ($state): string {
            $v = self::lookupEnvVar($m[0], $state);
            return is_numeric($v) ? (string)(int)$v : '0';
        }, $expr);
        if (preg_match('/^\s*(-?\d+)\s*([+\-*\/%])\s*(-?\d+)\s*$/', $expanded, $m)) {
            $a = (int)$m[1];
            $b = (int)$m[3];
            return match ($m[2]) {
                '+' => $a + $b,
                '-' => $a - $b,
                '*' => $a * $b,
                '/' => $b !== 0 ? intdiv($a, $b) : 0,
                '%' => $b !== 0 ? ($a % $b) : 0,
                default => 0,
            };
        }
        return is_numeric(trim($expanded)) ? (int)trim($expanded) : 0;
    }

    protected static function expandGlob(string $pattern, array &$state, string $clientIp): array
    {
        $isRoot = !empty($state['is_root']);
        $cwd    = (string)($state['cwd'] ?? Agora_Sandbox_Axiom::DEFAULT_CWD);
        $hasDir = strpos($pattern, '/') !== false;
        $dirRaw = $hasDir ? dirname($pattern) : '.';
        $basePat = $hasDir ? basename($pattern) : $pattern;

        $absDir = Agora_State_Store::resolvePath($dirRaw, $cwd, $isRoot);
        $list   = Agora_State_Store::listDirectory($state, $absDir, $clientIp);
        if (!$list['ok'] || empty($list['entries'])) {
            return [$pattern];
        }

        $regex = '/^' . str_replace(['\*', '\?'], ['.*', '.'], preg_quote($basePat, '/')) . '$/';
        $matches = [];
        foreach (array_keys($list['entries']) as $name) {
            if ($name[0] === '.' && $basePat[0] !== '.') {
                continue;
            }
            if (preg_match($regex, $name)) {
                $matches[] = $hasDir ? (rtrim($dirRaw, '/') . '/' . $name) : $name;
            }
        }
        return !empty($matches) ? $matches : [$pattern];
    }
}
