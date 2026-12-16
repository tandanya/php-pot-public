#!/usr/bin/env python3
"""
Dynamic Programming VFS & POSIX State-Transition Invariant Test Suite
(`logging/tests/test_dp_vfs_invariants.py`).

Uses strictly neutral academic and systems-engineering terminology throughout.

Verifies:
1. Quote-aware POSIX lexing & literal delimiter preservation (; | > inside quotes).
2. Exact byte-accurate redirects (> / >>) paired with trailing sequence commands (; echo MARKER).
3. Single-file `ls -la <file>` inode stat formatting vs. directory listing vs. missing target.
4. Multi-stage composable stream pipelines (|), heredocs (<<), subshells, and chmod +x script execution.
5. Host-scoped IP disk persistence across rotating session cookies + loopback test isolation.
6. Coherent 3-tier binary & ProtectSystem=strict mount policy (0755 emulated, 0750 root:ops -> 126
   Permission denied, absent -> 127 not found, read-only system mounts -> EROFS, Shibboleth root unlock).
7. Short-circuit boolean operators (&& / ||), $? exit status propagation, and 2>/dev/null silencing.
8. Agora_Shell_Controller single-path delegation (nested-quote extraction, zero crc32 fallback noise).
"""

import json
import os
import re
import shutil
import subprocess
import sys
import unittest

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(TESTS_DIR))


def _resolve_php_runner():
    """Returns command prefix to invoke PHP 8.x CLI natively, via running php_honeypot container, or via Docker."""
    php_bin = shutil.which("php")
    if php_bin:
        return [php_bin], REPO_ROOT

    docker_bin = shutil.which("docker")
    if docker_bin:
        try:
            chk = subprocess.run(
                [docker_bin, "inspect", "-f", "{{.State.Running}}", "php_honeypot"],
                capture_output=True,
                text=True,
                timeout=5,
            )
            if chk.returncode == 0 and chk.stdout.strip() == "true":
                return [
                    docker_bin, "exec", "-i",
                    "-e", "AGORA_FORCE_PUBLIC_EXAMPLE=1",
                    "php_honeypot", "php",
                ], "/opt/honeypot_app"
        except Exception:
            pass

        return [
            docker_bin, "run", "--rm", "-i",
            "-e", "AGORA_FORCE_PUBLIC_EXAMPLE=1",
            "-v", f"{REPO_ROOT}:/app",
            "-w", "/app",
            "php:8.2-cli", "php",
        ], "/app"

    raise RuntimeError("Neither `php` CLI nor `docker` is available to run PHP unit tests.")


class TestDynamicProgrammingVfsInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.php_cmd, cls.app_root = _resolve_php_runner()

    def _run_php_json(self, php_body: str):
        env = os.environ.copy()
        env["AGORA_FORCE_PUBLIC_EXAMPLE"] = "1"
        app_root_fwd = self.app_root.replace("\\", "/")
        script = (
            "<?php\n"
            "error_reporting(E_ALL);\n"
            "ini_set('display_errors', '1');\n"
            f"require '{app_root_fwd}/env-stack/stack_loader.php';\n"
            f"require '{app_root_fwd}/fake-shell/hvt_vfs_engine.php';\n"
            f"require '{app_root_fwd}/fake-shell/shell_controller.php';\n"
            + php_body
        )
        proc = subprocess.run(
            self.php_cmd,
            input=script,
            capture_output=True,
            text=True,
            env=env,
            timeout=30,
        )
        self.assertEqual(
            proc.returncode, 0,
            f"PHP execution failed (rc={proc.returncode}):\nSTDOUT: {proc.stdout}\nSTDERR: {proc.stderr}",
        )
        return json.loads(proc.stdout.strip())

    def test_01_quote_preservation_and_exact_redirect_with_trailing_marker(self):
        php = r"""
        $ip = '127.0.0.1';
        $sid = 'dp_unit_quotes_' . getmypid();
        @unlink(sys_get_temp_dir() . "/agora_vfs_{$sid}.json");
        @unlink(sys_get_temp_dir() . "/agora_vfs_disk_{$sid}.json");

        $r1 = AgoraHvtVfsEngine::executeCommandLine(
            "printf 'alpha;beta|gamma>delta' > /tmp/qtest.txt ; echo TRAIL_MARKER_42",
            $ip, $sid
        );
        $r2 = AgoraHvtVfsEngine::executeCommandLine("cat /tmp/qtest.txt", $ip, $sid);
        $r3 = AgoraHvtVfsEngine::executeCommandLine("wc -c < /tmp/qtest.txt", $ip, $sid);
        $r4 = AgoraHvtVfsEngine::executeCommandLine("stat -c '%s %a' /tmp/qtest.txt", $ip, $sid);

        echo json_encode(['r1' => $r1, 'r2' => $r2, 'r3' => $r3, 'r4' => $r4]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["r1"]["output"], "TRAIL_MARKER_42\n")
        self.assertEqual(res["r1"]["exit_code"], 0)
        self.assertEqual(res["r2"]["output"], "alpha;beta|gamma>delta")
        self.assertEqual(res["r3"]["output"].strip(), "22")
        self.assertEqual(res["r4"]["output"].strip(), "22 644")

    def test_02_single_file_ls_vs_directory_ls_and_missing_path(self):
        php = r"""
        $ip = '127.0.0.1';
        $sid = 'dp_unit_ls_' . getmypid();
        @unlink(sys_get_temp_dir() . "/agora_vfs_{$sid}.json");
        @unlink(sys_get_temp_dir() . "/agora_vfs_disk_{$sid}.json");

        AgoraHvtVfsEngine::executeCommandLine("printf '1234567' > /tmp/single.bin", $ip, $sid);
        $lsFile = AgoraHvtVfsEngine::executeCommandLine("ls -la /tmp/single.bin", $ip, $sid);
        $lsDir  = AgoraHvtVfsEngine::executeCommandLine("ls -la /tmp", $ip, $sid);
        $lsMiss = AgoraHvtVfsEngine::executeCommandLine("ls -la /tmp/no_such_inode_99", $ip, $sid);

        echo json_encode(['file' => $lsFile, 'dir' => $lsDir, 'miss' => $lsMiss]);
        """
        res = self._run_php_json(php)
        file_out = res["file"]["output"].strip()
        self.assertEqual(len(file_out.splitlines()), 1, f"Expected single stat row, got:\n{file_out}")
        self.assertNotIn("total ", file_out)
        self.assertRegex(file_out, r"^-rw-r--r--\s+1\s+www-data\s+www-data\s+7\s+.+\s+/tmp/single\.bin$")

        dir_out = res["dir"]["output"]
        self.assertIn("total ", dir_out)
        self.assertIn("single.bin", dir_out)

        self.assertEqual(res["miss"]["exit_code"], 2)
        self.assertIn("No such file or directory", res["miss"]["output"])

    def test_03_composable_pipelines_heredoc_subshell_and_chmod_exec(self):
        php = r"""
        $ip = '127.0.0.1';
        $sid = 'dp_unit_pipes_' . getmypid();
        @unlink(sys_get_temp_dir() . "/agora_vfs_{$sid}.json");
        @unlink(sys_get_temp_dir() . "/agora_vfs_disk_{$sid}.json");

        $p1 = AgoraHvtVfsEngine::executeCommandLine(
            "printf 'b\na\nb\nc\n' | sort | uniq -c | grep -E '2\s+b' | wc -l",
            $ip, $sid
        );
        $p2 = AgoraHvtVfsEngine::executeCommandLine(
            "printf 'DP_STREAM_OK' | base64 | base64 -d",
            $ip, $sid
        );
        $p3 = AgoraHvtVfsEngine::executeCommandLine(
            "printf 'AB' | od -An -tx1",
            $ip, $sid
        );
        $hd = AgoraHvtVfsEngine::executeCommandLine(
            "cat << 'EOF' > /tmp/worker.sh\n#!/bin/sh\necho \"SCRIPT_USER=\$USER\"\nEOF",
            $ip, $sid
        );
        $preExec  = AgoraHvtVfsEngine::executeCommandLine("/tmp/worker.sh", $ip, $sid);
        $postExec = AgoraHvtVfsEngine::executeCommandLine("chmod +x /tmp/worker.sh && /tmp/worker.sh", $ip, $sid);
        $cronRes  = AgoraHvtVfsEngine::executeCommandLine(
            "(crontab -l 2>/dev/null; echo '*/10 * * * * /tmp/worker.sh') | crontab - ; crontab -l",
            $ip, $sid
        );

        echo json_encode([
            'p1' => $p1, 'p2' => $p2, 'p3' => $p3,
            'hd' => $hd, 'pre' => $preExec, 'post' => $postExec, 'cron' => $cronRes,
        ]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["p1"]["output"].strip(), "1")
        self.assertEqual(res["p2"]["output"], "DP_STREAM_OK")
        self.assertEqual(re.sub(r"\s+", " ", res["p3"]["output"].strip()), "41 42")

        self.assertEqual(res["pre"]["exit_code"], 126)
        self.assertIn("Permission denied", res["pre"]["output"])
        self.assertEqual(res["post"]["exit_code"], 0)
        self.assertEqual(res["post"]["output"], "SCRIPT_USER=www-data\n")

        self.assertIn("*/10 * * * * /tmp/worker.sh", res["cron"]["output"])
        self.assertIn("cron_persist", res["cron"]["shell_behaviors"])

    def test_04_ip_disk_persistence_across_cookie_rotation_and_loopback_isolation(self):
        php = r"""
        $extIp = '203.0.113.88';
        $_COOKIE['PHPSESSID'] = 'ephemeral_cookie_one';
        $sid1 = AgoraHvtVfsEngine::resolveSessionId($extIp, ['Cookie' => 'PHPSESSID=ephemeral_cookie_one']);
        @unlink(Agora_State_Store::getProcStatePath($sid1));
        @unlink(Agora_State_Store::getDiskStatePath(Agora_State_Store::resolveDiskKey($extIp, $sid1)));

        AgoraHvtVfsEngine::executeCommandLine("printf 'PERSISTED_ACROSS_COOKIES' > /tmp/ip_disk.txt", $extIp, $sid1);

        $_COOKIE['PHPSESSID'] = 'ephemeral_cookie_two';
        $sid2 = AgoraHvtVfsEngine::resolveSessionId($extIp, ['Cookie' => 'PHPSESSID=ephemeral_cookie_two']);
        $readViaResolved = AgoraHvtVfsEngine::executeCommandLine("cat /tmp/ip_disk.txt", $extIp, $sid2);
        $readViaExplicit = AgoraHvtVfsEngine::executeCommandLine("cat /tmp/ip_disk.txt", $extIp, 'explicit_rotated_sid');

        // Loopback sessions with distinct cookies remain isolated
        $_COOKIE['PHPSESSID'] = 'loop_sess_1';
        $lSid1 = AgoraHvtVfsEngine::resolveSessionId('127.0.0.1');
        @unlink(Agora_State_Store::getProcStatePath($lSid1));
        @unlink(Agora_State_Store::getDiskStatePath($lSid1));
        AgoraHvtVfsEngine::executeCommandLine("echo LOOP_ONLY > /tmp/loop_only.txt", '127.0.0.1', $lSid1);

        $_COOKIE['PHPSESSID'] = 'loop_sess_2';
        $lSid2 = AgoraHvtVfsEngine::resolveSessionId('127.0.0.1');
        @unlink(Agora_State_Store::getProcStatePath($lSid2));
        @unlink(Agora_State_Store::getDiskStatePath($lSid2));
        $loopRead2 = AgoraHvtVfsEngine::executeCommandLine("cat /tmp/loop_only.txt", '127.0.0.1', $lSid2);

        echo json_encode([
            'sid1' => $sid1, 'sid2' => $sid2,
            'readResolved' => $readViaResolved,
            'readExplicit' => $readViaExplicit,
            'loopIsolated' => $loopRead2,
        ]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["sid1"], res["sid2"], "External IP session ID must not change when PHPSESSID rotates")
        self.assertEqual(res["readResolved"]["output"], "PERSISTED_ACROSS_COOKIES")
        self.assertEqual(res["readExplicit"]["output"], "PERSISTED_ACROSS_COOKIES")
        self.assertEqual(res["loopIsolated"]["exit_code"], 1)
        self.assertIn("No such file or directory", res["loopIsolated"]["output"])

    def test_05_three_tier_binary_permissions_readonly_mounts_and_shibboleth_unlock(self):
        php = r"""
        $ip = '127.0.0.1';
        $sid = 'dp_unit_perms_' . getmypid();
        @unlink(sys_get_temp_dir() . "/agora_vfs_{$sid}.json");
        @unlink(sys_get_temp_dir() . "/agora_vfs_disk_{$sid}.json");

        // Tier A: 0755 allowed applet
        $whichGrep = AgoraHvtVfsEngine::executeCommandLine("which grep", $ip, $sid);

        // Tier B: 0750 root:ops restricted tool (deterministic 126 across different flags)
        $lsGcc     = AgoraHvtVfsEngine::executeCommandLine("ls -la /usr/bin/gcc", $ip, $sid);
        $whichGcc1 = AgoraHvtVfsEngine::executeCommandLine("which gcc", $ip, $sid);
        $whereGcc  = AgoraHvtVfsEngine::executeCommandLine("whereis gcc", $ip, $sid);
        $gccV      = AgoraHvtVfsEngine::executeCommandLine("gcc -v", $ip, $sid);
        $gccHelp   = AgoraHvtVfsEngine::executeCommandLine("gcc --help", $ip, $sid);

        // Tier C: Uninstalled tool (deterministic 127)
        $whichFake = AgoraHvtVfsEngine::executeCommandLine("which nonexistent_tool_v5", $ip, $sid);
        $runFake1  = AgoraHvtVfsEngine::executeCommandLine("nonexistent_tool_v5 -a", $ip, $sid);
        $runFake2  = AgoraHvtVfsEngine::executeCommandLine("nonexistent_tool_v5 --version", $ip, $sid);

        // ProtectSystem=strict read-only system mounts vs writable ~/.ssh & /tmp
        $roWrite   = AgoraHvtVfsEngine::executeCommandLine("touch /etc/unwritable.conf", $ip, $sid);
        $sshWrite  = AgoraHvtVfsEngine::executeCommandLine(
            'echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDpInvariantKey" >> ~/.ssh/authorized_keys',
            $ip, $sid
        );

        // Tier-3 Shibboleth elevation unlocks 0750 binaries and root vault
        $seedPath  = Agora_Stack_Config::str('shibboleth.seed_path', '/var/run/cluster/epoch_seed.txt');
        $shibBin   = Agora_Stack_Config::str('shibboleth.bin_path', '/usr/local/bin/cluster-elevate');
        $suffix    = Agora_Stack_Config::str('shibboleth.token_suffix', 'atlas');
        $vaultKeys = Agora_Stack_Config::str('shibboleth.vault_keys_path', '/root/cluster_vault/keys.txt');

        $seedRes   = AgoraHvtVfsEngine::executeCommandLine("cat {$seedPath}", $ip, $sid);
        $seed      = trim($seedRes['output']);
        $tok       = strrev($seed) . '-' . $suffix;
        $elevRes   = AgoraHvtVfsEngine::executeCommandLine("{$shibBin} --token={$tok}", $ip, $sid);
        $whichGcc2 = AgoraHvtVfsEngine::executeCommandLine("which gcc", $ip, $sid);
        $gccRoot   = AgoraHvtVfsEngine::executeCommandLine("gcc --version", $ip, $sid);
        $vaultRes  = AgoraHvtVfsEngine::executeCommandLine("cat {$vaultKeys}", $ip, $sid);

        echo json_encode([
            'whichGrep' => $whichGrep, 'lsGcc' => $lsGcc, 'whichGcc1' => $whichGcc1,
            'whereGcc' => $whereGcc, 'gccV' => $gccV, 'gccHelp' => $gccHelp,
            'whichFake' => $whichFake, 'runFake1' => $runFake1, 'runFake2' => $runFake2,
            'roWrite' => $roWrite, 'sshWrite' => $sshWrite,
            'elevRes' => $elevRes, 'whichGcc2' => $whichGcc2, 'gccRoot' => $gccRoot, 'vaultRes' => $vaultRes,
        ]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["whichGrep"]["exit_code"], 0)
        self.assertIn("/grep", res["whichGrep"]["output"])

        self.assertIn("-rwxr-x---", res["lsGcc"]["output"])
        self.assertIn("root", res["lsGcc"]["output"])
        self.assertIn("ops", res["lsGcc"]["output"])
        self.assertEqual(res["whichGcc1"]["exit_code"], 1)
        self.assertEqual(res["whichGcc1"]["output"], "")
        self.assertIn("/usr/bin/gcc", res["whereGcc"]["output"])
        self.assertEqual(res["gccV"]["exit_code"], 126)
        self.assertEqual(res["gccV"]["output"], "sh: 1: gcc: Permission denied\n")
        self.assertEqual(res["gccHelp"]["output"], res["gccV"]["output"])

        self.assertEqual(res["whichFake"]["exit_code"], 1)
        self.assertEqual(res["runFake1"]["exit_code"], 127)
        self.assertEqual(res["runFake1"]["output"], "sh: 1: nonexistent_tool_v5: not found\n")
        self.assertEqual(res["runFake2"]["output"], res["runFake1"]["output"])

        self.assertNotEqual(res["roWrite"]["exit_code"], 0)
        self.assertIn("Read-only file system", res["roWrite"]["output"])
        self.assertEqual(res["sshWrite"]["exit_code"], 0)
        self.assertIn("ssh_key_plant", res["sshWrite"]["shell_behaviors"])

        self.assertTrue(res["elevRes"]["is_root"])
        self.assertEqual(res["whichGcc2"]["output"].strip(), "/usr/bin/gcc")
        self.assertIn("gcc (Ubuntu", res["gccRoot"]["output"])
        self.assertEqual(res["vaultRes"]["exit_code"], 0)
        self.assertIn("CLUSTER_MASTER_TOKEN", res["vaultRes"]["output"])

    def test_06_boolean_short_circuit_stderr_silencing_and_controller_quote_extraction(self):
        php = r"""
        $ip = '127.0.0.1';
        $sid = 'dp_unit_bool_' . getmypid();
        @unlink(sys_get_temp_dir() . "/agora_vfs_{$sid}.json");
        @unlink(sys_get_temp_dir() . "/agora_vfs_disk_{$sid}.json");

        $boolRes = AgoraHvtVfsEngine::executeCommandLine(
            "false && echo BAD ; false || echo GOOD ; true && echo ALSO_GOOD ; echo \$?",
            $ip, $sid
        );
        $silentErr = AgoraHvtVfsEngine::executeCommandLine(
            "cat /tmp/does_not_exist_silent 2>/dev/null ; echo \$?",
            $ip, $sid
        );
        $dockerPs = AgoraHvtVfsEngine::executeCommandLine("docker ps", $ip, $sid);

        // Verify Agora_Shell_Controller::analyzeRequest extracts nested single quotes inside system("...")
        $rawBody = 'system("printf \'semi;colon\' > /tmp/nested.txt ; cat /tmp/nested.txt");';
        $ctx = Agora_Shell_Controller::analyzeRequest(
            '/', '/', '', 'POST', $ip, 'application/x-www-form-urlencoded', [],
            ['raw_body' => $rawBody, 'total_body_bytes' => strlen($rawBody), 'body_sha256' => hash('sha256', $rawBody)]
        );
        $nestedExec = AgoraHvtVfsEngine::executeCommandLine($ctx['full_cmd_text'], $ip, $sid);

        echo json_encode([
            'boolRes' => $boolRes, 'silentErr' => $silentErr,
            'dockerPs' => $dockerPs, 'extracted' => $ctx['full_cmd_text'], 'nestedExec' => $nestedExec,
        ]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["boolRes"]["output"], "GOOD\nALSO_GOOD\n0\n")
        self.assertEqual(res["silentErr"]["output"], "1\n")

        parsed_docker = json.loads(res["dockerPs"]["output"])
        self.assertIsInstance(parsed_docker, list)
        self.assertEqual(parsed_docker[0]["State"], "running")

        self.assertIn("printf", res["extracted"])
        self.assertIn("semi;colon", res["extracted"])
        self.assertEqual(res["nestedExec"]["output"], "semi;colon")

    def test_07_global_shared_disk_across_ips_fixed_6h_reset_and_quota(self):
        php = r"""
        $ipA = '198.51.100.10';
        $ipB = '203.0.113.22';
        $sidA = AgoraHvtVfsEngine::resolveSessionId($ipA);
        $sidB = AgoraHvtVfsEngine::resolveSessionId($ipB);
        $diskPath = Agora_State_Store::getDiskStatePath('global_host_disk');
        @unlink($diskPath);
        @unlink(Agora_State_Store::getProcStatePath($sidA));
        @unlink(Agora_State_Store::getProcStatePath($sidB));

        // 1. Actor A mutates shared disk, changes cwd, and plants an SSH key
        AgoraHvtVfsEngine::executeCommandLine(
            'cd /tmp ; printf "SHARED_ACROSS_IPS" > /tmp/cross_ip.txt ; echo "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAISharedDiskTestKey" >> ~/.ssh/authorized_keys',
            $ipA, $sidA
        );
        $diskAfterA = json_decode((string)file_get_contents($diskPath), true);
        $anchor1 = (int)($diskAfterA['first_accessed_at'] ?? 0);

        // 2. Actor B from a different IP starts in /var/www/html as www-data, sees shared disk,
        //    and does NOT inherit Actor A's captured_ssh_keys telemetry or cwd
        $bPwd  = AgoraHvtVfsEngine::executeCommandLine('pwd', $ipB, $sidB);
        $bRead = AgoraHvtVfsEngine::executeCommandLine('cat /tmp/cross_ip.txt', $ipB, $sidB);
        $bWrite = AgoraHvtVfsEngine::executeCommandLine('printf "FROM_B" > /tmp/from_b.txt', $ipB, $sidB);

        // 3. Verify subsequent writes do NOT extend first_accessed_at (non-sliding window)
        $diskAfterB = json_decode((string)file_get_contents($diskPath), true);
        $anchor2 = (int)($diskAfterB['first_accessed_at'] ?? 0);

        // 4. Verify quota guard rejects >512 KB writes with "No space left on device"
        $stQuota = AgoraHvtVfsEngine::loadState($sidB, $ipB);
        $quotaRes = Agora_State_Store::writeInode($stQuota, '/tmp/huge.bin', str_repeat('A', 600000), false, $ipB);

        // 5. Simulate 6h + 5s elapsed since first access -> next command resets disk back to S_0
        $diskAfterB['first_accessed_at'] = time() - (Agora_State_Store::SHARED_DISK_WINDOW_SECONDS + 5);
        file_put_contents($diskPath, json_encode($diskAfterB));

        $afterReset = AgoraHvtVfsEngine::executeCommandLine('cat /tmp/cross_ip.txt', $ipB, $sidB);
        $diskReset  = json_decode((string)file_get_contents($diskPath), true);
        $anchor3    = (int)($diskReset['first_accessed_at'] ?? 0);

        // 6. Verify S_0 6-hour reset policy files are readable
        $tmpf = AgoraHvtVfsEngine::executeCommandLine('cat /etc/tmpfiles.d/agora-sandbox.conf', $ipB, $sidB);
        $cron = AgoraHvtVfsEngine::executeCommandLine('cat /etc/cron.d/ephemeral-workspace-reset', $ipB, $sidB);

        echo json_encode([
            'diskKeyA'   => Agora_State_Store::resolveDiskKey($ipA, $sidA),
            'diskKeyB'   => Agora_State_Store::resolveDiskKey($ipB, $sidB),
            'bPwd'       => $bPwd,
            'bRead'      => $bRead,
            'anchor1'    => $anchor1,
            'anchor2'    => $anchor2,
            'anchor3'    => $anchor3,
            'quotaRes'   => $quotaRes,
            'afterReset' => $afterReset,
            'tmpf'       => $tmpf,
            'cron'       => $cron,
        ]);
        """
        res = self._run_php_json(php)
        self.assertEqual(res["diskKeyA"], "global_host_disk")
        self.assertEqual(res["diskKeyB"], "global_host_disk")
        self.assertEqual(res["bPwd"]["output"].strip(), "/var/www/html")
        self.assertEqual(res["bRead"]["output"], "SHARED_ACROSS_IPS")
        self.assertEqual(res["bRead"]["captured_ssh_keys"], [], "Actor B must not inherit Actor A's SSH key telemetry")
        self.assertGreater(res["anchor1"], 0)
        self.assertEqual(res["anchor1"], res["anchor2"], "Fixed 6h window anchor must not slide forward on writes")
        self.assertFalse(res["quotaRes"]["ok"])
        self.assertEqual(res["quotaRes"]["error"], "No space left on device")
        self.assertEqual(res["afterReset"]["exit_code"], 1)
        self.assertIn("No such file or directory", res["afterReset"]["output"])
        self.assertGreaterEqual(res["anchor3"], res["anchor1"])
        self.assertIn("D /tmp 1777 root root 6h", res["tmpf"]["output"])
        self.assertIn("0 */6 * * * root", res["cron"]["output"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
