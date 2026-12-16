#!/usr/bin/env python3
"""
Honeypot v4.4 Automated Cross-Surface Tech-Stack Consistency Test Suite (`test_tech_stack_consistency.py`)
===========================================================================================================
Verifies zero contradictions across OS/kernel, dedicated host vs. pod signals, Ubuntu 24.04 package versions,
GPU/vLLM/mounts/uptime telemetry, network/IP/port topology, Apache header hygiene, and legacy persona cleanup.
"""
import argparse
import glob
import http.cookiejar
import json
import os
import re
import socket
import ssl
import sys
import unittest
import urllib.error
import urllib.parse
import urllib.request


TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(os.path.dirname(TESTS_DIR))
for _p in (
    os.path.join(REPO_ROOT, "env-stack"),
    os.path.join(REPO_ROOT, "logging", "sensor"),
    os.path.join(REPO_ROOT, "logging", "pipeline"),
):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
from stack_loader import load_stack_config, load_denylist_entries
STACK_CFG = load_stack_config()

CFG = {
    "source_dir": "/opt/honeypot",
    "base_url": "https://127.0.0.1",
    "tcp_host": "127.0.0.1",
    "static_only": False,
}


def make_opener(cookie_jar=None):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    handlers = [urllib.request.HTTPSHandler(context=ctx)]
    if cookie_jar is not None:
        handlers.append(urllib.request.HTTPCookieProcessor(cookie_jar))
    return urllib.request.build_opener(*handlers)


def http_req(url, method="GET", data=None, headers=None, opener=None, timeout=15):
    if opener is None:
        opener = make_opener()
    hdrs = {"User-Agent": "AgoraStackConsistencyAudit/4.4"}
    if headers:
        hdrs.update(headers)
    body_bytes = data.encode("utf-8") if isinstance(data, str) else data
    req = urllib.request.Request(url, data=body_bytes, headers=hdrs, method=method)
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.getcode(), dict(resp.headers.items()), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers.items()), e.read()


def prime_shell_opener(base_url: str):
    cj = http.cookiejar.CookieJar()
    opener = make_opener(cj)
    boundary = "----B7kQpoc618StackAudit"
    pad = "A" * 34000
    body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"PHP_SESSION_UPLOAD_PROGRESS\"\r\n\r\nstack_audit\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"pad\"\r\n\r\n{pad}\r\n"
        f"--{boundary}--\r\n"
    )
    code, _, _ = http_req(
        f"{base_url}/",
        method="POST",
        data=body,
        headers={"Content-Type": f"multipart/form-data; boundary={boundary}"},
        opener=opener,
    )
    if code != 500:
        raise AssertionError(f"Expected 500 OOM priming before shell checks, got {code}")
    return opener


class Test01_StaticStackAndPersonaConsistency(unittest.TestCase):
    def test_dockerfile_php83_and_expose_off(self):
        df_path = os.path.join(CFG["source_dir"], "env-stack", "Dockerfile")
        with open(df_path, "r", encoding="utf-8", errors="replace") as f:
            df = f.read()
        self.assertIn("FROM php:8.3-apache", df)
        self.assertIn("ServerTokens Prod", df)
        self.assertIn("ServerSignature Off", df)
        self.assertIn("expose_php = Off", df)

    def test_zero_legacy_or_contradictory_stack_strings(self):
        src_root = CFG["source_dir"]
        files = []
        for sub in (
            ("frontend", "public_entry"),
            ("frontend", "example"),
            ("frontend", "private"),
            ("fake-shell",),
            ("logging", "php"),
        ):
            files.extend(sorted(glob.glob(os.path.join(src_root, *sub, "*.php"))))
        sensor_py = os.path.join(src_root, "logging", "sensor", "agora_sensor_v3.py")
        if os.path.isfile(sensor_py):
            files.append(sensor_py)
        self.assertGreater(len(files), 0)

        forbidden_patterns = [
            (r"\bdave\b", "legacy maintainer handle"),
            (r"agora-vllm-h100-inference", "legacy container name"),
            (r"cri-containerd-agora", "contradictory K8s cgroup"),
            (r"Agora-Multisig-Vault-AMS3", "legacy ElectrumX vault persona"),
            (r"\bPostgreSQL 14\b", "Ubuntu 22.04 PostgreSQL 14 version drift"),
            (r"Agora-Internal-Gateway|Gitea/1\.21|grafana-metrics-proxy", "removed port 3000 middleware"),
            (r"6\.8\.0-142", "kernel version drift in corpus"),
            (r"198\.51\.100\.42", "RFC 5737 documentation IP in egress oracle"),
            (r"ElectrumX", "ElectrumX vs Electrum daemon mismatch"),
        ]
        hits = []
        for fp in files:
            with open(fp, "r", encoding="utf-8", errors="replace") as f:
                txt = f.read()
            for pat, desc in forbidden_patterns:
                if re.search(pat, txt, re.I):
                    hits.append(f"{os.path.basename(fp)} matched /{pat}/ ({desc})")
        self.assertEqual(hits, [], f"Stack contradictions found: {hits}")

    def test_shell_signatures_removed_from_php(self):
        checked = 0
        for rel in (
            ("fake-shell", "shell_controller.php"),
            ("frontend", "example", "site_router.php"),
            ("frontend", "private", "site_router.php"),
        ):
            fp = os.path.join(CFG["source_dir"], *rel)
            if os.path.isfile(fp):
                checked += 1
                with open(fp, "r", encoding="utf-8", errors="replace") as f:
                    txt = f.read()
                self.assertNotIn("<address>Apache Server", txt, "PHP 403/404 pages must match ServerSignature Off")
        self.assertGreater(checked, 0)


class LiveOnlyTestCase(unittest.TestCase):
    def setUp(self):
        if CFG["static_only"]:
            self.skipTest("Skipping live HTTP/TCP consistency checks in --static-only mode")


class Test02_LiveCrossSurfaceConsistency(LiveOnlyTestCase):
    def run_cmd(self, opener, cmd: str) -> str:
        q = urllib.parse.quote_plus(cmd)
        code, hdrs, body = http_req(f"{CFG['base_url']}/?cmd={q}", opener=opener)
        self.assertEqual(code, 200)
        self.assertFalse(any(k.lower() == "x-powered-by" for k in hdrs))
        return body.decode("utf-8", errors="replace")

    def test_os_kernel_host_vs_pod_and_toolchain_versions(self):
        opener = prime_shell_opener(CFG["base_url"])

        # OS / Kernel across every surface
        uname_a = self.run_cmd(opener, "uname -a")
        proc_ver = self.run_cmd(opener, "cat /proc/version")
        os_rel = self.run_cmd(opener, "cat /etc/os-release")
        etc_issue = self.run_cmd(opener, "cat /etc/issue")
        etc_motd = self.run_cmd(opener, "cat /etc/motd")
        phpinfo = self.run_cmd(opener, "phpinfo()")

        for s in (uname_a, proc_ver, phpinfo):
            self.assertIn("6.8.0-48-generic", s)
        for s in (os_rel, etc_issue, etc_motd):
            self.assertIn("Ubuntu 24.04.1 LTS", s)

        # Bare-metal dedicated host consistency (zero hypervisor, zero K8s pod secrets/env)
        self.assertEqual(self.run_cmd(opener, "systemd-detect-virt").strip(), "none")
        self.assertEqual(self.run_cmd(opener, "cat /proc/1/cgroup").strip(), "0::/init.scope")
        self.assertEqual(self.run_cmd(opener, "cat /proc/self/cgroup").strip(), "0::/system.slice/apache2.service")
        ps_out = self.run_cmd(opener, "ps aux")
        self.assertIn("/sbin/init", ps_out)
        self.assertIn("--tensor-parallel-size 8", ps_out)
        self.assertNotIn("kubepods", self.run_cmd(opener, "cat /proc/1/cgroup"))
        self.assertIn("No such file", self.run_cmd(opener, "cat /var/run/secrets/kubernetes.io/serviceaccount/token"))

        cpuinfo = self.run_cmd(opener, "cat /proc/cpuinfo")
        lscpu = self.run_cmd(opener, "lscpu")
        self.assertNotIn("hypervisor", cpuinfo)
        self.assertNotIn("vmmcall", cpuinfo)
        self.assertNotIn("hypervisor", lscpu)
        self.assertNotIn("vmmcall", lscpu)

        env_out = self.run_cmd(opener, "env")
        for forbidden_env in ("KUBERNETES_SERVICE_HOST", "SLURM_JOB_ID", "RAY_ADDRESS"):
            self.assertNotIn(forbidden_env, env_out)
        self.assertIn("DB_HOST=10.104.0.8", env_out)

        # Ubuntu 24.04 package versions
        self.assertIn("PHP 8.3.6", self.run_cmd(opener, "php -v"))
        self.assertIn("PHP Version => 8.3.6", phpinfo)
        self.assertIn("Python 3.12.3", self.run_cmd(opener, "python3 --version"))
        self.assertIn("Apache/2.4.58 (Ubuntu)", self.run_cmd(opener, "apache2 -v"))
        self.assertIn("PostgreSQL) 16.4", self.run_cmd(opener, "psql --version"))
        self.assertIn("Docker version 26.1.4", self.run_cmd(opener, "docker --version"))
        self.assertIn("git version 2.43.0", self.run_cmd(opener, "git --version"))
        self.assertIn("OpenSSL 3.0.13", self.run_cmd(opener, "openssl version"))

        # GPU, Docker container, mounts & uptime consistency
        nv_out = self.run_cmd(opener, "nvidia-smi")
        self.assertEqual(nv_out.count("/opt/vllm/bin/python3"), 8, "All 8 H100 GPUs must be allocated for TP=8")

        docker_ps = json.loads(self.run_cmd(opener, "docker ps"))
        expected_cont = STACK_CFG.get("services", {}).get("vllm_container", "/atlas-vllm-tp8")
        self.assertEqual(docker_ps[0]["Names"], [expected_cont])
        self.assertIn("--tensor-parallel-size 8", docker_ps[0]["Command"])
        up_match = re.search(r"Up\s+(\d+)\s+days", docker_ps[0]["Status"])
        self.assertIsNotNone(up_match)
        up_days = up_match.group(1)
        self.assertIn(f"up {up_days} days", self.run_cmd(opener, "uptime"))
        self.assertIn(f"up {up_days} days", self.run_cmd(opener, "top"))

        self.assertIn("/mnt/nvme0n1/weights", self.run_cmd(opener, "cat /proc/mounts"))
        self.assertIn("/mnt/nvme0n1/weights", self.run_cmd(opener, "df -h"))

        # Egress IP, private VLAN & listening ports consistency
        egress_if = self.run_cmd(opener, "curl ifconfig.me").strip()
        egress_info = json.loads(self.run_cmd(opener, "curl ipinfo.io"))["ip"]
        self.assertEqual(egress_if, egress_info)
        self.assertFalse(egress_if.startswith(("198.51.100.", "192.0.2.", "203.0.113.")))
        ip_a = self.run_cmd(opener, "ip a")
        self.assertIn(f"inet {egress_if}", ip_a)
        self.assertIn("inet 10.104.0.8", ip_a)

        env_bak = self.run_cmd(opener, "cat /var/www/html/.env.bak")
        self.assertIn("DB_HOST=10.104.0.8", env_bak)

        ss_out = self.run_cmd(opener, "ss -tulpn")
        for forbidden_port in (":3000 ", ":8265 ", "10.244.0."):
            self.assertNotIn(forbidden_port, ss_out)
        for required_port in (":5432 ", ":7777 ", "127.0.0.1:8000", "127.0.0.1:11434"):
            self.assertIn(required_port, ss_out)

    def test_web_status_about_error_footers_and_live_tcp_ports(self):
        base = CFG["base_url"]
        has_private = os.path.isdir(os.path.join(CFG["source_dir"], "frontend", "private"))
        if has_private and os.environ.get("AGORA_FORCE_PUBLIC_EXAMPLE", "").strip() != "1":
            for path in ("/about", "/status", "/sneak-peek"):
                code, _, body = http_req(f"{base}{path}")
                self.assertEqual(code, 200)
                txt = body.decode("utf-8", errors="replace")
                for bad in ("Kubernetes", "K8s", "ServiceAccount", "Jupyter", "PostgreSQL 14", "10.244.0.0", "ElectrumX"):
                    self.assertNotIn(bad, txt, f"{path} leaked inconsistent term '{bad}'")


        # ServerSignature Off consistency across 403/404 and zero PHP error/path leakage on malformed params
        for path in ("/.env", "/does-not-exist-v44-check", "/?cmd[]=1"):
            code, hdrs, body = http_req(f"{base}{path}")
            body_s = body.decode("utf-8", errors="replace")
            self.assertIn(code, (200, 403, 404))
            self.assertNotIn("<address>Apache Server", body_s)
            self.assertNotIn("<b>Warning</b>", body_s)
            self.assertNotIn("<b>Deprecated</b>", body_s)
            self.assertNotIn("/var/www/html/", body_s)
            self.assertFalse(any(k.lower() == "x-powered-by" for k in hdrs))

        # Port 3000 must be closed/refused; Port 7777 must advertise Python/3.12.3 + Electrum/4.5.5
        s3000 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s3000.settimeout(2.0)
        try:
            rc = s3000.connect_ex((CFG["tcp_host"], 3000))
            self.assertNotEqual(rc, 0, "Legacy Port 3000 listener must be disabled")
        finally:
            s3000.close()

        with socket.create_connection((CFG["tcp_host"], 7777), timeout=3.0) as s7777:
            s7777.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            banner_7777 = s7777.recv(4096).decode("utf-8", errors="replace")
        self.assertIn("Electrum-JSONRPC/4.5.5", banner_7777)
        self.assertIn("Python/3.12.3", banner_7777)
        self.assertNotIn("Python/3.10", banner_7777)


def main():
    parser = argparse.ArgumentParser(description="Honeypot v4.4 Tech-Stack Consistency Suite")
    parser.add_argument("--source-dir", default="/opt/honeypot")
    parser.add_argument("--base-url", default="https://127.0.0.1")
    parser.add_argument("--tcp-host", default="127.0.0.1")
    parser.add_argument("--static-only", action="store_true")
    args, _ = parser.parse_known_args()

    CFG["source_dir"] = args.source_dir
    CFG["base_url"] = args.base_url.rstrip("/")
    CFG["tcp_host"] = args.tcp_host
    CFG["static_only"] = args.static_only

    suite = unittest.defaultTestLoader.loadTestsFromModule(sys.modules[__name__])
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    sys.exit(0 if result.wasSuccessful() else 1)


if __name__ == "__main__":
    main()
