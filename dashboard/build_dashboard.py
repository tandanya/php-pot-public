#!/usr/bin/env python3
r"""
Generates a self-contained interactive HTML Threat Intelligence Dashboard (v3.2)
(/opt/honeypot/logs/honeypot-dashboard.html) from Schema v3 Parquet partitions, analytics.db,
quarantined malware samples (/opt/honeypot/logs/quarantine/*), and creds/alerts.

Upgrades in v3.2:
- 14-Objective Taxonomy & 16-Vector Two-Axis Trigger Ingress Classification
- Strict separation of OS Shell Commands vs. Folded HTTP Trigger / LFI Payload Templates
- Live Quarantine Malware & Uploaded Payload Forensics Panel (ELF, Gzip, PHP/JSP Webshells, OOM Sprays)
- Clean separation of Malware Droppers vs. SSRF / Cloud Metadata / Out-of-Band Probes
- Multi-Resolution Timeline (Daily / 6-Hour / Hourly) + Signal-vs-Noise Toggle + 7x24 Rhythm Heatmap
- Transport Gate (Port 80 426 vs Port 443 HTTPS) & MITRE Kill-Chain Conversion Funnel
- Faceted Cross-Filtering & Client-Side Paginated Session Explorer (100% of elevated sessions)
"""
import datetime as dt
import glob
import json
import os
import re
import sqlite3
import urllib.parse
from collections import Counter, defaultdict
try:
    import pyarrow.parquet as pq
except ImportError:
    pq = None

import sys
_DASH_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(_DASH_DIR)
for _p in (os.path.join(_REPO_ROOT, "env-stack"), "/opt/honeypot/env-stack"):
    if os.path.isdir(_p) and _p not in sys.path:
        sys.path.insert(0, _p)
try:
    from stack_loader import load_stack_config, load_denylist_entries
    _STACK_CFG = load_stack_config()
    _DENY_ENTRIES = load_denylist_entries()
except Exception:
    _STACK_CFG = {}
    _DENY_ENTRIES = ()

_PROJ_TITLE = str(_STACK_CFG.get("project_title", "Open Compute Archive"))
_COOP_NAME = str(_STACK_CFG.get("coop_org_name", "Open Compute Cooperative"))
_HOSTNAME = str(_STACK_CFG.get("hostname", "atlas-compute-01"))
_STEWARD_USER = str(_STACK_CFG.get("users", {}).get("steward_user", "cluster_admin"))
_STEWARD_GECOS = str(_STACK_CFG.get("users", {}).get("steward_gecos", "Cluster Steward"))
_DB_PASS = str(_STACK_CFG.get("services", {}).get("db_pass", "Cluster_Vault_2026!"))
_VLLM_CONT = str(_STACK_CFG.get("services", {}).get("vllm_container", "/atlas-vllm-tp8"))
_SHIB_BIN = str(_STACK_CFG.get("shibboleth", {}).get("bin_name", "cluster-elevate"))
_SHIB_PATH = str(_STACK_CFG.get("shibboleth", {}).get("bin_path", "/usr/local/bin/cluster-elevate"))
_ENV_API_VAR = str(_STACK_CFG.get("canary", {}).get("env_api_var", "CLUSTER_API_KEY"))
_STATIC_CANARY_EX = str(_STACK_CFG.get("canary", {}).get("api_key_prefix", "sk-cluster-revoked-2026-")) + "demo9876"
_DOMAIN_SHORT = str(_STACK_CFG.get("domain_short", "compute-archive"))

LOG_DIR = "/opt/honeypot/logs"
PARQUET_DIR = "/opt/honeypot/parquet"
QUARANTINE_DIR = os.path.join(LOG_DIR, "quarantine")
OUT_HTML = os.path.join(LOG_DIR, "honeypot-dashboard.html")


def simulate_shell_output(cmd_str: str) -> tuple:
    """Returns (status, category, simulated_output, internal_note) mirroring src/index.php actor-visible output."""
    c = cmd_str.strip()
    clow = c.lower()

    if any(k in clow for k in ["xmrig", "configrc6", "badmonner", "dota-download", "stratum"]):
        return (
            "Dropper Quarantined",
            "Cryptominer Staging",
            "",
            "Internal Note: curl -sL / os.system() silent download; payload quarantined in /opt/honeypot/logs/quarantine/"
        )

    if any(k in clow for k in ["mozi", "akbarniga", "nopixel", "sakura", "eclipse.", "wget", "curl", "chmod 777"]) and ("http://" in c or "https://" in c):
        is_silent = ("-q" in clow) or ("curl" in clow and "wget" not in clow)
        wget_out = "" if is_silent else (
            "--2026-11-18 01:14:02--  http://...\n"
            "Connecting to remote host... connected.\n"
            "HTTP request sent, awaiting response... 200 OK\n"
            "Length: 48210 (47K) [application/octet-stream]\n"
            "Saving to: 'payload.bin'\n\n"
            "payload.bin          100%[===================>]  47.08K  --.-KB/s    in 0.1s\n\n"
            "2026-11-18 01:14:02 (640 KB/s) - 'payload.bin' saved [48210/48210]"
        )
        return (
            "Dropper Quarantined",
            "Botnet Dropper Staging",
            wget_out,
            "Internal Note: Dropper isolated in /opt/honeypot/logs/quarantine/; binary execution stays silent to actor."
        )

    if clow.startswith("php -r"):
        if "phpunit_ok" in clow:
            return (
                "Handled (Honeytoken)",
                "PHP Inline Secret Harvest",
                f"PHPUNIT_OK\nAPP_NAME=\"{_COOP_NAME}\"\nDB_HOST=127.0.0.1:5432\nDB_USERNAME={_STEWARD_USER}\nDB_PASSWORD={_DB_PASS}\n{_ENV_API_VAR}={_STATIC_CANARY_EX}",
                ""
            )
        if "l9" in clow or "49" in clow:
            return ("Handled", "Canary Expression Probe", "L949X", "")
        if "get_current_user" in clow:
            return ("Handled", "PHP Environment Recon", f"www-data {_HOSTNAME}", "")
        if "adminer" in clow or "php_uname" in clow:
            return ("Handled", "PHP Recon & Adminer Probe", f"Linux {_HOSTNAME} 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC x86_64", "")

    if re.search(r"\bexpr\s+(\d+)\s*([\+\-\*\/%])\s*(\d+)", clow) or re.search(r"\$\(\(\s*(\d+)", clow):
        return ("Handled", "Expression Arithmetic", "102024", "")

    if any(clow.startswith(k) for k in ["which ", "whereis ", "command -v ", "type "]):
        tool = c.split()[-1]
        return ("Handled", "Tool Discovery", f"/usr/bin/{tool}", "")

    if _SHIB_BIN.lower() in clow:
        return (
            "Handled (Privilege Gate)",
            "Operator Challenge Gate",
            f"{_SHIB_BIN}: interactive operator verification required (--challenge / --solve)",
            "Internal Note: Anti-script CAPTCHA/Shibboleth gate in v4.4 VFS."
        )

    if any(k in clow for k in [".env", "multisig", "aws", "credentials", "config_2019", "electrum_config", "history"]) and any(k in clow for k in ["cat", "head", "tail", "more", "less", "strings"]):
        return (
            "Handled (Honeytoken)",
            "Credential Harvest Lure",
            f"APP_NAME=\"{_COOP_NAME}\"\nDB_HOST=127.0.0.1:5432\nDB_USERNAME={_STEWARD_USER}\nDB_PASSWORD={_DB_PASS}\n{_ENV_API_VAR}={_STATIC_CANARY_EX}\nELECTRUM_RPC=127.0.0.1:7777",
            "Internal Note: Honeytoken credentials served to adversary."
        )

    if clow in ("id", "id\n") or re.search(r"\bid\b", clow):
        return ("Handled", "System Reconnaissance", "uid=33(www-data) gid=33(www-data) groups=33(www-data)", "")

    if "whoami" in clow:
        return ("Handled", "System Reconnaissance", "www-data", "")

    if "uname" in clow or "/proc/version" in clow:
        return ("Handled", "System Reconnaissance", f"Linux {_HOSTNAME} 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux", "")

    if "nvidia-smi" in clow:
        return ("Handled", "Hardware Reconnaissance", f"GPU 0..7: NVIDIA H100 80GB HBM3 (vLLM {_VLLM_CONT})\nDriver Version: 550.90.07   CUDA Version: 12.4", "")

    if "nproc" in clow or "lscpu" in clow or "cpuinfo" in clow:
        return ("Handled", "Hardware Reconnaissance", f"64\nModel name: AMD EPYC 9654 96-Core Processor\nGPU 0..7: NVIDIA H100 80GB HBM3 (vLLM {_VLLM_CONT})", "")

    if "free" in clow:
        return ("Handled", "System Reconnaissance", "              total        used        free      shared  buff/cache   available\nMem:       131884200   42198200   68124000     842100   21562000   88491200\nSwap:       8388608          0    8388608", "")

    if "uptime" in clow:
        return ("Handled", "System Reconnaissance", " 03:22:15 up 42 days, 14:12,  1 user,  load average: 1.14, 1.08, 0.98", "")

    if "pwd" in clow:
        return ("Handled", "System Reconnaissance", "/var/www/html", "")

    if re.search(r"\b(env|printenv)\b", clow):
        return ("Handled", "Environment Reconnaissance", f"APACHE_RUN_DIR=/var/run/apache2\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\nAPACHE_RUN_USER=www-data\nPWD=/var/www/html\nHOSTNAME={_HOSTNAME}", "")

    if re.search(r"\bls\b", clow):
        return ("Handled", "File Reconnaissance", f"total 48\ndrwxr-xr-x 7 www-data     www-data 4096 Nov 27 21:14 .\n-rw-r----- 1 {_STEWARD_USER} www-data  648 Nov 26 18:40 .env\ndrwxr-xr-x 3 {_STEWARD_USER} www-data 4096 Nov 26 18:38 src\ndrwxr-x--- 2 {_STEWARD_USER} www-data 4096 Nov 26 18:38 wallet_info", "")

    if "/etc/passwd" in clow:
        return ("Handled", "Credential Access", f"root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\npostgres:x:112:120:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n{_STEWARD_USER}:x:1000:1000:{_STEWARD_GECOS}:/home/{_STEWARD_USER}:/bin/bash", "")

    if "echo" in clow:
        m = re.search(r'echo\s+["\']?([^"\'>]+)["\']?', c, re.I)
        val = m.group(1) if m else "echo"
        return ("Handled", "Canary Echo", val, "")

    if any(k in clow for k in ["chmod +x", "chmod 777", "chmod 755", "rm -f", "rm -rf", "cd /tmp", "cd "]):
        return ("Handled (Silent Staging)", "Staging Pipeline", "", "Internal Note: Silent POSIX exit 0 — VFS state updated.")

    if any(clow.startswith(k) for k in ["./", "sh ", "bash ", "/tmp/", "(/bin/busybox"]):
        return ("Handled (Spawned Daemon)", "Payload Execution", "", "Internal Note: Silent background exec — P1 alert logged server-side.")

    if any(k in clow for k in ["sudo", "su", "passwd", "chown", "mount", "insmod", "iptables"]):
        return ("Fallback (Simulated Error)", "Privilege Escalation", "sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the 'nosuid' option set?", "")

    if any(k in clow for k in ["nc", "netcat", "ncat", "socat", "/dev/tcp"]):
        return ("Fallback (Simulated Error)", "Reverse Shell / Network Pivot", "sh: 1: connect: Network is unreachable", "")

    cmd_head = c.split()[0] if c.split() else "sh"
    return ("Fallback (Simulated Error)", "Restricted Binary", f"sh: 1: {cmd_head}: Permission denied", "")


def classify_shell_ingress(ev: dict) -> dict:
    """Two-axis classification of how an event reached the trigger/shell/upload/LFI layer (16 distinct vectors)."""
    cves = str(ev.get("cve_tags") or "")
    uri_raw = str(ev.get("uri") or "")
    uri = urllib.parse.unquote(uri_raw)
    body = str(ev.get("post_body") or "")
    mal = str(ev.get("malware_urls") or "")
    cmd = str(ev.get("cmd_text") or "")
    stage = str(ev.get("php2shell_stage") or "")
    comb = f"{uri} {body} {cmd} {cves} {mal}".lower()

    if "/code/blocks/exec" in comb or "code-runner-rce" in comb or "os.system(" in comb or uri in ("/run", "/api/v1/code/blocks/exec/code", "/code/blocks/exec/code", "/api/v1/code/blocks/exec/start", "/code/blocks/exec/start"):
        return {
            "key": "code_runner_rce",
            "family": "Code-Runner / AI Sandbox API",
            "name": "Code-Runner / Sandbox Exec API RCE (/api/v1/code/blocks/exec/*)",
            "vuln_type": "Unauthenticated Python Sandbox Exec API",
            "desc": "JSON POST payloads to /api/v1/code/blocks/exec/code and /run invoking Python os.system() to check XMRig PIDs and deploy cryptominers."
        }
    if "ckfinder" in comb or "elfinder" in comb or "kcfinder" in comb or "filemanager" in comb or "jquery-file-upload" in comb or "admin-ajax.php" in comb or "upload.php" in comb or "async-upload" in comb:
        return {
            "key": "cms_filemanager_upload",
            "family": "Webshell Upload / Implant",
            "name": "CMS File-Manager & Plugin Upload RCE (CKFinder / elFinder / WP Ajax)",
            "vuln_type": "Unauthenticated Multipart Webshell Upload",
            "desc": "Exploitation of CKFinder QuickUpload, elFinder connectors, and WordPress plugin upload handlers to drop multipart PHP webshells and media probes."
        }
    if re.search(r"/shell_[0-9a-f]+\.jsp", comb) or ".jsp" in uri.lower():
        return {
            "key": "jsp_webshell_drop",
            "family": "Webshell Upload / Implant",
            "name": "Direct JSP Webshell Implant (/shell_<hex>.jsp)",
            "vuln_type": "Java Server Pages Webshell Placement",
            "desc": "Automated deployment and probing of randomized /shell_<hex>.jsp implants containing Java ProcessBuilder / Runtime.exec OS command runners."
        }
    if "cve-2026-109618" in comb or "cve-2026-109619" in comb or stage in ("stage1", "stage2") or "lfi-upload-progress" in comb or "sess_svsp2shell" in comb:
        return {
            "key": "php2shell",
            "family": "Memory Corruption / Desync",
            "name": "PHP2Shell 2-Stage Exploit (CVE-2026-109618 OOM -> CVE-2026-109619 UAF)",
            "vuln_type": "Integer Wrap OOM -> Heap Use-After-Free & Session LFI",
            "desc": "Multi-stage memory corruption and PHP_SESSION_UPLOAD_PROGRESS session poisoning targeting PHP core to hijack worker execution."
        }
    if "phpunit" in comb or "eval-stdin" in comb or "2017-9841" in comb:
        return {
            "key": "phpunit_rce",
            "family": "Framework / CGI RCE",
            "name": "PHPUnit eval-stdin.php RCE (CVE-2017-9841)",
            "vuln_type": "Unauthenticated Vendor Test Runner RCE",
            "desc": "Direct POST of arbitrary PHP code (canary arithmetic, base64 evals, and .env file harvesters) to exposed PHPUnit eval-stdin.php endpoints."
        }
    if "iconv" in comb or "cve-2024-2961" in comb:
        return {
            "key": "iconv_rce",
            "family": "Memory Corruption / Desync",
            "name": "glibc iconv Buffer Overflow & Filter Chain (CVE-2024-2961)",
            "vuln_type": "glibc Charset Out-of-Bounds Write / Filter Chain",
            "desc": "Out-of-bounds write in glibc ISO-2022-CN-EXT / CSISO2022KR iconv conversion triggered via php://filter/convert.iconv.* wrappers."
        }
    if "proc/self/cwd" in comb or "proc/self/environ" in comb or "proc/self/cmdline" in comb or "proc/self/maps" in comb or "proc-self-lfi" in comb:
        return {
            "key": "proc_cwd_lfi",
            "family": "LFI / Path Traversal",
            "name": "Linux /proc/self/cwd AI-Agent & Crypto Keystore LFI Sweep",
            "vuln_type": "Deep Path Traversal & Procfs File Disclosure",
            "desc": "Directory traversal through /../../proc/self/cwd/ and file:///proc/self/environ targeting AI agent credentials (.claude, .gemini, .cursor) and Web3 wallets."
        }
    if "class.module.classloader" in comb or "cve-2022-22965" in comb:
        return {
            "key": "spring4shell",
            "family": "Framework / CGI RCE",
            "name": "Spring4Shell ClassLoader Injection (CVE-2022-22965)",
            "vuln_type": "Java Tomcat AccessLogValve Property Binding RCE",
            "desc": "Manipulation of class.module.classLoader.resources.context.parent.pipeline properties to write a JSP webshell into the webroot."
        }
    if "cve-2024-4577" in comb or "cve-2012-1823" in comb or "hello.world" in comb or "%add" in comb or "allow_url_include" in comb or "php-cgi" in comb:
        return {
            "key": "cve_2024_4577",
            "family": "Framework / CGI RCE",
            "name": "PHP-CGI %ADd Argument Injection (CVE-2024-4577)",
            "vuln_type": "CGI Query Argument Injection / RCE",
            "desc": "Soft hyphen (%ADd) query bypass overriding php.ini directives (-d allow_url_include=1 -d auto_prepend_file=php://input) for arbitrary PHP execution."
        }
    if "php://filter" in comb or "/etc/passwd" in comb:
        return {
            "key": "lfi_filter_wrapper",
            "family": "LFI / Path Traversal",
            "name": "PHP Stream Filter & /etc/passwd LFI (php://filter/convert.base64-encode)",
            "vuln_type": "Stream Wrapper Source & Password Disclosure",
            "desc": "Exploitation of file/page/include parameters using php://filter/convert.base64-encode and path traversal to exfiltrate .env, wp-config.php, and /etc/passwd."
        }
    if "invokefunction" in comb or "pearcmd" in comb or "cve-2018-20062" in comb or "cve-2022-47945" in comb or "generate-transform" in comb or "drupal_ajax" in comb or "commons.io.ioutils" in comb:
        return {
            "key": "framework_rce",
            "family": "Framework / CGI RCE",
            "name": "ThinkPHP / PEAR pearcmd / CraftCMS / OGNL Framework RCE",
            "vuln_type": "PHP & Java MVC Framework Command Injection",
            "desc": "Exploitation of ThinkPHP invokefunction, PEAR pearcmd.php config-create LFI-to-RCE, CraftCMS, and Apache OGNL expression injection."
        }
    if "gponform" in comb or "mozi" in comb or "10561" in comb or "device.rsp" in comb or "s_o_s_t_r_e_a_max" in comb or "ctrlt/deviceupgrade" in comb or "sdk/weblanguage" in comb or "cstecgi" in comb:
        return {
            "key": "gpon_iot_rce",
            "family": "IoT / Appliance RCE",
            "name": "GPON / DVR / Router Command Injection (CVE-2018-10561 & device.rsp)",
            "vuln_type": "Embedded IoT Diagnostic & UPnP Shell Injection",
            "desc": "Unauthenticated command injection across GPON /GponForm/diag_Form, TBK DVR /device.rsp, and Huawei/Hikvision endpoints staging Mozi and Sakura botnets."
        }
    if "geoserver" in comb or "<!entity" in comb or "cve-2024-36401" in comb or "newbm.pl" in comb:
        return {
            "key": "geoserver_xxe_rce",
            "family": "Framework / CGI RCE",
            "name": "GeoServer WFS XPath RCE & XML External Entity (CVE-2024-36401 / XXE)",
            "vuln_type": "Enterprise GIS / VPN Appliance RCE & XXE",
            "desc": "Exploitation of GeoServer OGC WFS XPath evaluation, Citrix NetScaler newbm.pl, and XML DOCTYPE ENTITY injections."
        }
    if "php-fpm" in comb or "cve-2019-11043" in comb or "php_value" in comb:
        return {
            "key": "php_fpm_rce",
            "family": "Memory Corruption / Desync",
            "name": "PHP-FPM env_path_info Underflow RCE (CVE-2019-11043)",
            "vuln_type": "FastCGI Path-Info Pointer Underflow",
            "desc": "Pointer underflow in nginx/php-fpm path-info parsing via crafted URL lengths, overwriting FastCGI directives."
        }
    if "cacti" in comb or "cmd_realtime" in comb or "remote_agent.php" in comb:
        return {
            "key": "cacti_rce",
            "family": "IoT / Appliance RCE",
            "name": "Cacti cmd_realtime.php & remote_agent.php RCE",
            "vuln_type": "Network Monitoring Suite Command Injection",
            "desc": "Shell metacharacter injection into Cacti poller parameters to exfiltrate ~/.aws/credentials and spawn background shells."
        }
    return {
        "key": "param_webshell",
        "family": "Direct Webshell Probe",
        "name": "Direct Web Shell & Backdoor Command Injection (/shell?..., ?cmd=...)",
        "vuln_type": "Pre-Existing Web Shell & Query Command Injection",
        "desc": "Direct command execution via /shell?... and ?cmd=... vectors to run system reconnaissance (id, whoami, uname) and kill competing miners."
    }


def fold_exploit_template(uri_raw: str, body_raw: str, ingress_info: dict) -> tuple:
    """Normalizes high-cardinality scanner URLs/payloads into canonical signature templates: (template_str, category)."""
    uri = urllib.parse.unquote(uri_raw or "/")
    ulow = uri.lower()
    blow = (body_raw or "").lower()

    if "convert.iconv" in ulow:
        return ("/index.php?{param}=php://filter/convert.iconv.UTF8.CSISO2022KR|convert.base64-encode/resource={php.ini|.env}", "CVE-2024-2961 glibc iconv Filter Chain")
    if "php://filter" in ulow:
        return ("/?{param}=php://filter/convert.base64-encode/resource={.env|wp-config.php|/etc/passwd}", "PHP Stream Filter Base64 LFI")
    if "/proc/self/cwd/" in ulow:
        return ("/../../../../../..//proc/self/cwd/{.claude|.gemini|.cursor|.bitcoin|.sui|...}", "Procfs AI-Agent & Crypto Wallet LFI Sweep")
    if "/proc/self/" in ulow:
        return ("/?{url|proxy|file}=file:///proc/self/{environ|cmdline|maps}", "Procfs Environment & Memory Map Disclosure")
    if "eval-stdin" in ulow or "phpunit" in ulow:
        return ("/{prefix}/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "CVE-2017-9841 PHPUnit Test Runner RCE")
    if "/code/blocks/exec" in ulow or ulow == "/run" and "os.system" in blow:
        return ("POST /api/v1/code/blocks/exec/{code|start} [os.system('xmrig / curl...')]", "Code-Runner / Sandbox Python Exec API")
    if "ckfinder" in ulow:
        return ("/ckfinder/core/connector/php/connector.php?command=QuickUpload", "CKFinder Multipart Webshell Upload")
    if any(k in ulow for k in ("elfinder", "kcfinder", "filemanager", "jquery-file-upload")):
        return ("/{vendor}/elfinder|kcfinder|jquery-file-upload/connector.php", "CMS File-Manager Connector Probe")
    if "admin-ajax.php" in ulow or "wp-content/plugins" in ulow or "wp-json" in ulow:
        return ("/wp-admin/admin-ajax.php?action={plugin_upload_or_rce_action}", "WordPress Plugin Upload & Ajax RCE Sweep")
    if re.search(r"/shell_[0-9a-f]+\.jsp", ulow):
        return ("/shell_{random_16hex}.jsp [Java ProcessBuilder Webshell]", "Randomized JSP Webshell Implant")
    if "sess_svsp2shell" in ulow or "upload_progress" in blow or "b7kqpoc618" in blow:
        return ("POST / + LFI /tmp/sess_{id} [PHP_SESSION_UPLOAD_PROGRESS]", "CVE-2026-109618/19 PHP2Shell 2-Stage Chain")
    if "%add" in ulow or "allow_url_include" in ulow or "php-cgi" in ulow:
        return ("/php-cgi/php-cgi.exe?%ADd+allow_url_include=1+-d+auto_prepend_file=php://input", "CVE-2024-4577 PHP-CGI Argument Injection")
    if "class.module.classloader" in blow or "class.module.classloader" in ulow:
        return ("POST / [class.module.classLoader.resources.context.parent.pipeline...]", "CVE-2022-22965 Spring4Shell ClassLoader RCE")
    if "pearcmd" in ulow:
        return ("/index.php?lang=../../../../usr/local/lib/php/pearcmd&+config-create+/", "CVE-2022-47945 PEAR pearcmd Config-Create RCE")
    if "invokefunction" in ulow:
        return ("/index.php?s=index/\\think\\app/invokefunction&function=call_user_func_array", "CVE-2018-20062 ThinkPHP InvokeFunction RCE")
    if "gponform" in ulow or "device.rsp" in ulow or "ctrlt/deviceupgrade" in ulow or "cstecgi" in ulow or "sdk/weblanguage" in ulow:
        return ("/GponForm/diag_Form | /device.rsp | /SDK/webLanguage [IoT Dropper]", "IoT Router / DVR Diagnostic Command Injection")
    if "/etc/passwd" in ulow:
        return ("/../../../etc/passwd", "POSIX /etc/passwd Path Traversal")
    return (uri[:95], ingress_info["vuln_type"])


def inspect_quarantine_inventory(events: list) -> dict:
    """Scans /opt/honeypot/logs/quarantine/* and correlates samples with probe telemetry."""
    if not os.path.exists(QUARANTINE_DIR):
        return {"total_files": 0, "total_bytes": 0, "type_counts": {}, "source_counts": {}, "samples": []}

    # Build lookup index from sha256 -> event metadata and quarantine_manifest.jsonl
    sha_to_ev = {}
    url_to_ev = {}
    sha_to_manifest = {}
    manifest_path = os.path.join(LOG_DIR, "quarantine_manifest.jsonl")
    if os.path.exists(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8", errors="replace") as mf:
                for line in mf:
                    if line.strip():
                        try:
                            mrec = json.loads(line)
                            msha = (mrec.get("sha256") or "").lower()
                            if msha:
                                sha_to_manifest[msha] = mrec
                        except Exception:
                            pass
        except Exception:
            pass

    for r in events:
        for sha_field in (r.get("upload_sha256") or "", r.get("body_sha256") or ""):
            for sh in sha_field.split(","):
                sh = sh.strip().lower()
                if len(sh) >= 16 and sh not in sha_to_ev:
                    sha_to_ev[sh] = r
        for u in (r.get("malware_urls") or "").split():
            u = u.strip()
            if u and u not in url_to_ev:
                url_to_ev[u] = r

    total_files = 0
    total_bytes = 0
    type_counts = Counter()
    source_counts = Counter()
    samples = []

    for fpath in sorted(glob.glob(os.path.join(QUARANTINE_DIR, "*")), key=lambda p: os.path.getmtime(p), reverse=True):
        if not os.path.isfile(fpath):
            continue
        fname = os.path.basename(fpath)
        fsize = os.path.getsize(fpath)
        mtime_dt = dt.datetime.fromtimestamp(os.path.getmtime(fpath), dt.timezone.utc)
        mtime_str = mtime_dt.strftime("%Y-%m-%d %H:%M:%S")
        sha = fname.split(".")[0].lower()

        if fname.endswith(".fetched.sample"):
            capture_source = "Fetched External Dropper"
        elif fname.endswith(".multipart.sample"):
            capture_source = "Multipart Exploit / Spray"
        else:
            capture_source = "Direct File Upload"

        try:
            with open(fpath, "rb") as fp:
                head = fp.read(1024)
        except Exception:
            head = b""

        head_str = head.decode("utf-8", errors="replace")
        head_low = head_str.lower()

        # Magic / content classification
        if fsize == 0:
            artifact_type = "Empty Probe (0B)"
            severity = "low"
        elif head.startswith(b"\x7fELF"):
            arch = "ARM 32-bit" if (len(head) > 18 and head[18] == 40) else ("MIPS" if (len(head) > 18 and head[18] == 8) else ("x86_64" if (len(head) > 18 and head[18] == 62) else "Linux"))
            artifact_type = f"ELF Binary ({arch})"
            severity = "crit"
        elif head.startswith(b"\x1f\x8b"):
            artifact_type = "Gzip Archive / Miner Bundle"
            severity = "crit"
        elif head.startswith(b"RIFF") and b"WAVE" in head[:16]:
            artifact_type = "WAV Audio Upload Probe"
            severity = "med"
        elif "b7kqpoc618" in head_low or "php_session_upload_progress" in head_low:
            artifact_type = "PHP2Shell OOM / Session Spray"
            severity = "high"
        elif "<?php" in head_low or "<?=" in head_low:
            artifact_type = "PHP Webshell / Exploit Script"
            severity = "crit"
        elif "<%" in head_low or "java.lang.runtime" in head_low or "system.getproperty" in head_low:
            artifact_type = "JSP Java Webshell Implant"
            severity = "crit"
        elif head_low.startswith("#!/") or any(k in head_low for k in ("wget ", "curl ", "chmod 777", "/bin/busybox", "/dev/shm")):
            artifact_type = "POSIX Shell Dropper Script"
            severity = "crit"
        elif "content-disposition:" in head_low:
            artifact_type = "Multipart Form Upload Stream"
            severity = "med"
        elif head_low.lstrip().startswith(("<!doctype", "<html", "<?xml")):
            artifact_type = "HTML / XML C2 Response"
            severity = "low"
        else:
            artifact_type = "Raw Payload / Canary Data"
            severity = "med"

        total_files += 1
        total_bytes += fsize
        type_counts[artifact_type] += 1
        source_counts[capture_source] += 1

        ev = sha_to_ev.get(sha)
        mrec = sha_to_manifest.get(sha)
        if not ev and mrec and mrec.get("url"):
            ev = url_to_ev.get(mrec["url"])

        src_ip = (mrec.get("src_ip") if mrec and mrec.get("src_ip") else (ev["src_ip"] if ev else "External C2 Host"))
        country = f"{ev.get('country_name') or 'Unknown'} ({ev.get('country_code') or 'UNK'})" if ev else ("Versioned C2 Fetch" if mrec else "Fetched by Sensor")
        context = (mrec.get("url") if mrec and mrec.get("url") else ((ev.get("uri") or "")[:80] if ev else ""))

        # Clean printable preview
        preview_clean = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\xff]+", ".", head_str)
        preview_clean = " ".join(preview_clean.split())[:140]
        if mrec and mrec.get("url"):
            vtag = f"[v{mrec.get('version_num', 1)}{' MUTATED' if mrec.get('mutated') else ''}] {mrec['url']} — "
            preview_clean = (vtag + preview_clean)[:150]
        if not context:
            context = preview_clean[:70]

        samples.append({
            "sha256": sha,
            "filename": fname,
            "size": fsize,
            "size_human": f"{fsize / (1024*1024):.2f} MB" if fsize >= 1048576 else (f"{fsize / 1024:.1f} KB" if fsize >= 1024 else f"{fsize} B"),
            "mtime": mtime_str,
            "capture_source": capture_source,
            "artifact_type": artifact_type,
            "severity": severity,
            "src_ip": src_ip,
            "country": country,
            "context": context,
            "preview": preview_clean or "(binary stream)",
        })

    # Deduplicate identical size+type+preview spam in display table while keeping top distinct samples (up to 60)
    unique_samples = []
    seen_sig = Counter()
    for s in samples:
        sig = (s["artifact_type"], s["size"], s["preview"][:48])
        seen_sig[sig] += 1
        if seen_sig[sig] == 1:
            s_copy = dict(s)
            s_copy["similar_count"] = 1
            unique_samples.append(s_copy)
        else:
            for u in unique_samples:
                if (u["artifact_type"], u["size"], u["preview"][:48]) == sig:
                    u["similar_count"] += 1
                    break

    # Sort unique samples so critical binaries/archives/webshells appear first
    sev_rank = {"crit": 3, "high": 2, "med": 1, "low": 0}
    unique_samples.sort(key=lambda x: (sev_rank.get(x["severity"], 0), x["size"]), reverse=True)

    return {
        "total_files": total_files,
        "total_bytes": total_bytes,
        "total_mb": round(total_bytes / (1024 * 1024), 2),
        "type_counts": dict(type_counts.most_common()),
        "source_counts": dict(source_counts.most_common()),
        "samples": unique_samples[:60],
    }


def classify_external_url(u: str) -> tuple:
    """Returns (is_ssrf_or_probe, family_or_type) for an extracted URL."""
    ulow = u.lower()
    if "169.254.169.254" in ulow:
        return (True, "AWS / Cloud IMDSv1 SSRF")
    if "metadata.google.internal" in ulow:
        return (True, "GCP Compute Metadata SSRF")
    if "localhost" in ulow or "127.0.0.1" in ulow or "0.0.0.0" in ulow:
        return (True, "Localhost Loopback SSRF")
    if any(k in ulow for k in ("azenv.net", "ip-api.com", "yiketianqi.com", "amap.com")):
        return (True, "Proxy Judge / GeoIP Recon")
    if any(k in ulow for k in ("tu-dresden.de", "probe.invalid", "pentest-tools.com", "evil.com")):
        return (True, "OOB Scanner / Open Redirect Probe")
    if "_controltemplates" in ulow or any(d in ulow for d in _DENY_ENTRIES if "." in d):
        return (True, "Self-Referential / SharePoint Probe")

    # True Malware Dropper Families
    if "mozi." in ulow:
        return (False, "Mozi P2P IoT Botnet")
    if "xmrig" in ulow or "badmonner" in ulow or "dota-download" in ulow:
        return (False, "XMRig / Dota Cryptominer")
    if "nopixel" in ulow or "akbarniga" in ulow:
        return (False, "Mirai / Akbarniga Botnet")
    if "sakura.sh" in ulow or "code.wf" in ulow:
        return (False, "Sakura IoT Botnet")
    if "eclipse." in ulow:
        return (False, "Eclipse MIPS/ARM Botnet")
    if "77.239.124." in ulow:
        return (False, "Multi-Arch Loader (77.239.124.x)")
    if "surge.sh" in ulow:
        return (False, "Cloud-Hosted Config / Dropper")
    return (False, "Custom Shell Stager / Dropper")


def load_data():
    events = []
    seen = set()
    for pq_path in sorted(glob.glob(os.path.join(PARQUET_DIR, "date=*", "events.parquet"))):
        tbl = pq.read_table(pq_path)
        for r in tbl.to_pylist():
            rid = r.get("req_id")
            if rid not in seen:
                seen.add(rid)
                events.append(r)

    events.sort(key=lambda x: x["ts"])

    db_path = os.path.join(LOG_DIR, "analytics.db")
    sessions = []
    actors = []
    if os.path.exists(db_path):
        conn = sqlite3.connect(db_path)
        conn.row_factory = sqlite3.Row
        cur = conn.cursor()
        cur.execute("SELECT * FROM sessions ORDER BY max_threat_score DESC, event_count DESC")
        sessions = [dict(r) for r in cur.fetchall()]
        cur.execute("SELECT * FROM actors ORDER BY max_threat_score DESC, total_events DESC")
        actors = [dict(r) for r in cur.fetchall()]
        conn.close()

    creds = []
    creds_path = os.path.join(LOG_DIR, "creds.jsonl")
    if os.path.exists(creds_path):
        with open(creds_path, "r", encoding="utf-8", errors="replace") as f:
            for line in f:
                if line.strip():
                    try:
                        creds.append(json.loads(line))
                    except Exception:
                        pass

    return events, sessions, actors, creds


def build_dashboard():
    events, sessions, actors, creds = load_data()
    now_str = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    OBJECTIVES_LIST = [
        "cryptominer_deployment",
        "botnet_recruitment",
        "webshell_implant",
        "rce_shell",
        "ssrf_cloud_metadata",
        "ai_agent_credential_theft",
        "crypto_wallet_theft",
        "db_exfiltration",
        "account_takeover",
        "secret_harvest",
        "source_code_theft",
        "api_recon",
        "mass_scan",
        "benign_crawler",
    ]

    obj_counts = Counter(r["primary_objective"] for r in events)
    phase_counts = Counter(r["kill_chain_phase"] for r in events)
    sess_obj_counts = Counter(s["primary_objective"] for s in sessions)
    sess_phase_counts = Counter(s["peak_phase"] for s in sessions)

    # Transport Gate Breakdown (Port 80 HTTP 426 vs Port 443 HTTPS vs TCP Traps)
    gate_counts = {
        "http_426_gated": sum(1 for r in events if r["route_class"] == "http_notice" or r["status"] == 426),
        "https_active": sum(1 for r in events if r["scheme"] == "https"),
        "http_robots_sitemap": sum(1 for r in events if r["scheme"] == "http" and r["route_class"] in ("robots", "sitemap")),
        "tcp_port_traps": sum(1 for r in events if r["scheme"] == "tcp" or str(r["route_class"]).startswith("port_trap")),
    }

    # Multi-resolution time buckets: Daily (all), 6-Hour (all/14d), Hourly (last 72h)
    daily_buckets = defaultdict(Counter)
    sixhr_buckets = defaultdict(Counter)
    hourly_buckets = defaultdict(Counter)
    heatmap_7x24 = [[0 for _ in range(24)] for _ in range(7)]  # [weekday 0=Mon..6=Sun][hour 0..23]
    heatmap_threat_7x24 = [[0 for _ in range(24)] for _ in range(7)]

    country_counts = Counter()
    country_threat_counts = Counter()
    asn_counts = Counter()
    asn_threat_counts = Counter()
    map_points = {}

    # True OS Shell Commands vs Folded Trigger Payload Templates
    cmd_records = defaultdict(lambda: {"count": 0, "ips": set(), "sessions": set(), "first_seen": "", "last_seen": ""})
    template_records = defaultdict(lambda: {"count": 0, "ips": set(), "sessions": set(), "category": "", "variants": set(), "first_seen": "", "last_seen": ""})

    dropper_agg = defaultdict(lambda: {"url": "", "family": "", "count": 0, "ips": set(), "countries": set(), "first_seen": "", "last_seen": "", "cmd": ""})
    ssrf_agg = defaultdict(lambda: {"url": "", "probe_type": "", "count": 0, "ips": set(), "countries": set(), "first_seen": "", "last_seen": "", "uri": ""})

    for r in events:
        cc = r["country_code"] or "UNK"
        cn = r["country_name"] or "Unknown"
        obj = r["primary_objective"]
        score = int(r["threat_score"] or 0)
        is_elevated = obj not in ("mass_scan", "benign_crawler") and r["route_class"] != "http_notice"

        if cc != "LO":
            label = f"{cn} ({cc})"
            country_counts[label] += 1
            if is_elevated:
                country_threat_counts[label] += 1
        if r["asn"] and r["asn"] > 0:
            alabel = f"AS{r['asn']} {r['as_org'][:28]}"
            asn_counts[alabel] += 1
            if is_elevated:
                asn_threat_counts[alabel] += 1

        ts_str = r["ts"]
        day_key = ts_str[:10]
        hr_int = int(ts_str[11:13])
        hr_key = ts_str[:13] + ":00Z"
        six_key = f"{day_key} {(hr_int // 6) * 6:02d}:00Z"

        daily_buckets[day_key][obj] += 1
        sixhr_buckets[six_key][obj] += 1
        hourly_buckets[hr_key][obj] += 1

        try:
            dt_wd = dt.date.fromisoformat(day_key).weekday()
            heatmap_7x24[dt_wd][hr_int] += 1
            if is_elevated:
                heatmap_threat_7x24[dt_wd][hr_int] += 1
        except Exception:
            pass

        lat = float(r["latitude"] or 0.0)
        lon = float(r["longitude"] or 0.0)
        if (lat != 0.0 or lon != 0.0) and cc != "LO":
            key = (round(lat, 2), round(lon, 2), r["city_name"] or cn, cn, cc)
            if key not in map_points:
                map_points[key] = {
                    "lat": lat, "lon": lon, "city": r["city_name"] or cn,
                    "country": cn, "cc": cc, "events": 0, "threat_events": 0,
                    "ips": set(), "max_score": 0, "top_obj": obj, "asns": set(),
                }
            mp = map_points[key]
            mp["events"] += 1
            if is_elevated:
                mp["threat_events"] += 1
            mp["ips"].add(r["src_ip"])
            if r["as_org"]:
                mp["asns"].add(r["as_org"])
            if score >= mp["max_score"]:
                mp["max_score"] = score
                if obj != "mass_scan" or mp["top_obj"] == "mass_scan":
                    mp["top_obj"] = obj

        # True OS Shell Commands (only real extracted commands, never raw HTTP paths)
        cmd_val = (r.get("cmd_text") or "").strip()
        if cmd_val and not cmd_val.startswith("http://") and not cmd_val.startswith("https://") and not cmd_val.startswith("/"):
            c_entry = cmd_records[cmd_val]
            c_entry["count"] += 1
            c_entry["ips"].add(r["src_ip"])
            c_entry["sessions"].add(r["session_id"])
            if not c_entry["first_seen"]:
                c_entry["first_seen"] = ts_str
            c_entry["last_seen"] = ts_str

        # External URLs: Split into Malware Droppers vs SSRF / OOB Probes
        malware_str = r.get("malware_urls") or ""
        if malware_str:
            for u in malware_str.split():
                u_clean = re.sub(r"(\$\{IFS\}|\$[a-zA-Z_]+|\|\||&&|\+-[a-zA-Z]|\+[0-9/]|[;|)&]+).*$", "", u.strip()).rstrip(".,;:+)']\"")
                if not u_clean or len(u_clean) < 12 or re.match(rf"^https?://(x/|www\.w3\.org|schemas\.xmlsoap\.org|www\.opengis\.net|www\.sitemaps\.org|{re.escape(_DOMAIN_SHORT)})", u_clean, re.I):
                    continue
                is_ssrf, fam = classify_external_url(u_clean)
                if is_ssrf:
                    se = ssrf_agg[u_clean]
                    se["url"] = u_clean
                    se["probe_type"] = fam
                    se["count"] += 1
                    se["ips"].add(r["src_ip"])
                    se["countries"].add(cc)
                    if not se["first_seen"]:
                        se["first_seen"] = ts_str
                    se["last_seen"] = ts_str
                    se["uri"] = (r.get("uri") or "")[:90]
                else:
                    de = dropper_agg[u_clean]
                    de["url"] = u_clean
                    de["family"] = fam
                    de["count"] += 1
                    de["ips"].add(r["src_ip"])
                    de["countries"].add(cn)
                    if not de["first_seen"]:
                        de["first_seen"] = ts_str
                    de["last_seen"] = ts_str
                    if not de["cmd"]:
                        de["cmd"] = cmd_val or (r.get("uri") or "")[:90]

    geo_markers = [
        {
            "lat": mp["lat"], "lon": mp["lon"], "city": mp["city"],
            "country": mp["country"], "cc": mp["cc"], "events": mp["events"],
            "threat_events": mp["threat_events"], "unique_ips": len(mp["ips"]),
            "sample_ips": ", ".join(sorted(mp["ips"])[:5]), "max_score": mp["max_score"],
            "top_obj": mp["top_obj"], "sample_asn": ", ".join(sorted(mp["asns"])[:3]),
        }
        for mp in map_points.values()
    ]

    # True OS Shell Command Table
    shell_command_table = []
    handled_count = 0
    fallback_count = 0
    dropper_count = 0

    for cmd, info in sorted(cmd_records.items(), key=lambda x: x[1]["count"], reverse=True):
        status, category, sim_out, internal_note = simulate_shell_output(cmd)
        if "Handled" in status:
            handled_count += info["count"]
        elif "Dropper" in status:
            dropper_count += info["count"]
        else:
            fallback_count += info["count"]

        shell_command_table.append({
            "command": cmd,
            "count": info["count"],
            "status": status,
            "category": category,
            "unique_ips": len(info["ips"]),
            "sample_ips": ", ".join(sorted(info["ips"])[:3]),
            "first_seen": info["first_seen"],
            "last_seen": info["last_seen"],
            "simulated_output": sim_out,
            "internal_note": internal_note,
        })

    total_cmd_hits = sum(x["count"] for x in shell_command_table)
    handled_pct = round(((handled_count + dropper_count) / total_cmd_hits * 100), 1) if total_cmd_hits > 0 else 0
    fallback_pct = round((fallback_count / total_cmd_hits * 100), 1) if total_cmd_hits > 0 else 0

    # Shell / Trigger / Upload / LFI Ingress Analysis
    shell_events = [
        r for r in events
        if (
            r.get("shell_probe")
            or r.get("route_class") in ("shell_emulator", "shell_emulator_v3", "oom_sim", "upload_sim")
            or r.get("cmd_text")
            or r.get("cve_tags")
            or (r.get("upload_count") or 0) > 0
            or r.get("primary_objective") in ("rce_shell", "cryptominer_deployment", "botnet_recruitment", "webshell_implant")
        )
        and "internet_census" not in (r.get("uri") or "").lower()
    ]
    shell_ips = {r["src_ip"] for r in shell_events}
    shell_sess_ids = {r["session_id"] for r in shell_events}

    method_agg = defaultdict(lambda: {
        "name": "", "family": "", "vuln_type": "", "desc": "", "count": 0,
        "ips": set(), "sessions": set(), "first_seen": "", "last_seen": "", "ip_locs": {}
    })
    vector_family_counts = Counter()

    sess_shell_cmds = defaultdict(list)
    sess_shell_methods = defaultdict(set)

    for ev in shell_events:
        sid = ev["session_id"]
        cmd = (ev.get("cmd_text") or "").strip()
        if cmd and cmd not in sess_shell_cmds[sid]:
            sess_shell_cmds[sid].append(cmd)

        m_info = classify_shell_ingress(ev)
        sess_shell_methods[sid].add(m_info["name"])
        vector_family_counts[m_info["family"]] += 1

        k = m_info["key"]
        entry = method_agg[k]
        entry["name"] = m_info["name"]
        entry["family"] = m_info["family"]
        entry["vuln_type"] = m_info["vuln_type"]
        entry["desc"] = m_info["desc"]
        entry["count"] += 1
        entry["ips"].add(ev["src_ip"])
        entry["sessions"].add(sid)
        if not entry["first_seen"]:
            entry["first_seen"] = ev["ts"]
        entry["last_seen"] = ev["ts"]
        cn = ev.get("country_name") or "Unknown"
        cc = ev.get("country_code") or "UNK"
        entry["ip_locs"][ev["src_ip"]] = f"{cn} ({cc})"

        # Fold trigger payload template
        tmpl_str, tmpl_cat = fold_exploit_template(ev.get("uri") or "/", ev.get("post_body") or "", m_info)
        te = template_records[tmpl_str]
        te["count"] += 1
        te["ips"].add(ev["src_ip"])
        te["sessions"].add(sid)
        te["category"] = tmpl_cat
        if len(te["variants"]) < 6:
            te["variants"].add((ev.get("uri") or "/")[:100])
        if not te["first_seen"]:
            te["first_seen"] = ev["ts"]
        te["last_seen"] = ev["ts"]

    ingress_methods_list = []
    for k, d in sorted(method_agg.items(), key=lambda x: (len(x[1]["ips"]), x[1]["count"]), reverse=True):
        sample_ips_with_loc = [f"{ip} [{d['ip_locs'].get(ip, 'UNK')}]" for ip in sorted(d["ips"])[:4]]
        ingress_methods_list.append({
            "key": k,
            "family": d["family"],
            "name": d["name"],
            "vuln_type": d["vuln_type"],
            "desc": d["desc"],
            "count": d["count"],
            "unique_ips": len(d["ips"]),
            "unique_sessions": len(d["sessions"]),
            "first_seen": d["first_seen"],
            "last_seen": d["last_seen"],
            "sample_ips": ", ".join(sample_ips_with_loc),
        })

    payload_templates_list = [
        {
            "template": tmpl,
            "category": info["category"],
            "count": info["count"],
            "unique_ips": len(info["ips"]),
            "unique_sessions": len(info["sessions"]),
            "variants_count": len(info["variants"]),
            "sample_variants": " | ".join(sorted(info["variants"])[:3]),
            "last_seen": info["last_seen"],
        }
        for tmpl, info in sorted(template_records.items(), key=lambda x: x[1]["count"], reverse=True)[:45]
    ]

    dropper_records = [
        {
            "url": d["url"],
            "family": d["family"],
            "count": d["count"],
            "unique_ips": len(d["ips"]),
            "sample_ip": sorted(d["ips"])[0] if d["ips"] else "",
            "countries": ", ".join(sorted(d["countries"])[:3]),
            "cmd": d["cmd"],
            "last_seen": d["last_seen"],
        }
        for d in sorted(dropper_agg.values(), key=lambda x: (x["count"], len(x["ips"])), reverse=True)
    ]

    ssrf_records = [
        {
            "url": s["url"],
            "probe_type": s["probe_type"],
            "count": s["count"],
            "unique_ips": len(s["ips"]),
            "sample_ip": sorted(s["ips"])[0] if s["ips"] else "",
            "countries": ", ".join(sorted(s["countries"])[:4]),
            "uri": s["uri"],
            "last_seen": s["last_seen"],
        }
        for s in sorted(ssrf_agg.values(), key=lambda x: x["count"], reverse=True)
    ]

    shell_sessions_drilldown = []
    for s in sessions:
        sid = s["session_id"]
        if sid in shell_sess_ids or s.get("commands_run"):
            m_list = sorted(sess_shell_methods.get(sid, []))
            if not m_list:
                ev_pseudo = {
                    "cve_tags": s.get("cves_triggered"),
                    "uri": s.get("top_routes"),
                    "cmd_text": s.get("commands_run"),
                    "malware_urls": s.get("malware_urls"),
                }
                m_list = [classify_shell_ingress(ev_pseudo)["name"]]
            method_str = ", ".join(m_list[:2])
            cmds_str = " | ".join(sess_shell_cmds.get(sid, [])) or s.get("commands_run") or "(Exploit / Upload Payload)"
            shell_sessions_drilldown.append({
                "session_id": sid,
                "src_ip": s["src_ip"],
                "country_name": s.get("country_name") or "Unknown",
                "country_code": s.get("country_code") or "UNK",
                "city_name": s.get("city_name") or "",
                "asn": s.get("asn") or 0,
                "as_org": s.get("as_org") or "Unknown",
                "actor_fp": s.get("actor_fp") or "Unknown",
                "primary_objective": s.get("primary_objective") or "rce_shell",
                "max_threat_score": s.get("max_threat_score") or 0,
                "method": method_str,
                "commands": cmds_str,
                "malware_urls": s.get("malware_urls") or "",
                "start_ts": s.get("start_ts") or "",
                "duration_s": s.get("duration_s") or 0,
                "event_count": s.get("event_count") or 0,
            })

    shell_sessions_drilldown.sort(key=lambda x: (x["max_threat_score"], x["event_count"]), reverse=True)

    # Build Multi-Resolution Timelines
    days_sorted = sorted(daily_buckets.keys())
    sixhr_sorted = sorted(sixhr_buckets.keys())[-56:]  # Last 14 days in 6-hour buckets
    hours_sorted = sorted(hourly_buckets.keys())[-72:]  # Last 72 hours in 1-hour buckets

    timelines = {
        "daily": {
            "labels": days_sorted,
            "series": {obj: [daily_buckets[d][obj] for d in days_sorted] for obj in OBJECTIVES_LIST},
        },
        "sixhr": {
            "labels": [s[5:16] for s in sixhr_sorted],
            "series": {obj: [sixhr_buckets[s][obj] for s in sixhr_sorted] for obj in OBJECTIVES_LIST},
        },
        "hourly": {
            "labels": [h[5:16].replace("T", " ") for h in hours_sorted],
            "series": {obj: [hourly_buckets[h][obj] for h in hours_sorted] for obj in OBJECTIVES_LIST},
        },
    }

    quarantine_data = inspect_quarantine_inventory(events)
    if _DASH_DIR not in sys.path:
        sys.path.insert(0, _DASH_DIR)
    from visitor_digest import build_visitor_digest_bundle
    visitor_digest_data = build_visitor_digest_bundle(events, QUARANTINE_DIR)
    try:
        os.makedirs(LOG_DIR, exist_ok=True)
        with open(os.path.join(LOG_DIR, "visitor_digests.json"), "w", encoding="utf-8") as vf:
            json.dump(visitor_digest_data, vf, ensure_ascii=False, indent=2)
    except Exception as exc:
        print(f"Warning writing visitor_digests.json: {exc}")

    multi_ip_actors = [a for a in actors if a["unique_ips"] > 1]

    # Include 100% of elevated sessions (score >= 45) plus top background sessions up to 1,500 for full searchability
    elevated_sessions = [s for s in sessions if s["max_threat_score"] >= 45]
    low_sessions = [s for s in sessions if s["max_threat_score"] < 45]
    exported_sessions = (elevated_sessions + low_sessions)[:1500]

    payload = {
        "generated_at": now_str,
        "kpis": {
            "total_events": len(events),
            "total_sessions": len(sessions),
            "unique_ips": len({r["src_ip"] for r in events}),
            "unique_actors": len(actors),
            "multi_ip_clusters": len(multi_ip_actors),
            "countries_count": len(country_counts),
            "creds_captured": len(creds),
            "high_threat_sessions": sum(1 for s in sessions if s["max_threat_score"] >= 70),
            "shell_attackers_count": len(shell_ips),
            "shell_sessions_count": len(shell_sess_ids),
            "shell_methods_count": len(ingress_methods_list),
            "shell_executions": total_cmd_hits,
            "unique_shell_cmds": len(shell_command_table),
            "handled_pct": handled_pct,
            "fallback_pct": fallback_pct,
            "droppers_intercepted": len(dropper_records),
            "ssrf_targets_count": len(ssrf_records),
            "quarantine_files": quarantine_data["total_files"],
            "quarantine_mb": quarantine_data["total_mb"],
        },
        "gate_counts": gate_counts,
        "vector_families": dict(vector_family_counts.most_common()),
        "shell_commands": shell_command_table,
        "payload_templates": payload_templates_list,
        "droppers": dropper_records,
        "ssrf_probes": ssrf_records,
        "quarantine": quarantine_data,
        "ingress_methods": ingress_methods_list,
        "shell_sessions": shell_sessions_drilldown,
        "obj_events": dict(obj_counts),
        "obj_sessions": dict(sess_obj_counts),
        "phase_events": dict(phase_counts),
        "phase_sessions": dict(sess_phase_counts),
        "top_countries": country_counts.most_common(14),
        "top_countries_threat": country_threat_counts.most_common(14),
        "top_asns": asn_counts.most_common(14),
        "top_asns_threat": asn_threat_counts.most_common(14),
        "timelines": timelines,
        "heatmap_all": heatmap_7x24,
        "heatmap_threat": heatmap_threat_7x24,
        "geo_markers": geo_markers,
        "sessions": exported_sessions,
        "actors": actors[:250],
        "creds": creds[-60:],
        "visitor_digest": visitor_digest_data,
    }

    if not os.environ.get("AGORA_BUILD_LEGACY_V3"):
        from dashboard_data_v5 import build_v5_payload
        from dashboard_template_v5 import render_html_v5

        cand_dossiers = [
            os.path.join(_REPO_ROOT, "logging", "private", "actor_dossiers.json"),
            "/opt/honeypot/logging/private/actor_dossiers.json",
            os.path.join(LOG_DIR, "actor_dossiers.json"),
        ]
        dossier_path = next((p for p in cand_dossiers if os.path.isfile(p)), cand_dossiers[0])
        cand_att = [
            os.path.join(LOG_DIR, "attribution_rollup.json"),
            os.path.join(_REPO_ROOT, "logging", "private", "attribution_rollup.json"),
        ]
        att_path = next((p for p in cand_att if os.path.isfile(p)), cand_att[0])
        v5_payload = build_v5_payload(
            payload,
            dossier_path,
            QUARANTINE_DIR,
            attribution_rollup_path=att_path,
        )
        rendered_v5 = render_html_v5(v5_payload)
        with open(OUT_HTML, "w", encoding="utf-8") as f:
            f.write(rendered_v5)
        print(f"Generated interactive dashboard v5.2: {OUT_HTML} ({os.path.getsize(OUT_HTML) / 1024:.1f} KB)")
        return

    top5_vectors_html = "".join(
        f"""<li style="display:flex; justify-content:space-between; border-bottom:1px solid #1f2937; padding-bottom:6px;">
            <span><strong style="color:#fdba74">{idx + 1}. {m['name'].split('(')[0].strip()}</strong> <span style="color:var(--muted);font-size:0.73rem;">({m['family']})</span></span>
            <span class="mono" style="color:#38bdf8">{m['count']} hits • {m['unique_ips']} IPs • {m['unique_sessions']} sess</span>
          </li>"""
        for idx, m in enumerate(ingress_methods_list[:6])
    )

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>{_PROJ_TITLE} — Honeypot Threat Intelligence Dashboard (v3.2)</title>
<link rel="stylesheet" href="https://unpkg.com/leaflet@1.9.4/dist/leaflet.css" />
<script src="https://unpkg.com/leaflet@1.9.4/dist/leaflet.js"></script>
<script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js"></script>
<style>
  :root {{
    --bg: #0b0f19;
    --panel: #111827;
    --panel-alt: #1f2937;
    --border: #374151;
    --text: #f3f4f6;
    --muted: #9ca3af;
    --accent: #38bdf8;
    --crit: #ef4444;
    --high: #f97316;
    --med: #eab308;
    --low: #22c55e;
    --purple: #c084fc;
  }}
  * {{ box-sizing: border-box; margin: 0; padding: 0; }}
  body {{
    background: var(--bg);
    color: var(--text);
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, monospace;
    line-height: 1.5;
    padding: 20px;
  }}
  header {{
    display: flex;
    justify-content: space-between;
    align-items: center;
    border-bottom: 1px solid var(--border);
    padding-bottom: 16px;
    margin-bottom: 20px;
    flex-wrap: wrap;
    gap: 12px;
  }}
  header h1 {{ font-size: 1.45rem; font-weight: 700; color: #f8fafc; }}
  header .sub {{ color: var(--muted); font-size: 0.84rem; }}
  .kpi-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(165px, 1fr));
    gap: 10px;
    margin-bottom: 20px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px 14px;
  }}
  .kpi .label {{ font-size: 0.72rem; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .kpi .val {{ font-size: 1.5rem; font-weight: 700; margin-top: 4px; color: var(--accent); }}
  .kpi.crit .val {{ color: var(--crit); }}
  .kpi.purple .val {{ color: var(--purple); }}
  .kpi.warn .val {{ color: var(--high); }}
  .kpi.good .val {{ color: var(--low); }}
  .grid-2 {{
    display: grid;
    grid-template-columns: 1.35fr 1fr;
    gap: 16px;
    margin-bottom: 20px;
  }}
  .grid-2-eq {{
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 16px;
    margin-bottom: 20px;
  }}
  .grid-3 {{
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 16px;
    margin-bottom: 20px;
  }}
  .card {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
  }}
  .card h2 {{
    font-size: 0.95rem;
    font-weight: 600;
    margin-bottom: 12px;
    color: #e2e8f0;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }}
  #map {{ height: 410px; width: 100%; border-radius: 6px; background: #090d16; }}
  .leaflet-container {{ background: #0b0f19 !important; }}
  .leaflet-control-layers {{
    background: #111827 !important;
    color: #f3f4f6 !important;
    border: 1px solid #374151 !important;
    border-radius: 6px !important;
    font-size: 0.78rem !important;
  }}
  .leaflet-control-layers-base label {{ color: #f3f4f6 !important; cursor: pointer; }}
  .chart-box {{ position: relative; height: 265px; width: 100%; }}
  .chart-box-tall {{ position: relative; height: 410px; width: 100%; }}
  .filters {{
    display: flex;
    gap: 10px;
    flex-wrap: wrap;
    margin-bottom: 12px;
    align-items: center;
  }}
  input, select, .btn-toggle {{
    background: var(--panel-alt);
    color: var(--text);
    border: 1px solid var(--border);
    border-radius: 6px;
    padding: 6px 11px;
    font-size: 0.8rem;
  }}
  .btn-group {{
    display: inline-flex;
    background: #0b0f19;
    border: 1px solid var(--border);
    border-radius: 6px;
    overflow: hidden;
  }}
  .btn-toggle {{
    border: none;
    border-radius: 0;
    background: transparent;
    color: var(--muted);
    cursor: pointer;
    font-weight: 600;
    padding: 5px 11px;
    font-size: 0.75rem;
    transition: all 0.15s;
  }}
  .btn-toggle:hover {{ color: #fff; background: rgba(56, 189, 248, 0.1); }}
  .btn-toggle.active {{ background: #0284c7; color: #fff; }}
  .table-wrap {{
    overflow-x: auto;
    max-height: 460px;
    overflow-y: auto;
    border: 1px solid var(--border);
    border-radius: 6px;
  }}
  table {{
    width: 100%;
    border-collapse: collapse;
    font-size: 0.79rem;
  }}
  th, td {{
    padding: 8px 10px;
    text-align: left;
    border-bottom: 1px solid #1f2937;
    white-space: nowrap;
  }}
  th {{
    background: #161f30;
    color: var(--muted);
    position: sticky;
    top: 0;
    z-index: 2;
    font-weight: 600;
  }}
  tr:hover {{ background: rgba(56, 189, 248, 0.06); }}
  .badge {{
    display: inline-block;
    padding: 2px 7px;
    border-radius: 4px;
    font-size: 0.71rem;
    font-weight: 600;
  }}
  .b-crit {{ background: rgba(239,68,68,0.2); color: #fca5a5; border: 1px solid rgba(239,68,68,0.4); }}
  .b-high {{ background: rgba(249,115,22,0.2); color: #fdba74; border: 1px solid rgba(249,115,22,0.4); }}
  .b-med  {{ background: rgba(234,179,8,0.2);  color: #fde047; border: 1px solid rgba(234,179,8,0.4); }}
  .b-low  {{ background: rgba(56,189,248,0.15); color: #7dd3fc; border: 1px solid rgba(56,189,248,0.3); }}
  .b-good {{ background: rgba(34,197,94,0.18); color: #86efac; border: 1px solid rgba(34,197,94,0.35); }}
  .b-purple {{ background: rgba(192,132,252,0.2); color: #e9d5ff; border: 1px solid rgba(192,132,252,0.4); }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.75rem; }}
  .legend {{ display: flex; gap: 10px; flex-wrap: wrap; font-size: 0.74rem; color: var(--muted); margin-top: 8px; }}
  .legend span {{ display: inline-flex; align-items: center; gap: 5px; cursor: pointer; padding: 2px 6px; border-radius: 4px; background: #0b0f19; border: 1px solid #1f2937; }}
  .legend span:hover {{ border-color: var(--accent); color: #fff; }}
  .dot {{ width: 9px; height: 9px; border-radius: 50%; display: inline-block; }}

  /* Funnel & Gate Bar */
  .funnel-step {{
    display: flex;
    align-items: center;
    justify-content: space-between;
    background: #0b0f19;
    border: 1px solid #1f2937;
    border-radius: 6px;
    padding: 8px 12px;
    margin-bottom: 7px;
    position: relative;
    overflow: hidden;
  }}
  .funnel-fill {{
    position: absolute;
    left: 0;
    top: 0;
    bottom: 0;
    opacity: 0.16;
    z-index: 0;
  }}
  .funnel-content {{
    position: relative;
    z-index: 1;
    display: flex;
    justify-content: space-between;
    width: 100%;
    align-items: center;
    font-size: 0.79rem;
  }}

  /* 7x24 Heatmap Grid */
  .hm-grid {{
    display: grid;
    grid-template-columns: 44px repeat(24, 1fr);
    gap: 2px;
    font-size: 0.68rem;
    margin-top: 6px;
  }}
  .hm-cell {{
    height: 22px;
    border-radius: 3px;
    display: flex;
    align-items: center;
    justify-content: center;
    color: rgba(255,255,255,0.85);
    font-size: 0.64rem;
    font-family: monospace;
  }}
  .hm-label {{
    display: flex;
    align-items: center;
    color: var(--muted);
    font-weight: 600;
  }}

  /* Terminal Simulator Styling */
  .terminal-box {{
    background: #030712;
    border: 1px solid #1f2937;
    border-radius: 8px;
    overflow: hidden;
    margin-top: 10px;
    box-shadow: 0 10px 25px rgba(0,0,0,0.5);
  }}
  .term-header {{
    background: #111827;
    border-bottom: 1px solid #1f2937;
    padding: 8px 14px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    font-size: 0.75rem;
    color: var(--muted);
  }}
  .term-dots {{ display: flex; gap: 6px; }}
  .term-dot {{ width: 10px; height: 10px; border-radius: 50%; display: inline-block; }}
  .term-body {{
    padding: 16px;
    font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace;
    font-size: 0.8rem;
    color: #4ade80;
    max-height: 280px;
    overflow-y: auto;
    white-space: pre-wrap;
    line-height: 1.45;
  }}
  .term-prompt {{ color: #38bdf8; font-weight: 600; }}
  .term-cmd {{ color: #f8fafc; font-weight: 700; }}
  .term-out {{ color: #94a3b8; margin: 4px 0 12px 0; }}
  .term-interactive {{
    display: flex;
    gap: 8px;
    background: #0b0f19;
    border-top: 1px solid #1f2937;
    padding: 10px 14px;
    align-items: center;
  }}
  .term-input {{
    background: transparent;
    border: none;
    color: #f8fafc;
    font-family: monospace;
    font-size: 0.85rem;
    flex: 1;
    outline: none;
  }}
  .clickable-cmd {{
    cursor: pointer;
    text-decoration: underline;
    text-underline-offset: 3px;
    color: #38bdf8;
  }}
  .clickable-cmd:hover {{ color: #7dd3fc; }}
  @media (max-width: 1150px) {{
    .grid-2, .grid-2-eq, .grid-3 {{ grid-template-columns: 1fr; }}
  }}
</style>
</head>
<body>

<header>
  <div>
    <h1>🛡️ {_PROJ_TITLE} — Honeypot Threat &amp; Objective Intelligence (Schema v3.2)</h1>
    <div class="sub">14-Objective Taxonomy • 16-Vector Exploit Classification • Live Malware Quarantine Forensics • Multi-Resolution Signal Analytics</div>
  </div>
  <div class="sub">Generated: <strong id="gen-time"></strong></div>
</header>

<div class="kpi-grid" id="kpi-grid"></div>

<!-- MULTI-RESOLUTION TIMELINE & 7x24 ATTACK RHYTHM HEATMAP -->
<div class="grid-2" style="margin-bottom:20px;">
  <div class="card">
    <h2>
      <span>📈 Multi-Resolution Attack Timeline by Objective</span>
      <div style="display:flex; gap:8px; flex-wrap:wrap;">
        <div class="btn-group" id="res-btns">
          <button class="btn-toggle active" onclick="setTimelineRes('daily', this)">Daily (27d)</button>
          <button class="btn-toggle" onclick="setTimelineRes('sixhr', this)">6-Hour (14d)</button>
          <button class="btn-toggle" onclick="setTimelineRes('hourly', this)">Hourly (72h)</button>
        </div>
        <div class="btn-group" id="sig-btns">
          <button class="btn-toggle active" onclick="setTimelineSignal('threat', this)">Active Threats (Hide Mass Scan)</button>
          <button class="btn-toggle" onclick="setTimelineSignal('all', this)">All Traffic</button>
          <button class="btn-toggle" onclick="setTimelineSignal('crit', this)">Exploitation &amp; C2 Only</button>
        </div>
      </div>
    </h2>
    <div class="chart-box" style="height:295px;">
      <canvas id="timelineChart"></canvas>
    </div>
  </div>

  <div class="card">
    <h2>
      <span>🕒 7×24 Attack Rhythm Heatmap (Day of Week × UTC Hour)</span>
      <div class="btn-group">
        <button class="btn-toggle active" onclick="renderHeatmap('threat', this)">Active Threats</button>
        <button class="btn-toggle" onclick="renderHeatmap('all', this)">All Requests</button>
      </div>
    </h2>
    <div style="font-size:0.75rem; color:var(--muted); margin-bottom:8px;">
      Reveals automated botnet cron bursts versus targeted interactive exploitation across UTC hours (00:00–23:00):
    </div>
    <div id="heatmap-container"></div>
    <div style="margin-top:12px; padding-top:10px; border-top:1px solid #1f2937; display:flex; justify-content:space-between; font-size:0.75rem; color:var(--muted);">
      <span>🚪 <strong>Port 80 Plain-HTTP 426 Gated:</strong> <strong style="color:#eab308">{gate_counts['http_426_gated']:,}</strong> ({round(gate_counts['http_426_gated']/max(1,len(events))*100,1)}%)</span>
      <span>🔒 <strong>Port 443 HTTPS Active:</strong> <strong style="color:#22c55e">{gate_counts['https_active']:,}</strong> ({round(gate_counts['https_active']/max(1,len(events))*100,1)}%)</span>
      <span>🪤 <strong>TCP Traps (3000/5432/7777):</strong> <strong style="color:#c084fc">{gate_counts['tcp_port_traps']:,}</strong></span>
    </div>
  </div>
</div>

<!-- GLOBAL MAP & 14-OBJECTIVE BREAKDOWN -->
<div class="grid-2">
  <div class="card">
    <h2>
      <span>🌍 Global Attacker Origin &amp; Objective Map ({len(geo_markers)} City Clusters)</span>
      <span style="font-size:0.75rem;color:var(--muted)">Click any legend pill to filter Session Explorer below</span>
    </h2>
    <div id="map"></div>
    <div class="legend" id="map-legend"></div>
  </div>
  <div class="card">
    <h2>
      <span>🎯 14-Objective Taxonomy Breakdown (Click Bar to Filter Sessions)</span>
      <span style="font-size:0.74rem;color:var(--muted)">Logarithmic Scale • Sessions vs Requests</span>
    </h2>
    <div class="chart-box-tall">
      <canvas id="objChart"></canvas>
    </div>
  </div>
</div>

<!-- KILL-CHAIN CONVERSION FUNNEL, ASN & COUNTRY LEADERBOARDS -->
<div class="grid-3">
  <div class="card">
    <h2>⛓️ Transport Gate &amp; Kill-Chain Funnel</h2>
    <div id="funnel-container" style="margin-top:6px;"></div>
  </div>
  <div class="card">
    <h2>
      <span>🏢 Top Autonomous Systems (ASNs)</span>
      <div class="btn-group">
        <button class="btn-toggle active" onclick="setAsnMode('threat', this)">Active Threats</button>
        <button class="btn-toggle" onclick="setAsnMode('all', this)">All Volume</button>
      </div>
    </h2>
    <div class="chart-box">
      <canvas id="asnChart"></canvas>
    </div>
  </div>
  <div class="card">
    <h2>
      <span>🏳️ Top Origin Countries</span>
      <div class="btn-group">
        <button class="btn-toggle active" onclick="setCountryMode('threat', this)">Active Threats</button>
        <button class="btn-toggle" onclick="setCountryMode('all', this)">All Volume</button>
      </div>
    </h2>
    <div class="chart-box">
      <canvas id="countryChart"></canvas>
    </div>
  </div>
</div>

<!-- QUARANTINED MALWARE & UPLOADED PAYLOAD FORENSICS PANEL -->
<div class="card" style="margin-bottom:20px; border-color: rgba(192, 132, 252, 0.45); background: linear-gradient(180deg, #17132a 0%, #111827 100%);">
  <h2>
    <span>🧬 Quarantined Malware &amp; Uploaded Payload Forensics (<code>/opt/honeypot/logs/quarantine/</code>)</span>
    <span style="font-size:0.8rem; color:#e9d5ff; font-weight:600;">
      {quarantine_data['total_files']} Quarantined Files • {quarantine_data['total_mb']} MB Isolated • {len(quarantine_data['samples'])} Distinct Payload Signatures
    </span>
  </h2>
  <div style="font-size:0.81rem; color:var(--muted); margin-bottom:14px;">
    Every binary fetched by <code>agora_sensor_v3.py</code> (<code>.fetched.sample</code>), web shell uploaded via multipart forms (<code>.sample</code>), and memory-corruption spray (<code>.multipart.sample</code>) is hashed by SHA256 and quarantined outside the webroot with zero execution permissions.
  </div>

  <div class="grid-3" style="margin-bottom:14px;">
    <div style="background:#0b0f19; padding:12px; border-radius:6px; border:1px solid var(--border);">
      <h3 style="font-size:0.8rem; color:#e2e8f0; margin-bottom:8px;">📦 Quarantine Artifact Types</h3>
      <div class="chart-box" style="height:190px;">
        <canvas id="quarantineTypeChart"></canvas>
      </div>
    </div>
    <div style="background:#0b0f19; padding:12px; border-radius:6px; border:1px solid var(--border);">
      <h3 style="font-size:0.8rem; color:#e2e8f0; margin-bottom:8px;">🎯 Intercepted Malware Droppers ({len(dropper_records)} Unique C2 URLs)</h3>
      <div class="table-wrap" style="max-height:190px; border:none;">
        <table>
          <thead>
            <tr>
              <th>Threat Family</th>
              <th>Hits</th>
              <th>IPs</th>
              <th>Sanitized Dropper C2 URL</th>
              <th>Origin</th>
            </tr>
          </thead>
          <tbody id="droppers-tbody"></tbody>
        </table>
      </div>
    </div>
    <div style="background:#0b0f19; padding:12px; border-radius:6px; border:1px solid var(--border);">
      <h3 style="font-size:0.8rem; color:#e2e8f0; margin-bottom:8px;">☁️ SSRF, Cloud IMDS &amp; OOB Probes ({len(ssrf_records)} Targets)</h3>
      <div class="table-wrap" style="max-height:190px; border:none;">
        <table>
          <thead>
            <tr>
              <th>SSRF / OOB Classification</th>
              <th>Hits</th>
              <th>IPs</th>
              <th>Target URL Probed</th>
            </tr>
          </thead>
          <tbody id="ssrf-tbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <h3 style="font-size:0.84rem; color:#e2e8f0; margin-bottom:8px;">🔬 Quarantined Malware Samples &amp; Uploaded Webshells Inventory (Deduplicated by Signature)</h3>
  <div class="table-wrap" style="max-height:270px;">
    <table>
      <thead>
        <tr>
          <th>Artifact Classification</th>
          <th>Capture Mechanism</th>
          <th>Size</th>
          <th>Copies</th>
          <th>SHA256 Digest</th>
          <th>Attacker IP &amp; Location</th>
          <th>Captured (UTC)</th>
          <th>Safe Payload Header / Content Preview</th>
        </tr>
      </thead>
      <tbody id="quarantine-tbody"></tbody>
    </table>
  </div>
</div>

<!-- TWO-AXIS EXPLOIT INGRESS & FOLDED PAYLOAD TEMPLATES -->
<div class="card" style="margin-bottom:20px; border-color: rgba(239, 68, 68, 0.45); background: linear-gradient(180deg, #131b2e 0%, #111827 100%);">
  <h2>
    <span>💥 Two-Axis Exploit &amp; Shell Ingress Analysis: How Attackers Reached the Sandbox</span>
    <span style="font-size:0.8rem; color:#fca5a5; font-weight:600;">{len(shell_ips)} Attacker IPs • {len(shell_sess_ids)} Sessions • {len(ingress_methods_list)} Distinct Exploit Vectors • {len(shell_events)} Exploit/Shell Events</span>
  </h2>

  <div class="grid-2" style="margin-bottom:16px;">
    <div style="background:#0b0f19; padding:14px; border-radius:6px; border:1px solid var(--border);">
      <h3 style="font-size:0.82rem; color:#e2e8f0; margin-bottom:10px;">📊 Exploit Vectors by Unique Attacker IPs &amp; Event Volume</h3>
      <div class="chart-box" style="height:280px;">
        <canvas id="shellMethodChart"></canvas>
      </div>
    </div>

    <div style="display:flex; flex-direction:column; justify-content:space-between; gap:10px;">
      <div style="background:#0b0f19; padding:14px; border-radius:6px; border:1px solid var(--border); flex:1;">
        <h3 style="font-size:0.82rem; color:#e2e8f0; margin-bottom:8px;">🎯 Live Top Exploit Vectors Reaching Sandbox (Auto-Computed)</h3>
        <ul style="list-style:none; display:flex; flex-direction:column; gap:7px; font-size:0.77rem;">
          {top5_vectors_html}
        </ul>
      </div>
      <div style="background:rgba(34,197,94,0.1); border:1px solid rgba(34,197,94,0.3); border-radius:6px; padding:10px 14px; font-size:0.76rem; color:#86efac;">
        🛡️ <strong>Two-Axis Separation &amp; Signature Folding:</strong> HTTP exploit delivery templates (<code>php://filter</code>, <code>/proc/self/cwd</code>, <code>CKFinder</code>, <code>PHPUnit</code>) are now cleanly separated from true post-exploitation OS commands below.
      </div>
    </div>
  </div>

  <div class="grid-2-eq" style="margin-bottom:16px;">
    <div>
      <h3 style="font-size:0.84rem; color:#e2e8f0; margin-bottom:8px;">🔬 16-Vector Exploit Ingress Matrix</h3>
      <div class="table-wrap" style="max-height:280px;">
        <table>
          <thead>
            <tr>
              <th>Vector Family</th>
              <th>Exploit / Vulnerability Mechanism</th>
              <th>IPs</th>
              <th>Sessions</th>
              <th>Hits</th>
              <th>Sample Attacker IPs</th>
            </tr>
          </thead>
          <tbody id="shell-methods-tbody"></tbody>
        </table>
      </div>
    </div>
    <div>
      <h3 style="font-size:0.84rem; color:#e2e8f0; margin-bottom:8px;">🧩 Folded Exploit &amp; LFI Payload Templates ({len(payload_templates_list)} Canonical Signatures)</h3>
      <div class="table-wrap" style="max-height:280px;">
        <table>
          <thead>
            <tr>
              <th>Hits</th>
              <th>IPs</th>
              <th>Canonical Payload Signature Template</th>
              <th>Variants Folded</th>
              <th>Exploit Category</th>
            </tr>
          </thead>
          <tbody id="templates-tbody"></tbody>
        </table>
      </div>
    </div>
  </div>

  <h3 style="font-size:0.85rem; color:#e2e8f0; margin-bottom:8px;">👤 Compromised &amp; Exploit-Stage Sessions ({len(shell_sessions_drilldown)} Sessions)</h3>
  <div class="table-wrap" style="max-height:260px;">
    <table>
      <thead>
        <tr>
          <th>Score</th>
          <th>Objective</th>
          <th>Attacker IP</th>
          <th>Location &amp; ASN</th>
          <th>Exploit Vector(s) Used</th>
          <th>True OS / PHP Commands Executed</th>
          <th>Dropper / SSRF URL</th>
          <th>Events</th>
          <th>Timestamp (UTC)</th>
        </tr>
      </thead>
      <tbody id="shell-attackers-tbody"></tbody>
    </table>
  </div>
</div>

<!-- SIMULATED SHELL FORENSICS & TRUE OS COMMAND TERMINAL -->
<div class="card" style="margin-bottom:20px; border-color: rgba(56, 189, 248, 0.4);">
  <h2>
    <span>💻 True Post-Exploitation OS Shell Commands &amp; Interactive Sandbox Emulator</span>
    <span style="font-size:0.8rem;color:#86efac;font-weight:600;">{total_cmd_hits} True OS/PHP Command Executions • {len(shell_command_table)} Distinct Commands • {handled_pct}% Virtualized/Quarantined</span>
  </h2>

  <div class="grid-2" style="margin-bottom:14px;">
    <div>
      <div style="font-size:0.79rem;color:var(--muted);margin-bottom:6px;">
        Click any captured OS command in the table below or type your own to test the virtualized shell response:
      </div>
      <div class="terminal-box">
        <div class="term-header">
          <div class="term-dots">
            <span class="term-dot" style="background:#ef4444"></span>
            <span class="term-dot" style="background:#eab308"></span>
            <span class="term-dot" style="background:#22c55e"></span>
          </div>
          <div>{_HOSTNAME} (Ubuntu 24.04.1 LTS / PHP 8.3.6 VFS Sandbox)</div>
          <div>sh</div>
        </div>
        <div class="term-body" id="term-display"><span class="term-prompt">www-data@{_HOSTNAME}:/var/www/html$</span> <span class="term-cmd">uname -a</span>
<div class="term-out">Linux {_HOSTNAME} 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux</div><span class="term-prompt">www-data@{_HOSTNAME}:/var/www/html$</span> <span class="term-cmd">id</span>
<div class="term-out">uid=33(www-data) gid=33(www-data) groups=33(www-data)</div></div>
        <div class="term-interactive">
          <span class="term-prompt">www-data@{_HOSTNAME}:/var/www/html$</span>
          <input type="text" id="term-in" class="term-input" placeholder="Type a command (e.g. whoami, free, ls -la, cat .env, nproc, sudo su)..." autocomplete="off">
        </div>
      </div>
    </div>

    <div>
      <h3 style="font-size:0.84rem;color:#e2e8f0;margin-bottom:8px;">Cleaned OS Command Coverage (HTTP Paths Filtered Out)</h3>
      <div style="display:flex;flex-direction:column;gap:8px;font-size:0.78rem;margin-bottom:10px;">
        <div style="background:#1f2937;padding:10px 12px;border-radius:6px;border-left:4px solid #22c55e;">
          <strong style="color:#86efac">Tier 1 &amp; 2: Virtualized Replies &amp; Quarantined Dropper Pipelines ({handled_pct}%)</strong>
          <div style="color:var(--muted);margin-top:2px;">
            Full command extraction from <code>os.system()</code>, <code>eval-stdin</code>, <code>/shell?...</code>, and <code>?cmd=...</code>. Covers XMRig/Mozi dropper staging, system recon (<code>uname</code>, <code>id</code>, <code>pwd</code>, <code>nproc</code>, <code>free</code>), and <code>.env</code> honeytoken lures.
          </div>
        </div>
        <div style="background:#1f2937;padding:10px 12px;border-radius:6px;border-left:4px solid #f97316;">
          <strong style="color:#fdba74">Tier 3: Believable AppArmor / Read-Only FS Fallbacks ({fallback_pct}%)</strong>
          <div style="color:var(--muted);margin-top:2px;">
            Restricted binaries and privilege-escalation attempts return realistic Ubuntu AppArmor or read-only ext4 errors.
          </div>
        </div>
      </div>
      <div class="table-wrap" style="max-height:210px;">
        <table>
          <thead>
            <tr>
              <th>Hits</th>
              <th>Status</th>
              <th>Extracted OS / PHP Command (Click to Run)</th>
              <th>Category</th>
              <th>IPs</th>
            </tr>
          </thead>
          <tbody id="shell-tbody"></tbody>
        </table>
      </div>
    </div>
  </div>
</div>

<!-- PAGINATED & CROSS-FILTERED SESSION TRAJECTORY EXPLORER -->
<div class="card" style="margin-bottom:20px;">
  <h2>
    <span>🕵️ Cross-Filtered Attacker Session Trajectory Explorer (100% of Elevated Sessions Included)</span>
    <span id="sess-count" style="font-size:0.8rem;color:var(--accent)"></span>
  </h2>
  <div class="filters">
    <input type="text" id="q-search" placeholder="Search IP, ASN, Country, Command, CVE, Dropper, Route, Actor FP..." style="min-width:290px;">
    <select id="q-obj">
      <option value="">All 14 Objectives</option>
      <option value="cryptominer_deployment">cryptominer_deployment</option>
      <option value="botnet_recruitment">botnet_recruitment</option>
      <option value="webshell_implant">webshell_implant</option>
      <option value="rce_shell">rce_shell</option>
      <option value="ssrf_cloud_metadata">ssrf_cloud_metadata</option>
      <option value="ai_agent_credential_theft">ai_agent_credential_theft</option>
      <option value="crypto_wallet_theft">crypto_wallet_theft</option>
      <option value="db_exfiltration">db_exfiltration</option>
      <option value="account_takeover">account_takeover</option>
      <option value="secret_harvest">secret_harvest</option>
      <option value="source_code_theft">source_code_theft</option>
      <option value="api_recon">api_recon</option>
      <option value="mass_scan">mass_scan</option>
      <option value="benign_crawler">benign_crawler</option>
    </select>
    <select id="q-phase">
      <option value="">All Kill-Chain Phases</option>
      <option value="command_and_control">command_and_control</option>
      <option value="exploitation">exploitation</option>
      <option value="exfiltration_lure">exfiltration_lure</option>
      <option value="credential_access">credential_access</option>
      <option value="weaponization_probe">weaponization_probe</option>
      <option value="reconnaissance">reconnaissance</option>
      <option value="benign_noise">benign_noise</option>
    </select>
    <select id="q-score">
      <option value="0">All Scores (0+)</option>
      <option value="50">Elevated Threat (50+)</option>
      <option value="70">High Threat (70+)</option>
      <option value="85">Critical Exploitation (85+)</option>
    </select>
    <button class="btn-toggle" style="border:1px solid var(--border);border-radius:6px;" onclick="resetSessionFilters()">Reset Filters</button>
    <div style="margin-left:auto; display:flex; align-items:center; gap:6px;">
      <button class="btn-toggle" style="border:1px solid var(--border);border-radius:6px;" onclick="changePage(-1)">◀ Prev</button>
      <span id="page-indicator" class="mono" style="font-size:0.76rem;color:var(--muted);">Page 1</span>
      <button class="btn-toggle" style="border:1px solid var(--border);border-radius:6px;" onclick="changePage(1)">Next ▶</button>
    </div>
  </div>
  <div class="table-wrap">
    <table>
      <thead>
        <tr>
          <th>Score</th>
          <th>Primary Objective</th>
          <th>Peak Kill-Chain Phase</th>
          <th>Source IP</th>
          <th>Location &amp; ASN</th>
          <th>Actor FP</th>
          <th>Events</th>
          <th>Dwell</th>
          <th>Kill-Chain Progression</th>
          <th>Top Routes Hit</th>
          <th>CVEs / Commands / Dropper Artifacts</th>
          <th>Start Time (UTC)</th>
        </tr>
      </thead>
      <tbody id="sess-tbody"></tbody>
    </table>
  </div>
</div>

<!-- ACTOR FINGERPRINT CLUSTERS -->
<div class="card">
  <h2>🔗 Cross-IP Botnet &amp; Actor Fingerprint Clusters (Grouped by Behavioral Fingerprint <code>actor_fp</code>)</h2>
  <div class="table-wrap" style="max-height:310px;">
    <table>
      <thead>
        <tr>
          <th>Actor FP</th>
          <th>Max Score</th>
          <th>Primary Objective</th>
          <th>Distinct IPs</th>
          <th>Sessions</th>
          <th>Total Events</th>
          <th>Origin Countries</th>
          <th>Sample IP Cluster</th>
          <th>User-Agent / Tool Signature</th>
        </tr>
      </thead>
      <tbody id="actor-tbody"></tbody>
    </table>
  </div>
</div>

<script>
const DATA = {json.dumps(payload)};

const OBJ_COLORS = {{
  cryptominer_deployment: '#f43f5e',
  botnet_recruitment: '#ef4444',
  webshell_implant: '#d946ef',
  rce_shell: '#f97316',
  ssrf_cloud_metadata: '#ec4899',
  ai_agent_credential_theft: '#a855f7',
  crypto_wallet_theft: '#eab308',
  db_exfiltration: '#f59e0b',
  account_takeover: '#8b5cf6',
  secret_harvest: '#06b6d4',
  source_code_theft: '#3b82f6',
  api_recon: '#10b981',
  mass_scan: '#64748b',
  benign_crawler: '#475569'
}};

document.getElementById('gen-time').textContent = DATA.generated_at;

function esc(str) {{
  return String(str || '').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}}

function scoreBadge(s) {{
  const cls = s >= 85 ? 'b-crit' : (s >= 70 ? 'b-high' : (s >= 50 ? 'b-med' : 'b-low'));
  return `<span class="badge ${{cls}}">${{s}}</span>`;
}}

// Render KPIs
const kpiDefs = [
  ['Total Events (v3.2)', DATA.kpis.total_events.toLocaleString(), 'accent'],
  ['Attacker Sessions', DATA.kpis.total_sessions.toLocaleString(), 'accent'],
  ['Unique Attacker IPs', DATA.kpis.unique_ips.toLocaleString(), 'accent'],
  ['Exploit/Shell Actors', DATA.kpis.shell_attackers_count.toLocaleString() + ' IPs (' + DATA.kpis.shell_sessions_count + ' Sess)', 'crit'],
  ['Exploit Ingress Vectors', DATA.kpis.shell_methods_count.toLocaleString() + ' Vectors', 'purple'],
  ['True OS Cmd Runs', DATA.kpis.shell_executions.toLocaleString() + ' (' + DATA.kpis.handled_pct + '% Virtualized)', 'good'],
  ['Quarantined Files', DATA.kpis.quarantine_files.toLocaleString() + ' (' + DATA.kpis.quarantine_mb + ' MB)', 'purple'],
  ['Malware Dropper URLs', DATA.kpis.droppers_intercepted.toLocaleString() + ' C2s', 'crit'],
  ['SSRF / IMDS Probes', DATA.kpis.ssrf_targets_count.toLocaleString() + ' Targets', 'warn'],
  ['High Threat (70+)', DATA.kpis.high_threat_sessions.toLocaleString() + ' Sess', 'crit'],
];
const kpiGrid = document.getElementById('kpi-grid');
kpiDefs.forEach(([label, val, styleClass]) => {{
  const d = document.createElement('div');
  d.className = 'kpi ' + (styleClass || '');
  d.innerHTML = `<div class="label">${{label}}</div><div class="val">${{val}}</div>`;
  kpiGrid.appendChild(d);
}});

Chart.defaults.color = '#9ca3af';
Chart.defaults.borderColor = '#1f2937';

// 1. Multi-Resolution Timeline Chart with Signal vs Noise Toggle
let currentRes = 'daily';
let currentSig = 'threat';
let timelineChartInstance = null;

function buildTimelineDatasets(resKey, sigMode) {{
  const tData = DATA.timelines[resKey];
  const allObjs = Object.keys(OBJ_COLORS);
  const activeObjs = allObjs.filter(k => {{
    if (sigMode === 'threat' && (k === 'mass_scan' || k === 'benign_crawler')) return false;
    if (sigMode === 'crit' && !['cryptominer_deployment','botnet_recruitment','webshell_implant','rce_shell','ssrf_cloud_metadata','ai_agent_credential_theft','crypto_wallet_theft','db_exfiltration'].includes(k)) return false;
    return (tData.series[k] || []).some(v => v > 0);
  }});
  return {{
    labels: tData.labels,
    datasets: activeObjs.map(k => ({{
      label: k,
      data: tData.series[k],
      backgroundColor: OBJ_COLORS[k],
      borderRadius: resKey === 'daily' ? 2 : 0
    }}))
  }};
}}

function renderTimeline() {{
  const ctx = document.getElementById('timelineChart');
  const cfgData = buildTimelineDatasets(currentRes, currentSig);
  if (timelineChartInstance) {{
    timelineChartInstance.data = cfgData;
    timelineChartInstance.update();
    return;
  }}
  timelineChartInstance = new Chart(ctx, {{
    type: 'bar',
    data: cfgData,
    options: {{
      responsive: true,
      maintainAspectRatio: false,
      scales: {{ x: {{ stacked: true }}, y: {{ stacked: true, beginAtZero: true }} }},
      plugins: {{
        legend: {{ position: 'top', labels: {{ boxWidth: 10, font: {{ size: 10 }} }} }}
      }},
      onClick: (evt, elements) => {{
        if (elements.length > 0) {{
          const dsIdx = elements[0].datasetIndex;
          const clickedObj = timelineChartInstance.data.datasets[dsIdx].label;
          filterByObjective(clickedObj);
        }}
      }}
    }}
  }});
}}
renderTimeline();

window.setTimelineRes = function(res, btn) {{
  currentRes = res;
  document.querySelectorAll('#res-btns .btn-toggle').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderTimeline();
}};

window.setTimelineSignal = function(sig, btn) {{
  currentSig = sig;
  document.querySelectorAll('#sig-btns .btn-toggle').forEach(b => b.classList.remove('active'));
  btn.classList.add('active');
  renderTimeline();
}};

// 2. 7x24 Attack Rhythm Heatmap
window.renderHeatmap = function(mode, btn) {{
  if (btn) {{
    btn.parentElement.querySelectorAll('.btn-toggle').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }}
  const gridData = mode === 'all' ? DATA.heatmap_all : DATA.heatmap_threat;
  const days = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  let maxVal = 1;
  gridData.forEach(row => row.forEach(v => {{ if (v > maxVal) maxVal = v; }}));

  let html = '<div class="hm-grid"><div></div>';
  for (let h = 0; h < 24; h++) {{
    html += `<div style="text-align:center;color:var(--muted);">${{String(h).padStart(2,'0')}}</div>`;
  }}
  gridData.forEach((row, dIdx) => {{
    html += `<div class="hm-label">${{days[dIdx]}}</div>`;
    row.forEach((val, hIdx) => {{
      const ratio = val / maxVal;
      const alpha = val === 0 ? 0.04 : (0.15 + ratio * 0.82);
      const color = mode === 'threat'
        ? (ratio > 0.65 ? `rgba(239, 68, 68, ${{alpha.toFixed(2)}})` : `rgba(249, 115, 22, ${{alpha.toFixed(2)}})`)
        : `rgba(56, 189, 248, ${{alpha.toFixed(2)}})`;
      html += `<div class="hm-cell" style="background:${{color}}" title="${{days[dIdx]}} ${{String(hIdx).padStart(2,'0')}}:00 UTC — ${{val.toLocaleString()}} events">${{val > 0 ? val : ''}}</div>`;
    }});
  }});
  html += '</div>';
  document.getElementById('heatmap-container').innerHTML = html;
}};
renderHeatmap('threat');

// 3. Map & Interactive Objective Legend
const map = L.map('map', {{ worldCopyJump: true }}).setView([26, 12], 2);
const esriDark = L.layerGroup([
  L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Base/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 16 }}),
  L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Canvas/World_Dark_Gray_Reference/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 16 }})
]);
const esriSatellite = L.layerGroup([
  L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 18 }}),
  L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/Reference/World_Boundaries_and_Places/MapServer/tile/{{z}}/{{y}}/{{x}}', {{ maxZoom: 18 }})
]);
esriDark.addTo(map);
L.control.layers({{ "Dark Canvas (Esri)": esriDark, "Satellite (Esri)": esriSatellite }}, null, {{ position: 'topright' }}).addTo(map);

DATA.geo_markers.forEach(m => {{
  const color = OBJ_COLORS[m.top_obj] || '#38bdf8';
  const radius = Math.min(20, Math.max(4.5, Math.log2(m.events + 1) * 2.7));
  const circle = L.circleMarker([m.lat, m.lon], {{
    radius: radius, fillColor: color, color: '#0b0f19', weight: 1.3, opacity: 1, fillOpacity: 0.82
  }}).addTo(map);
  circle.bindPopup(`
    <div style="color:#0f172a;font-family:sans-serif;font-size:12px;line-height:1.45">
      <strong>${{esc(m.city)}}, ${{esc(m.country)}} (${{esc(m.cc)}})</strong><br/>
      <b>Top Objective:</b> ${{esc(m.top_obj)}} (Max Score: ${{m.max_score}})<br/>
      <b>Total Events:</b> ${{m.events.toLocaleString()}} (${{m.threat_events.toLocaleString()}} active threat) across ${{m.unique_ips}} IP(s)<br/>
      <b>Sample IPs:</b> ${{esc(m.sample_ips)}}<br/>
      <b>Networks:</b> ${{esc(m.sample_asn || 'N/A')}}
    </div>
  `);
}});

const legendEl = document.getElementById('map-legend');
Object.entries(OBJ_COLORS).forEach(([obj, col]) => {{
  const cnt = DATA.obj_sessions[obj] || 0;
  if (cnt === 0 && (DATA.obj_events[obj] || 0) === 0) return;
  const sp = document.createElement('span');
  sp.innerHTML = `<i class="dot" style="background:${{col}}"></i> ${{obj}} (${{cnt}})`;
  sp.onclick = () => filterByObjective(obj);
  legendEl.appendChild(sp);
}});

// 4. 14-Objective Chart
const objKeys = Object.keys(OBJ_COLORS).filter(k => (DATA.obj_events[k] || 0) > 0 || (DATA.obj_sessions[k] || 0) > 0);
new Chart(document.getElementById('objChart'), {{
  type: 'bar',
  data: {{
    labels: objKeys,
    datasets: [
      {{
        label: 'Attacker Sessions',
        data: objKeys.map(k => DATA.obj_sessions[k] || 0),
        backgroundColor: objKeys.map(k => OBJ_COLORS[k]),
      }},
      {{
        label: 'Total Requests',
        data: objKeys.map(k => DATA.obj_events[k] || 0),
        backgroundColor: 'rgba(56, 189, 248, 0.25)',
        borderColor: '#38bdf8',
        borderWidth: 1
      }}
    ]
  }},
  options: {{
    indexAxis: 'y',
    responsive: true,
    maintainAspectRatio: false,
    scales: {{ x: {{ type: 'logarithmic', min: 0.8 }} }},
    onClick: (evt, elements) => {{
      if (elements.length > 0) {{
        const idx = elements[0].index;
        filterByObjective(objKeys[idx]);
      }}
    }}
  }}
}});

// 5. Transport Gate & Kill-Chain Funnel
function renderFunnel() {{
  const totalSess = Math.max(1, DATA.kpis.total_sessions);
  const steps = [
    ['1. Reconnaissance & Discovery', DATA.phase_sessions['reconnaissance'] || 0, '#64748b', 'reconnaissance'],
    ['2. Lure & Secret Exfiltration', DATA.phase_sessions['exfiltration_lure'] || 0, '#06b6d4', 'exfiltration_lure'],
    ['3. Weaponization & RCE Probing', DATA.phase_sessions['weaponization_probe'] || 0, '#eab308', 'weaponization_probe'],
    ['4. Active Exploit & Webshell Implant', DATA.phase_sessions['exploitation'] || 0, '#f97316', 'exploitation'],
    ['5. C2 / Botnet & Miner Dropper Staging', DATA.phase_sessions['command_and_control'] || 0, '#ef4444', 'command_and_control'],
    ['6. Credential Brute-Force / Takeover', DATA.phase_sessions['credential_access'] || 0, '#a855f7', 'credential_access'],
    ['7. Quarantined Payloads on Disk', DATA.kpis.quarantine_files, '#c084fc', '']
  ];
  const container = document.getElementById('funnel-container');
  container.innerHTML = steps.map(([label, val, col, phaseKey]) => {{
    const pct = Math.min(100, Math.max(3, Math.round((val / totalSess) * 100)));
    const clickAttr = phaseKey ? `onclick="filterByPhase('${{phaseKey}}')" style="cursor:pointer"` : '';
    return `<div class="funnel-step" ${{clickAttr}} title="Click to filter Session Explorer">
      <div class="funnel-fill" style="width:${{pct}}%; background:${{col}};"></div>
      <div class="funnel-content">
        <span><strong style="color:${{col}}">●</strong> ${{esc(label)}}</span>
        <span class="mono"><strong>${{val.toLocaleString()}}</strong> <span style="color:var(--muted);font-size:0.7rem;">(${{((val/totalSess)*100).toFixed(1)}}%)</span></span>
      </div>
    </div>`;
  }}).join('');
}}
renderFunnel();

// 6. ASN & Country Charts with Threat vs All Mode
let asnChartInst = null;
window.setAsnMode = function(mode, btn) {{
  if (btn) {{
    btn.parentElement.querySelectorAll('.btn-toggle').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }}
  const list = mode === 'all' ? DATA.top_asns : DATA.top_asns_threat;
  const cfg = {{
    labels: list.map(x => x[0]),
    datasets: [{{ label: mode === 'all' ? 'All Requests' : 'Active Threat Requests', data: list.map(x => x[1]), backgroundColor: mode === 'all' ? '#38bdf8' : '#f97316' }}]
  }};
  if (asnChartInst) {{ asnChartInst.data = cfg; asnChartInst.update(); return; }}
  asnChartInst = new Chart(document.getElementById('asnChart'), {{
    type: 'bar', data: cfg,
    options: {{ indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ display: false }} }} }}
  }});
}};
setAsnMode('threat');

let countryChartInst = null;
window.setCountryMode = function(mode, btn) {{
  if (btn) {{
    btn.parentElement.querySelectorAll('.btn-toggle').forEach(b => b.classList.remove('active'));
    btn.classList.add('active');
  }}
  const list = mode === 'all' ? DATA.top_countries : DATA.top_countries_threat;
  const cfg = {{
    labels: list.map(x => x[0]),
    datasets: [{{ label: mode === 'all' ? 'All Requests' : 'Active Threat Requests', data: list.map(x => x[1]), backgroundColor: mode === 'all' ? '#818cf8' : '#ef4444' }}]
  }};
  if (countryChartInst) {{ countryChartInst.data = cfg; countryChartInst.update(); return; }}
  countryChartInst = new Chart(document.getElementById('countryChart'), {{
    type: 'bar', data: cfg,
    options: {{ indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ display: false }} }} }}
  }});
}};
setCountryMode('threat');

// 7. Quarantine Forensics Panel, Droppers & SSRF
const qTypeLabels = Object.keys(DATA.quarantine.type_counts || {{}});
if (qTypeLabels.length > 0) {{
  new Chart(document.getElementById('quarantineTypeChart'), {{
    type: 'bar',
    data: {{
      labels: qTypeLabels,
      datasets: [{{
        label: 'Quarantined Files',
        data: qTypeLabels.map(k => DATA.quarantine.type_counts[k]),
        backgroundColor: ['#c084fc','#ef4444','#f97316','#38bdf8','#22c55e','#eab308','#64748b']
      }}]
    }},
    options: {{ indexAxis: 'y', responsive: true, maintainAspectRatio: false, plugins: {{ legend: {{ display: false }} }} }}
  }});
}}

document.getElementById('droppers-tbody').innerHTML = DATA.droppers.map(d => `<tr>
  <td><span class="badge b-crit">${{esc(d.family)}}</span></td>
  <td><strong>${{d.count}}x</strong></td>
  <td>${{d.unique_ips}}</td>
  <td class="mono" style="color:#f8fafc;max-width:240px;overflow:hidden;text-overflow:ellipsis;" title="${{esc(d.url)}}">${{esc(d.url)}}</td>
  <td>${{esc(d.countries)}}</td>
</tr>`).join('');

document.getElementById('ssrf-tbody').innerHTML = DATA.ssrf_probes.map(s => `<tr>
  <td><span class="badge b-high">${{esc(s.probe_type)}}</span></td>
  <td><strong>${{s.count}}x</strong></td>
  <td>${{s.unique_ips}}</td>
  <td class="mono" style="color:#fde047;max-width:240px;overflow:hidden;text-overflow:ellipsis;" title="${{esc(s.url)}}">${{esc(s.url)}}</td>
</tr>`).join('');

document.getElementById('quarantine-tbody').innerHTML = (DATA.quarantine.samples || []).map(s => {{
  const bCls = s.severity === 'crit' ? 'b-crit' : (s.severity === 'high' ? 'b-high' : (s.severity === 'med' ? 'b-purple' : 'b-low'));
  return `<tr>
    <td><span class="badge ${{bCls}}">${{esc(s.artifact_type)}}</span></td>
    <td><span class="badge" style="background:#1f2937;color:#cbd5e1">${{esc(s.capture_source)}}</span></td>
    <td class="mono"><strong>${{esc(s.size_human)}}</strong></td>
    <td><strong>${{s.similar_count}}x</strong></td>
    <td class="mono" style="color:#38bdf8;" title="${{esc(s.sha256)}}">${{esc(s.sha256.slice(0,16))}}…</td>
    <td class="mono">${{esc(s.src_ip)}} <span style="color:var(--muted);font-size:0.71rem">(${{esc(s.country)}})</span></td>
    <td class="mono" style="color:var(--muted);">${{esc(s.mtime)}}</td>
    <td class="mono" style="color:#94a3b8;max-width:340px;overflow:hidden;text-overflow:ellipsis;" title="${{esc(s.preview)}}">${{esc(s.preview)}}</td>
  </tr>`;
}}).join('');

// 8. Exploit Ingress Methods & Folded Templates
document.getElementById('shell-methods-tbody').innerHTML = DATA.ingress_methods.map(m => `<tr>
  <td><span class="badge b-purple">${{esc(m.family)}}</span></td>
  <td title="${{esc(m.desc)}}"><strong style="color:#f8fafc;">${{esc(m.name)}}</strong></td>
  <td><strong style="color:#38bdf8;">${{m.unique_ips}}</strong></td>
  <td>${{m.unique_sessions}}</td>
  <td><strong>${{m.count}}x</strong></td>
  <td class="mono" style="font-size:0.72rem;max-width:210px;overflow:hidden;text-overflow:ellipsis;" title="${{esc(m.sample_ips)}}">${{esc(m.sample_ips)}}</td>
</tr>`).join('');

document.getElementById('templates-tbody').innerHTML = DATA.payload_templates.map(t => `<tr>
  <td><strong>${{t.count}}x</strong></td>
  <td><strong style="color:#38bdf8;">${{t.unique_ips}}</strong></td>
  <td class="mono" style="color:#fca5a5;max-width:290px;overflow:hidden;text-overflow:ellipsis;" title="Sample variants: ${{esc(t.sample_variants)}}">${{esc(t.template)}}</td>
  <td><span class="badge b-low">${{t.variants_count}} variant(s)</span></td>
  <td><span class="badge" style="background:#1f2937;color:#cbd5e1">${{esc(t.category)}}</span></td>
</tr>`).join('');

document.getElementById('shell-attackers-tbody').innerHTML = DATA.shell_sessions.map(s => {{
  const loc = [s.city_name, s.country_code].filter(Boolean).join(', ') || 'Unknown';
  const asn = s.asn ? `AS${{s.asn}} ${{s.as_org.slice(0, 18)}}` : s.as_org;
  const dropperBadge = s.malware_urls ? `<span class="badge b-crit" title="${{esc(s.malware_urls)}}">📦 ${{esc(s.malware_urls.slice(0,32))}}</span>` : '<span style="color:var(--muted)">-</span>';
  return `<tr>
    <td>${{scoreBadge(s.max_threat_score)}}</td>
    <td><strong style="color:${{OBJ_COLORS[s.primary_objective] || '#fff'}}">${{esc(s.primary_objective)}}</strong></td>
    <td class="mono"><strong>${{esc(s.src_ip)}}</strong></td>
    <td>${{esc(loc)}} <span style="color:var(--muted);font-size:0.72rem">(${{esc(asn)}})</span></td>
    <td><span class="badge b-high">${{esc(s.method.slice(0,48))}}</span></td>
    <td class="mono" style="max-width:270px; overflow:hidden; text-overflow:ellipsis; color:#86efac;" title="${{esc(s.commands)}}">${{esc(s.commands)}}</td>
    <td>${{dropperBadge}}</td>
    <td>${{s.event_count}}</td>
    <td class="mono" style="color:var(--muted);">${{esc(s.start_ts.slice(0,19).replace('T',' '))}}</td>
  </tr>`;
}}).join('');

new Chart(document.getElementById('shellMethodChart'), {{
  type: 'bar',
  data: {{
    labels: DATA.ingress_methods.slice(0, 10).map(m => m.name.split('(')[0].trim().slice(0, 28)),
    datasets: [
      {{ label: 'Unique Attacker IPs', data: DATA.ingress_methods.slice(0, 10).map(m => m.unique_ips), backgroundColor: '#38bdf8' }},
      {{ label: 'Total Hits', data: DATA.ingress_methods.slice(0, 10).map(m => m.count), backgroundColor: 'rgba(239, 68, 68, 0.72)' }}
    ]
  }},
  options: {{
    indexAxis: 'y', responsive: true, maintainAspectRatio: false,
    scales: {{ x: {{ type: 'logarithmic', min: 0.8 }} }}
  }}
}});

// 9. True OS Shell Commands Table & Interactive Terminal
document.getElementById('shell-tbody').innerHTML = DATA.shell_commands.map((c, idx) => {{
  let stBadge = '<span class="badge b-good">✅ Virtualized</span>';
  if (c.status.includes('Dropper')) stBadge = '<span class="badge b-purple">📦 Quarantined</span>';
  else if (c.status.includes('Honeytoken')) stBadge = '<span class="badge b-crit">🪤 Honeytoken</span>';
  else if (c.status.includes('Fallback')) stBadge = '<span class="badge b-high">⚠️ AppArmor Denied</span>';

  return `<tr>
    <td><strong>${{c.count}}x</strong></td>
    <td>${{stBadge}}</td>
    <td class="mono" style="max-width:270px;overflow:hidden;text-overflow:ellipsis;" title="${{esc(c.command)}}"><span class="clickable-cmd" onclick="injectTermCmd(${{idx}})">${{esc(c.command)}}</span></td>
    <td><span class="badge" style="background:#1f2937;color:#94a3b8">${{esc(c.category)}}</span></td>
    <td>${{c.unique_ips}}</td>
  </tr>`;
}}).join('');

window.injectTermCmd = function(idx) {{
  const item = DATA.shell_commands[idx];
  if (!item) return;
  const disp = document.getElementById('term-display');
  const outHtml = item.simulated_output ? `<div class="term-out">${{esc(item.simulated_output)}}</div>` : '';
  const noteHtml = item.internal_note ? `<div style="color:#a855f7;font-size:0.72rem;margin-bottom:8px;">// ${{esc(item.internal_note)}}</div>` : '';
  disp.innerHTML += `\\n<span class="term-prompt">www-data@{_HOSTNAME}:/var/www/html$</span> <span class="term-cmd">${{esc(item.command)}}</span>\\n${{outHtml}}${{noteHtml}}`;
  disp.scrollTop = disp.scrollHeight;
}};

document.getElementById('term-in').addEventListener('keydown', function(e) {{
  if (e.key === 'Enter') {{
    const val = this.value.trim();
    if (!val) return;
    this.value = '';
    const disp = document.getElementById('term-display');
    let out = `sh: 1: ${{val.split(' ')[0]}}: Permission denied`;
    const vlow = val.toLowerCase();
    if (vlow === 'id') out = 'uid=33(www-data) gid=33(www-data) groups=33(www-data)';
    else if (vlow === 'whoami') out = 'www-data';
    else if (vlow.startsWith('uname')) out = 'Linux {_HOSTNAME} 6.8.0-48-generic #48-Ubuntu SMP PREEMPT_DYNAMIC Fri Sep 27 14:04:52 UTC 2024 x86_64 x86_64 x86_64 GNU/Linux';
    else if (vlow === 'nproc') out = '64';
    else if (vlow.startsWith('ls')) out = 'total 120\\ndrwxr-xr-x 7 www-data www-data  4096 Oct 22 21:14 .\\n-rw-r--r-- 1 {_STEWARD_USER} www-data   612 Oct 20 18:40 .env.bak\\n-rw-r----- 1 {_STEWARD_USER} www-data  1842 May 19  2019 config_2019.php\\ndrwxr-x--- 2 {_STEWARD_USER} www-data  4096 Oct 20 18:38 wallet_info';
    else if (vlow === 'free') out = '              total        used        free      shared  buff/cache   available\\nMem:      257957900    47120000   184128000     2410000    26709000   208420000';
    else if (vlow === 'pwd') out = '/var/www/html';
    else if (vlow.includes('.env')) out = 'APP_NAME="{_PROJ_TITLE}"\\nDB_HOST=10.104.0.8:5432\\nDB_USERNAME={_STEWARD_USER}\\nDB_PASSWORD={_DB_PASS}\\n{_ENV_API_VAR}={_STATIC_CANARY_EX}';
    else if (vlow === 'cat /etc/passwd') out = 'root:x:0:0:root:/root:/bin/bash\\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\\n{_STEWARD_USER}:x:1000:1000:{_STEWARD_GECOS}:/home/{_STEWARD_USER}:/bin/bash';
    else if (vlow.startsWith('sudo')) out = 'sudo: effective uid is not 0, is /usr/bin/sudo on a file system with the \\'nosuid\\' option set?';

    disp.innerHTML += `\\n<span class="term-prompt">www-data@{_HOSTNAME}:/var/www/html$</span> <span class="term-cmd">${{esc(val)}}</span>\\n<div class="term-out">${{esc(out)}}</div>`;
    disp.scrollTop = disp.scrollHeight;
  }}
}});

// 10. Paginated & Cross-Filtered Session Explorer
let currentPage = 1;
const PAGE_SIZE = 50;
let currentFilteredSessions = [];

function applySessionFilters() {{
  const q = document.getElementById('q-search').value.toLowerCase().trim();
  const obj = document.getElementById('q-obj').value;
  const phase = document.getElementById('q-phase').value;
  const minScore = parseInt(document.getElementById('q-score').value || '0', 10);

  currentFilteredSessions = DATA.sessions.filter(s => {{
    if (obj && s.primary_objective !== obj) return false;
    if (phase && s.peak_phase !== phase) return false;
    if (s.max_threat_score < minScore) return false;
    if (q) {{
      const hay = `${{s.src_ip}} ${{s.as_org}} ${{s.country_name}} ${{s.city_name}} ${{s.actor_fp}} ${{s.commands_run}} ${{s.cves_triggered}} ${{s.malware_urls}} ${{s.top_routes}} ${{s.user_agent}} ${{s.primary_objective}}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }}
    return true;
  }});
  currentPage = 1;
  renderSessionPage();
}}

function renderSessionPage() {{
  const total = currentFilteredSessions.length;
  const totalPages = Math.max(1, Math.ceil(total / PAGE_SIZE));
  if (currentPage > totalPages) currentPage = totalPages;
  if (currentPage < 1) currentPage = 1;

  const startIdx = (currentPage - 1) * PAGE_SIZE;
  const slice = currentFilteredSessions.slice(startIdx, startIdx + PAGE_SIZE);

  document.getElementById('sess-count').textContent = `Showing ${{slice.length ? startIdx + 1 : 0}}–${{startIdx + slice.length}} of ${{total.toLocaleString()}} filtered sessions (${{DATA.kpis.total_sessions.toLocaleString()}} total in DB)`;
  document.getElementById('page-indicator').textContent = `Page ${{currentPage}} / ${{totalPages}}`;

  document.getElementById('sess-tbody').innerHTML = slice.map(s => {{
    const loc = [s.city_name, s.country_code].filter(Boolean).join(', ') || 'Unknown';
    const asn = s.asn ? `AS${{s.asn}} ${{s.as_org.slice(0,22)}}` : s.as_org;
    const artifacts = [s.cves_triggered, s.commands_run, s.malware_urls].filter(Boolean).join(' • ');
    return `<tr>
      <td>${{scoreBadge(s.max_threat_score)}}</td>
      <td><strong style="color:${{OBJ_COLORS[s.primary_objective] || '#fff'}}">${{esc(s.primary_objective)}}</strong></td>
      <td><span class="mono">${{esc(s.peak_phase)}}</span></td>
      <td class="mono">${{esc(s.src_ip)}}</td>
      <td>${{esc(loc)}} <span style="color:var(--muted);font-size:0.73rem">(${{esc(asn)}})</span></td>
      <td class="mono">${{esc(s.actor_fp)}}</td>
      <td>${{s.event_count}}</td>
      <td>${{s.duration_s}}s</td>
      <td class="mono" style="font-size:0.71rem">${{esc(s.kill_chain_path)}}</td>
      <td class="mono" style="font-size:0.71rem">${{esc(s.top_routes)}}</td>
      <td class="mono" style="color:#fca5a5;max-width:290px;overflow:hidden;text-overflow:ellipsis" title="${{esc(artifacts)}}">${{esc(artifacts || '-')}}</td>
      <td class="mono" style="color:var(--muted)">${{esc(s.start_ts.slice(0,19).replace('T',' '))}}</td>
    </tr>`;
  }}).join('');
}}

window.changePage = function(delta) {{
  currentPage += delta;
  renderSessionPage();
}};

window.filterByObjective = function(obj) {{
  document.getElementById('q-obj').value = obj;
  applySessionFilters();
  document.getElementById('q-obj').scrollIntoView({{ behavior: 'smooth', block: 'center' }});
}};

window.filterByPhase = function(phase) {{
  document.getElementById('q-phase').value = phase;
  applySessionFilters();
  document.getElementById('q-phase').scrollIntoView({{ behavior: 'smooth', block: 'center' }});
}};

window.resetSessionFilters = function() {{
  document.getElementById('q-search').value = '';
  document.getElementById('q-obj').value = '';
  document.getElementById('q-phase').value = '';
  document.getElementById('q-score').value = '0';
  applySessionFilters();
}};

['q-search','q-obj','q-phase','q-score'].forEach(id => {{
  document.getElementById(id).addEventListener('input', applySessionFilters);
  document.getElementById(id).addEventListener('change', applySessionFilters);
}});
applySessionFilters();

// 11. Actor Profiles Table
document.getElementById('actor-tbody').innerHTML = DATA.actors.map(a => `<tr>
  <td class="mono">${{esc(a.actor_fp)}}</td>
  <td>${{scoreBadge(a.max_threat_score)}}</td>
  <td><strong style="color:${{OBJ_COLORS[a.primary_objective] || '#fff'}}">${{esc(a.primary_objective)}}</strong></td>
  <td><strong>${{a.unique_ips}}</strong></td>
  <td>${{a.session_count}}</td>
  <td>${{a.total_events}}</td>
  <td>${{esc(a.countries || '-')}}</td>
  <td class="mono" style="max-width:220px;overflow:hidden;text-overflow:ellipsis" title="${{esc(a.ip_list)}}">${{esc(a.ip_list)}}</td>
  <td class="mono" style="max-width:300px;overflow:hidden;text-overflow:ellipsis;color:var(--muted)" title="${{esc(a.sample_ua)}}">${{esc(a.sample_ua)}}</td>
</tr>`).join('');
</script>
</body>
</html>
"""
    with open(OUT_HTML, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"Generated interactive dashboard v3.2: {OUT_HTML} ({os.path.getsize(OUT_HTML) / 1024:.1f} KB)")


def build_dashboard_from_local_html(
    html_path: str = None,
    dossier_path: str = None,
    quarantine_dir: str = None,
    out_html_path: str = None,
    attribution_rollup_path: str = None,
) -> str:
    """
    Snapshot build mode (--from-local-html): extracts embedded data from local
    honeypot-dashboard.html, enriches via dashboard_data_v5.build_v5_payload,
    renders dashboard_template_v5.render_html_v5, and writes honeypot-dashboard.html.
    """
    import sys
    ops_dir = os.path.dirname(os.path.abspath(__file__))
    if ops_dir not in sys.path:
        sys.path.insert(0, ops_dir)

    from dashboard_data_v5 import extract_embedded_data_from_html, build_v5_payload
    from dashboard_template_v5 import render_html_v5

    repo_root = os.path.abspath(os.path.join(ops_dir, ".."))
    workspace_root = os.path.abspath(os.path.join(repo_root, ".."))
    html_path = html_path or os.path.join(workspace_root, "honeypot-dashboard.html")
    dossier_path = dossier_path or os.path.join(repo_root, "logging", "private", "actor_dossiers.json")
    quarantine_dir = quarantine_dir or os.path.join(repo_root, "quarantine")
    out_html_path = out_html_path or html_path
    attribution_rollup_path = attribution_rollup_path or os.path.join(repo_root, "logging", "private", "attribution_rollup.json")

    raw_data = extract_embedded_data_from_html(html_path)
    local_digest_path = os.path.join(repo_root, "logs", "visitor_digests.json")
    if os.path.isfile(local_digest_path):
        try:
            with open(local_digest_path, "r", encoding="utf-8") as df:
                raw_data["visitor_digest"] = json.load(df)
        except Exception:
            pass
    v5_payload = build_v5_payload(
        raw_data,
        dossier_path,
        quarantine_dir,
        attribution_rollup_path=attribution_rollup_path,
    )
    rendered_html = render_html_v5(v5_payload)

    with open(out_html_path, "w", encoding="utf-8") as fp:
        fp.write(rendered_html)

    size_kb = os.path.getsize(out_html_path) / 1024.0
    print(f"Generated interactive dashboard v5.1: {out_html_path} ({size_kb:.1f} KB)")
    return out_html_path


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description="Build Honeypot Threat Intelligence Dashboard")
    parser.add_argument(
        "--from-local-html",
        action="store_true",
        help="Build v5.0 dashboard from local honeypot-dashboard.html + actor_dossiers.json snapshot",
    )
    parser.add_argument("--html-path", default=None, help="Input/Output local HTML path")
    args = parser.parse_args()
    if args.from_local_html:
        build_dashboard_from_local_html(html_path=args.html_path, out_html_path=args.html_path)
    else:
        build_dashboard()
