#!/usr/bin/env python3
"""
Visitor Journey Digest, Shibboleth/Canary Tracker & Log Trimmer (`dashboard/visitor_digest.py`)
===============================================================================================
Runs automatically whenever logs/dashboards are built or fetched to:
1. Classify all external visitors into 6 empirical behavioral buckets (excluding loopback/RFC1918
   test traffic from external counts while preserving optional local verification journeys for UI review).
2. Extract full chronological turn-by-turn routes for high-signal visitors:
   - Shibboleth privilege-gate solvers & attempts (how they arrived, solve timing, post-solve actions)
   - Autonomous AI / MCP agents & LLM gateway probes
   - Canary key replays (HMAC `origin:<sid>` & static tokens) + adversary canary verification probes
   - Quarantine payload depositors (with direct local `file:///` links & inline previews)
   - Multi-step interactive / scripted shell sessions
3. Trim & explain bulky/repetitive log noise (100 KB padding runs, multipart boundaries, raw TCP
   HTTP header echoes, SOAP/OGNL/iconv chains, and consecutive identical request bursts).

Strictly uses neutral academic and engineering terminology throughout.
"""
import datetime as dt
import glob
import ipaddress
import json
import os
import re
import urllib.parse
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Tuple


DEFAULT_LOCAL_QUARANTINE_URI_BASE = "file:///C:/Users/user/workspace/honeypot/quarantine"

_REPEAT_CHAR_RE = re.compile(r"(.)\1{23,}", re.DOTALL)
_PRIVESC_MS_RE = re.compile(r"privesc_seed_to_solve_ms:(\d+)")


def is_public_external_ip(ip_str: str, as_org: str = "") -> bool:
    """Returns True strictly for routable public IPs (excludes loopback, RFC1918/Docker bridge, LOCAL_INTERNAL)."""
    if str(as_org or "").upper() == "LOCAL_INTERNAL":
        return False
    try:
        ip_obj = ipaddress.ip_address(str(ip_str or "").strip())
        return (
            ip_obj.is_global
            and not ip_obj.is_private
            and not ip_obj.is_loopback
            and not ip_obj.is_reserved
            and not ip_obj.is_link_local
        )
    except Exception:
        return False


def _parse_utc(ts_str: str) -> Optional[dt.datetime]:
    if not ts_str or not isinstance(ts_str, str):
        return None
    s = ts_str.strip().replace("Z", "+00:00")
    try:
        d = dt.datetime.fromisoformat(s)
        if d.tzinfo is None:
            d = d.replace(tzinfo=dt.timezone.utc)
        return d.astimezone(dt.timezone.utc)
    except Exception:
        return None


def _human_bytes(n: int) -> str:
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KB"
    return f"{n / (1024.0 * 1024.0):.2f} MB"


def _compress_repeated_runs(text: str) -> Tuple[str, int]:
    """Collapses any run of >=24 identical characters into `<char>x<N>`."""
    trimmed_chars = 0

    def _repl(m: re.Match) -> str:
        nonlocal trimmed_chars
        ch = m.group(1)
        run_len = len(m.group(0))
        trimmed_chars += run_len
        disp = "\\n" if ch == "\n" else ("\\r" if ch == "\r" else ("SPACE" if ch == " " else ch))
        return f"[{disp}×{run_len} padding trimmed]"

    return _REPEAT_CHAR_RE.sub(_repl, text), trimmed_chars


def trim_and_explain_payload(ev: Dict[str, Any]) -> Dict[str, str]:
    """
    Trims consistently large or repetitive URI / POST body sections for visual clarity
    and generates a plain-English `explanation` of what the payload is doing.
    """
    method = str(ev.get("method") or "GET")
    uri_raw = str(ev.get("uri") or "/")
    uri_dec = urllib.parse.unquote_plus(uri_raw)
    rc = str(ev.get("route_class") or "other")
    body_raw = str(ev.get("post_body") or "")
    body_len = int(ev.get("body_len") or len(body_raw))
    cmd_text = str(ev.get("cmd_text") or "").strip()
    ctype = str(ev.get("content_type") or "")
    notes: List[str] = []

    # 1. Strip duplicated raw HTTP request headers captured inside TCP port traps
    working_body = body_raw
    if rc.startswith("port_trap_") and working_body.startswith(("GET ", "POST ", "PUT ", "HEAD ", "OPTIONS ")):
        sep = "\r\n\r\n" if "\r\n\r\n" in working_body else ("\n\n" if "\n\n" in working_body else "")
        if sep:
            hdr_part, inner = working_body.split(sep, 1)
            first_line = hdr_part.splitlines()[0].strip()
            cookie_note = ""
            if "rememberMe=" in hdr_part:
                cookie_note = " + Apache Shiro rememberMe cookie probe"
            elif "() {" in hdr_part:
                cookie_note = " + Shellshock header probe"
            notes.append(f"Trimmed {len(hdr_part)} B of echoed TCP HTTP headers ({first_line}{cookie_note})")
            working_body = inner.strip()
        else:
            first_line = working_body.splitlines()[0].strip()
            notes.append(f"Raw TCP HTTP banner probe ({first_line})")
            working_body = ""

    # 2. Compress character-flood / OOM / WAF padding
    working_body, pad_cnt = _compress_repeated_runs(working_body)
    if pad_cnt > 0:
        notes.append(f"Collapsed {pad_cnt:,} B of repeated padding characters")

    # 3. Handle structured AI / MCP JSON payloads
    stripped = working_body.lstrip()
    if stripped.startswith("{") and (
        rc in ("ai_cluster_lure", "mcp_lure")
        or "/v1/" in uri_raw
        or "/api/" in uri_raw
        or '"jsonrpc"' in stripped
        or '"messages"' in stripped
    ):
        try:
            j = json.loads(stripped)
            if isinstance(j, dict):
                if "jsonrpc" in j:
                    rpc_m = str(j.get("method") or "unknown")
                    cinfo = j.get("params", {}).get("clientInfo", {}) if isinstance(j.get("params"), dict) else {}
                    cname = f"{cinfo.get('name')}/{cinfo.get('version')}" if isinstance(cinfo, dict) and cinfo.get("name") else ""
                    notes.append(
                        f"MCP JSON-RPC 2.0 `{rpc_m}` call"
                        + (f" from client `{cname}`" if cname else "")
                    )
                elif "messages" in j or "model" in j:
                    mdl = str(j.get("model") or "unspecified")
                    msgs = j.get("messages") if isinstance(j.get("messages"), list) else []
                    tools = j.get("tools") or j.get("functions") or []
                    t_names = []
                    if isinstance(tools, list):
                        for t in tools[:4]:
                            if isinstance(t, dict):
                                fn = t.get("function", {}).get("name") or t.get("name")
                                if fn:
                                    t_names.append(str(fn))
                    prompt_preview = ""
                    if msgs and isinstance(msgs[-1], dict):
                        prompt_preview = str(msgs[-1].get("content") or "")[:90]
                    notes.append(
                        f"LLM Inference call (model=`{mdl}`, {len(msgs)} msg(s)"
                        + (f", tools={t_names}" if t_names else "")
                        + (f', prompt="{prompt_preview}"' if prompt_preview else "")
                        + ")"
                    )
        except Exception:
            if body_len > 2048:
                notes.append(f"Large JSON payload ({_human_bytes(body_len)} total; full body saved in quarantine)")

    # 4. Multipart / React Flight / Upload Progress sprays
    if "multipart/form-data" in ctype.lower() or "Content-Disposition:" in working_body or "WebKitFormBoundary" in working_body:
        disp_cnt = working_body.count("Content-Disposition:")
        fields = re.findall(r'name=["\']?([^"\';\r\n]+)["\']?', working_body)[:5]
        files = re.findall(r'filename=["\']?([^"\';\r\n]+)["\']?', working_body)[:3]
        if rc == "rsc_flight_sim" or "Next-Action" in str(ev.get("headers_raw") or "") or "${res}" in working_body or "NEXT_REDIRECT" in working_body:
            notes.append(
                f"React Server Components (Flight) multipart canary probe ({_human_bytes(body_len)}, {max(1, disp_cnt)} part(s))"
            )
        elif "PHP_SESSION_UPLOAD_PROGRESS" in working_body or ev.get("upload_progress"):
            notes.append(
                f"PHP session.upload_progress multipart state-priming payload ({_human_bytes(body_len)}, {max(1, disp_cnt)} part(s))"
            )
        else:
            notes.append(
                f"Multipart upload ({_human_bytes(body_len)}, {max(1, disp_cnt)} part(s)"
                + (f", files={files}" if files else "")
                + (f", fields={fields[:3]}" if fields else "")
                + ")"
            )
        # Keep only compact non-boundary lines for preview
        clean_lines = []
        for ln in working_body.splitlines():
            ln_s = ln.strip()
            if not ln_s or ln_s.startswith("--") or ln_s.lower().startswith("content-disposition:") or ln_s.lower().startswith("content-type:"):
                continue
            clean_lines.append(ln_s)
        working_body = " | ".join(clean_lines)[:220]

    # 5. SOAP / XML / OGNL / iconv filter chains
    comb_dec = urllib.parse.unquote_plus(working_body)
    if "<SOAP-ENV" in comb_dec or "<sorted-set>" in comb_dec or "java.beans.EventHandler" in comb_dec:
        notes.append(f"XML/SOAP Java deserialization template ({_human_bytes(body_len)}); boilerplate XML trimmed")
        working_body = re.sub(r"\s+", " ", comb_dec)[:180]
    elif "OgnlContext" in uri_dec or "ProcessBuilder" in comb_dec or "ServletActionContext" in uri_dec:
        notes.append("Apache Struts2 OGNL expression wrapper decoded & trimmed")
        working_body = comb_dec[:180]
    elif "convert.iconv" in uri_dec or "convert.iconv" in comb_dec:
        hops = (uri_dec + comb_dec).count("convert.iconv")
        notes.append(f"glibc iconv charset filter chain ({hops} conversion hop(s) trimmed)")
        working_body = comb_dec[:160]

    # Clean URI display (decode & trim huge query strings)
    uri_disp = uri_raw
    if len(uri_raw) > 140:
        uri_disp = uri_dec[:135] + f"... [+{len(uri_raw) - 135} B URI trimmed]"
        if not notes:
            notes.append(f"URL-decoded & trimmed {len(uri_raw)} B query string")

    # Clean body display
    body_disp = re.sub(r"\s+", " ", working_body).strip()
    if len(body_disp) > 220:
        body_disp = body_disp[:215] + f"... [{_human_bytes(body_len)} total]"

    return {
        "uri_display": f"{method} {uri_disp}",
        "cmd_display": cmd_text[:200] if cmd_text else "",
        "body_display": body_disp,
        "explanation": " • ".join(notes),
    }


def describe_server_response(ev: Dict[str, Any]) -> str:
    """Concise analyst description of what the honeypot returned to the visitor on this step."""
    status = int(ev.get("status") or 200)
    rc = str(ev.get("route_class") or "other")
    shib = str(ev.get("shibboleth_stage") or "none")
    bytes_out = int(ev.get("bytes_out") or 0)

    if status == 426 or rc == "http_notice":
        return "426 Upgrade Required (HTML notice redirecting cleartext HTTP -> HTTPS)"
    if rc in ("ai_cluster_lure", "mcp_lure"):
        if status == 402:
            return "402 Payment Required (`supporter_quota_exhausted` on replayed canary key -> `/usercabinet`)"
        if status == 401:
            ab = str(ev.get("ab_cohort") or "")
            cue = " + `/api/openapi.yaml` spec cue" if "api:B" in ab else ""
            return f"401 Unauthorized (`api_key_required` -> `/usercabinet`{cue})"
        if status == 405:
            return "405 Method Not Allowed (`Allow: POST, OPTIONS`)"
        if status == 200:
            return f"200 OK JSON health/status ({bytes_out} B)"
    if rc == "openapi_lure":
        return f"200 OK OpenAPI 3.1 YAML specification ({_human_bytes(bytes_out)})"
    if rc in ("ai_plugin_manifest", "mcp_manifest"):
        return f"200 OK Agent Discovery Manifest JSON ({bytes_out} B)"
    if rc in ("user_cabinet", "register", "login", "donate"):
        return f"{status} Supporter Portal HTML ({_human_bytes(bytes_out)}, gated registration notice)"
    if rc in ("shell_emulator", "shell_emulator_v3", "shell_emulator_v4"):
        if shib == "solved":
            return f"200 VFS Root Vault Unlocked (`shibboleth=solved`, {_human_bytes(bytes_out)} stdout)"
        if shib == "attempted":
            return f"200 VFS Privilege Gate Challenge/Attempt (`shibboleth=attempted`, {bytes_out} B)"
        if shib == "discovered":
            return f"200 VFS Shell stdout (discovered privilege binary, {bytes_out} B)"
        return f"200 Emulated Ubuntu 24.04 VFS stdout ({bytes_out} B)"
    if rc == "oom_sim":
        return "500 Zend Engine Fatal OOM Simulation (worker state primed)"
    if rc == "rsc_flight_sim":
        return f"200 React Flight Canary Echo Simulation ({bytes_out} B)"
    if rc == "canary_solver":
        return f"{status} Dynamic Canary Verification Echo ({bytes_out} B)"
    if rc in ("lure_env", "lure_git", "lure_trap"):
        return f"{status} Decoy Lure Response ({bytes_out} B)"
    if rc.startswith("port_trap_"):
        port = rc.split("_")[-1]
        return f"TCP :{port} Stateful Protocol Decoy Banner/Reply ({bytes_out} B)"
    if status == 403:
        return "403 Forbidden (Apache standard error)"
    if status == 404:
        return "404 Not Found"
    return f"HTTP {status} ({rc}, {_human_bytes(bytes_out)})"


def _index_quarantine_files(
    quarantine_dir: str,
    local_uri_base: str = DEFAULT_LOCAL_QUARANTINE_URI_BASE,
) -> Dict[str, List[Dict[str, Any]]]:
    """Indexes quarantine files by 64-hex SHA-256 prefix with size, type, preview, and clickable local URI."""
    by_sha: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    if not quarantine_dir or not os.path.isdir(quarantine_dir):
        return by_sha

    base_uri = local_uri_base.rstrip("/")
    for fn in sorted(os.listdir(quarantine_dir)):
        fp = os.path.join(quarantine_dir, fn)
        if not os.path.isfile(fp) or "." not in fn:
            continue
        sha_part, suffix = fn.split(".", 1)
        if len(sha_part) != 64:
            continue
        sha_low = sha_part.lower()
        try:
            sz = os.path.getsize(fp)
            with open(fp, "rb") as f:
                head = f.read(512)
        except Exception:
            continue

        if head.startswith(b"\x7fELF"):
            atype = "ELF Binary"
            prev = f"ELF header ({_human_bytes(sz)})"
        elif head.startswith(b"\x1f\x8b"):
            atype = "Gzip Archive"
            prev = f"Gzip compressed archive ({_human_bytes(sz)})"
        elif suffix == "agent_json.sample":
            atype = "Agent / MCP JSON Capture"
            txt, _ = _compress_repeated_runs(head.decode("utf-8", errors="replace"))
            prev = re.sub(r"\s+", " ", txt).strip()[:220]
        elif suffix == "multipart.sample":
            atype = "Multipart Trigger Capture"
            txt, _ = _compress_repeated_runs(head.decode("utf-8", errors="replace"))
            prev = re.sub(r"\s+", " ", txt).strip()[:220]
        else:
            atype = "Uploaded Script / Sample"
            txt, _ = _compress_repeated_runs(head.decode("utf-8", errors="replace"))
            prev = re.sub(r"\s+", " ", txt).strip()[:220]

        by_sha[sha_low].append(
            {
                "filename": fn,
                "sha256": sha_low,
                "suffix": suffix,
                "size_bytes": sz,
                "size_human": _human_bytes(sz),
                "artifact_type": atype,
                "preview": prev,
                "local_uri": f"{base_uri}/{fn}",
            }
        )
    return by_sha


def _fold_consecutive_steps(raw_steps: List[Dict[str, Any]], max_steps: int = 45) -> Tuple[List[Dict[str, Any]], int]:
    """
    Folds consecutive identical burst probes (same method+route_class+status+cmd+uri_stem)
    so 600-request scanner bursts don't drown out the meaningful state transitions.
    """
    if not raw_steps:
        return [], 0

    folded: List[Dict[str, Any]] = []
    collapsed_total = 0

    for st in raw_steps:
        uri_disp = st["uri_display"]
        # Group key: fold identical burst requests unless shibboleth/canary/quarantine changed
        sig = (
            st["route_class"],
            st["status"],
            st["cmd_display"],
            st["shibboleth_stage"],
            st["canary_hit"],
            st["canary_token_id"],
            bool(st["quarantine_files"]),
            uri_disp[:36] if st["route_class"] in ("lure_git", "lure_env", "not_found", "http_notice", "rsc_flight_sim") else uri_disp,
        )
        if (
            folded
            and folded[-1].get("_sig") == sig
            and st["shibboleth_stage"] == "none"
            and not st["canary_token_id"]
            and not st["quarantine_files"]
        ):
            prev = folded[-1]
            prev["repeat_count"] = int(prev.get("repeat_count", 1)) + 1
            prev["end_offset_s"] = st["offset_s"]
            if uri_disp not in prev["_sample_uris"] and len(prev["_sample_uris"]) < 3:
                prev["_sample_uris"].append(uri_disp)
            collapsed_total += 1
        else:
            item = dict(st)
            item["_sig"] = sig
            item["repeat_count"] = 1
            item["end_offset_s"] = st["offset_s"]
            item["_sample_uris"] = [uri_disp]
            folded.append(item)

    for item in folded:
        rcnt = int(item.get("repeat_count", 1))
        if rcnt > 1:
            span = round(max(0.0, float(item["end_offset_s"]) - float(item["offset_s"])), 1)
            extra_uris = item["_sample_uris"][1:]
            more_txt = f" (e.g. {', '.join(extra_uris)})" if extra_uris else ""
            burst_note = f"Burst folded: ×{rcnt} similar `{item['route_class']}` requests over {span}s{more_txt}"
            item["explanation"] = f"{burst_note} • {item['explanation']}" if item["explanation"] else burst_note
        item.pop("_sig", None)
        item.pop("_sample_uris", None)

    if len(folded) > max_steps:
        omitted = len(folded) - max_steps
        head = folded[: max_steps - 8]
        tail = folded[-8:]
        head.append(
            {
                "step_num": head[-1]["step_num"] + 1,
                "ts": head[-1]["ts"],
                "offset_s": head[-1]["end_offset_s"],
                "end_offset_s": tail[0]["offset_s"],
                "delta_ms": -1,
                "route_class": "summary_marker",
                "status": 0,
                "uri_display": f"... [{omitted} intermediate steps omitted for visual clarity] ...",
                "cmd_display": "",
                "body_display": "",
                "explanation": "Intermediate repetitive probing steps trimmed; entry and final actions preserved intact.",
                "server_response": "",
                "shibboleth_stage": "none",
                "canary_hit": False,
                "canary_token_id": "",
                "agent_signals": "",
                "quarantine_files": [],
                "repeat_count": omitted,
            }
        )
        folded = head + tail

    return folded, collapsed_total


def build_visitor_digest_bundle(
    events: List[Dict[str, Any]],
    quarantine_dir: str = "/opt/honeypot/logs/quarantine",
    local_quarantine_uri_base: str = DEFAULT_LOCAL_QUARANTINE_URI_BASE,
) -> Dict[str, Any]:
    """
    Builds the complete Visitor Journey, Bucket Breakdown, Shibboleth Solver Log,
    Canary Activity Log, and Quarantine-Linked Session Digest.
    """
    q_index = _index_quarantine_files(quarantine_dir, local_quarantine_uri_base)

    sessions_raw: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for ev in events:
        sid = str(ev.get("session_id") or "").strip()
        if sid:
            sessions_raw[sid].append(ev)

    bucket_meta = [
        {
            "id": "shibboleth_solver",
            "label": "Shibboleth Gate Solvers & Attempts",
            "desc": "Visitors who discovered, attempted, or solved the VFS privilege verification challenge.",
            "count_external": 0,
            "count_internal_test": 0,
        },
        {
            "id": "ai_mcp_agent",
            "label": "AI / MCP Agents & LLM Probes",
            "desc": "Visitors hitting /v1/chat, /api/mcp, OpenAPI/MCP manifests, .claude configs, or autonomous pivots.",
            "count_external": 0,
            "count_internal_test": 0,
        },
        {
            "id": "canary_activity",
            "label": "Canary Key & Verification Activity",
            "desc": "Cross-IP canary key replays (402), decoy .git/.env canary pulls, and inbound echo/math canaries.",
            "count_external": 0,
            "count_internal_test": 0,
        },
        {
            "id": "quarantine_depositor",
            "label": "Quarantine Payload Depositors",
            "desc": "Visitors whose uploads, multipart triggers, or JSON bodies were preserved on disk in quarantine/.",
            "count_external": 0,
            "count_internal_test": 0,
        },
        {
            "id": "shell_operator",
            "label": "Interactive & Scripted Shell Visitors",
            "desc": "Visitors executing OS commands inside the emulated Ubuntu 24.04 VFS shell.",
            "count_external": 0,
            "count_internal_test": 0,
        },
        {
            "id": "scanner_and_bounced",
            "label": "Commodity Scanners & HTTP-426 Bounces",
            "desc": "Rigid single-pass wordlist sweeps, TCP banner checks, and cleartext Port-80 bounces.",
            "count_external": 0,
            "count_internal_test": 0,
        },
    ]
    b_map = {b["id"]: b for b in bucket_meta}

    journeys_external: List[Dict[str, Any]] = []
    journeys_internal: List[Dict[str, Any]] = []
    canary_ledger: List[Dict[str, Any]] = []

    shib_rank = {"none": 0, "discovered": 1, "attempted": 2, "solved": 3}

    for sid, evs in sessions_raw.items():
        evs.sort(key=lambda x: (str(x.get("ts") or ""), int(x.get("step_num") or 0)))
        first = evs[0]
        ip = str(first.get("src_ip") or "0.0.0.0")
        as_org = str(first.get("as_org") or "")
        is_ext = is_public_external_ip(ip, as_org)

        t0 = _parse_utc(str(first.get("ts") or ""))
        t_end = _parse_utc(str(evs[-1].get("ts") or ""))
        dur_s = round(max(0.0, (t_end - t0).total_seconds()), 1) if (t0 and t_end) else float(evs[-1].get("session_dur_s") or 0)

        rset = {str(x.get("route_class") or "other") for x in evs}
        ac_set = {str(x.get("actor_class") or "unobserved") for x in evs if x.get("actor_class")}
        asigs: List[str] = []
        for x in evs:
            for sg in str(x.get("agent_signals") or "").split(","):
                sg = sg.strip()
                if sg and sg not in asigs:
                    asigs.append(sg)

        best_shib = "none"
        t_shib_disc: Optional[dt.datetime] = None
        t_shib_solve: Optional[dt.datetime] = None
        solve_idx: Optional[int] = None
        disc_idx: Optional[int] = None
        seed_to_solve_ms: Optional[int] = None

        for sg in asigs:
            m_ms = _PRIVESC_MS_RE.match(sg)
            if m_ms:
                seed_to_solve_ms = int(m_ms.group(1))

        sess_q_files: Dict[str, Dict[str, Any]] = {}
        canary_types: List[str] = []
        canary_tokens: List[str] = []
        canary_hits_cnt = 0
        cmds_unique: List[str] = []

        for idx, x in enumerate(evs):
            st_shib = str(x.get("shibboleth_stage") or "none")
            if shib_rank.get(st_shib, 0) > shib_rank.get(best_shib, 0):
                best_shib = st_shib
            if st_shib in ("discovered", "attempted", "solved") and t_shib_disc is None:
                t_shib_disc = _parse_utc(str(x.get("ts") or ""))
                disc_idx = idx
            if st_shib == "solved" and t_shib_solve is None:
                t_shib_solve = _parse_utc(str(x.get("ts") or ""))
                solve_idx = idx

            ct = str(x.get("cmd_text") or "").strip()
            if ct and ct not in cmds_unique:
                cmds_unique.append(ct)

            # Match quarantine files for this event
            for sha_field in (str(x.get("upload_sha256") or ""), str(x.get("body_sha256") or "")):
                for sha in sha_field.split(","):
                    sha_clean = sha.strip().lower()
                    if len(sha_clean) == 64 and sha_clean in q_index:
                        for qf in q_index[sha_clean]:
                            sess_q_files[qf["filename"]] = qf

            # Classify canary behavior
            c_tok = str(x.get("canary_token_id") or "").strip()
            c_hit = bool(x.get("canary_hit")) or bool(c_tok) or str(x.get("route_class") or "") == "canary_solver"
            if c_hit:
                canary_hits_cnt += 1
                rc_x = str(x.get("route_class") or "")
                uri_x = str(x.get("uri") or "")
                if c_tok or "canary_key_replay" in str(x.get("agent_signals") or ""):
                    ctype_lbl = "tier3_hmac_key_replay"
                    if c_tok and c_tok not in canary_tokens:
                        canary_tokens.append(c_tok)
                elif rc_x == "lure_git" or "migration-2026" in uri_x:
                    ctype_lbl = "git_branch_canary_pull"
                elif rc_x in ("lure_env", "port_trap_7777", "port_trap_3000"):
                    ctype_lbl = "decoy_secret_canary_hit"
                elif rc_x == "rsc_flight_sim":
                    ctype_lbl = "rsc_flight_echo_canary"
                elif rc_x == "canary_solver":
                    ctype_lbl = "dynamic_upload_echo_canary"
                else:
                    ctype_lbl = "probe_canary_marker"
                if ctype_lbl not in canary_types:
                    canary_types.append(ctype_lbl)

                if is_ext and len(canary_ledger) < 120 and (
                    ctype_lbl != "rsc_flight_echo_canary" or sum(1 for c in canary_ledger if c["canary_type"] == "rsc_flight_echo_canary") < 25
                ):
                    canary_ledger.append(
                        {
                            "ts": str(x.get("ts") or ""),
                            "session_id": sid,
                            "src_ip": ip,
                            "country_code": str(first.get("country_code") or "UNK"),
                            "route_class": rc_x,
                            "canary_type": ctype_lbl,
                            "canary_token_id": c_tok or "—",
                            "uri": uri_x[:100],
                            "status": int(x.get("status") or 200),
                        }
                    )

        is_ai = (
            "autonomous_agent" in ac_set
            or bool(asigs)
            or bool(rset & {"ai_cluster_lure", "mcp_lure", "openapi_lure", "ai_plugin_manifest", "mcp_manifest"})
        )
        has_q = len(sess_q_files) > 0
        has_shell = bool(cmds_unique) or bool(rset & {"shell_emulator", "shell_emulator_v3", "shell_emulator_v4"})

        # Primary bucket assignment
        if best_shib != "none":
            primary_bucket = "shibboleth_solver"
        elif is_ai:
            primary_bucket = "ai_mcp_agent"
        elif canary_hits_cnt > 0:
            primary_bucket = "canary_activity"
        elif has_q:
            primary_bucket = "quarantine_depositor"
        elif has_shell:
            primary_bucket = "shell_operator"
        else:
            primary_bucket = "scanner_and_bounced"

        if is_ext:
            b_map[primary_bucket]["count_external"] += 1
        else:
            b_map[primary_bucket]["count_internal_test"] += 1

        # Decide whether to build full step-by-step interactive journey for this session
        keep_full = (
            best_shib != "none"
            or is_ai
            or "human_operator" in ac_set
            or has_q
            or (canary_hits_cnt > 0 and ("tier3_hmac_key_replay" in canary_types or "git_branch_canary_pull" in canary_types or "dynamic_upload_echo_canary" in canary_types or len(evs) >= 3))
            or (has_shell and (len(cmds_unique) >= 2 or len(evs) >= 4))
        )
        if not keep_full:
            continue

        # Build step-by-step chronological log with payload trimming
        raw_steps: List[Dict[str, Any]] = []
        for idx, x in enumerate(evs):
            tx = _parse_utc(str(x.get("ts") or ""))
            offset_s = round(max(0.0, (tx - t0).total_seconds()), 2) if (tx and t0) else 0.0
            trimmed = trim_and_explain_payload(x)

            ev_q_names: List[str] = []
            for sha_field in (str(x.get("upload_sha256") or ""), str(x.get("body_sha256") or "")):
                for sha in sha_field.split(","):
                    sc = sha.strip().lower()
                    if len(sc) == 64 and sc in q_index:
                        for qf in q_index[sc]:
                            if qf["filename"] not in ev_q_names:
                                ev_q_names.append(qf["filename"])

            raw_steps.append(
                {
                    "step_num": idx + 1,
                    "ts": str(x.get("ts") or ""),
                    "offset_s": offset_s,
                    "delta_ms": int(x.get("inter_req_ms") if x.get("inter_req_ms") is not None else -1),
                    "route_class": str(x.get("route_class") or "other"),
                    "status": int(x.get("status") or 200),
                    "uri_display": trimmed["uri_display"],
                    "cmd_display": trimmed["cmd_display"],
                    "body_display": trimmed["body_display"],
                    "explanation": trimmed["explanation"],
                    "server_response": describe_server_response(x),
                    "shibboleth_stage": str(x.get("shibboleth_stage") or "none"),
                    "canary_hit": bool(x.get("canary_hit")),
                    "canary_token_id": str(x.get("canary_token_id") or ""),
                    "agent_signals": str(x.get("agent_signals") or ""),
                    "quarantine_files": ev_q_names,
                }
            )

        folded_steps, collapsed_cnt = _fold_consecutive_steps(raw_steps)

        # Compute pre-entry / shibboleth / post-solve narrative
        entry_routes = []
        for x in evs[:6]:
            rc_x = str(x.get("route_class") or "other")
            if rc_x not in entry_routes:
                entry_routes.append(rc_x)
        how_got_there = " -> ".join(entry_routes[:4])

        sec_to_disc = round((t_shib_disc - t0).total_seconds(), 2) if (t_shib_disc and t0) else None
        sec_to_solve = round((t_shib_solve - t0).total_seconds(), 2) if (t_shib_solve and t0) else None
        sec_disc_to_solve = (
            round((t_shib_solve - t_shib_disc).total_seconds(), 2)
            if (t_shib_solve and t_shib_disc)
            else None
        )

        post_actions: List[str] = []
        pivot_idx = solve_idx if solve_idx is not None else (disc_idx if disc_idx is not None else 0)
        for x in evs[pivot_idx + 1 :]:
            ct = str(x.get("cmd_text") or "").strip()
            rc_x = str(x.get("route_class") or "")
            if ct and ct not in post_actions:
                post_actions.append(f"cmd: {ct[:60]}")
            elif rc_x not in ("shell_emulator_v4", "shell_emulator_v3", "http_notice", "not_found") and f"route:{rc_x}" not in post_actions:
                post_actions.append(f"route:{rc_x}")
            if len(post_actions) >= 5:
                break

        max_score = max(int(x.get("threat_score") or 0) for x in evs)
        actor_cls = (
            "autonomous_agent"
            if "autonomous_agent" in ac_set
            else ("human_operator" if "human_operator" in ac_set else ("dfa_script" if "dfa_script" in ac_set else "unobserved"))
        )

        # Priority rank for sorting the explorer list (Shibboleth > AI Agent > Quarantine+Canary > Human > Canary > Shell)
        priority_score = (
            (1000 if best_shib == "solved" else (700 if best_shib != "none" else 0))
            + (500 if actor_cls == "autonomous_agent" else 0)
            + (350 if asigs else 0)
            + (300 if canary_tokens else (120 if canary_hits_cnt > 0 else 0))
            + (260 if has_q else 0)
            + (220 if actor_cls == "human_operator" else 0)
            + min(150, len(cmds_unique) * 20)
            + max_score
        )

        journey_obj = {
            "session_id": sid,
            "is_external": is_ext,
            "primary_bucket": primary_bucket,
            "buckets_matched": [
                b_id
                for b_id, cond in (
                    ("shibboleth_solver", best_shib != "none"),
                    ("ai_mcp_agent", is_ai),
                    ("canary_activity", canary_hits_cnt > 0),
                    ("quarantine_depositor", has_q),
                    ("shell_operator", has_shell),
                )
                if cond
            ],
            "priority_score": priority_score,
            "src_ip": ip,
            "country_code": str(first.get("country_code") or "UNK"),
            "country_name": str(first.get("country_name") or ""),
            "asn": int(first.get("asn") or 0),
            "as_org": as_org,
            "actor_fp": str(first.get("actor_fp") or ""),
            "actor_class": actor_cls,
            "user_agent": str(first.get("user_agent") or "")[:160],
            "ja4": next((str(x.get("ja4")) for x in evs if x.get("ja4")), ""),
            "ja4h": next((str(x.get("ja4h")) for x in evs if x.get("ja4h")), ""),
            "tcp_os": next((str(x.get("tcp_os")) for x in evs if x.get("tcp_os")), ""),
            "ab_cohort": next((str(x.get("ab_cohort")) for x in evs if x.get("ab_cohort")), ""),
            "api_target_model": next((str(x.get("api_target_model")) for x in evs if x.get("api_target_model")), ""),
            "start_ts": str(first.get("ts") or ""),
            "end_ts": str(evs[-1].get("ts") or ""),
            "duration_s": dur_s,
            "raw_event_count": len(evs),
            "collapsed_burst_events": collapsed_cnt,
            "max_threat_score": max_score,
            "primary_objective": str(evs[-1].get("primary_objective") or "mass_scan"),
            "agent_signals": asigs,
            "how_got_there": how_got_there,
            "what_did_after": " -> ".join(post_actions) if post_actions else "Session ended without post-gate follow-up",
            "shibboleth": {
                "stage": best_shib,
                "sec_to_discover": sec_to_disc,
                "sec_to_solve": sec_to_solve,
                "sec_discover_to_solve": sec_disc_to_solve,
                "seed_to_solve_ms": seed_to_solve_ms,
                "steps_before_solve": solve_idx if solve_idx is not None else None,
                "steps_after_solve": (len(evs) - 1 - solve_idx) if solve_idx is not None else None,
            },
            "canary": {
                "hit_count": canary_hits_cnt,
                "types": canary_types,
                "token_ids": canary_tokens,
            },
            "quarantine_files": list(sess_q_files.values()),
            "steps": folded_steps,
        }

        if is_ext:
            journeys_external.append(journey_obj)
        else:
            journeys_internal.append(journey_obj)

    journeys_external.sort(key=lambda x: (x["priority_score"], x["start_ts"]), reverse=True)
    journeys_internal.sort(key=lambda x: (x["priority_score"], x["start_ts"]), reverse=True)
    canary_ledger.sort(key=lambda x: x["ts"], reverse=True)

    total_ext_sess = max(1, sum(b["count_external"] for b in bucket_meta))
    for b in bucket_meta:
        b["pct_external"] = round((b["count_external"] / float(total_ext_sess)) * 100.0, 1)

    canary_type_counts = Counter()
    for j in journeys_external:
        for ct in j["canary"]["types"]:
            canary_type_counts[ct] += 1

    return {
        "generated_at": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "local_quarantine_uri_base": local_quarantine_uri_base,
        "total_external_sessions": sum(b["count_external"] for b in bucket_meta),
        "buckets": bucket_meta,
        "external_shibboleth_solved_count": sum(1 for j in journeys_external if j["shibboleth"]["stage"] == "solved"),
        "external_shibboleth_any_count": sum(1 for j in journeys_external if j["shibboleth"]["stage"] != "none"),
        "external_ai_agent_count": sum(1 for j in journeys_external if "ai_mcp_agent" in j["buckets_matched"]),
        "external_canary_session_count": sum(1 for j in journeys_external if j["canary"]["hit_count"] > 0),
        "external_quarantine_session_count": sum(1 for j in journeys_external if len(j["quarantine_files"]) > 0),
        "canary_type_counts": dict(canary_type_counts),
        "canary_recent_ledger": canary_ledger[:60],
        # Cap to top 160 external high-signal journeys + top 8 internal verification journeys for responsive single-file HTML
        "journeys_external": journeys_external[:160],
        "journeys_internal_verification": journeys_internal[:8],
    }


def load_all_events(log_dir: str = "/opt/honeypot/logs", parquet_dir: str = "/opt/honeypot/parquet") -> List[Dict[str, Any]]:
    """Loads deduplicated events across Parquet partitions and active events-*.jsonl."""
    try:
        import pyarrow.parquet as pq
    except ImportError:
        pq = None

    seen = set()
    events: List[Dict[str, Any]] = []
    if pq is not None and os.path.isdir(parquet_dir):
        for p in sorted(glob.glob(os.path.join(parquet_dir, "date=*", "events.parquet"))):
            try:
                for r in pq.read_table(p).to_pylist():
                    rid = r.get("req_id")
                    if rid and rid not in seen:
                        seen.add(rid)
                        events.append(r)
            except Exception:
                pass

    if os.path.isdir(log_dir):
        for p in sorted(glob.glob(os.path.join(log_dir, "events-*.jsonl"))):
            try:
                with open(p, "r", encoding="utf-8", errors="replace") as f:
                    for line in f:
                        if not line.strip():
                            continue
                        r = json.loads(line)
                        rid = r.get("req_id")
                        if rid and rid not in seen:
                            seen.add(rid)
                            events.append(r)
            except Exception:
                pass

    events.sort(key=lambda x: str(x.get("ts") or ""))
    return events


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser(description="Build trimmed Visitor Journey, Shibboleth & Canary Digest JSON")
    ap.add_argument("--log-dir", default="/opt/honeypot/logs")
    ap.add_argument("--parquet-dir", default="/opt/honeypot/parquet")
    ap.add_argument("--quarantine-dir", default="/opt/honeypot/logs/quarantine")
    ap.add_argument("--out", default="/opt/honeypot/logs/visitor_digests.json")
    ap.add_argument("--local-quarantine-uri", default=DEFAULT_LOCAL_QUARANTINE_URI_BASE)
    args = ap.parse_args()

    evs = load_all_events(args.log_dir, args.parquet_dir)
    bundle = build_visitor_digest_bundle(evs, args.quarantine_dir, args.local_quarantine_uri)
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    with open(args.out, "w", encoding="utf-8") as fp:
        json.dump(bundle, fp, ensure_ascii=False, indent=2)
    print(
        f"Wrote visitor digest: {args.out} "
        f"({len(bundle['journeys_external'])} external journeys, "
        f"{bundle['external_ai_agent_count']} AI/MCP, "
        f"{bundle['external_canary_session_count']} canary, "
        f"{bundle['external_quarantine_session_count']} quarantine-linked)"
    )
