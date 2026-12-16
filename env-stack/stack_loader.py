#!/usr/bin/env python3
"""
Canonical Environment & Tech-Stack Configuration Loader (`env-stack/stack_loader.py`).

Loads public baseline defaults from `stack.example.json` and deep-merges
`private/stack.live.json` when present (unless `AGORA_FORCE_PUBLIC_EXAMPLE=1`).
Also resolves `AGORA_DENYLIST_IPS` from environment and `.sensor_env` files.
"""

import copy
import json
import os
from typing import Any, Dict, Tuple


ENV_STACK_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(ENV_STACK_DIR)


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


def load_stack_config(env_stack_dir: str = ENV_STACK_DIR) -> Dict[str, Any]:
    """Load effective stack & persona configuration dictionary."""
    example_path = os.path.join(env_stack_dir, "stack.example.json")
    live_path = os.path.join(env_stack_dir, "private", "stack.live.json")

    cfg: Dict[str, Any] = {}
    if os.path.isfile(example_path):
        with open(example_path, "r", encoding="utf-8") as f:
            loaded = json.load(f)
            if isinstance(loaded, dict):
                cfg = loaded

    force_example = os.environ.get("AGORA_FORCE_PUBLIC_EXAMPLE", "").strip() == "1"
    if not force_example and os.path.isfile(live_path):
        with open(live_path, "r", encoding="utf-8") as f:
            live_cfg = json.load(f)
            if isinstance(live_cfg, dict):
                cfg = _deep_merge(cfg, live_cfg)

    if not force_example:
        env_domain = os.environ.get("HONEYPOT_DOMAIN", "").strip()
        if env_domain:
            cfg["domain"] = env_domain
            cfg["domain_short"] = env_domain.split(".", 1)[0]

        env_host = os.environ.get("HONEYPOT_HOSTNAME", "").strip()
        if env_host:
            cfg["hostname"] = env_host
            internal_dom = cfg.get("internal_domain", "cluster.internal")
            cfg["fqdn"] = f"{env_host}.{internal_dom}"

    return cfg


def load_denylist_entries(env_stack_dir: str = ENV_STACK_DIR) -> Tuple[str, ...]:
    """
    Resolve protected IP/domain denylist entries from environment variables,
    `.sensor_env` files, and the active stack domain without hardcoding live IPs
    in public source files.
    """
    raw_values = []
    env_val = os.environ.get("AGORA_DENYLIST_IPS", "").strip()
    if env_val:
        raw_values.append(env_val)

    candidate_files = (
        os.path.join(env_stack_dir, "private", ".sensor_env"),
        os.path.join(env_stack_dir, ".sensor_env"),
        "/opt/honeypot/env-stack/private/.sensor_env",
        "/opt/honeypot/.sensor_env",
        "/opt/detonation/env-stack/private/.sensor_env",
        "/opt/detonation/.sensor_env",
    )
    for path in candidate_files:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as sf:
                for line in sf:
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if s.startswith("export "):
                        s = s[len("export "):].strip()
                    if "=" in s:
                        k, v = s.split("=", 1)
                        if k.strip() == "AGORA_DENYLIST_IPS":
                            raw_values.append(v.strip().strip('"').strip("'"))
        except OSError:
            pass

    cfg = load_stack_config(env_stack_dir)
    for extra in (cfg.get("domain", ""), cfg.get("domain_short", "")):
        if extra:
            raw_values.append(str(extra))

    entries = []
    seen = set()
    for val in raw_values:
        for tok in val.replace(";", ",").split(","):
            for part in tok.split():
                clean = part.strip().lower()
                if clean and clean not in seen:
                    seen.add(clean)
                    entries.append(clean)
    return tuple(entries)
