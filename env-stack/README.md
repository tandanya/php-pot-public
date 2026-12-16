# Environment Variables & Tech-Stack Configuration (`env-stack/`)

This directory centralizes all environment variables, container definitions, TLS renewal hooks, and simulated host/persona profiles.

## Public vs. Private Separation

| File | Visibility | Purpose |
| :--- | :--- | :--- |
| `stack.example.json` | Public | Default sanitized persona, hardware profile, Shibboleth paths, and canary prefixes. |
| `stack_loader.php` / `stack_loader.py` | Public | Loads `stack.example.json` and deep-merges `private/stack.live.json` if present. |
| `.env.example`, `.sensor_env.example`, `.duckdns.env.example` | Public | Placeholder templates for container, sensor denylist, and DuckDNS DNS-01 credentials. |
| `Dockerfile`, `apache.conf`, `docker-compose.yml`, `docker-compose.eval.yml` | Public | Read-only PHP 8.3 + Apache 2.4.58 container specification and isolated evaluation arena. |
| `duckdns-auth.sh`, `duckdns-cleanup.sh` | Public | Certbot DNS-01 hooks reading `DUCKDNS_DOMAIN` and `DUCKDNS_TOKEN` from `private/.duckdns.env`. |
| `private/stack.live.json` | Private (Gitignored) | Live deployment persona, domain, internal hostnames, and canary HMAC configuration. |
| `private/.env`, `private/.sensor_env`, `private/.duckdns.env` | Private (Gitignored) | Live public IP, protected sensor/sandbox IP denylist, and DuckDNS API token. |

## Environment Variables

- `AGORA_PUBLIC_IP`: Public IPv4 reported by emulated `ip a` / egress oracle checks inside the container.
- `HONEYPOT_DOMAIN`: Primary FQDN used in Apache `ServerName`, OpenAPI specs, and `426 Upgrade Required` redirects.
- `HONEYPOT_HOSTNAME`: Hostname reported by Docker, `uname -n`, and `/etc/hostname`.
- `AGORA_FORCE_PUBLIC_EXAMPLE`: Set to `1` to ignore `private/` overlays and run strictly on `stack.example.json` + `frontend/example/`.
- `AGORA_DENYLIST_IPS`: Comma-separated protected IPs/domains blocked from outbound sandbox fetching and URL queue extraction.
- `AGORA_HMAC_KEY`: Optional HMAC-SHA256 signing key override for sandbox triage manifests.
- `DUCKDNS_DOMAIN` / `DUCKDNS_TOKEN`: DuckDNS subdomain and token for Let's Encrypt DNS-01 certificate challenges.

## Canonical Tech-Stack Baseline

- **OS & Kernel:** Ubuntu 24.04.1 LTS (`6.8.0-48-generic`)
- **Web Container:** `php:8.3-apache` (`Apache/2.4.58`, `ServerTokens Prod`, `ServerSignature Off`, `expose_php = Off`, `display_errors = Off`)
- **Simulated Compute Hardware:** 64-core AMD EPYC 9654, 256 GB RAM, 8x NVIDIA H100 80GB HBM3 (`CUDA 12.4`, `550.90.07`)
- **Simulated Services:** PostgreSQL 16.4 (`:5432`), Electrum 4.5.5 (`:7777`), Docker 26.1.4, Python 3.12.3
