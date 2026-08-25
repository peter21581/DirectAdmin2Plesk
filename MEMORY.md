# MEMORY

Project memory for AI agents and future sessions. Repo is a personal hosting-migration toolbox, not one app — several independent tools share this repo.

## What this is

Primary purpose: **DirectAdmin → Plesk migration toolkit**. Secondary: assorted server ops scripts (Plesk-on-Alma setup, Cloudflare, GRE tunnels, XDP firewall) that accumulated in the same repo.

## Core: DA → Plesk migration

- `da2plesk.sh` — entry point, run **on the Plesk server** as root. Flow:
  1. Prompts for DirectAdmin SSH creds (ip/user/pass/port, CloudLinux y/n), tests SSH via sshpass.
  2. On the DA side: writes `/root/.my.cnf`, sets `innodb_strict_mode=0` + restarts mariadb, grants the DA mysql user ALL on `*.*` from 127.0.0.1, appends `mysqlconf=`/`mysql_conf=` to `directadmin.conf`, grants `da_admin@localhost` and `da_admin@::1`, appends `AllowUsers plesk-migrator-*` to sshd_config + restarts sshd.
  3. On the Plesk side: uninstalls stock `panel-migrator`, installs custom `panel-migrator-2.25.6-1356-custom.zip` (mirrored in this repo), overwrites 4 migrator python files from `source/`, sets Plesk-side `innodb_strict_mode=0`.
  4. User then finishes migration in Plesk Migrator UI.
- `source/` — patched Plesk Migrator files, deployed to `$PSA/admin/plib/modules/panel-migrator/backend/lib/python/parallels/...`:
  - `custom/connections.py` — source-panel connection logic (patched)
  - `custom/deploy_migrator_python.py` — installs plesk-py27 on source; patched OS table (adds Ubuntu 24/noble, CloudLinux 9)
  - `directadmin/agent/dumper.py` — the DA dumper agent (2056 lines, python 2.7)
  - `os_version.py` — patched OS detection (parallels.core.utils)
- `source/panel.ini`, `88-nginx-peter.conf`, `99-zlib-support.conf` — Plesk/nginx tuning configs (manual use)
- `old_readme.txt` — pre-script manual steps (upload path, innodb_strict_mode, mysql grants). Superseded by da2plesk.sh but still the reference for what it does.
- `panel-migrator-2.25.6-1356-custom.zip` — the custom extension binary; da2plesk.sh downloads it from this repo's raw GitHub URL.

Key gotchas:
- `innodb_strict_mode=0` is required on **both** servers or DB migration fails.
- DA mysql grants must cover `da_admin@localhost` **and** `::1` (IPv6).
- Migrator path differs: `/usr/local/psa/...` vs `/opt/psa/...` (script handles both).
- dumper.py runs under Plesk's python 2.7 (`/opt/plesk/python/2.7/bin/python`).

## Plesk on AlmaLinux setup scripts (run on target server, root)

- `plesk-alma-mariadb106.sh` / `plesk-alma-mariadb1011.sh` — install MariaDB 10.6/10.11 repos for Plesk
- `plesk-alma-php56.sh` — PHP 5.6 on AlmaLinux 8
- `plesk-alma-php-redis.sh` — redis extension for all installed Plesk PHP versions
- `db-performance.cnf` — "Plesk Performance Booster" mysqld tuning snippet
- `CentOS-Base.repo` — vault.centos.org repo for EOL CentOS 7
- `add.ini` — PHP ini overrides (expose_php off, memory_limit 256M, etc.)

## Cloudflare for Plesk

- `cf.sh` — nginx (nginxmng) side, from john0001 @ talk.plesk.com
- `cf_apache.sh` — apache side (handles /etc/httpd vs /etc/apache2)

## WHMCS license files

- `license.php` — WHMCS 9.0.3 License class
- `License8.13.0.php` — WHMCS 8.13.0 License class
- `d_bg.jpg`, `d_logo.png` — theme assets

## GRE tunnel

- `gre.sh` — interactive GRE Tunnel Manager v2: kernel IPsec (ESP/AES-GCM), BBR + cake qdisc, MTU/MSS clamping, systemd watchdog timer. ~580 lines.
- `GRE-Tunnel/` — related assets

## XDP-Firewall (eBPF/XDP game-server firewall)

- `XDP-Firewall/` — config-driven XDP firewall (gamemann/XDP-Firewall architecture): `filter.c` (~87K), `xdpctl.py`, `monitor.py`, `install.sh`, `Makefile`, `xdpfw.conf.example`. Game rules for FiveM/Rust/TS3/Minecraft/SAMP, TCP handshake verification, adaptive rate limiting, IPv6.
- `old-xdp/` — previous iptables-based version (`rules.v4`)

## Misc data files

- `as63989.txt` — AS63989 IP ranges (space-separated CIDRs)
- `white.as.sh` — whitelist CIDR list (file named .sh but is data)
- `known_good.txt` — single IP, reference value
- `key` — OpenSSH RSA **public** key (safe to commit)
- `i360_modsec_vendor.zip`, `lsdoctor.zip` — vendor tool archives
- `setup` — static x86-64 ELF binary (purpose: unknown, kept as-is)

## Conventions

- Shell scripts are standalone one-shot ops tools: root check, OS check, run. No shared lib.
- Python in `source/` is Plesk Migrator extension code (py2.7 on the migrator side) — do not modernize syntax.
- Git history mixes all of the above; XDP-Firewall commits dominate recent log.
