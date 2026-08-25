# DirectAdmin2Plesk

Toolbox for migrating hosting from **DirectAdmin to Plesk**, plus assorted server ops scripts (Plesk-on-Alma setup, Cloudflare, GRE tunnels, XDP firewall).

## DA → Plesk migration (main tool)

Run on the **Plesk server** as root:

```bash
curl -L -o da2plesk.sh https://raw.githubusercontent.com/peter21581/DirectAdmin2Plesk/main/da2plesk.sh && chmod +x da2plesk.sh && ./da2plesk.sh
```

The script asks for the DirectAdmin server's SSH details, then:

- **On DirectAdmin:** sets `innodb_strict_mode=0`, grants the DA mysql users full privileges (incl. IPv6 `::1`), fixes `mysqlconf` in `directadmin.conf`, allows `plesk-migrator-*` SSH users.
- **On Plesk:** replaces the stock `panel-migrator` extension with a patched build (`panel-migrator-2.25.6-1356-custom.zip`), overwrites the migrator's DirectAdmin dumper/connection code from `source/`, sets `innodb_strict_mode=0`.

Then finish the migration in **Plesk Migrator Tools** (UI).

`source/` holds the patched migrator files deployed under `$PSA/admin/plib/modules/panel-migrator/backend/lib/python/parallels/...`. `old_readme.txt` has the equivalent manual steps.

## Other tools in this repo

| File / dir | What it does |
|---|---|
| `plesk-alma-mariadb106.sh`, `plesk-alma-mariadb1011.sh` | Install MariaDB 10.6 / 10.11 for Plesk on AlmaLinux |
| `plesk-alma-php56.sh` | Install PHP 5.6 on AlmaLinux 8 (Plesk) |
| `plesk-alma-php-redis.sh` | Add redis extension to all Plesk PHP versions |
| `db-performance.cnf` | mysqld tuning snippet (Plesk Performance Booster) |
| `CentOS-Base.repo` | vault.centos.org repo for EOL CentOS 7 |
| `add.ini` | PHP ini overrides |
| `cf.sh`, `cf_apache.sh` | Cloudflare config for Plesk (nginx / apache) |
| `license.php`, `License8.13.0.php` | WHMCS 9.0.3 / 8.13.0 License classes |
| `gre.sh`, `GRE-Tunnel/` | GRE tunnel manager: kernel IPsec, BBR + cake, MTU clamping, systemd watchdog |
| `XDP-Firewall/` | XDP/eBPF game-server firewall (FiveM, Rust, TS3, Minecraft, SAMP) |
| `old-xdp/` | Previous iptables-based firewall rules |

See [MEMORY.md](MEMORY.md) for detailed per-file notes and migration gotchas.
