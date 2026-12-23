# IPMaze

A self-hosted **IP address manager for homelabs and small networks**: sites,
networks, hosts and VMs, switches and their ports, Wi-Fi, VIPs, clusters and
site-to-site VPNs — in one place, with a web UI and a REST API.

![IPMaze networks: the networks of every site with their usage, and one network's address map with the next free address](docs/images/networks-light.png)

## What it does

- **Address space at a glance** — every network with its usage, DHCP pool,
  gateway and an address map; the next free address is one click away and
  reservations keep an address aside.
- **Hosts and VMs** — physical hosts, virtual machines and the nodes they run
  on (HA placement included), interfaces, bonds, bridges, labels and roles.
- **Switches, routers and access points** — a front panel drawn like the real
  one, what is plugged into each port, LAGs, PoE, the uplinks between them.
- **Drawings of the network** — cabling per site, a logical L3 view (routers,
  the networks they route, site VPNs), the path from any host to the Internet, and a printable IP sheet. Export to
  PNG, SVG or Excalidraw.
- **Automation** — a REST API with OpenAPI docs, static API tokens, an
  Ansible inventory and an `ssh_config` generated from a label, JSON export
  and import of the whole workspace.
- **Teams** — local accounts with optional TOTP, or single sign-on through
  OIDC; shared workspaces with admin / manager / viewer roles and an audit log.
- **Light footprint** — one container, SQLite by default (PostgreSQL
  optional), installable as a PWA that still reads the workspace when the
  server is down.

| | |
| --- | --- |
| ![Home: counters, a map of the sites and the address space](docs/images/home.png) | ![Hosts grouped by site, cluster and role](docs/images/hosts.png) |
| **Home**: the sites, on a map or as a diagram, and the address space at a glance | **Hosts** grouped by site, cluster and role |
| ![A switch's front panel](docs/images/appliance.png) | ![The cabling of a site](docs/images/cabling.png) |
| **Appliances**: the front panel and what each port reaches | **Infrastructure**: the cabling of a site, drawn from the inventory |
| ![Hypervisor nodes with their VMs](docs/images/clusters.png) | ![Site cards](docs/images/sites.png) |
| **Clusters**: hypervisor nodes and the VMs on them | **Sites** with their networks, hosts and VPNs |

## Quick start

You need Docker with the Compose plugin. Save this as `docker-compose.yml`:

```yaml
services:
  ipmaze:
    image: ghcr.io/amaze-labs/ipmaze:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8000:8000"
    env_file: .env
    volumes:
      - ipmaze-data:/data

volumes:
  ipmaze-data:
```

Then:

```bash
echo "SECRET_KEY=$(openssl rand -hex 32)" > .env
docker compose up -d
```

Open <http://localhost:8000> and **register the first account** — registration
is open by default precisely so that this works. Once you are in, set
`REGISTRATION_ENABLED=false` in `.env` and run `docker compose up -d` again if
nobody else should sign up.

Want to look around first? *Settings → Data → Backup & restore → Import* the
[demo workspace](docs/demo-workspace.json) — the data in the screenshots above.
Importing **replaces** the current workspace, so do it on an empty one.

Putting it on a server, behind a reverse proxy or on PostgreSQL:
see [Installation](docs/installation.md).

## Integrations

Optional sidecars, one container each, that talk to IPMaze over its public API
with an API token. None is needed: the app is complete without them.

| Integration | What it does |
| --- | --- |
| [Speedtest agent](integrations/speedtest/README.md) | Measures a site's bandwidth and public IP on a schedule. |
| [Position agent](integrations/position/README.md) | Keeps a mobile site's map position current from a GPS source (Signal K, gpsd, NMEA 0183, any JSON API). |
| [MazeDNS](integrations/mazedns/README.md) | Publishes hosts, appliances and VIPs as local DNS records. |

## Documentation

| | |
| --- | --- |
| [Installation](docs/installation.md) | Docker, reverse proxy, hardening, PostgreSQL, upgrades, backups |
| [Configuration](docs/configuration.md) | Every environment variable, grouped, with its default |
| [Authentication & access](docs/authentication.md) | Local accounts, two-factor, password recovery, OIDC, API tokens, shared workspaces |
| [API & automation](docs/api.md) | OpenAPI, tokens in scripts, export / import, Ansible and SSH inventories |
| [Development](docs/development.md) | Running from source, tests, migrations, releases |

## License

Copyright © 2026 Amaze Labs

IPMaze is free software, licensed under the **GNU Affero General Public License
v3.0 or later**; see [LICENSE](LICENSE).

You can run, modify and self-host it freely. The AGPL's network clause means that
if you offer a modified IPMaze to others over a network, as a hosted or managed
service, you must also offer those users the source of your modified version.

Bundled third-party components — the libraries and fonts of the web app, the
API's Python packages, the integrations' tools (the speedtest agent ships
`librespeed-cli`, LGPL-3.0, and downloads Ookla's CLI only if you ask for it)
— keep their own licences: see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

## This fork (简体中文)

This fork of [amaze-labs/IPMaze](https://github.com/amaze-labs/IPMaze) adds a
Simplified Chinese catalog for personal use:

- `frontend/src/i18n/locales/zh/` — all 18 namespaces, same keys as English;
  produced by `tools/zh-translate/translate.py` (re-run it after merging
  upstream: it only translates keys that are still missing).
- `zh` added to `LANGUAGES` / `LANGUAGE_NAMES` (`frontend/src/i18n/index.ts`),
  `UI_LANGUAGES` (`backend/models.py`) and `dateLocale.ts` (`zhCN`).
- `zh-image.yml` builds the single image on every push to `main` and pushes it
  to `ghcr.io/zza774886285/ipmaze:zh` (the upstream `release.yml` is disabled
  in this fork: it creates tags and releases on every push).

Keeping up with upstream: `git fetch upstream && git merge upstream/main`.
Conflicts, if any, land on the language lists above; the translation only
falls back to English for new keys until `translate.py` is run again.
