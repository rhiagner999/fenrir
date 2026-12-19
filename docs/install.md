# Install and run

Fenrir is a single Python service. There is nothing to compile, nothing to `pip install`, and no database server to run.

## Requirements

| | Needed for | If missing |
|---|---|---|
| **Python 3.9+** | everything | required |
| `nmap` | ports, service versions, CVE matching | the port phase is skipped and says so |
| `nuclei` + templates | known-CVE and misconfiguration templates | the nuclei phase is skipped |
| `sqlmap` | injection checks | the injection phase is skipped |
| `dig` (`dnsutils`) | SPF, DKIM, DMARC, CAA | DNS phase skipped |
| `git` | cloning repos for the secrets scan | upload an archive instead |

```bash
# Debian / Ubuntu
sudo apt update && sudo apt install -y nmap dnsutils git
```

### nuclei

```bash
mkdir -p ~/fenrir-tools && cd ~/fenrir-tools
curl -L -o nuclei.zip https://github.com/projectdiscovery/nuclei/releases/latest/download/nuclei_3.11.1_linux_amd64.zip
unzip -o nuclei.zip && chmod +x nuclei
curl -L -o tpl.zip https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.zip
unzip -q -o tpl.zip && mv nuclei-templates-main tpl
```

Fenrir looks for binaries on `PATH`, then in `~/fenrir-tools/`. Point it somewhere else with `NMAP_BIN`, `NUCLEI_BIN`, `NUCLEI_TEMPLATES`, `NMAP_DATADIR`.

## Run

```bash
git clone https://github.com/rhiagner999/fenrir.git
cd fenrir
python3 server.py                 # http://127.0.0.1:8000
python3 server.py --port 9000     # another port
python3 server.py --host 0.0.0.0  # reachable from the network (set a key!)
```

## Put it behind a key

Anything that is not `127.0.0.1` should be behind the key gate:

```bash
FENRIR_KEY="$(head -c 24 /dev/urandom | base64)" python3 server.py --host 0.0.0.0
```

Then open `http://host:8000/?key=<the key>`. The key is accepted three ways — query string, `X-Fenrir-Key` header, or `Authorization: Bearer` — and the browser gets a cookie so you only paste it once. The old `X-Mirsad-Key` header is still accepted.

## On a PaaS (Render, Railway, Fly)

- Start command: `python3 server.py --host 0.0.0.0 --port $PORT`
- Set `FENRIR_KEY` (and `FENRIR_TICK_TOKEN` if you want scheduled scans).
- Free instances sleep; the first request after a pause takes ~20 seconds.
- The filesystem is usually ephemeral: `targets.json` and `data/fenrir.db` reset on redeploy unless you attach a disk.
