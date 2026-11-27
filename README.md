# Hardened Web Application Deployment on Ubuntu Server

A Node.js web application deployed on **Ubuntu 24.04 LTS** inside a virtual machine, protected by a layered defense in depth stack: hardened SSH, a UFW network firewall, an Nginx reverse proxy, and a ModSecurity WAF running the OWASP Core Rule Set.

The goal of this lab was to take a working web application and harden it the way a real production deployment would be hardened, then prove the protections work by attacking the server and confirming every bypass attempt fails.

---

## Table of Contents

1. [Project Overview](#1-project-overview)
2. [Objectives](#2-objectives)
3. [Lab Environment](#3-lab-environment)
4. [Architecture](#4-architecture)
5. [Security Layers](#5-security-layers)
6. [Deployment Walkthrough](#6-deployment-walkthrough)
7. [Verification](#7-verification)
8. [Attack Simulation and Results](#8-attack-simulation-and-results)
9. [Daily Operations Reference](#10-daily-operations-reference)
10. [Lessons Learned](#11-lessons-learned)
11. [Future Improvements](#12-future-improvements)

---

## 1. Project Overview

This project runs a browser based, real time web application on a local virtual machine. The game logic, API, and web page are all served by a single Node.js process on port 4000.

On its own, that process is exposed n undefended. Anyone on the network could hit it directly, and it has no ability to recognise SQL injection, cross site scripting or path traversal payloads. The project therefore puts four security layers in front of it:

- **Custom SSH port (2815)** — moves SSH off port 22 to defeat automated scanners.
- **UFW firewall** — allows only ports 80 and 2815 and drops everything else.
- **Nginx reverse proxy** — fronts the app on port 80 and proxies to `127.0.0.1:4000`.
- **ModSecurity + OWASP CRS** — inspects every request against 924 attack rules and blocks matches.

The application code itself is unchanged. All hardening happens outside the code, which is exactly how a WAF is meant to be used — as a virtual patch in front of an application you do not want to rewrite.

---

## 2. Objectives

- Deploy a working web application on Ubuntu 24.04 in a virtual machine.
- Run the application as a permanent background service with automatic restart, independent of any SSH session.
- Force all external traffic through a single inspected entry point.
- Block direct access to the backend port at the operating system level.
- Detect and block common OWASP Top 10 attack classes before they reach the application.
- Capture forensic evidence of every blocked attack in server logs.
- Verify each control by attempting to break it.

---

## 3. Lab Environment

- **Host machine:** macOS
- **Hypervisor:** VMware Fusion
- **Guest OS:** Ubuntu 24.04 LTS Server
- **Guest IP:** `172.16.104.132` (VMware DHCP)
- **Runtime:** Node.js 22
- **Web server:** Nginx
- **WAF:** ModSecurity v3 with OWASP CRS
- **Firewall:** UFW
- **SSH port:** 2815
- **Application port:** 4000 (loopback only)
- **Public entry point:** `http://172.16.104.132` (port 80)

The VM address is handed out by VMware DHCP and can change after a reboot. Re-check it with `ip -4 addr show` before reconnecting.

---

## 4. Architecture

```text
[Client Browser / Attacker]
       │
       │  HTTP / WebSocket Traffic (Port 80)
       ▼
┌───────────────────────────────────────────────────────────┐
│  UBUNTU 24.04 SERVER                                      │
│                                                           │
│  [1] UFW Network Firewall                                 │
│      • Allow ONLY Port 80 (HTTP) & Port 2815 (Custom SSH) │
│      • Blocks direct external access to Port 4000 & 22    │
│                                                           │
│  [2] Nginx Reverse Proxy (Port 80)                        │
│      │                                                    │
│      ▼                                                    │
│  [3] ModSecurity v3 WAF + OWASP Core Rule Set (924 Rules) │
│      • Inspects all HTTP headers, queries, and payloads   │
│      • Malicious requests ──► Blocked with 403 Forbidden  │
│      • Clean requests     ──► Forwarded to backend        │
│      │                                                    │
│      ▼                                                    │
│  [4] Node.js Backend (127.0.0.1:4000)                     │
│      • Handles requests, sessions, & WebSocket events     │
└───────────────────────────────────────────────────────────┘
```

### Request path

1. A browser or attacker sends a request to port 80.
2. UFW checks the destination port. Port 80 is allowed, so the packet proceeds.
3. Nginx accepts the connection and hands the request to ModSecurity.
4. ModSecurity unpacks the URL, query string, body, cookies, and headers, then scores them against the CRS rules.
5. A clean request is proxied to `127.0.0.1:4000`. A malicious one is dropped with `403 Forbidden` and logged.

---

## 5. Security Layers

### Layer 1 — SSH hardening

Ubuntu 24.04 uses systemd socket activation for SSH, so changing the port requires an override file plus disabling `ssh.socket` so the daemon reads the config directly.

```bash
echo "Port 2815" | sudo tee /etc/ssh/sshd_config.d/ssh-custom.conf
sudo systemctl disable --now ssh.socket 2>/dev/null
sudo systemctl enable --now ssh.service
sudo systemctl restart ssh
sudo ss -tlnp | grep sshd
```

Verify `0.0.0.0:2815` is listening before closing the existing session.

### Layer 2 — UFW firewall

The default policy is deny incoming. Only the web port and the custom SSH port are opened.

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 2815/tcp
sudo ufw allow 80/tcp
sudo ufw enable
sudo ufw status verbose
```

Port 4000 is deliberately **not** opened, so the WAF cannot be bypassed by connecting to the backend directly.

### Layer 3 — Nginx reverse proxy

Nginx terminates the public connection and forwards only to loopback.

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    modsecurity on;
    modsecurity_rules_file /etc/nginx/modsecurity_includes.conf;

    location / {
        proxy_pass http://127.0.0.1:4000;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 3600s;
    }
}
```

The `Upgrade` and `Connection` headers plus the long read timeout are required so live WebSocket traffic survives the proxy.

### Layer 4 — ModSecurity WAF with OWASP CRS

```bash
sudo apt update && sudo apt install -y libnginx-mod-http-modsecurity modsecurity-crs
sudo sed -i 's/SecRuleEngine DetectionOnly/SecRuleEngine On/' /etc/nginx/modsecurity.conf
```

Rules file:

```bash
sudo tee /etc/nginx/modsecurity_includes.conf << 'EOF'
include modsecurity.conf
include /etc/modsecurity/crs/crs-setup.conf
include /usr/share/modsecurity-crs/rules/*.conf
EOF

sudo nginx -t && sudo systemctl reload nginx
```

`DetectionOnly` logs without blocking. Switching to `On` makes the engine enforce, which is what turns the WAF from a monitoring tool into a control.

### Persistence via systemd

The app runs as a managed service so it survives closed terminals, crashes, and reboots.

```bash
sudo tee /etc/systemd/system/webapp.service > /dev/null <<'EOF'
[Unit]
Description=Node.js web application
After=network.target

[Service]
User=jay
WorkingDirectory=/home/jay/webapp/server
Environment=NODE_ENV=production
ExecStart=/usr/bin/node index.js
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

sudo systemctl daemon-reload
sudo systemctl enable --now webapp
```

Confirm the interpreter path matches `which node` and that `index.js` is the real production entry point before enabling. `npm start` and `node index.js` are not always equivalent — if the start script does extra setup, mirror it here.

---

## 6. Deployment Walkthrough

### 6.1 Prepare the VM

```bash
sudo apt update
sudo apt install -y net-tools openssh-server open-vm-tools
ip -4 addr show | grep inet
```

### 6.2 Connect over SSH

```bash
ssh -p 2815 jay@172.16.104.132
```

### 6.3 Sync the application from the Mac

```bash
rsync -av --exclude node_modules --exclude dist --exclude .DS_Store \
  /Users/jayeshahirrao/Desktop/webapp/ jay@172.16.104.132:~/webapp/
```

### 6.4 Install Node.js 22

```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt install -y nodejs
node -v
```

### 6.5 Install dependencies and build the client

```bash
cd ~/webapp/server && npm install
cd ~/webapp/client && npm install && npm run build
```

The build must finish with a success line such as `✓ built in ...`.

### 6.6 Configure Nginx, ModSecurity, UFW, and systemd

Apply Layers 1 through 4 and the systemd unit from the previous section, then confirm the configuration is valid:

```bash
sudo nginx -t && sudo systemctl reload nginx
```

---

## 7. Verification

Backend alive on loopback:

```bash
curl -I --max-time 3 http://127.0.0.1:4000
```

Health endpoint:

```bash
curl http://localhost:4000/health
```

Expected: a JSON status response.

Front door reachable: open `http://172.16.104.132` in a browser and confirm the page loads.

WAF engine enforcing:

```bash
grep SecRuleEngine /etc/nginx/modsecurity.conf
```

Expected: `SecRuleEngine On`.

Firewall ruleset:

```bash
sudo ufw status
```

Expected: only 2815 and 80 allowed.

Backend not exposed, run from the Mac:

```bash
curl --max-time 3 http://172.16.104.132:4000
```

Expected: connection times out or is refused.

Service state:

```bash
systemctl status webapp
```

Expected: `active (running)`.

Logs to watch during testing:

```bash
sudo tail -f /var/log/nginx/access.log
sudo tail -f /var/log/nginx/error.log
sudo journalctl -u webapp -f
```

---

## 8. Attack Simulation and Results

Three payloads representing common OWASP Top 10 classes were fired at port 80 from the Mac, followed by a direct-port bypass attempt.

```bash
curl -s -o /dev/null -w "%{http_code}\n" "http://172.16.104.132/?id=1'%20OR%20'1'='1"
curl -s -o /dev/null -w "%{http_code}\n" "http://172.16.104.132/?name=<script>alert(1)</script>"
curl -s -o /dev/null -w "%{http_code}\n" "http://172.16.104.132/?file=../../../../etc/passwd"
curl --max-time 3 http://172.16.104.132:4000
```

Results:

- **Attack 1 — SQL injection** (`?id=1' OR '1'='1`): blocked, HTTP `403`.
- **Attack 2 — Cross-site scripting** (`?name=<script>alert(1)</script>`): blocked, HTTP `403`.
- **Attack 3 — Path traversal** (`?file=../../../../etc/passwd`): blocked, HTTP `403`.
- **Attack 4 — Direct backend access** (`http://172.16.104.132:4000`): unreachable, dropped by UFW.

Each blocked request produced a matching entry in `/var/log/nginx/error.log` containing the client IP, the raw payload, and the OWASP rule ID that fired — evidence the request was stopped at the proxy and never reached Node.js.

The direct-port attempt confirms that the firewall, not the WAF, is what closes the bypass: the packet is discarded by the kernel before any userspace process sees it.

---

## 9. Daily Operations Reference

- Check status: `sudo systemctl status webapp`
- Start: `sudo systemctl start webapp`
- Stop: `sudo systemctl stop webapp`
- Restart: `sudo systemctl restart webapp`
- Live logs: `sudo journalctl -u webapp -f`
- Disable autostart: `sudo systemctl disable webapp`
- List open ports: `sudo ss -tlnp`
- Check a single port: `sudo ss -tlnp | grep :8080`

Optional Mac shortcut to avoid typing the port each time:

```bash
mkdir -p ~/.ssh && cat << 'EOF' >> ~/.ssh/config
Host webapp
    HostName 172.16.104.132
    User jay
    Port 2815
EOF
```

Then simply `ssh webapp`.

---

## 10. Lessons Learned

- **DetectionOnly is silent.** The WAF logs happily in that mode while blocking nothing. The `SecRuleEngine On` change is the whole point of the exercise.
- **A WAF without a firewall is theatre.** Before UFW, port 4000 was a wide-open side door that skipped every rule. Closing it at the kernel is what made the WAF meaningful.
- **Socket activation overrides `sshd_config`.** Editing the config alone does nothing on Ubuntu 24.04 until `ssh.socket` is disabled.
- **WebSockets need proxy headers.** Without `Upgrade`, `Connection`, and a long timeout, the client connects and then drops.
- **`npm start` is not `node index.js`.** Pick one and make the service match it, or the service will fail where the manual run succeeded.
- **DHCP addresses move.** Re-read the VM IP after every reboot instead of assuming the old one.

---

## 11. Future Improvements

- Static DHCP reservation or a hostname so the address survives reboots.
- TLS with a self-signed certificate so credentials and traffic are encrypted in transit.
- Fail2ban on the SSH port to ban repeat offenders.
- Nginx `limit_req` rate limiting on the API routes.
- Off-box log shipping so evidence survives a VM rebuild.
- Paranoia level tuning for the CRS ruleset, measured against false positives on legitimate traffic.
- Input validation and prepared statements inside the application itself, so protection does not depend on the WAF alone.

---

## 12. Screenshots

Screenshots are being added as the lab is documented

### 1. Ubuntu Server Setup
![Ubuntu Server](screenshots/1.png)

### 2. Server Running via Custom SSH (Port 2815)
![Server running by SSH](screenshots/2.png)

### 3. Housie Web Application Live
![Web Application running](screenshots/3.png)

### 4. OWASP Attack Demo Blocked by ModSecurity (403 Forbidden)
![Attack Demo](screenshots/4.png)

### 5. ModSecurity Error Logs & UFW Firewall Status
![Error logs & Firewall status](screenshots/5.png)

## Note

This is a self-contained home lab. The VM, the application data, and the certificate-free HTTP listener are all local; nothing here is reachable from the public internet without port forwarding.
