# Aegis3D — Real-Time 3D Attack Surface & Global Threat Command

Aegis3D is a full-stack, real-time cybersecurity reconnaissance and global threat intelligence platform built with **React**, **TypeScript**, **Three.js (WebGL)**, **Node.js / Express**, and **Gemini AI**. Every threat beacon, TLS certificate fingerprint, DNS record, HTTP security header, subdomain, and CVE displayed in the interface is fetched and audited live—with zero hardcoded mock datasets.

## Core Capabilities

- **Interactive 3D Global Threat Globe**: Ingests live active Botnet/Malware C2 feeds (`abuse.ch` Feodo Tracker & SSLBL, Emerging Threats) and resolves real GeoIP coordinates to plot live threat beacons and curved trajectory arcs on a procedurally rendered obsidian Earth.
- **Live Attack Surface Reconnaissance (`/api/recon`)**: Enter any public domain to run 11 parallel real-time probes:
  - **DNS Enumeration**: Live `A`, `AAAA`, `MX`, `NS`, `TXT`, `CAA`, plus strict SPF (`~all`/`-all`) & DMARC policy inspection.
  - **TLS/SSL Handshake Inspector**: Real port-443 X.509 certificate chain verification, issuer, cipher suite, protocol version, expiry countdown, SHA-256 fingerprint, and Subject Alternative Names.
  - **HTTP Security & Redirect Audit**: Verifies HTTP→HTTPS redirect enforcement alongside `HSTS`, `CSP` (with unsafe directive checks), `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy`, `COOP`, and server banner exposure into a transparent `A+`–`F` grade with **1-click Print PDF & JSON export**.
  - **Live TCP Edge Port & RDAP Registry Probes**: Measures real TCP handshake latency across common public service ports (`443`, `80`, `22`, `25`, `587`, `8443`) and queries live RDAP domain registry standing (registrar, domain age, and transfer-lock protection).
  - **Certificate Transparency Subdomain Discovery**: Queries live public CT logs (`crt.sh`) combined with TLS SANs to surface exposed subdomains and pivot directly into scanning them.
- **3D Attack Surface Orbital Topology**: Transforms any live domain scan into a multi-ring 3D orbital command graph with live color-coded radial laser tethers linking audit controls, DNS infrastructure, and discovered CT subdomains to the central target core.
- **Live Zero-Day & GitHub Supply-Chain Auditor (`/api/supplychain/github`)**: Streams the official **CISA KEV** catalog, queries **OSV.dev** live per package, and audits any public GitHub repository's live `package.json` or `requirements.txt` in a single batch OSV.dev API call.
- **AI Security Analyst & Remediation Playbooks (`/api/ai/analyze`)**: Synthesizes real domain scans, GitHub supply-chain audits, or active CVEs server-side into structured executive risk summaries, concrete attack paths, and copy-paste hardening configurations.

## Built-In Security Safeguards

- **Private-Network & SSRF Protection**: Strictly validates user-supplied hostnames and blocks loopback, private RFC1918, link-local, cloud metadata, and reserved IPv4/IPv6 ranges both pre- and post-DNS resolution before opening TLS or HTTP connections.
- **Server-Side Credential Isolation**: `GEMINI_API_KEY` is accessed exclusively on the backend server via environment variables and never exposed to client bundles.
- **Safe Output Rendering & Rate Limiting**: All live external responses are rendered via safe React text bindings with request timeouts and per-client probe throttling.

## Quick Start (Local Development)

```bash
# 1. Install dependencies
npm install

# 2. Configure environment variables
cp .env.example .env
# Add your GEMINI_API_KEY inside .env (optional: live recon & threat feeds work even without an AI key)

# 3. Start full-stack dev server (Express API + Vite frontend on port 3000)
npm run dev
```

## Production Build & Deployment

```bash
npm run build
NODE_ENV=production npm start
```

Deploy directly to **Cloud Run**, **Render**, **Railway**, or **Fly.io** by setting `GEMINI_API_KEY` as an environment secret and exposing port `3000`.
