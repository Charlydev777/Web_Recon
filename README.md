
<p align="center">
  <img src="https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=700&size=28&pause=1000&color=39FF14&center=true&vCenter=true&width=500&lines=WebRecon+v1.0;Web+Reconnaissance+Tool;Python+%7C+Zero+Dependencies" alt="Typing SVG" />
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Python-3.6+-3776AB?style=for-the-badge&logo=python&logoColor=white"/>
  <img src="https://img.shields.io/badge/Dependencies-Zero-39FF14?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Platform-Linux%20%7C%20macOS%20%7C%20Windows-lightgrey?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge"/>
  <img src="https://img.shields.io/badge/Use-Authorized%20Only-red?style=for-the-badge"/>
</p>

<p align="center">
  <strong>Herramienta de reconocimiento web para fases iniciales de pentesting.</strong><br/>
  Sin dependencias externas — puro Python 3 stdlib.
</p>

<br/>

```
  ██╗    ██╗███████╗██████╗ ██████╗ ███████╗ ██████╗ ██████╗ ███╗  ██╗
  ██║    ██║██╔════╝██╔══██╗██╔══██╗██╔════╝██╔════╝██╔═══██╗████╗ ██║
  ██║ █╗ ██║█████╗  ██████╔╝██████╔╝█████╗  ██║     ██║   ██║██╔██╗██║
  ██║███╗██║██╔══╝  ██╔══██╗██╔══██╗██╔══╝  ██║     ██║   ██║██║╚████║
  ╚███╔███╔╝███████╗██████╔╝██║  ██║███████╗╚██████╗╚██████╔╝██║ ╚███║
   ╚══╝╚══╝ ╚══════╝╚═════╝ ╚═╝  ╚═╝╚══════╝ ╚═════╝ ╚═════╝ ╚═╝  ╚══╝
```

---

## 📡 ¿Qué es?

**WebRecon** es un script de reconocimiento pasivo/activo diseñado para la fase de *information gathering* en auditorías de seguridad web. Ejecuta **10 módulos en secuencia**, construye un perfil completo del objetivo y exporta todo en JSON.

Portable, ligero y ejecutable en cualquier entorno con Python 3 — sin `pip install`, sin configuración.

---

## 🗺️ Flujo de ejecución

```
  TARGET URL
      │
      ▼
  ┌─────────────────────────────────────────────────────────────┐
  │                                                             │
  │   01 ── DNS & IP ───────────────────────► IPv4, rDNS       │
  │   │                                                         │
  │   02 ── WHOIS ──────────────────────────► Registrar, fechas│
  │   │                                                         │
  │   03 ── HTTP Headers ───────────────────► Sec audit        │
  │   │                                                         │
  │   04 ── SSL/TLS ────────────────────────► Cert, SANs       │
  │   │                                                         │
  │   05 ── Subdominios ────────────────────► Wordlist + SANs  │
  │   │                                                         │
  │   06 ── Directorios ────────────────────► Rutas sensibles  │
  │   │                                                         │
  │   07 ── Links externos ─────────────────► Trackers, doms   │
  │   │                                                         │
  │   08 ── Fingerprinting ─────────────────► Stack tecnologico│
  │   │                                                         │
  │   09 ── Port Scan ──────────────────────► Puertos abiertos │
  │   │                                                         │
  │   10 ── Resumen ────────────────────────► CRITICO / ALTO   │
  │                                                             │
  └─────────────────────────────────────────────────────────────┘
      │
      ▼
  recon_<host>_<timestamp>.json
```

---

## 🧩 Módulos

| # | Módulo | Qué extrae | Técnica | Severidad |
|:-:|--------|------------|:-------:|:---------:|
| 🌐 | **01 · DNS & IP** | IPv4, reverse DNS, múltiples IPs, clasificación pública/privada | `socket` | 🟡 Recon |
| 📋 | **02 · WHOIS** | Registrar, fechas de creación/expiración, nameservers, país | `whois.iana.org` | 🟡 Recon |
| 📬 | **03 · HTTP Headers** | Headers completos + auditoría de 7 security headers críticos | `GET` | 🟠 Medio |
| 🔒 | **04 · SSL/TLS** | Versión de protocolo, cipher suite, validez del certificado, SANs | `ssl` · `:443` | 🔴 Alto |
| 🔎 | **05 · Subdominios** | Wordlist de 60 entradas + SANs extraídos del certificado | Brute-force DNS | 🟡 Recon |
| 📂 | **06 · Directorios** | 45+ rutas sensibles: `.env`, `.git`, `phpmyadmin`, `actuator`, backups… | HTTP fuzzing | 🔴 Crítico |
| 🔗 | **07 · Links externos** | Dominios referenciados, trackers y pixels de analítica | HTML parsing | 🟡 Recon |
| 🧬 | **08 · Fingerprinting** | ~20 tecnologías: CMS, frameworks, CDNs, servidores web | Regex · Headers | 🟠 Medio |
| 🚪 | **09 · Port Scan** | 19 puertos comunes con alerta en servicios de alto riesgo | TCP connect | 🔴 Alto |
| 📊 | **10 · Resumen** | Hallazgos priorizados por severidad + export JSON | Análisis | — |

> **Leyenda** — 🔴 Alto/Crítico · 🟠 Medio · 🟡 Informativo/Recon

---

## ⚡ Instalación

```bash
git clone https://github.com/usuario/webrecon.git
cd webrecon
```

> No requiere `pip install`. Solo Python 3.6+.

---

## 🚀 Uso

```bash
python webrecon.py <url_o_dominio>
```

**Ejemplos:**

```bash
# Dominio simple
python webrecon.py ejemplo.com

# URL completa
python webrecon.py https://tienda.ejemplo.com

# IP directa
python webrecon.py 192.168.1.1
```

---

## 🖥️ Output de ejemplo

```
──────────────────────────────────────────────────────────────
  01 · DNS & Resolucion de IP
──────────────────────────────────────────────────────────────
  [+] IPv4                     104.21.45.12
  [+] Reverse DNS              server.proveedor.net
  [+] Tipo IP                  Publica

──────────────────────────────────────────────────────────────
  04 · SSL/TLS
──────────────────────────────────────────────────────────────
  [+] Version TLS              TLSv1.3
  [+] Cipher Suite             TLS_AES_256_GCM_SHA384
  [+] Valido hasta             Sep 12 00:00:00 2026 GMT

──────────────────────────────────────────────────────────────
  03 · HTTP Headers
──────────────────────────────────────────────────────────────
  [OK] Strict-Transport-Security      max-age=31536000
  [XX] Content-Security-Policy        (ausente)
  [XX] X-Frame-Options                (ausente)
  [XX] Permissions-Policy             (ausente)

──────────────────────────────────────────────────────────────
  06 · Directorios y Rutas Sensibles
──────────────────────────────────────────────────────────────
  [200 OK]          /.env
  [403 Forbidden]   /phpmyadmin
  [200 OK]          /robots.txt
  [301 Redirect]    /admin

──────────────────────────────────────────────────────────────
  10 · Resumen de Hallazgos
──────────────────────────────────────────────────────────────

  NIVEL      HALLAZGO
  ────────────────────────────────────────────────────────
  CRITICO    Recurso sensible accesible: /.env
  ALTO       Servicio riesgoso expuesto: FTP (:21)
  ALTO       Servicio riesgoso expuesto: Telnet (:23)
  MEDIO      Header ausente: Content-Security-Policy
  MEDIO      Header ausente: X-Frame-Options
  INFO       Stack: WordPress, jQuery, Cloudflare, Nginx
  INFO       3 subdominios activos encontrados

  [OK] Reporte guardado: recon_ejemplo_com_1747123456.json
```

---

## 📦 Estructura del JSON exportado

```json
{
  "target": "https://ejemplo.com",
  "hostname": "ejemplo.com",
  "scan_time": "2026-05-15T14:30:00",
  "ip": "104.21.45.12",
  "reverse_dns": "server.proveedor.net",
  "whois": {
    "Registrar": "GoDaddy LLC",
    "Country": "MX",
    "Created": "2018-03-10",
    "Expires": "2027-03-10"
  },
  "ssl": {
    "version": "TLSv1.3",
    "cipher": "TLS_AES_256_GCM_SHA384",
    "valid_until": "Sep 12 00:00:00 2026 GMT",
    "sans": ["ejemplo.com", "www.ejemplo.com", "mail.ejemplo.com"]
  },
  "missing_security_headers": ["Content-Security-Policy", "X-Frame-Options"],
  "subdomains": [
    ["mail.ejemplo.com", "104.21.45.13"],
    ["dev.ejemplo.com",  "104.21.45.14"]
  ],
  "directories": [[".env", 200], ["phpmyadmin", 403]],
  "open_ports": [[22, "SSH"], [21, "FTP"], [80, "HTTP"], [443, "HTTPS"]],
  "technologies_detected": ["WordPress", "jQuery", "Cloudflare", "Nginx"],
  "external_domains": ["fonts.googleapis.com", "cdn.cloudflare.com"]
}
```

---

## 🛡️ Security headers auditados

```
  ┌──────────────────────────────────┬────────────────────────────────────────────┐
  │ Header                           │ Protege contra                             │
  ├──────────────────────────────────┼────────────────────────────────────────────┤
  │ Strict-Transport-Security        │ Downgrade attacks, fuerza HTTPS            │
  │ Content-Security-Policy          │ XSS, code injection, data injection        │
  │ X-Frame-Options                  │ Clickjacking                               │
  │ X-Content-Type-Options           │ MIME sniffing                              │
  │ Referrer-Policy                  │ Fuga de informacion en cabecera Referer    │
  │ Permissions-Policy               │ Acceso no autorizado a APIs del navegador  │
  │ X-XSS-Protection                 │ XSS en navegadores legacy                  │
  └──────────────────────────────────┴────────────────────────────────────────────┘
```

---

## 🧬 Tecnologías detectadas (fingerprinting)

```
  CMS          │  WordPress · Joomla · Drupal · Shopify · WooCommerce
  Frameworks   │  React · Vue.js · Angular · jQuery · Bootstrap
  Backend      │  Laravel · Django · PHP · ASP.NET · Node/Express
  Servidores   │  Nginx · Apache · IIS
  Infraestr.   │  Cloudflare · Google Analytics
```

---

## 🚨 Niveles de severidad

```
  ████  CRITICO  │  Recursos sensibles expuestos (.env, .git, adminer, actuator)
  ████  ALTO     │  Servicios peligrosos abiertos (Telnet, FTP, RDP, SMB, VNC)
                 │  Ausencia de SSL/HTTPS
  ████  MEDIO    │  Security headers ausentes
  ████  INFO     │  Stack tecnologico identificado · Subdominios activos
```

---

## ⚠️ Limitaciones

- **WHOIS** consulta solo `whois.iana.org`. Para dominios `.com`, `.mx` los datos pueden ser parciales — complementar con `whois` nativo del SO.
- **Wordlists** de subdominios y directorios son básicas por diseño. Para cobertura profunda combinar con las herramientas listadas arriba.
- **Port scan** con timeouts ajustados para velocidad, no exhaustividad.

---

## 📋 Requisitos

| Requisito | Detalle |
|-----------|---------|
| Python | 3.6+ |
| Librerías externas | Ninguna (100% stdlib) |
| Sistema operativo | Linux · macOS · Windows |

---

## 🔴 Uso ético y legal

```
  ╔══════════════════════════════════════════════════════════════╗
  ║  AVISO LEGAL                                                 ║
  ║                                                              ║
  ║  Esta herramienta es para uso EXCLUSIVO en sistemas          ║
  ║  propios o en los que se cuente con AUTORIZACION ESCRITA.    ║
  ║                                                              ║
  ║  El uso no autorizado puede constituir un delito bajo        ║
  ║  la legislacion aplicable en tu pais.                        ║
  ║                                                              ║
  ║  El autor no se hace responsable del mal uso de              ║
  ║  esta herramienta.                                           ║
  ╚══════════════════════════════════════════════════════════════╝
```

---

## 📄 Licencia

Distribuido bajo licencia **MIT** — ver [`LICENSE`](LICENSE) para más detalles.

---

