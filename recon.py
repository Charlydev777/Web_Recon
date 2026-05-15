#!/usr/bin/env python3
# ============================================================
#  NEXCORE WebRecon v1.0
#  by NEXCORE IT Solutions | Cancun, Mexico
#  Solo uso etico. Unicamente en objetivos autorizados.
# ============================================================

import socket, ssl, json, re, sys, time, threading
import urllib.request, urllib.parse, urllib.error, ipaddress
from datetime import datetime


class C:
    RESET  = "\033[0m";  BOLD   = "\033[1m";   DIM    = "\033[2m"
    GREEN  = "\033[38;5;118m"; CYAN   = "\033[38;5;87m"
    YELLOW = "\033[38;5;226m"; RED    = "\033[38;5;196m"
    GRAY   = "\033[38;5;245m"; WHITE  = "\033[38;5;255m"


def banner():
    print(f"""
{C.GREEN}{C.BOLD}
  NEXCORE WebRecon v1.0
{C.CYAN}  Herramienta de Reconocimiento Web para Pentesting
{C.GRAY}  Solo uso etico y autorizado | NEXCORE IT Solutions | Cancun MX
{C.RESET}""")

def section(t): print(f"\n{C.GREEN}{'─'*62}{C.RESET}\n{C.BOLD}{C.WHITE}  {t}{C.RESET}\n{C.GREEN}{'─'*62}{C.RESET}")
def ok(l, v):   print(f"  {C.GREEN}[+]{C.RESET} {C.CYAN}{l:<24}{C.RESET} {C.WHITE}{v}{C.RESET}")
def warn(m):    print(f"  {C.YELLOW}[!]{C.RESET} {m}")
def fail(m):    print(f"  {C.RED}[-]{C.RESET} {m}")
def info(m):    print(f"  {C.GRAY}[.]{C.RESET} {m}")


def normalize_url(url):
    if not url.startswith(("http://","https://")): url = "https://"+url
    return url.rstrip("/")

def get_hostname(url):
    p = urllib.parse.urlparse(url); return p.netloc or p.path

def fetch(url, timeout=8):
    try:
        req = urllib.request.Request(url, headers={"User-Agent":"Mozilla/5.0 (NEXCORE-Recon/1.0)"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, dict(r.headers), r.read(60000).decode("utf-8","replace")
    except urllib.error.HTTPError as e: return e.code, dict(e.headers) if e.headers else {}, ""
    except: return None, {}, ""


# ── 01 DNS ────────────────────────────────────
def module_dns(host, R):
    section("01 · DNS & Resolucion de IP")
    try:
        ip = socket.gethostbyname(host); ok("IPv4", ip); R["ip"] = ip
        try: rev = socket.gethostbyaddr(ip); ok("Reverse DNS", rev[0]); R["reverse_dns"] = rev[0]
        except: warn("Reverse DNS no disponible")
        try:
            ips = list({x[4][0] for x in socket.getaddrinfo(host, None)})
            if len(ips)>1: ok("Multiples IPs", ", ".join(ips)); R["all_ips"]=ips
        except: pass
        try: ok("Tipo IP","Privada" if ipaddress.ip_address(ip).is_private else "Publica")
        except: pass
    except socket.gaierror as e: fail(f"No se pudo resolver: {e}")


# ── 02 WHOIS ──────────────────────────────────
def module_whois(host, R):
    section("02 · WHOIS")
    try:
        parts = host.split("."); domain = ".".join(parts[-2:])
        s = socket.socket(); s.settimeout(10); s.connect(("whois.iana.org",43))
        s.sendall((domain+"\r\n").encode())
        raw=b""
        while True:
            c=s.recv(4096)
            if not c: break
            raw+=c
        s.close(); text=raw.decode("utf-8","replace"); R["whois_raw"]=text
        campos = {"Registrar":r"registrar:\s*(.+)","Registrant Org":r"registrant.*?organization:\s*(.+)",
                  "Created":r"created:\s*(.+)","Expires":r"expir\w+:\s*(.+)",
                  "Name Servers":r"nserver:\s*(.+)","Status":r"status:\s*(.+)","Country":r"country:\s*(.+)"}
        found = {}
        for label,pat in campos.items():
            m = re.findall(pat, text, re.IGNORECASE)
            if m: ok(label, m[0].strip()); found[label]=m[0].strip()
        if not found: warn(f"Datos limitados via IANA. Prueba: whois {domain}")
        R["whois"]=found
    except Exception as e: fail(f"WHOIS fallo: {e}")


# ── 03 HTTP HEADERS ───────────────────────────
SEC_HDRS = ["Strict-Transport-Security","Content-Security-Policy","X-Frame-Options",
            "X-Content-Type-Options","Referrer-Policy","Permissions-Policy","X-XSS-Protection"]

def module_headers(url, R):
    section("03 · HTTP Headers")
    status, headers, _ = fetch(url)
    if status is None: fail("No se pudo conectar"); return
    ok("HTTP Status", str(status)); R["status"]=status; R["headers"]=headers
    print(f"\n  {C.BOLD}Headers recibidos:{C.RESET}")
    for k,v in sorted(headers.items()): print(f"  {C.DIM}{k:<36}{C.RESET} {C.WHITE}{v[:80]}{C.RESET}")
    print(f"\n  {C.BOLD}Auditoria de seguridad:{C.RESET}")
    missing=[]; hl={k.lower():v for k,v in headers.items()}
    for sh in SEC_HDRS:
        if sh.lower() in hl: print(f"  {C.GREEN}[OK]{C.RESET} {sh:<36} {C.GRAY}{hl[sh.lower()][:50]}{C.RESET}")
        else: print(f"  {C.RED}[XX]{C.RESET} {C.RED}{sh}{C.RESET}  {C.GRAY}(ausente){C.RESET}"); missing.append(sh)
    R["missing_security_headers"]=missing
    techs=[]
    for key in ("server","x-powered-by"):
        if key in hl: ok(key.title(), hl[key]); techs.append(hl[key])
    R["technologies_from_headers"]=techs


# ── 04 SSL/TLS ────────────────────────────────
def module_ssl(host, R):
    section("04 · SSL/TLS")
    try:
        ctx=ssl.create_default_context()
        conn=ctx.wrap_socket(socket.socket(), server_hostname=host)
        conn.settimeout(8); conn.connect((host,443))
        cert=conn.getpeercert(); tls=conn.version(); cipher=conn.cipher()[0]; conn.close()
        ok("Version TLS",tls); ok("Cipher Suite",cipher)
        subj=dict(x[0] for x in cert.get("subject",[])); iss=dict(x[0] for x in cert.get("issuer",[]))
        ok("CN",subj.get("commonName","N/A")); ok("Emisor",iss.get("organizationName","N/A"))
        ok("Valido desde",cert.get("notBefore","N/A")); ok("Valido hasta",cert.get("notAfter","N/A"))
        sans=[v for t,v in cert.get("subjectAltName",[]) if t=="DNS"]
        if sans:
            ok("SANs",f"{len(sans)} nombre(s)")
            for s in sans[:12]: info(s)
            R["ssl_sans"]=sans
        R["ssl"]={"version":tls,"cipher":cipher,"subject":subj,"issuer":iss,
                  "valid_until":cert.get("notAfter"),"sans":sans}
    except ssl.SSLError as e: fail(f"Error SSL: {e}")
    except ConnectionRefusedError: warn("Puerto 443 cerrado")
    except Exception as e: fail(f"SSL fallo: {e}")


# ── 05 SUBDOMINIOS ────────────────────────────
SUBS_WL = ["www","mail","ftp","smtp","webmail","admin","administrator","portal","dashboard","panel",
           "api","api2","v1","v2","dev","development","staging","test","beta","demo","sandbox","uat",
           "app","apps","mobile","m","vpn","remote","ssh","rdp","blog","shop","store","cdn","media",
           "static","assets","login","auth","sso","db","database","mysql","mongo","redis","git",
           "gitlab","jenkins","ci","ns1","ns2","dns","mx","intranet","internal","corp","legacy",
           "cpanel","whm","plesk","webmin","monitor","nagios","grafana","kibana","help","support",
           "ticket","docs","wiki"]

def _res(sub, base, found, lock):
    fqdn=f"{sub}.{base}"
    try: ip=socket.gethostbyname(fqdn); found.append((fqdn,ip)) if True else None
    except: pass
    # needs lock
def _res_safe(sub, base, found, lock):
    fqdn=f"{sub}.{base}"
    try:
        ip=socket.gethostbyname(fqdn)
        with lock: found.append((fqdn,ip))
    except: pass

def module_subdomains(host, R):
    section("05 · Enumeracion de Subdominios")
    parts=host.split("."); base=".".join(parts[-2:])
    info(f"Base: {base} | Wordlist: {len(SUBS_WL)} entradas")
    found,lock,threads=[],threading.Lock(),[]
    for sub in SUBS_WL:
        t=threading.Thread(target=_res_safe,args=(sub,base,found,lock)); t.daemon=True; threads.append(t); t.start()
    for t in threads: t.join(timeout=5)
    for san in R.get("ssl_sans",[]):
        clean=san.lstrip("*.")
        if clean not in {f for f,_ in found}:
            try: ip=socket.gethostbyname(clean); found.append((clean,ip))
            except: pass
    if found:
        ok("Subdominios encontrados",str(len(found)))
        for fqdn,ip in sorted(found): print(f"  {C.GREEN}  ->{C.RESET} {C.WHITE}{fqdn:<42}{C.RESET} {C.GRAY}{ip}{C.RESET}")
        R["subdomains"]=found
    else: warn("Sin subdominios con esta wordlist")


# ── 06 DIRECTORIOS ────────────────────────────
DIR_WL = ["admin","administrator","login","panel","dashboard","wp-admin","wp-login.php","wordpress",
          "wp-content","phpmyadmin","pma","myadmin","api","api/v1","api/v2","graphql",
          ".git",".git/config",".env",".htaccess","backup","backups","bak","old","archive",
          "config","configuration","conf","settings","upload","uploads","files","media",
          "robots.txt","sitemap.xml",".well-known/security.txt","server-status","server-info",
          "test","logs","log","error.log","access.log","readme.md","README.md","CHANGELOG.md",
          "license.txt","info.php","phpinfo.php","test.php","web.config","web.xml",
          "swagger","swagger-ui","swagger.json","openapi.json",
          "actuator","actuator/health","actuator/env","console","h2-console","adminer.php"]

ST_LABEL={200:(C.GREEN,"200 OK"),201:(C.GREEN,"201 Created"),301:(C.CYAN,"301 Redirect"),
          302:(C.CYAN,"302 Redirect"),401:(C.YELLOW,"401 Auth Required"),403:(C.YELLOW,"403 Forbidden")}

def _chk(base_url, path, found, lock):
    url=f"{base_url}/{path}"
    try:
        req=urllib.request.Request(url,headers={"User-Agent":"Mozilla/5.0 (NEXCORE-Recon/1.0)"})
        with urllib.request.urlopen(req,timeout=5) as r: st=r.status
    except urllib.error.HTTPError as e: st=e.code
    except: return
    if st in ST_LABEL:
        with lock: found.append((path,st))

def module_directories(url, R):
    section("06 · Directorios y Rutas Sensibles")
    info(f"Probando {len(DIR_WL)} rutas...")
    found,lock,threads=[],threading.Lock(),[]
    for path in DIR_WL:
        t=threading.Thread(target=_chk,args=(url,path,found,lock)); t.daemon=True; threads.append(t); t.start()
        if len(threads)%25==0:
            for th in threads[-25:]: th.join(timeout=6)
    for t in threads: t.join(timeout=6)
    if found:
        ok("Rutas encontradas",str(len(found)))
        for path,st in sorted(found,key=lambda x:x[1]):
            color,label=ST_LABEL.get(st,(C.WHITE,str(st)))
            print(f"  {color}[{label}]{C.RESET} /{path}")
        R["directories"]=found
    else: warn("Sin rutas conocidas accesibles")


# ── 07 LINKS EXTERNOS ─────────────────────────
TRACKERS=["doubleclick","googletagmanager","googlesyndication","facebook.net","connect.facebook",
          "analytics","pixel","track","beacon","adservice","adsystem"]

def module_links(url, host, R):
    section("07 · Links y Conexiones Externas")
    _,_,body=fetch(url)
    if not body: fail("No se pudo obtener HTML"); return
    raw=re.findall(r'(?:href|src|action)=["\']([^"\'<>]+)["\']',body,re.IGNORECASE)
    raw+=re.findall(r'https?://[^\s"\'<>()]+',body)
    internal,external,trackers=[],[],[]
    for link in set(raw):
        link=link.strip()
        if not link or link.startswith(("#","javascript:","mailto:","tel:")): continue
        if link.startswith("//"): link="https:"+link
        if link.startswith("http"):
            p=urllib.parse.urlparse(link); nl=p.netloc
            if host in nl: internal.append(link)
            else:
                external.append(link)
                if any(k in nl for k in TRACKERS): trackers.append(link)
        else: internal.append(link)
    ok("Links internos",str(len(internal))); ok("Links externos",str(len(external)))
    if external:
        ext_d=sorted({urllib.parse.urlparse(l).netloc for l in external if urllib.parse.urlparse(l).netloc})
        print(f"\n  {C.BOLD}Dominios externos ({len(ext_d)}):{C.RESET}")
        for d in ext_d[:25]: print(f"  {C.GRAY}  o{C.RESET} {d}")
        R["external_domains"]=ext_d
    if trackers:
        print(f"\n  {C.YELLOW}[!] Trackers / Pixels ({len(trackers)}):{C.RESET}")
        for l in trackers[:10]: print(f"  {C.YELLOW}  ^{C.RESET} {l[:80]}")
    R["links"]={"internal_count":len(internal),"external_count":len(external),"trackers":trackers}


# ── 08 FINGERPRINTING ─────────────────────────
TECH_SIG = {
    "WordPress":        [r"/wp-content/",r"/wp-includes/"],
    "Joomla":           [r"/components/com_",r"Joomla"],
    "Drupal":           [r"Drupal\.settings",r"/sites/default/files/"],
    "React":            [r"data-reactroot",r"__REACT_"],
    "Vue.js":           [r"Vue\.js",r"__vue__"],
    "Angular":          [r"ng-version=",r"angular\.min\.js"],
    "jQuery":           [r"jquery[\.-]\d+\.",r"jQuery v"],
    "Bootstrap":        [r"bootstrap\.min\.css"],
    "Laravel":          [r"laravel",r"XSRF-TOKEN"],
    "Django":           [r"csrfmiddlewaretoken"],
    "PHP":              [r'\.php"',r"PHPSESSID"],
    "ASP.NET":          [r"__VIEWSTATE",r"\.aspx"],
    "Google Analytics": [r"google-analytics\.com",r"gtag\("],
    "Cloudflare":       [r"cloudflare",r"cf-ray"],
    "Shopify":          [r"Shopify",r"cdn\.shopify\.com"],
    "WooCommerce":      [r"woocommerce"],
    "Node/Express":     [r"X-Powered-By.*Express"],
    "Nginx":            [r"nginx"],
    "Apache":           [r"Apache"],
    "IIS":              [r"Microsoft-IIS"],
}

def module_fingerprint(url, host, R):
    section("08 · Fingerprinting de Tecnologias")
    _,headers,body=fetch(url)
    if not body and not headers: fail("Sin datos"); return
    corpus=body+str(headers); detected=[]
    for tech,pats in TECH_SIG.items():
        for p in pats:
            if re.search(p,corpus,re.IGNORECASE): detected.append(tech); break
    if detected:
        ok("Tecnologias detectadas","")
        for t in detected: print(f"  {C.GREEN}  >{C.RESET} {t}")
    else: info("Sin tecnologias conocidas detectadas")
    R["technologies_detected"]=detected


# ── 09 PORT SCAN ──────────────────────────────
PORTS={21:"FTP",22:"SSH",23:"Telnet",25:"SMTP",53:"DNS",80:"HTTP",110:"POP3",143:"IMAP",
       443:"HTTPS",445:"SMB",3306:"MySQL",3389:"RDP",5432:"PostgreSQL",5900:"VNC",
       6379:"Redis",8080:"HTTP-Alt",8443:"HTTPS-Alt",8888:"Dev Server",27017:"MongoDB"}
RISKY={"Telnet","FTP","SMB","VNC","RDP","MongoDB","Redis"}

def _scan(ip, port, label, found, lock):
    try:
        s=socket.socket(); s.settimeout(1.5)
        if s.connect_ex((ip,port))==0:
            with lock: found.append((port,label))
        s.close()
    except: pass

def module_portscan(ip, R):
    section("09 · Port Scan (puertos comunes)")
    info(f"Escaneando {len(PORTS)} puertos en {ip}...")
    found,lock,threads=[],threading.Lock(),[]
    for port,label in PORTS.items():
        t=threading.Thread(target=_scan,args=(ip,port,label,found,lock)); t.daemon=True; threads.append(t); t.start()
    for t in threads: t.join(timeout=3)
    if found:
        ok("Puertos abiertos",str(len(found)))
        for port,label in sorted(found):
            color=C.RED if label in RISKY else C.GREEN
            tag=" [!RIESGO]" if label in RISKY else ""
            print(f"  {color}[OPEN]{C.RESET} {port:<6} {label}{C.RED}{tag}{C.RESET}")
        R["open_ports"]=found
    else: info("Sin puertos abiertos detectados (firewall?)")


# ── 10 RESUMEN Y EXPORT ───────────────────────
def export_json(R, host):
    fname=f"recon_{host.replace('.','_')}_{int(time.time())}.json"
    try:
        with open(fname,"w",encoding="utf-8") as f: json.dump(R,f,indent=2,ensure_ascii=False,default=str)
        return fname
    except: return None

def module_summary(R, host):
    section("10 · Resumen de Hallazgos")
    issues=[]
    for h in R.get("missing_security_headers",[]): issues.append(("MEDIO",f"Header ausente: {h}"))
    for p,l in R.get("open_ports",[]):
        if l in RISKY: issues.append(("ALTO",f"Servicio riesgoso expuesto: {l} (:{p})"))
    for d,_ in R.get("directories",[]):
        if any(x in d for x in [".env",".git","config","backup","phpinfo","adminer","phpmyadmin","actuator"]):
            issues.append(("CRITICO",f"Recurso sensible accesible: /{d}"))
    if not R.get("ssl"): issues.append(("ALTO","Sin certificado SSL"))
    if R.get("technologies_detected"): issues.append(("INFO","Stack: "+", ".join(R["technologies_detected"])))
    if R.get("subdomains"): issues.append(("INFO",f"{len(R['subdomains'])} subdominios activos encontrados"))
    lc={"CRITICO":C.RED,"ALTO":C.RED,"MEDIO":C.YELLOW,"INFO":C.CYAN}
    if issues:
        print(f"\n  {'NIVEL':<10} HALLAZGO\n  {'─'*56}")
        for level,msg in issues: print(f"  {lc.get(level,C.WHITE)}{level:<10}{C.RESET} {msg}")
    else: print(f"  {C.GREEN}No se detectaron vulnerabilidades obvias{C.RESET}")
    fname=export_json(R,host)
    if fname: print(f"\n  {C.GREEN}[OK]{C.RESET} Reporte guardado: {C.CYAN}{fname}{C.RESET}")


# ── MAIN ──────────────────────────────────────
def run(url_input):
    banner()
    url=normalize_url(url_input); host=get_hostname(url)
    R={"target":url,"hostname":host,"scan_time":datetime.now().isoformat()}
    print(f"\n  {C.BOLD}Target :{C.RESET} {C.CYAN}{url}{C.RESET}")
    print(f"  {C.BOLD}Host   :{C.RESET} {C.WHITE}{host}{C.RESET}")
    print(f"  {C.BOLD}Inicio :{C.RESET} {C.GRAY}{R['scan_time']}{C.RESET}")
    module_dns(host,R)
    module_whois(host,R)
    module_headers(url,R)
    module_ssl(host,R)
    module_subdomains(host,R)
    module_directories(url,R)
    module_links(url,host,R)
    module_fingerprint(url,host,R)
    if R.get("ip"): module_portscan(R["ip"],R)
    module_summary(R,host)
    print(f"\n{C.GREEN}{'='*62}{C.RESET}\n{C.BOLD}{C.WHITE}  Escaneo completado · NEXCORE WebRecon{C.RESET}\n{C.GREEN}{'='*62}{C.RESET}\n")

if __name__=="__main__":
    if len(sys.argv)<2:
        print(f"\n{C.YELLOW}Uso:{C.RESET}  python nexcore_recon.py <url_o_dominio>")
        print(f"       python nexcore_recon.py ejemplo.com")
        print(f"       python nexcore_recon.py https://tienda.ejemplo.com")
        print(f"\n{C.GRAY}  Solo usar en sistemas propios o con autorizacion escrita.{C.RESET}\n")
        sys.exit(1)
    try: run(sys.argv[1])
    except KeyboardInterrupt: print(f"\n\n  {C.YELLOW}[!] Interrumpido.{C.RESET}\n"); sys.exit(0)
