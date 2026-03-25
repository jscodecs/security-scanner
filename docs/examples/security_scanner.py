#!/usr/bin/env python3
"""
========================================================
  SECURITY SCANNER - Análise de Vulnerabilidades
  Uso legítimo: auditoria do próprio sistema/rede
========================================================
"""

import os
import sys
import stat
import socket
import hashlib
import subprocess
import platform
import json
import re
from datetime import datetime
from pathlib import Path

# ── Cores para terminal ──────────────────────────────
RED    = "\033[91m"
YELLOW = "\033[93m"
GREEN  = "\033[92m"
CYAN   = "\033[96m"
BOLD   = "\033[1m"
RESET  = "\033[0m"

# ── Assinaturas de arquivos suspeitos (hashes MD5 fictícios para demo) ──
# Em produção, use bases como VirusTotal, ClamAV ou YARA rules
KNOWN_MALICIOUS_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e": "Arquivo vazio suspeito",
    "44d88612fea8a8f36de82e1278abb02f": "EICAR Test File (antivírus teste)",
}

# ── Extensões frequentemente usadas em malware ──────
SUSPICIOUS_EXTENSIONS = {
    ".exe", ".bat", ".cmd", ".vbs", ".ps1", ".sh",
    ".jar", ".py", ".php", ".js", ".hta", ".wsf",
    ".scr", ".com", ".pif", ".reg",
}

# ── Portas comuns associadas a serviços perigosos ───
DANGEROUS_PORTS = {
    21:   "FTP (transferência sem criptografia)",
    23:   "Telnet (sem criptografia)",
    445:  "SMB (alvo frequente de ransomware)",
    1433: "MSSQL exposto",
    3306: "MySQL exposto",
    3389: "RDP (acesso remoto)",
    4444: "Metasploit padrão / backdoor",
    5900: "VNC (acesso remoto)",
    6667: "IRC (usado por botnets)",
    8080: "HTTP alternativo",
}

results = {
    "timestamp": datetime.now().isoformat(),
    "host": platform.node(),
    "os": platform.system(),
    "findings": []
}


# ────────────────────────────────────────────────────
def banner():
    print(f"""{CYAN}{BOLD}
 ╔══════════════════════════════════════════════╗
 ║     SECURITY SCANNER — Análise do Sistema    ║
 ║   ⚠  Use apenas em sistemas autorizados  ⚠   ║
 ╚══════════════════════════════════════════════╝
{RESET}""")


def section(title):
    print(f"\n{BOLD}{CYAN}{'─'*50}{RESET}")
    print(f"{BOLD}  {title}{RESET}")
    print(f"{CYAN}{'─'*50}{RESET}")


def ok(msg):    print(f"  {GREEN}[✔]{RESET} {msg}")
def warn(msg):  print(f"  {YELLOW}[!]{RESET} {msg}")
def alert(msg): print(f"  {RED}[✘]{RESET} {msg}")
def info(msg):  print(f"  {CYAN}[i]{RESET} {msg}")


def add_finding(category, severity, description):
    results["findings"].append({
        "category": category,
        "severity": severity,
        "description": description
    })


# ────────────────────────────────────────────────────
# 1. INFORMAÇÕES DO SISTEMA
# ────────────────────────────────────────────────────
def scan_system_info():
    section("1. INFORMAÇÕES DO SISTEMA")
    info(f"Host      : {platform.node()}")
    info(f"OS        : {platform.system()} {platform.release()}")
    info(f"Versão    : {platform.version()}")
    info(f"Python    : {sys.version.split()[0]}")
    info(f"Usuário   : {os.environ.get('USER', os.environ.get('USERNAME', 'desconhecido'))}")


# ────────────────────────────────────────────────────
# 2. SCAN DE PORTAS ABERTAS
# ────────────────────────────────────────────────────
def scan_open_ports(target="127.0.0.1", ports=None):
    section("2. SCAN DE PORTAS ABERTAS (localhost)")
    if ports is None:
        ports = list(DANGEROUS_PORTS.keys()) + [22, 80, 443, 8443]

    open_ports = []
    info(f"Verificando {len(ports)} portas em {target} ...")

    for port in sorted(ports):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((target, port))
        sock.close()
        if result == 0:
            open_ports.append(port)
            desc = DANGEROUS_PORTS.get(port, "Serviço desconhecido")
            if port in DANGEROUS_PORTS:
                alert(f"Porta {port:5d} ABERTA  → {desc}")
                add_finding("Portas", "HIGH", f"Porta {port} aberta: {desc}")
            else:
                ok(f"Porta {port:5d} aberta  → {desc}")

    if not open_ports:
        ok("Nenhuma porta perigosa encontrada.")
    return open_ports


# ────────────────────────────────────────────────────
# 3. PERMISSÕES INSEGURAS EM ARQUIVOS
# ────────────────────────────────────────────────────
def scan_file_permissions(paths=None):
    section("3. PERMISSÕES INSEGURAS EM ARQUIVOS")
    if paths is None:
        home = Path.home()
        paths = [home, Path("/tmp"), Path("/var/tmp")] if platform.system() != "Windows" else [Path(os.environ.get("USERPROFILE", "C:\\Users"))]

    found = 0
    for base_path in paths:
        if not base_path.exists():
            continue
        info(f"Verificando: {base_path}")
        try:
            for entry in base_path.rglob("*"):
                try:
                    if not entry.is_file():
                        continue
                    st = entry.stat()
                    mode = oct(stat.S_IMODE(st.st_mode))

                    # Arquivo world-writable
                    if st.st_mode & stat.S_IWOTH:
                        warn(f"World-writable: {entry} ({mode})")
                        add_finding("Permissões", "MEDIUM", f"Arquivo world-writable: {entry}")
                        found += 1

                    # SUID/SGID suspeito (Linux/Mac)
                    if platform.system() != "Windows":
                        if st.st_mode & (stat.S_ISUID | stat.S_ISGID):
                            warn(f"SUID/SGID set : {entry} ({mode})")
                            add_finding("Permissões", "HIGH", f"SUID/SGID em: {entry}")
                            found += 1
                except (PermissionError, OSError):
                    pass
        except (PermissionError, OSError):
            pass

    if found == 0:
        ok("Nenhuma permissão insegura encontrada nos diretórios verificados.")


# ────────────────────────────────────────────────────
# 4. SCAN DE ARQUIVOS SUSPEITOS (por extensão + hash)
# ────────────────────────────────────────────────────
def md5_file(path, block_size=65536):
    h = hashlib.md5()
    try:
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(block_size), b""):
                h.update(block)
        return h.hexdigest()
    except (IOError, PermissionError):
        return None


def scan_suspicious_files(scan_dirs=None, max_files=500):
    section("4. ARQUIVOS SUSPEITOS (extensão + hash)")
    if scan_dirs is None:
        scan_dirs = [Path.home() / "Downloads", Path("/tmp")] if platform.system() != "Windows" \
                    else [Path(os.environ.get("USERPROFILE", "C:\\Users")) / "Downloads"]

    scanned = 0
    suspicious = 0

    for base in scan_dirs:
        if not base.exists():
            info(f"Diretório não encontrado: {base}")
            continue
        info(f"Escaneando: {base}")
        for entry in base.rglob("*"):
            if scanned >= max_files:
                warn(f"Limite de {max_files} arquivos atingido.")
                break
            if not entry.is_file():
                continue
            scanned += 1
            ext = entry.suffix.lower()

            # Verificação por hash
            digest = md5_file(entry)
            if digest and digest in KNOWN_MALICIOUS_HASHES:
                alert(f"HASH MALICIOSO: {entry}")
                alert(f"         Hash : {digest} → {KNOWN_MALICIOUS_HASHES[digest]}")
                add_finding("Malware", "CRITICAL", f"Hash malicioso em {entry}: {KNOWN_MALICIOUS_HASHES[digest]}")
                suspicious += 1
                continue

            # Verificação por extensão suspeita
            if ext in SUSPICIOUS_EXTENSIONS:
                warn(f"Extensão suspeita: {entry.name:40s} [{ext}]")
                add_finding("Arquivos", "LOW", f"Extensão suspeita: {entry}")
                suspicious += 1

    info(f"Arquivos escaneados: {scanned} | Suspeitos: {suspicious}")
    if suspicious == 0:
        ok("Nenhum arquivo suspeito encontrado.")


# ────────────────────────────────────────────────────
# 5. PROCESSOS EM EXECUÇÃO SUSPEITOS
# ────────────────────────────────────────────────────
SUSPICIOUS_PROCESS_PATTERNS = [
    r"nc\b", r"netcat", r"ncat", r"nmap",
    r"meterpreter", r"mimikatz", r"powersploit",
    r"cobaltstrike", r"cryptominer", r"xmrig",
    r"torrent", r"darkcomet", r"njrat",
]


def scan_processes():
    section("5. PROCESSOS SUSPEITOS EM EXECUÇÃO")
    try:
        if platform.system() == "Windows":
            output = subprocess.check_output(["tasklist"], text=True, stderr=subprocess.DEVNULL)
        else:
            output = subprocess.check_output(["ps", "aux"], text=True, stderr=subprocess.DEVNULL)

        lines = output.splitlines()
        found = 0
        for line in lines:
            for pattern in SUSPICIOUS_PROCESS_PATTERNS:
                if re.search(pattern, line, re.IGNORECASE):
                    alert(f"Processo suspeito: {line.strip()[:80]}")
                    add_finding("Processos", "HIGH", f"Processo suspeito: {line.strip()[:80]}")
                    found += 1
                    break

        if found == 0:
            ok("Nenhum processo suspeito identificado.")
    except (subprocess.SubprocessError, FileNotFoundError) as e:
        warn(f"Não foi possível listar processos: {e}")


# ────────────────────────────────────────────────────
# 6. VERIFICAÇÕES DE SEGURANÇA DO SO (Linux/Mac)
# ────────────────────────────────────────────────────
def scan_os_hardening():
    section("6. HARDENING DO SISTEMA OPERACIONAL")
    if platform.system() == "Windows":
        info("Verificações de hardening Linux/Mac puladas no Windows.")
        return

    checks = {
        "/etc/passwd":  "Arquivo de usuários (verifique contas desnecessárias)",
        "/etc/shadow":  "Arquivo de senhas (deve ser root:shadow apenas)",
        "/etc/sudoers": "Arquivo sudo (verifique permissões excessivas)",
        "/root/.ssh/authorized_keys": "Chaves SSH do root autorizadas",
    }

    for path, desc in checks.items():
        p = Path(path)
        if p.exists():
            st = p.stat()
            mode = oct(stat.S_IMODE(st.st_mode))
            if st.st_mode & stat.S_IROTH:
                alert(f"Leitura pública em {path} ({mode}) — {desc}")
                add_finding("Hardening", "HIGH", f"Arquivo sensível lido por outros: {path}")
            else:
                ok(f"{path} ({mode}) — {desc}")
        else:
            info(f"Não encontrado: {path}")

    # Verifica se firewall está ativo (ufw/iptables)
    for fw_cmd in [["ufw", "status"], ["iptables", "-L", "-n"]]:
        try:
            out = subprocess.check_output(fw_cmd, text=True, stderr=subprocess.DEVNULL)
            if "inactive" in out.lower():
                warn(f"Firewall ({fw_cmd[0]}) está INATIVO!")
                add_finding("Hardening", "MEDIUM", f"Firewall {fw_cmd[0]} inativo")
            else:
                ok(f"Firewall ({fw_cmd[0]}) está ativo.")
            break
        except (subprocess.SubprocessError, FileNotFoundError):
            pass


# ────────────────────────────────────────────────────
# 7. RELATÓRIO FINAL
# ────────────────────────────────────────────────────
def print_report():
    section("7. RELATÓRIO FINAL")

    severity_count = {"CRITICAL": 0, "HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for f in results["findings"]:
        severity_count[f["severity"]] = severity_count.get(f["severity"], 0) + 1

    total = sum(severity_count.values())
    print(f"\n  Total de achados: {BOLD}{total}{RESET}")
    print(f"  {RED}CRÍTICO  : {severity_count['CRITICAL']}{RESET}")
    print(f"  {RED}ALTO     : {severity_count['HIGH']}{RESET}")
    print(f"  {YELLOW}MÉDIO    : {severity_count['MEDIUM']}{RESET}")
    print(f"  {GREEN}BAIXO    : {severity_count['LOW']}{RESET}")

    # Salva JSON
    report_path = Path("security_report.json")
    with open(report_path, "w", encoding="utf-8") as fp:
        json.dump(results, fp, ensure_ascii=False, indent=2)
    ok(f"Relatório JSON salvo em: {report_path.resolve()}")

    if total == 0:
        print(f"\n  {GREEN}{BOLD}✔  Nenhuma vulnerabilidade encontrada!{RESET}")
    elif severity_count["CRITICAL"] > 0 or severity_count["HIGH"] > 0:
        print(f"\n  {RED}{BOLD}⚠  Vulnerabilidades de ALTA severidade detectadas. Ação imediata recomendada!{RESET}")
    else:
        print(f"\n  {YELLOW}{BOLD}⚠  Vulnerabilidades de baixa/média severidade encontradas. Revise o relatório.{RESET}")


# ────────────────────────────────────────────────────
# MAIN
# ────────────────────────────────────────────────────
def main():
    banner()

    print(f"{YELLOW}⚠  ATENÇÃO: Este script deve ser usado APENAS em sistemas"
          f" que você possui ou tem autorização expressa para auditar.{RESET}\n")

    try:
        scan_system_info()
        scan_open_ports()
        scan_file_permissions()
        scan_suspicious_files()
        scan_processes()
        scan_os_hardening()
        print_report()
    except KeyboardInterrupt:
        print(f"\n{YELLOW}Varredura interrompida pelo usuário.{RESET}")
        print_report()


if __name__ == "__main__":
    main()
