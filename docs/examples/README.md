# 🛡️ Security Scanner — Análise de Vulnerabilidades

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Security](https://img.shields.io/badge/Security-Scanner-red?style=for-the-badge&logo=shield&logoColor=white)
![Status](https://img.shields.io/badge/Status-Active-brightgreen?style=for-the-badge)

> Ferramenta de análise de segurança para auditoria de sistemas próprios. Detecta portas abertas, permissões inseguras, arquivos suspeitos e processos maliciosos.

---

## 📸 Preview

```
╔══════════════════════════════════════════════╗
║     SECURITY SCANNER — Análise do Sistema    ║
║   ⚠  Use apenas em sistemas autorizados  ⚠   ║
╚══════════════════════════════════════════════╝

──────────────────────────────────────────────────
  1. INFORMAÇÕES DO SISTEMA
──────────────────────────────────────────────────
  [i] Host      : meu-servidor
  [i] OS        : Linux 5.15.0
  [i] Usuário   : ubuntu

──────────────────────────────────────────────────
  2. SCAN DE PORTAS ABERTAS (localhost)
──────────────────────────────────────────────────
  [✘] Porta   445 ABERTA  → SMB (alvo frequente de ransomware)
  [✘] Porta  3389 ABERTA  → RDP (acesso remoto)
  [✔] Porta    22 aberta  → SSH

──────────────────────────────────────────────────
  7. RELATÓRIO FINAL
──────────────────────────────────────────────────
  Total de achados: 3
  CRÍTICO  : 0
  ALTO     : 2
  MÉDIO    : 1
  BAIXO    : 0
```

---

## ✨ Funcionalidades

| Módulo | Descrição |
|--------|-----------|
| 🖥️ **System Info** | Coleta informações do sistema operacional e usuário |
| 🔌 **Port Scanner** | Verifica portas abertas e identifica serviços perigosos |
| 🔐 **File Permissions** | Detecta arquivos world-writable e com SUID/SGID suspeito |
| 🦠 **Virus Scanner** | Analisa extensões suspeitas e compara hashes MD5 com assinaturas |
| ⚙️ **Process Monitor** | Identifica processos maliciosos em execução |
| 🛡️ **OS Hardening** | Verifica configurações de segurança do sistema operacional |
| 📊 **Report Generator** | Gera relatório JSON classificado por severidade |

---

## 🚀 Como Usar

### Pré-requisitos
- Python 3.8 ou superior
- Nenhuma dependência externa (usa apenas stdlib)

### Instalação

```bash
# Clone o repositório
git clone https://github.com/SEU_USUARIO/security-scanner.git

# Entre na pasta
cd security-scanner

# (Opcional) Crie um ambiente virtual
python3 -m venv venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows
```

### Execução

```bash
# Scan completo
python3 security_scanner.py

# O relatório JSON será salvo automaticamente em:
# security_report.json
```

### Saída esperada

Após a execução, será gerado um arquivo `security_report.json`:

```json
{
  "timestamp": "2024-11-10T14:30:00",
  "host": "meu-servidor",
  "os": "Linux",
  "findings": [
    {
      "category": "Portas",
      "severity": "HIGH",
      "description": "Porta 445 aberta: SMB (alvo frequente de ransomware)"
    }
  ]
}
```

---

## 📁 Estrutura do Projeto

```
security-scanner/
├── 📄 security_scanner.py    # Script principal
├── 📄 requirements.txt       # Dependências (stdlib apenas)
├── 📄 README.md              # Esta documentação
├── 📄 LICENSE                # Licença MIT
├── 📄 CHANGELOG.md           # Histórico de versões
├── 📁 docs/
│   ├── USAGE.md              # Guia de uso detalhado
│   └── CONTRIBUTING.md       # Como contribuir
└── 📁 examples/
    └── sample_report.json    # Exemplo de relatório gerado
```

---

## ⚠️ Aviso Legal

> **Este script deve ser utilizado SOMENTE em sistemas que você possui ou possui autorização expressa para auditar.**
>
> O uso não autorizado em sistemas de terceiros é crime previsto no **Art. 154-A do Código Penal Brasileiro** (Lei 12.737/2012), com pena de reclusão de 1 a 4 anos.
>
> O autor não se responsabiliza pelo uso indevido desta ferramenta.

---

## 🔭 Roadmap

- [ ] Integração com **ClamAV** para detecção de vírus real
- [ ] Integração com **VirusTotal API**
- [ ] Suporte a regras **YARA**
- [ ] Interface web com Flask/FastAPI
- [ ] Geração de relatório em PDF
- [ ] Notificações por e-mail/Telegram
- [ ] Scan de rede (múltiplos hosts)
- [ ] Docker container

---

## 🤝 Contribuindo

Contribuições são bem-vindas! Veja [CONTRIBUTING.md](docs/CONTRIBUTING.md).

```bash
# Fork o projeto
# Crie sua branch
git checkout -b feature/minha-feature

# Commit suas mudanças
git commit -m "feat: adiciona integração com ClamAV"

# Push para a branch
git push origin feature/minha-feature

# Abra um Pull Request
```

---

## 📄 Licença

Distribuído sob a licença MIT. Veja [LICENSE](LICENSE) para mais informações.

---

## 👨‍💻 Autor

Feito com ❤️ por **[Seu Nome]**

[![LinkedIn](https://img.shields.io/badge/LinkedIn-0077B5?style=for-the-badge&logo=linkedin&logoColor=white)](https://linkedin.com/in/seu-perfil)
[![GitHub](https://img.shields.io/badge/GitHub-100000?style=for-the-badge&logo=github&logoColor=white)](https://github.com/seu-usuario)

---

⭐ **Se este projeto te ajudou, deixe uma estrela!**
