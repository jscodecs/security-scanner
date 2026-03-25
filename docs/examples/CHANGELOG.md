# Changelog

Todas as mudanças notáveis neste projeto serão documentadas aqui.

O formato é baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.0.0/),
e este projeto segue o [Versionamento Semântico](https://semver.org/lang/pt-BR/).

---

## [1.0.0] - 2024-11-10

### Adicionado
- Módulo de coleta de informações do sistema
- Scanner de portas abertas com identificação de serviços perigosos
- Verificação de permissões inseguras em arquivos (world-writable, SUID/SGID)
- Scanner de arquivos suspeitos por extensão e hash MD5
- Monitor de processos suspeitos em execução
- Verificações de hardening do sistema operacional (Linux/Mac)
- Geração de relatório JSON com classificação por severidade
- Suporte a Windows, Linux e macOS
- Saída colorida no terminal

---

## [Unreleased]

### Planejado
- Integração com ClamAV
- Integração com VirusTotal API
- Suporte a regras YARA
- Interface web
- Relatório em PDF
- Notificações por e-mail/Telegram
