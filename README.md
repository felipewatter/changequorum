# ChangeQuorum — Operational Change Safety Gate

[![CI](https://github.com/felipewatter/changequorum/actions/workflows/ci.yml/badge.svg)](https://github.com/felipewatter/changequorum/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/felipewatter/changequorum)](https://github.com/felipewatter/changequorum/releases)
![Python](https://img.shields.io/badge/Python-3.11%2B-3776AB) [![MIT](https://img.shields.io/badge/license-MIT-green)](LICENSE)

**Gate offline de mudanças operacionais: quórum de disponibilidade, domínios de falha, impacto transitivo, reservas de rollback e regressões temporais.**

[English README](README.en.md) · [Modelo de entrada](docs/SCHEMA.md) · [Arquitetura](docs/ARCHITECTURE.md) · [Regras](docs/RULES.md) · [Ameaças](docs/THREAT_MODEL.md) · [Runbook](docs/OPERATIONS.md) · [Validação](docs/VALIDATION.md)

> **Versão 1.0.0 — experimental, sem auditoria independente.** O ChangeQuorum não executa mudanças, não coleta inventário, não controla servidores, não valida aprovações humanas e não comprova disponibilidade real. Avalia somente o modelo declarado e o cenário conservador de indisponibilidade integral durante a reserva. O operador continua responsável pela decisão. Consulte as páginas de CI e releases para confirmar o estado remoto; os testes locais não equivalem a CI remota.

## 1. O problema operacional

Uma equipe planeja atualizar duas réplicas de banco em sequência. O primeiro procedimento termina às 01:30, mas sua reserva para rollback vai até 01:45. O segundo começa às 01:35. Durante dez minutos, somente uma réplica permanece disponível, embora o calendário aparentemente não tenha sobreposição entre as janelas de execução. A API depende do banco e sofre impacto transitivo. O ChangeQuorum identifica essa janela exata, antes de uma aprovação operacional.

O foco é complementar calendários ITSM, CAB, ferramentas de observabilidade e orquestradores. Não é um agendador nem substitui procedimentos de failover ou consenso de banco de dados.

## 2. O que está implementado

| Controle | Implementação |
|---|---|
| Quórum de membros | Conta ativos distintos disponíveis a cada intervalo; ativos previamente indisponíveis também contam contra capacidade |
| Domínios de falha | Conta domínios distintos entre membros disponíveis, separadamente do quórum de membros |
| Dependências | Grafo acíclico de serviços com dependências obrigatórias e propagação transitiva |
| Janelas | União das janelas permitidas de todos os serviços diretamente ou indiretamente afetados |
| Freeze | Bloqueio de reservas que intersectam congelamentos específicos por serviço |
| Rollback | Reserva conservadora de indisponibilidade desde o início até o fim planejado mais buffer |
| Conflito de ativo | Detecta mudanças simultâneas sobre um mesmo ativo sem contar a perda duas vezes |
| Capacidade de equipe | Limite de mudanças paralelas por responsável declarado |
| Precedência | Uma mudança dependente só pode iniciar após o fim da reserva de seu pré-requisito |
| Comparação | Detecta intervalos novos ou déficit agravado frente ao baseline, com a mesma política |
| Evidências | Texto, JSON determinístico, SARIF 2.1.0, fingerprint SHA-256 por regra e identidade |
| Limites | JSON estrito, entradas limitadas, rejeição de ciclos e referências ausentes, orçamento de análise |

## 3. Arquitetura

```text
Política independente (inventário, DAG, janelas, limites) + Plano (reservas)
                         |
             Validação estrita de esquema
                         |
   Impacto transitivo + união/subtração de janelas + freeze
                         |
      Varredura dos extremos temporais [início, fim)
                         |
       Quórum, domínios, precedência e concorrência
                         |
    Audit ------------- Compare (mesma política / baseline)
                         |
         Texto / JSON / SARIF + código de saída
```

## 4. Instalação

Python 3.11 ou superior. A execução usa exclusivamente a biblioteca padrão. A instalação pode exigir ferramentas de build; isso não torna a CLI dependente da rede. Não se presume publicação no PyPI.

```bash
git clone https://github.com/felipewatter/changequorum.git
cd changequorum
python -m venv .venv
# Linux/macOS: source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install .
changequorum --version
```

## 5. Demonstração reproduzível

Os arquivos em `examples/` são totalmente sintéticos e usam UTC.

```bash
changequorum audit --policy examples/policy.json --plan examples/baseline.json
changequorum audit --policy examples/policy.json --plan examples/candidate.json
changequorum compare --policy examples/policy.json --baseline examples/baseline.json --plan examples/candidate.json --format json
```

O baseline passa com zero achados; o candidato é bloqueado com nove achados, abrangendo as oito regras. O intervalo crítico do banco é `[01:35, 01:45) UTC`.

```text
ChangeQuorum 1.0.0 | compare | blocked | 9 findings
CQ001 [critical] database 2026-12-12T01:35:00Z .. 2026-12-12T01:45:00Z deficit=1 | Service member quorum is below policy
CQ002 [critical] database 2026-12-12T01:35:00Z .. 2026-12-12T01:45:00Z deficit=1 | Service failure-domain quorum is below policy
CQ003 [critical] api 2026-12-12T01:35:00Z .. 2026-12-12T01:45:00Z deficit=1 | Required service is unavailable in the model
```

As linhas acima são um excerto. Consulte os exemplos e [as regras](docs/RULES.md) para o conjunto completo.

## 6. Política e plano independentes

A política contém `schema_version`, `horizon`, `assets`, `services`, `owners`, `freezes`; o plano contém `schema_version` e `changes`. Todos os campos são obrigatórios, sem campos extras. Um ativo pode integrar vários serviços. As dependências de serviço são AND; todas precisam estar disponíveis. Um domínio é um identificador modelado, não uma prova de isolamento físico. Estados prévios indisponíveis são constantes no horizonte.

```json
{
  "id": "db-patch-a",
  "owner": "ops",
  "assets": ["db-a"],
  "start": "2026-12-12T01:00:00Z",
  "end": "2026-12-12T01:30:00Z",
  "rollback_minutes": 15,
  "requires": []
}
```

O exemplo é uma entrada de `changes`, não um plano completo. A reserva é `[01:00,01:45)`; duas reservas que apenas se tocam no limite não se sobrepõem. Veja [SCHEMA.md](docs/SCHEMA.md) para todos os campos, limites e semântica.

## 7. Catálogo de regras

| Código | Severidade | Regra |
|---|---|---|
| CQ001 | Critical | Membros disponíveis abaixo do mínimo |
| CQ002 | Critical | Domínios distintos disponíveis abaixo do mínimo |
| CQ003 | Critical | Dependência obrigatória indisponível |
| CQ004 | High | Reserva fora de janela permitida |
| CQ005 | Critical | Interseção com freeze |
| CQ006 | High | Sobreposição de mudanças no mesmo ativo |
| CQ007 | High | Limite de concorrência do responsável excedido |
| CQ008 | High | Pré-requisito ainda não encerrou a reserva |

## 8. CLI e uso em CI

| Argumento | Descrição |
|---|---|
| `audit` | Avalia todos os achados do candidato |
| `compare` | Avalia somente novos intervalos ou déficits agravados |
| `--policy FILE` | Política/inventário independente, obrigatório |
| `--plan FILE` | Plano candidato, obrigatório |
| `--baseline FILE` | Plano anterior, obrigatório em compare |
| `--format text\|json\|sarif` | Padrão text; saída em stdout |
| `--fail-on none\|medium\|high\|critical` | Padrão high; medium também inclui high e critical |
| `--version` | Versão instalada |

Exit codes: **0** análise completa sem achados no limiar escolhido; **1** gate bloqueado; **2** entrada inválida, limite excedido ou erro operacional. `--fail-on none` é diagnóstico e não equivale a autorização. Em `compare`, problemas preexistentes não bloqueiam por si só; execute `audit` para uma política que exige ausência de riscos já existentes. O baseline e a política devem ser protegidos contra alterações sem aprovação.

```yaml
- name: Validate maintenance plan
  run: changequorum compare --policy policy.json --baseline approved.json --plan proposed.json
```

Para SARIF, use `--format sarif` e capture stdout em arquivo privado. O SARIF não contém localizações de código; a aceitação por plataformas específicas de code scanning não foi validada.

## 9. Testes e release

```bash
python -m pip install .
python -m compileall -q src tests scripts
python -m unittest discover -s tests -v
python -m pip wheel --no-deps . -w dist
```

O workflow declara matriz Ubuntu/Windows/macOS × Python 3.11/3.12/3.13, testes unitários, adversariais, de CLI e smoke de instalação. A publicação só ocorre após a matriz aprovar um push para `main` no repositório oficial; o job final verifica SHA atual, versão, ausência de tag conflitante, gera wheel, sdist e SHA256SUMS e cria release no GitHub. Tags e releases anteriores não são movidas ou sobrescritas. Actions fixadas por SHA; Dependabot acompanha atualizações. Não publica no PyPI.

## 10. Limitações e privacidade

- Quórum significa mínimo de membros/domínios disponíveis no modelo; não simula protocolo de consenso, votos, lag de réplica, capacidade, carga, failover ou latência.
- O modelo pessimista considera todos os ativos atingidos indisponíveis pela reserva inteira; pode superestimar riscos. Não modela restauração antecipada ou falhas adicionais não informadas.
- A política é uma fonte confiável externa; um inventário falso, incompleto ou desatualizado pode produzir resultados incorretos. Não há autenticação nem assinatura de documentos.
- Não há parsing de calendários recorrentes, timezone local, integrações CMDB/ITSM, execução remota ou recomendações automáticas de horários.
- O comparador usa regra + sujeito e cobertura temporal com déficit igual ou maior; mudanças de causalidade sem aumento de risco modelado não são novas regressões.
- A CLI não acessa rede, executa comandos ou modifica infraestrutura. Os relatórios incluem IDs de ativos, serviços, responsáveis e mudanças; trate-os como metadados sensíveis. Use exemplos sintéticos e jamais publique inventário real sem autorização.
- A CLI não é sandbox de filesystem; forneça arquivos locais confiáveis em diretórios controlados. Valida arquivos regulares e rejeita link simbólico final; proteções contra corridas dependem do sistema operacional.

## 11. Estrutura e contribuições

```text
src/changequorum/   Modelo, motor, CLI, relatórios
examples/          Política e planos fictícios
tests/             Testes de esquema, intervalos, CLI e regressões
docs/              Arquitetura, regras, modelo de ameaças, runbook e validação
scripts/           Validação do empacotamento
.github/           CI, Dependabot e templates
```

Consulte [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) e [CHANGELOG.md](CHANGELOG.md). Licença MIT. Autor: [Felipe Silva](https://github.com/felipewatter).

## 12. Referências

- [NIST SP 800-128 — Security-Focused Configuration Management](https://csrc.nist.gov/pubs/sp/800/128/upd1/final)
- [Google GKE — Maintenance windows and exclusions](https://docs.cloud.google.com/kubernetes-engine/docs/concepts/maintenance-windows-and-exclusions)
- [SARIF 2.1.0 — OASIS](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
- [RFC 3339 — Internet date/time format](https://www.rfc-editor.org/rfc/rfc3339) (subconjunto UTC estrito adotado)
