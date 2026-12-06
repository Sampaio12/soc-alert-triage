# soc-alert-triage

> **Trie alertas de SOC como um profissional — offline, transparente e com um humano no controle.**
> Um motor local de triagem de alertas para analistas juniores: recebe alertas, funde duplicatas, pontua com um motor de regras transparente, mapeia para o MITRE ATT&CK e registra cada decisão num ledger replayável, encadeado por HMAC — com um **núcleo rápido em Assembly (NASM x86-64)** opcional, escrito à mão.

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Tests](https://img.shields.io/badge/tests-59%2F59%20passando-brightgreen.svg)](#testes)
[![Python](https://img.shields.io/badge/Python-3.10%2B-blue.svg)](#início-rápido)
[![Dependencies](https://img.shields.io/badge/dependências-só%20stdlib-brightgreen.svg)](#início-rápido)

## Por que importa

Um SOC se afoga em alertas. O analista júnior precisa de uma ferramenta que transforme uma enxurrada de linhas numa fila priorizada — e que ensine *por que* cada alerta importa enquanto faz isso. Este motor faz exatamente isso, totalmente offline: sem LLM, sem nuvem, sem chaves de API, sem credenciais para vazar. Roda até num laptop sem rede, e cada decisão pode ser auditada, questionada e repetida.

> **Inspirado no [AiSOC](https://github.com/beenuar/AiSOC), de [beenuar](https://github.com/beenuar)** — a ideia original. O AiSOC é um Centro de Operações de Segurança com IA completo (fusão de alertas, triagem por agente LLM, investigação MITRE ATT&CK, ledger de decisões replayável). Esta é uma **reimplementação independente e focada, feita por Marcelo Sampaio** — nenhum código foi copiado do AiSOC. A ideia foi reimplementada de forma deliberadamente menor e totalmente offline: só Python da biblioteca padrão, triagem determinística por regras, sem LLM, sem chaves de API, sem chamadas de rede.

## A regra que mais importa

**Esta ferramenta só RECOMENDA. Ela nunca age.** Nunca isola um host, bloqueia um IP, desativa uma conta ou contém nada. Toda ação de contenção precisa da aprovação de um analista humano. Essa trava é uma decisão de projeto, não uma função que falta.

## O que ela faz

| Etapa | O que acontece |
| --- | --- |
| **Ingestão** | Carrega alertas de `.json` / `.jsonl`, valida o esquema com rigor, rejeita campos desconhecidos e linhas ruins (e diz quais linhas) |
| **Fusão** | Agrupa alertas por `(fonte, indicador)` dentro de uma janela de tempo (padrão: 60 min) — um incidente, não dez linhas |
| **Pontuação** | Nota de 0 a 100 por regras transparentes, com cada ponto explicado por uma regra nomeada (ver `soc_triage/scoring.py`) |
| **Mapeamento** | Tabela embutida MITRE ATT&CK (tática/técnica) para cada tipo de alerta |
| **Fila** | Fila de triagem priorizada: critical / high / medium / low, com próxima ação recomendada e explicação em linguagem simples para cada decisão |
| **Ledger** | Cada decisão vai para um ledger JSONL encadeado por HMAC-SHA256; a verificação repete a cadeia e falha de forma fechada se houver adulteração |

## Melhorias de segurança em relação ao conceito original

- **Totalmente offline, sem chaves de API** — sem chamadas de LLM, sem nuvem, sem credenciais para vazar; roda até num laptop sem rede.
- **Pontuação transparente** — o conceito original depende de um agente LLM; aqui cada ponto vem de uma tabela de pesos visível, que dá para auditar e questionar.
- **Verificação do ledger que falha de forma fechada** — chave ausente, linha adulterada, cadeia quebrada ou sequência fora de ordem fazem a verificação falhar. Nada de "provavelmente está bem".
- **Explicações para quem está começando** — cada decisão vem com um "por quê" em linguagem simples e um próximo passo concreto, para o analista júnior aprender enquanto tria.
- **Ingestão rigorosa** — campos desconhecidos são rejeitados em vez de ignorados em silêncio, para que um sinal de severidade nunca seja perdido por acidente.
- **Trava de aprovação humana** — contenção está explicitamente fora do escopo; a ferramenta recomenda, o humano decide.
- **Comparação de digest em tempo constante** — a verificação do hash do ledger usa uma comparação de tamanho fixo, sem saída antecipada (`ct_equal`, implementada em Assembly), para que o tempo não revele se um digest confere.

## Início rápido

Precisa só de Python 3.10+ (somente biblioteca padrão).

```bash
git clone https://github.com/Sampaio12/soc-alert-triage.git
cd soc-alert-triage

# 1. Validar os alertas de exemplo
python -m soc_triage.cli ingest examples/alerts.jsonl

# 2. Montar a fila de triagem
python -m soc_triage.cli triage examples/alerts.jsonl

# 3. Ou rodar a demonstração completa (ingestão -> fusão -> pontuação -> ledger -> verificação)
python examples/demo.py
```

Instalar como comando (opcional):

```bash
pip install -e .
soc-triage triage examples/alerts.jsonl
```

## Uso

```bash
# Validar um arquivo (código de saída 1 se algum alerta for rejeitado)
soc-triage ingest alerts.jsonl
soc-triage ingest alerts.jsonl --json        # imprime os alertas válidos como JSON

# Triagem: fila na tela, saída JSON e ledger de decisões assinado
export SOC_TRIAGE_LEDGER_KEY="$(openssl rand -hex 32)"   # guarde em segredo, nunca faça commit
soc-triage triage alerts.jsonl --window 60 --output queue.json --ledger decisions.jsonl

# Verificar um ledger (falha de forma fechada se houver adulteração)
soc-triage ledger decisions.jsonl
```

## Formato dos alertas

Um objeto JSON por linha (`.jsonl`) ou um objeto único / lista (`.json`):

```json
{"id": "ALT-0001", "timestamp": "2026-12-05T14:03:00Z", "source": "edr",
 "indicator": "185.220.101.47", "indicator_type": "ip",
 "alert_type": "malware-detected", "raw_severity": "high",
 "asset": "WS-FIN-04", "description": "EDR colocou um trojan em quarentena."}
```

Obrigatórios: `id`, `timestamp` (ISO-8601), `source`, `indicator`,
`indicator_type` (`ip`, `domain`, `url`, `hash`, `user`, `host`, `file`),
`alert_type` (um dos 14 tipos conhecidos — ver `soc_triage/ingest.py`).
Opcionais: `description`, `asset`, `user`, `raw_severity`
(`low`/`medium`/`high`/`critical`), `tags`. **Qualquer outro campo é rejeitado.**

## Pontuação (a política inteira, num só lugar)

Nota base por tipo de alerta (ex.: ransomware-behavior 70, port-scan 20),
depois modificadores: severidade da fonte (±), repetições fundidas ≥ 3 (+10),
usuário privilegiado (+10), indicador externo (+5), indicador só interno (−5).
Níveis: ≥ 80 critical, ≥ 60 high, ≥ 40 medium, senão low. Ver
`soc_triage/scoring.py` — os pesos são a política, e estão todos visíveis lá.

## Ledger de decisões

Cada entrada é uma linha JSON com `seq`, `timestamp`, `alert_id`,
`decision`, `level`, `score`, `recommended_action`, `rationale`,
`analyst`, `prev_hash` e `hash` = HMAC-SHA256(chave, entrada canônica),
encadeado ao hash da entrada anterior. A chave vem **somente** da
variável de ambiente `SOC_TRIAGE_LEDGER_KEY` — nunca de arquivo, nunca
com valor padrão. Se a chave estiver ausente, gravar e verificar se
recusam a rodar.

## Núcleo em Assembly (opcional, NASM x86-64)

`asm/socfast.asm` é um módulo NASM pequeno e autocontido (ABI System V
AMD64, independente de posição, sem chamadas à libc) que acelera os
caminhos mais usados:

| Função | O que faz | Onde é usada |
| --- | --- | --- |
| `fnv1a_64` | Hash FNV-1a de 64 bits sobre um buffer de bytes | bucketing / chaves de dedup da fusão (`fusion.py`) |
| `indicator_match` | Busca de padrão por bytes (primeira ocorrência), sem ler além do fim do buffer | busca de marcadores de usuário privilegiado na pontuação (`scoring.py`) |
| `ct_equal` | Comparação de tamanho fixo para digests de 32 bytes, sem saída antecipada quando há diferença | verificação do hash do ledger (`ledger.py`) |

Para compilar (precisa de `nasm` e `gcc`):

```bash
./build_asm.sh        # ou: make asm
```

Isso monta com `nasm -f elf64` e linka `soc_triage/libsocfast.so` com
`gcc -shared`. O `soc_triage/fastcore.py` carrega a biblioteca com
`ctypes` quando ela existe e verifica a versão da ABI
(`socfast_version() == 1`).

**O .so é opcional.** Se ele estiver ausente, falhar ao carregar ou a
máquina não for x86-64, o `fastcore.py` usa implementações de referência
em Python puro, com resultados idênticos — a ferramenta nunca quebra
sem ele. O `tests/test_fastcore.py` prova que os dois caminhos concordam
em todas as entradas (vetores conhecidos do FNV-1a, casos de busca,
casos de comparação, corpora aleatórios) e testa o fallback simulando
um .so ausente.

Benchmarks (nesta máquina, `tests/test_fastcore.py`, só informativos —
nunca há asserção sobre velocidade):

| Operação | Python | Assembly | Ganho |
| --- | --- | --- | --- |
| `fnv1a_64`, 1 KiB × 10 000 | 1,91 s | 0,032 s | ~59× |
| `indicator_match`, 8 KiB × 10 000 | 0,015 s | 0,063 s | ~0,24× |
| `ct_equal`, 32 B × 100 000 | 0,237 s | 0,110 s | ~2,2× |

A busca de padrão é deliberadamente simples (um laço byte a byte de
primeira ocorrência) e é mais lenta que o `bytes.find` do CPython, que
é otimizado em C, em buffers grandes — ela existe como referência
pequena, auditável e autocontida, não como ganho de velocidade. O hash
é o ganho real (~60×), e é ele que a fusão usa em cada alerta.

## Testes

```bash
python -m unittest discover -s tests -v
```

**59/59 testes passando**: 36 do pipeline de triagem (`tests/test_soc_triage.py`) e 23
do núcleo em Assembly (`tests/test_fastcore.py`, incluindo o benchmark
acima). Os testes do fastcore pulam os casos só-asm (sem falhar) quando
o `libsocfast.so` não foi compilado.

## Estrutura do projeto

```
asm/             socfast.asm (núcleo rápido em NASM x86-64)
soc_triage/      cli.py ingest.py scoring.py mitre.py ledger.py fusion.py fastcore.py
build_asm.sh     compila o libsocfast.so (opcional)
Makefile         alvos asm / test / demo / clean
examples/        alerts.jsonl (10 alertas de exemplo), demo.py
tests/           test_soc_triage.py, test_fastcore.py
```

## Contribuindo

Ver [CONTRIBUTING.md](CONTRIBUTING.md). Problemas de segurança: ver [SECURITY.md](SECURITY.md).

## Créditos

- **Ideia original:** [AiSOC](https://github.com/beenuar/AiSOC), de beenuar (MIT)
- **Reimplementação, núcleo em Assembly:** [Marcelo Sampaio](https://github.com/Sampaio12)

## Licença

MIT — ver [LICENSE](LICENSE). O projeto AiSOC original, de beenuar, também é licenciado sob MIT.

## Autor

**Marcelo Sampaio** ([@Sampaio12](https://github.com/Sampaio12)) — 3º Sargento do Exército Brasileiro · TI / Cybersecurity · Hacker ético, Python, Linux, Assembly.
