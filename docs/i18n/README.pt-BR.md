# QAT Shield — interruptor de corte em tempo de execução para agentes de IA e cadeia de recibos SHA-256 verificável

**Idiomas:** [índice de idiomas](INDEX.md) · [English](../../README.md) · [العربية](README.ar.md) · [简体中文](README.zh-CN.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Deutsch](README.de.md) · [Français](README.fr.md) · [Español](README.es.md)

**Os agentes agem. O QAT registra a decisão e o recibo.**

**QAT Shield** é o nome público do **QAT** (قَطّ): um interruptor de corte em tempo de execução para chamadas de ferramenta de agentes de IA, e uma cadeia de recibos **SHA-256** que qualquer pessoa pode recalcular offline. Site canônico: [https://qat.steadywrk.app](https://qat.steadywrk.app). Código: [Yousofalali/qat](https://github.com/Yousofalali/qat). Mantenedor: **Yousof Al-Ali Al-Malkawi** (يوسف العلي الملكاوي), **STEADYWRK** / SteadyWrk.

Este texto é para times brasileiros de engenharia, segurança e plataforma que colocam agentes de código e servidores MCP em operação. O que importa é barrar a chamada antes da execução e guardar uma evidência que outro time consiga conferir sem a console do fornecedor.

## O problema operacional

Um agente de programação transforma a saída do modelo em ação: shell, arquivo, rede, ferramenta MCP. Prompt não é fronteira. Log de observabilidade ajuda a depurar, mas costuma ser escrito pelo mesmo ambiente que se quer auditar.

O QAT Shield coloca o controle fora do agente:

- **Negação por padrão.** Sem escopo válido, não há ação. Tokens de capacidade Ed25519 amarram operação, alvo e TTL, e podem ser revogados antes da chamada.
- **Porta stdio MCP.** `qat proxy` decide cada `tools/call`. Uma chamada negada recebe erro JSON-RPC e não chega ao processo filho.
- **Clientes já instalados.** `qat wrap` reescreve a inicialização dos servidores stdio MCP encontrados para passar pelo `qat proxy`. `qat wrap --undo` restaura os arquivos.
- **Somente digest.** O recibo guarda o resumo dos argumentos, não os argumentos em claro.
- **Livro e prova.** O livro do repositório calcula **BLAKE3** e **SHA-256** sobre a pré-imagem canônica e assina com Ed25519. `qat proof verify` confere um `.qat-proof` Sijill offline. Os recibos de sessão do site público formam uma cadeia de hash SHA-256. Para detectar reescrita completa do arquivo, fixe a cabeça da cadeia ou exporte uma prova assinada.

O site público mostra o gancho pré-ferramenta: código `0` permite, código `2` bloqueia. A árvore atual deste repositório é o núcleo aberto: escopo, proxy, livro e verificador. A referência de comandos é [COMMANDS.md](../COMMANDS.md). Nesta árvore não existe o comando `qat kill`.

## Como começar

```bash
git clone https://github.com/Yousofalali/qat
cd qat
cargo build --release -p qat-cli --locked
```

Leitura seguinte: [QUICKSTART](../QUICKSTART.md) · [COMMANDS](../COMMANDS.md) · [PROOF SPEC](../QAT_PROOF_SPEC.md) · [MCP](../../mcp/README.md) · [THREAT MODEL](../THREAT_MODEL.md) · [CLAIMS](../CLAIMS.md).

Site do produto: [https://qat.steadywrk.app](https://qat.steadywrk.app).

## Limites

- Ferramenta que passa ao largo do gancho ou do proxy fica fora da cobertura. Isolamento forte pede VM ou contêiner.
- A política olha o formato dos argumentos, não a intenção do comando.
- Quem tiver as chaves de assinatura pode reassinar o histórico. Fixe a chave pública na verificação com `--public-key`.
- Não há afirmação de prontidão para produção, certificação ou posição de mercado. As medições publicadas estão em [CLAIMS.md](../CLAIMS.md).
- O runtime Linux / Ring-0 continua não verificado no conjunto de afirmações publicado.
- Mapear um recibo para um framework de controle é apoio de evidência, não certificação.

## Licença

O código original está sob Apache-2.0. A exceção eBPF está em [NOTICE](../../NOTICE).

Mantenedor: **Yousof Al-Ali Al-Malkawi** · [https://qat.steadywrk.app](https://qat.steadywrk.app) · [https://github.com/Yousofalali/qat](https://github.com/Yousofalali/qat)
