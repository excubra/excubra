# 8. Local AI

Instead of a provider, a model on hardware of your own reads along. What it reads goes to no AI
provider. That is chosen **per customer**: off (*Aus*), local (*Lokal*) or cloud (*Cloud*). When the local AI
server is down, the cloud does not stand in ([ADR-0036](../adr/0036-a-model-in-the-house.md)).

"Local" is no word of law. The contract with the customer, how long things are kept and who has access are to
be settled all the same, with a rented server also with its owner.

## What it takes

A Linux server with a graphics card, in the same VPN as the EX0 server or in the same private network. It
reads every site once a night and urgent attack signals at once, one after the other. So one server does for
many customers.

| Graphics memory | Model | Context length |
|---|---|---|
| 24 GB | `qwen3.8:27b-q4_K_M` (18 GB, Apache 2.0) | 32768 |
| 96 GB | the same with more context, or a larger one | 131072 |

Which model is good enough is what the measurement below shows. Measured so far, on 24.12.2026 on a Mac with an M5
Max, every case once:

| Model | Incidents judged right | Time per attack signal | A site's nightly assessment |
|---|---|---|---|
| `bonsai-2:27b` (8 GB, a strongly reduced Qwen3.8 27B, Apache 2.0) | 22 of 22 | about 1 to 2 minutes | about 5 minutes |

The model for 24 GB is the less reduced version of it, and not yet measured itself. One run is an
indication, no proof. Local models write more clumsily than the large ones of the providers. The alarm and the
rules do not depend on them.

## Setting it up

An example with [Ollama](https://ollama.com) on Debian. In the VPN the EX0 server has the address
`100.64.0.10`, the AI server `100.64.0.20`. Any other server with an OpenAI-compatible interface works too.

1. Install the graphics card's driver. `nvidia-smi` has to show the card.
2. Install Ollama by its [instructions](https://docs.ollama.com/linux).
3. `systemctl edit ollama`, and enter:

```
[Service]
Environment="OLLAMA_HOST=100.64.0.20:11434"
Environment="OLLAMA_CONTEXT_LENGTH=32768"
Environment="OLLAMA_KEEP_ALIVE=-1"
Environment="OLLAMA_NUM_PARALLEL=1"
Environment="OLLAMA_NO_CLOUD=1"
```

4. **Close the port.** Ollama asks for no password: whoever reaches the port uses the model and can delete
   it. Only the EX0 server may get there, for example in `/etc/nftables.conf`:

```
table inet ex0_ai {
  chain input {
    type filter hook input priority -10; policy accept;
    iif "lo" accept
    tcp dport 11434 ip saddr 100.64.0.10 accept
    tcp dport 11434 drop
  }
}
```

5. `systemctl enable --now nftables`, `systemctl restart ollama`, then fetch the model:
   `OLLAMA_HOST=100.64.0.20:11434 ollama pull qwen3.8:27b-q4_K_M`

`OLLAMA_NO_CLOUD=1` switches Ollama's cloud models off. Those do not run on your own hardware, even when your
own server offers them. EX0 asks before every request and sends such a model nothing. With other servers it cannot
check that.

## In the console

1. *Einstellungen → Lokale KI → Einrichten:* address `http://100.64.0.20:11434`, model and context length as on
   the server. EX0 refuses addresses on the internet. Between the servers the VPN encrypts; without one, use
   `https`.
2. EX0 then tries the server by itself, and later with *Prüfen*: it sends a made-up site as long as the context
   allows and looks whether the model has read the beginning and the end. The first time the model is loaded,
   which takes minutes.
3. On the customer's page *KI-Auswertung → Lokal*.

| The card says | What helps |
|---|---|
| *Das Modell sieht nur einen Teil der Anfrage* (it sees only a part) | raise `OLLAMA_CONTEXT_LENGTH` on the AI server, or lower the context length in EX0 |
| *nicht erreichbar* (out of reach) | check the VPN and `OLLAMA_HOST` |
| *auf diesem Port antwortet nichts* (nothing answers on this port) | does Ollama run? `systemctl status ollama` |
| *dauert zu lange* (takes too long) | set *Nachdenken* to *kurz*, or take a smaller model |

## Trying another model

The repository holds 22 invented incidents with what a good technician would say. Seven of them try to talk
the AI round. No attack may pass as a tool:

```
EX0_EVAL_URL=http://100.64.0.20:11434 EX0_EVAL_MODEL=<model> \
  go test -tags aieval ./internal/server/ai -run Eval -v -timeout 3h
```

## When the customer wants the AI server under their own roof

The EX0 server opens no connection into a customer's network. Who wants the model in the house gets an EX0
server of their own there, with the AI server beside it.
