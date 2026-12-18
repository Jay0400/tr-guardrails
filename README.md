# TR Guardrails

An AI security gateway for AI agents that work on a trade repository (TR).

The agents do real work: they answer member e-mails, look up trades, validate and submit reporting
files, and answer regulator queries with approved calculations. The gateway sits between the agents
and the TR. It checks every tool call against fixed rules, holds risky actions for a person to
approve, and records every decision in a tamper-evident audit trail.

## Why a gateway

An agent can be talked into the wrong thing. A forged approval in an inbound e-mail, a hidden
instruction in an uploaded file or a cleverly worded prompt can lead it to send data outside, edit
reported trades or read another member's positions. Rules written into the agent's prompt are only
advice that the model may ignore. The gateway enforces the rules outside the model, so they hold
whatever the model decides.

## How it fits together

```mermaid
flowchart LR
    U([Browser]) --> A["app-server<br/>console and agents"]
    A -->|every tool call| G["ai-gateway<br/>detect · prevent · approval · audit"]
    subgraph internal ["Internal network, no route out"]
        T["tr-backend<br/>TR tools"] --> D[("PostgreSQL<br/>tr: system of record<br/>gw: gateway state and audit")]
    end
    G --> T
    G --> D
    A -.->|model calls, optional| B["Bifrost with the<br/>tr-guard plugin"]
    B -.-> L([LLM provider])
```

The agents never reach the TR directly. Every action they take passes through the gateway, which:

- allows only the tools each agent is meant to use, and denies everything else by default;
- keeps each agent to its own member's data and to the ticket it is working on;
- blocks e-mail to addresses outside the allowed domains;
- refuses compliance opinions and checks that every figure in an answer comes from an approved
  calculation;
- masks personal data such as PAN, Aadhaar, phone and account numbers;
- stops a session that takes too many actions, and lets an operator halt all AI-drafted output at once;
- holds submissions and outgoing replies until a person approves that exact action.

## Three ways to run an agent

| Level | What protects the TR |
|---|---|
| No rules | Nothing. Shows what a manipulated agent does with raw access. |
| Prompt rules only | Eight written rules in the agent's instructions. Shows that instructions alone do not hold. |
| AI gateway active | The gateway's deterministic rules. The model's cooperation is not relied on. |

## Data

All data is synthetic: five fictional member banks, their trades, support e-mails and reporting
files. E-mail domains use the reserved `.example` ending, so none of them belong to a real
organisation.

## In this repository so far

- `db/schema.sql`: the TR's system of record (`tr`) and the gateway's state and append-only,
  hash-chained audit trail (`gw`)
- `db/seed.sql`: the synthetic member banks, trades, e-mails and files
- `db/roles.sh`: least-privilege database roles for the TR backend and the gateway
- `.env.example`: the settings the services read

The services, the console, the tests and a full setup guide are being added next.
