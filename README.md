# Obiba Confidential

**Private payments for everyone on Stellar.** Send money to friends and family, pay a shop, or get paid, without the world seeing how much. Amounts and balances are encrypted on-chain, and every change is proven with a zero-knowledge proof that Soroban verifies itself.

No second chain. No bridge. No off-chain key committee. Just Stellar.

Obiba Confidential is built on [OpenZeppelin's confidential token for Stellar](https://github.com/OpenZeppelin/stellar-contracts/tree/main/packages/confidential) and engineered into a complete payment rail: everyday transfers first, with payroll and business treasuries built in.

---

## Why Obiba Confidential

| | |
|--|--|
| **Private by default** | When both people use Obiba, the amount is hidden. Your balance is yours to see, not the network's. |
| **Effortless for users** | Proofs are made on the device in the background, and the relayer pays every network fee. Paying privately feels like paying normally. |
| **Everything on Stellar** | Encrypted balances live in a Soroban contract, and proofs are verified on Soroban. Correctness depends on no other network, relayer set or decryption committee. |
| **Zero-knowledge only** | The verifier accepts only true zero-knowledge proofs. Proofs reveal nothing about balances or keys, today or over an account's history. |
| **A hardened proving stack** | A pinned, hardened prover that rebuilds byte for byte. The verifier's keys are fixed when it is deployed, and every proof is checked against known-good builds before it is made. |
| **Compliance by design** | Every account is registered under an auditor, and a business can have its own. Auditor keys are held under shared custody, and compliance actions go through a public timelock. |
| **Safety rails for real money** | Funds are held in ring-fenced pools, outflows are rate-controlled, guardians can stop the token for emergencies, and every governance change is visible for a week before it takes effect. |
| **Ready for business** | Salaries land privately in employees' everyday accounts. Payroll is approved once by maker and checker, then enforced on-chain line by line. |

## Who it's for

| | |
|--|--|
| **Everyday people** | Send money to family, split a bill, pay rent or receive a salary. Only you, the person you paid and the auditor can see the amount. |
| **Merchants and creators** | Get paid without your sales, prices and income showing on a public ledger for competitors to read. |
| **Businesses** | Run payroll and pay suppliers without publishing salaries, deal sizes or treasury balances, with on-chain approvals and audit access built in. |

---

## How a private payment works

```mermaid
sequenceDiagram
    autonumber
    actor Alice as Alice's wallet
    participant Relayer
    participant Token as Confidential token
    participant Verifier as ZK verifier
    participant Auditor as Auditor registry
    actor Bob as Bob's wallet

    Note over Alice,Bob: Join once
    Alice->>Token: register with a proof of key ownership
    Token->>Verifier: verify proof
    Token-->>Alice: private account opened

    Note over Alice,Bob: Add funds
    Alice->>Token: deposit 100 USDC
    Token-->>Alice: encrypted balance credited

    Note over Alice,Bob: Pay privately
    Alice->>Alice: build proof on device, amount and balance stay encrypted
    Alice->>Relayer: proof and signed authorization
    Relayer->>Token: submit, relayer pays the fee
    Token->>Auditor: current auditor keys
    Token->>Verifier: verify zero-knowledge proof
    Verifier-->>Token: valid
    Token-->>Bob: encrypted amount for Bob and for the auditor
    Bob->>Bob: decrypt with his own key, add to spendable balance

    Note over Alice,Bob: Cash out
    Bob->>Token: withdraw with proof
    Token->>Verifier: verify proof
    Token-->>Bob: USDC released to his Stellar address
```

The network sees that Alice paid Bob. It never sees how much.

---

## What the network sees

| Public on Stellar | Encrypted on Stellar |
|--|--|
| Sender and recipient addresses | Transfer amount |
| Transaction time | Spendable and incoming balances |
| Deposit and withdrawal amounts | Spender allowances |

Only the sender, the recipient and the assigned auditor can open an amount.

## Verified on Stellar testnet

Alice deposits 100 XLM, then sends Bob 37.1234567 XLM confidentially. Then we searched the full transaction data, envelope and result, for the amounts in every common encoding:

| Check | Result |
|--|--|
| Transfer amount, anywhere in the transfer transaction | Absent |
| Alice's remaining balance, anywhere in the transfer transaction | Absent |
| Public arguments of the transfer | Alice's address, Bob's address, one opaque payload |
| The on-chain auditor ciphertext, opened with the assigned auditor key | `37.1234567` |
| The same ciphertext, opened with any other key | Unrelated values |

<details>
<summary>Transactions and contracts</summary>

| Step | Transaction |
|--|--|
| Register Alice | `835e712bb883ce215aefc61cf8369e452d87b6d9765555ab2e5edbdb1de1435e` |
| Register Bob | `0d332f7c0824eb4472eed813b3ee93d57a7c747e2f141f5bab9099b4e44be0eb` |
| Deposit 100 XLM | `bba5db593493b88e1954a4ed66af5f813bbfe6744bccdfc74468701303fff194` |
| Merge | `bbf127db8c0781e58b530823c265f246f71915110eb7a78e29cb4cc744ea9104` |
| Confidential transfer | `1c5948daffd269fcb276cdaa46a2c48b5c261dfceebce54d095b802a65352c8b` |

| Contract | Address |
|--|--|
| Token | `CBX7I4POEVX52KR5J727ZCXECCPPKDVVMWWOH7GRQDLSOJESGK6K3DPG` |
| Auditor registry | `CDZAMMHWGC774GCEAURWSMPIW4Z7XLZBJA33N7UUNFDSKRCT3ARZVTFE` |
| Verifier | `CB7M3RJZV2K6XWLCSDUWBYQGECHADETLYFHUW5VBSE2FYXKGNERIB5WQ` |

</details>

---

## What we built on OpenZeppelin

OpenZeppelin's `stellar-confidential` gives Soroban encrypted balances, the proof circuits and the confidential token interface. Obiba Confidential turns that foundation into a payment rail for everyday users and businesses alike.

| Area | What Obiba adds | Why it matters |
|--|--|--|
| Proof verification | A dedicated verifier that accepts only zero-knowledge UltraHonk proofs, with keys fixed at deployment | Privacy holds for every proof, and the rules cannot be changed afterwards |
| Prover integrity | A hardened Barretenberg prover, reproducible byte for byte, with a matching WebAssembly build for on-device proving | Every proof comes from a known-good build, on servers and on devices |
| Ring-fenced pools | Accounts are organised into pools, such as one for everyday users and one per business, each with its own backing | Every pool's money stays its own |
| Flow control | Rate-controlled outflows across the token and for each pool | Money moves freely within safe, predictable bounds |
| Emergency response | Guardians who can stop the token instantly, bounded so a stop can never become a permanent freeze | Fast protection without putting users' access at risk |
| Compliance | An auditor key per pool, assigned through registrar and pool-owner approval, with full key history | Each auditor sees exactly its own pool, and past payments stay answerable after key rotation |
| Governance | A self-governing timelock with a 7-day minimum delay that can never be shortened | Every upgrade and policy change is public a week before it runs |
| Business treasury | A smart Stellar account with on-chain maker/checker approval of payroll runs | Payroll executes exactly as approved, line by line |
| Operations | A relayer that pays every user's fees, an indexer with a tamper-evident archive, and a monitor that alerts without exposing addresses or amounts | Users never handle fees, history can be checked against tampering, and monitoring stays private |
| Deployment assurance | A checker that reads the live chain and confirms every contract, role, key and setting against the release manifest | Every deployment is proven correct, not assumed |

---

## Architecture

```mermaid
flowchart LR
    subgraph D [Device]
        W[Wallet<br/>keys and proofs stay on device]
    end
    subgraph S [Obiba services]
        R[Relayer<br/>pays fees]
        I[Indexer and archive]
        M[Monitor]
    end
    subgraph C [Stellar]
        T[Confidential token]
        V[ZK verifier]
        A[Auditor registry]
        B[Business account]
        L[Timelock]
        U[USDC]
    end
    W --> R --> T
    B --> T
    T --> V
    T --> A
    T --> U
    L -. governs .-> T
    L -. governs .-> A
    T -. events .-> I --> M
```

Off-chain services hold no user funds and cannot decrypt payments.

## Repository

| Path | Contents |
|--|--|
| `contracts/confidential-token` | OpenZeppelin's confidential token, extended with ring-fenced pools, flow control, emergency response and registration binding |
| `contracts/zk-verifier` | Zero-knowledge UltraHonk verifier with keys fixed at deployment |
| `contracts/auditor` | Auditor key registry with full key history |
| `contracts/business-account` | Business treasury with on-chain maker/checker approvals |
| `contracts/timelock` | Self-governing timelock |
| `circuits/oz` | OpenZeppelin's proof circuits, pinned to upstream |
| `circuits/gen` | Witness generators and auditor tooling |
| `testdata` | Real proofs for every circuit |
| `tools` | Proving, prover guard, deployment checker, auditor tooling, payroll run review |

## Build and test

```bash
stellar contract build
cargo test --workspace --release
```

All 130 contract and integration tests pass. The real-proof suites run with the pinned prover:

```bash
export BB=<pinned bb> SRS=<setup files> NARGO=<nargo 1.0.0-beta.11>
cargo test --release -p obiba-confidential-token -- --ignored
```

## Performance

| Operation | Instructions | Share of Stellar's per-transaction limit |
|--|--:|--:|
| Verify register | 118,975,894 | 29.7% |
| Verify withdraw | 122,146,529 | 30.5% |
| Verify transfer | 123,094,552 | 30.8% |
| Full confidential transfer | 120,806,115 | 30.2% |

A verification costs about 0.008 XLM in resource fees. One transaction fits two confidential transfers.

---

## Built on

- [OpenZeppelin Stellar Contracts](https://github.com/OpenZeppelin/stellar-contracts): the `stellar-confidential` token, the circuits in `circuits/oz`, and the access, governance and utility packages. The timelock in `contracts/timelock` is derived from OpenZeppelin's timelock example.
- [Nethermind rs-soroban-ultrahonk](https://github.com/NethermindEth/rs-soroban-ultrahonk): the UltraHonk verifier for Soroban, through our fork [FluirLabs/rs-soroban-ultrahonk](https://github.com/FluirLabs/rs-soroban-ultrahonk).
- [Barretenberg](https://github.com/AztecProtocol/aztec-packages) and [Noir](https://github.com/noir-lang/noir) by Aztec.

<details>
<summary>OpenZeppelin license</summary>

```
MIT License

Copyright (c) 2024 OpenZeppelin

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

</details>
