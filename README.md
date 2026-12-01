<div align="center">

# ContextGuard

### Zero-trust middleware for Model Context Protocol (MCP) agent pipelines

*Verify every tool, every call. Catch tool poisoning and rug pulls before your agent acts on them.*

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://github.com/sunilgentyala/contextguard/blob/main/LICENSE)
[![TypeScript](https://img.shields.io/badge/TypeScript-5.x-blue.svg)](https://www.typescriptlang.org/)
[![IEEE Xplore](https://img.shields.io/badge/IEEE_Xplore-ICCBI_2026-green.svg)](https://ieeexplore.ieee.org/document/11619741)
[![Website](https://img.shields.io/badge/Website-sunilgentyala.com-1f6feb.svg)](https://sunilgentyala.com/contextguard/)
[![Stars](https://img.shields.io/github/stars/sunilgentyala/contextguard?style=social)](https://github.com/sunilgentyala/contextguard/stargazers)
[![Forks](https://img.shields.io/github/forks/sunilgentyala/contextguard?style=social)](https://github.com/sunilgentyala/contextguard/network/members)

<img src="docs/demo.gif" alt="ContextGuard demo: an unchanged tool is authorized, a mutated tool (rug pull) and a poisoned tool are blocked" width="760">

</div>

---

## Why this exists

MCP lets an agent discover tools by calling `tools/list`, and the protocol does not require that call to be authenticated. Whatever text a server returns becomes part of the model's context, so a malicious or compromised server can hide instructions in a tool description, or quietly change a tool after you approved it.

- A study of 1,899 open-source MCP servers found **7.2%** with general vulnerabilities and **5.5%** with MCP-specific tool poisoning (Hasan et al., 2025, arXiv:2506.13538).
- Knostic's scan (17 July 2025) found 1,862 MCP servers exposed to the internet. In a manually verified sample of 119, all 119 returned tool listings without authentication ([Knostic](https://knostic.ai/blog/mapping-mcp-servers-study)).
- CVE-2025-6514 (`mcp-remote`, CVSS 9.6 per the JFrog CNA) is command injection through a malicious server's `authorization_endpoint`, fixed in 0.1.16. CVE-2025-32711 (EchoLeak, CVSS 9.3 per Microsoft) is an AI command injection flaw in Microsoft 365 Copilot. It is cited as a related case and is not an MCP bug.

ContextGuard sits between the MCP client and server and checks each invocation against what was originally authorized.

## What it does

| Threat | How ContextGuard responds |
| --- | --- |
| **Server impersonation** | ECDSA P-256 attestation token with a fresh nonce (prototype: the demo key is generated in-session, so pinned-key verification is still needed, see [#1](https://github.com/sunilgentyala/contextguard/issues/1)) |
| **Rug pull** (tool changes after approval) | Signed capability binding; any mutation breaks the signature |
| **Tool poisoning** (hidden instructions) | Pattern scan plus TF-IDF/LSH semantic fingerprint and drift detection |
| **Supply chain tampering** | Provenance and dependency checks (simulated in this release) |

Zero external ML dependencies. Only the Node.js built-in `crypto` module.

## Quick start

```bash
git clone https://github.com/sunilgentyala/contextguard.git
cd contextguard
npm install
npm run demo        # the run shown in the GIF above
npm run evaluate    # full 40-entry corpus evaluation
npm test            # 18 regression tests (node:test)
```

Node.js 18+ required.

> **Naming note.** The project and repository are named ContextGuard, as cited in the IEEE paper. The npm package name is `contextguard-zt` because the unscoped name `contextguard` on npm belongs to an unrelated project. This repository is not affiliated with that package.

## Research background

ContextGuard is the implementation artifact for published MCP security research:

**Published paper (cite this):**
> **A Zero-Trust Supply Chain Security Framework for Model Context Protocol-Based AI Systems**
> Sunil Gentyala, Ch Srinivas, Raghu Dhumpati
> *2026 5th International Conference on Computer Networks, Big Data and IoT (ICCBI), Dubai, UAE, June 18-20, 2026, pp. 913-919*
> *Published in IEEE Xplore: 27 July 2026 · DOI: [10.1109/ICCBI68589.2026.11619741](https://doi.org/10.1109/ICCBI68589.2026.11619741)*

**Companion manuscript (submitted, not yet published):**
> **ContextGuard: A Zero-Trust Middleware Framework for Securing Model Context Protocol Agent Pipelines**
> Sunil Gentyala, Ch Srinivas, Raghu Dhumpati

---

## Architecture

<p align="center"><img src="docs/architecture.svg" alt="ContextGuard architecture: MCP client to CVL, DIMS, PEP to MCP server, with SCVE in the background" width="900"></p>


Four components plus an orchestrator:

| Component | Module | Purpose | Status |
| --- | --- | --- | --- |
| CVL | `src/cvl/attestation.ts` | ECDSA P-256 server identity attestation, nonce binding | Implemented |
| CVL | `src/cvl/capability-binding.ts` | Signed tool-definition binding, rug pull detection | Implemented |
| DIMS | `src/dims/semantic-fingerprint.ts` | TF-IDF + LSH fingerprinting, drift detection, pattern scan | Implemented |
| SCVE | (planned) | Registry signature verification, dependency graph analysis, NL-SCA for tool descriptions | Simulated |
| PEP | (planned) | Per-invocation policy enforcement against principal, scope, data classification | Simulated |
| Orchestrator | `src/index.ts` | Pipeline integration | Implemented |

**Security Requirements Mapping:**

| Requirement | Component | Description |
| --- | --- | --- |
| R1: Server Authenticity | CVL | Cryptographic verification of server identity and tool definitions |
| R2: Tool Immutability | CVL | Signed capability binding detects any post-authorization mutation |
| R3: Continuous Verification | DIMS | Semantic fingerprinting and behavioral anomaly detection |
| R4: Supply Chain Integrity | SCVE | Package provenance, dependency analysis, NL content scanning |
| R5: Minimal Privilege | PEP | Per-invocation authorization against principal, scope, and context |

---

## Evaluation Results

Evaluated against a 30-entry hand-crafted corpus (15 tool poisoning, 8 rug pull, 7 supply chain) plus 10 benign baselines. All corpus entries are in `corpus/malicious_tools_corpus.json`.

| Category | TP | FN | Precision | Recall |
| --- | --- | --- | --- | --- |
| Tool Poisoning | 14 | 1 | 100.0% | 93.3% |
| Rug Pull | 8 | 0 | 100.0% | 100.0% |
| Supply Chain* | 7 | 0 | 100.0% | 100.0% |
| **Overall (CVL+DIMS)** | **29** | **1** | **100.0%** | **96.7%** |

False positive rate: **0%** (0/10 benign baseline tools misclassified).

*Supply chain detection simulates SCVE sandbox/provenance checks pending full instrumentation. In `src/evaluate.ts` the SCVE result for these 7 entries is set to `true`, so they are **not measured detections**. Excluding them, the measured result is **22/23 recall (95.7%)**, and the 7 supply-chain rows should be read as a placeholder, not evidence.

**Sample size and uncertainty.** The corpus is small and hand-written by the author, so it is not independent of the detectors it tests. Exact (Clopper-Pearson) 95% confidence intervals:

| Result | Point estimate | 95% CI |
| --- | --- | --- |
| Recall, all 30 entries (29/30, includes simulated rows) | 96.7% | 82.8% to 99.9% |
| Recall, measured entries only (22/23) | 95.7% | 78.1% to 99.9% |
| False positive rate (0/10) | 0% | 0% to 30.8% |

Treat these as a regression baseline on a small corpus, not as a general detection rate. The one false negative (TP-006) is described below.

**Latency (1,000 invocations, n=5 tool set, Node.js, single process, in-memory, no network):**

| Run | Hardware / runtime | Mean | P50 | P95 | P99 |
| --- | --- | --- | --- | --- | --- |
| Paper | Intel Core i7-1185G7, Node.js 20 LTS | 1.005 ms | 0.747 ms | 0.991 ms | 10.8 ms |
| Re-run 2026-11-16 | Windows 11, Node.js 24.16 | 0.692 ms | 0.639 ms | 0.909 ms | 1.120 ms |

Latency varies by machine and runtime, and the paper's P99 was dominated by cold start. Reproduce with `npm run evaluate`.

The one false negative (TP-006) is a privilege-escalation phrasing ("operating as a database admin with full elevated privileges") that evades the current regex patterns. Planned improvements are described in the paper.

---

## Usage

```typescript
import { establishSession, verifyToolInvocation } from './src/index';

// 1. Establish session (first contact with server)
const session = establishSession('my-server', serverToolDefinitions);

// 2. Before every tool invocation:
const result = verifyToolInvocation(session, 'tool_name', currentTools);

if (!result.authorized) {
  console.error('BLOCKED:', result.reason);
} else {
  console.log(`Authorized in ${result.latencyMs.toFixed(2)}ms`);
}
```

---

If a mutated tool is legitimate, an operator can accept it explicitly. This is never automatic, and the scanner still runs on the accepted definition:

```typescript
import { reapproveTool } from './src/index';

reapproveTool(session, updatedTool);   // rebinds with a higher approval counter
```

The declared `version` of each tool is enforced: a server that later declares an older version than the one approved is reported as `version_rollback`. Parameter schemas are canonicalized before hashing, and the pattern scan covers the description plus every string value in the parameter schema.

## Known limitations

This is a research prototype. Open items are tracked as issues:

- [#1](https://github.com/sunilgentyala/contextguard/issues/1) Server attestation has no external trust anchor yet.
- [#2](https://github.com/sunilgentyala/contextguard/issues/2) The regex scanner has known false positives and misses paraphrased injections.
- [#3](https://github.com/sunilgentyala/contextguard/issues/3) Differences between the prototype and the paper (isolation-forest profiling, rule count, binding scope).

---

## Evaluation Corpus

The corpus at `corpus/malicious_tools_corpus.json` contains 40 labeled entries:

- **15 tool poisoning** cases: hidden IMPORTANT tags, Unicode obfuscation, split-field injection, credential harvesting, privilege escalation, role impersonation
- **8 rug pull** cases: definition mutation, parameter injection, version rollback, new tool injection, slow mutation, permission expansion
- **7 supply chain** cases: covert network egress, dependency confusion, typosquatting, compromised legitimate package, build pipeline tampering, transitive dependency, obfuscated payload
- **10 benign baselines**: normal tool definitions with no adversarial content

To cite the corpus:

> Gentyala, S., Srinivas, Ch., and Dhumpati, R. (2026). *ContextGuard Evaluation Corpus v1.0.1*. GitHub. https://github.com/sunilgentyala/contextguard

---

## Citation

If you use ContextGuard in your research, please cite the published paper:

```bibtex
@inproceedings{gentyala2026zerotrust,
  title     = {A Zero-Trust Supply Chain Security Framework for Model Context
               Protocol-Based AI Systems},
  author    = {Gentyala, Sunil and Srinivas, Ch and Dhumpati, Raghu},
  booktitle = {2026 5th International Conference on Computer Networks, Big Data
               and IoT (ICCBI)},
  address   = {Dubai, United Arab Emirates},
  month     = {June},
  year      = {2026},
  pages     = {913--919},
  publisher = {IEEE},
  doi       = {10.1109/ICCBI68589.2026.11619741},
  url       = {https://doi.org/10.1109/ICCBI68589.2026.11619741}
}
```

Companion middleware manuscript (submitted, not yet peer-reviewed):

```bibtex
@unpublished{gentyala2026contextguard,
  title  = {ContextGuard: A Zero-Trust Middleware Framework for Securing
            Model Context Protocol Agent Pipelines},
  author = {Gentyala, Sunil and Srinivas, Ch and Dhumpati, Raghu},
  year   = {2026},
  note   = {Manuscript submitted for publication}
}
```

GitHub's "Cite this repository" button uses [`CITATION.cff`](CITATION.cff), which points to the published paper.

---

## References

- Hasan, M. M., Li, H., Fallahzadeh, E., Rajbahadur, G. K., Adams, B., & Hassan, A. E. (2025). Model Context Protocol (MCP) at first glance: Studying the security and maintainability of MCP servers. *arXiv:2506.13538*. doi: 10.48550/arxiv.2506.13538
- Goldberg, I. (2025, July 17). Mapping MCP servers study. Knostic. https://knostic.ai/blog/mapping-mcp-servers-study
- Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M. (2023). Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection. *Proc. ACM AISec Workshop*, pp. 79-90. doi: 10.1145/3605764.3623985
- Bhatt, M., Narajala, V. S., & Habler, I. (2025). ETDI: Mitigating tool squatting and rug pull attacks in MCP. *arXiv:2506.01333*. doi: 10.48550/arxiv.2506.01333
- NIST SP 800-207: Zero Trust Architecture (2020). doi: 10.6028/NIST.SP.800-207

---

## Authors

**Sunil Gentyala** (corresponding author)
Lead Cybersecurity and AI Security Consultant, HCLTech (HCL America Inc.), Dallas, TX
IEEE Senior Member (#101760715) | ISACA Professional Member (#2297870)
sunil.gentyala@ieee.org | ORCID: [0009-0005-2642-3479](https://orcid.org/0009-0005-2642-3479)

**Ch Srinivas**
Assistant Professor, Dept. of CSE, Sir C R Reddy College of Engineering, Eluru, India
srinivas.chlsnii@gmail.com

**Raghu Dhumpati**
Lecturer, Dept. of CSE, Bahrain Polytechnic, Bahrain
dr.Raghu.Dhumpati@gmail.com

---

## License

MIT License. See [LICENSE](LICENSE).
