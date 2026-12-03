# Zero Trust API Shield (`zero-trust-api-shield`)

[![Phase](https://img.shields.io/badge/Phase-0%20Architecture%20%26%20Spec-blue.svg)](#roadmap)
[![Java](https://img.shields.io/badge/Java-21%20Virtual%20Threads-orange.svg)](#technology-stack--rationale)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.4.x-brightgreen.svg)](#technology-stack--rationale)
[![Security](https://img.shields.io/badge/Architecture-Zero%20Trust%20%7C%20ABAC%20%7C%20HMAC-red.svg)](#key-capabilities)
[![Test Coverage Target](https://img.shields.io/badge/JaCoCo%20Target-%E2%89%A580%25-success.svg)](V_MODEL_TEST_PLAN.md)

An enterprise-grade **Zero Trust API Security Gateway** designed to protect Open Banking (PSD2 / TCMB-aligned) and microservice APIs. Every inbound request is cryptographically verified, authorized through an **Attribute-Based Access Control (ABAC)** policy engine, protected against tampering and replay via **HMAC-SHA256**, rate-limited atomically with **Redis 7 Lua Token Bucket**, dynamically sanitized using **context-aware field masking** (`TCKN`, `IBAN`, `Credit Card`, `Email`, `Phone`), and recorded into an **immutable PostgreSQL 16 audit ledger** paired with real-time **ELK Stack SIEM anomaly detection**.

> **Current Status:** Phase 0 — Pre-Coding Specification & Architecture Foundation.  
> Engineering specifications are finalized in [PROJECT.md](PROJECT.md), [ARCHITECTURE.md](ARCHITECTURE.md), and [V_MODEL_TEST_PLAN.md](V_MODEL_TEST_PLAN.md). Application source code implementation begins in Phase 1.

---

## High-Level Architecture

```mermaid
flowchart LR
    subgraph Clients["Untrusted API Consumers"]
        TPP["Open Banking TPP<br/>(JWT + mTLS + HMAC)"]
        INT["Internal Staff / Auditor<br/>(Corporate VPN + JWT)"]
    end

    subgraph Shield["Zero Trust API Shield (Java 21 + Spring Cloud Gateway MVC)"]
        direction TB
        F1["1. Correlation & Trusted IP"]
        F2["2. JWT / JWKS + mTLS Binding<br/>& Revocation Check"]
        F3["3. Atomic Redis Token Bucket<br/>Rate Limiter"]
        F4["4. HMAC-SHA256 Integrity<br/>& Nonce Replay Guard"]
        F5["5. ABAC Policy Engine<br/>(Dept, Clearance, CIDR, Hours)"]
        F6["6. Dynamic Field Masking<br/>(Jackson FieldMaskingSerializer)"]
        F1 --> F2 --> F3 --> F4 --> F5 --> F6
    end

    subgraph DataPlane["Distributed State & Downstream"]
        IDP["Mock IdP / JWKS<br/>(:8082)"]
        REDIS[("Redis 7<br/>Rate Limit / JTI Blacklist / Nonces<br/>(:6379)")]
        BANK["Mock Open Banking API<br/>(Isolated Internal Network :8081)"]
    end

    subgraph AuditSIEM["Immutable Audit & SIEM Analytics"]
        PG[("PostgreSQL 16<br/>Append-Only Hash-Chained Audit<br/>(:5432)")]
        LS["Logstash 8<br/>(:5044)"]
        ES[("Elasticsearch 8<br/>(:9200)")]
        KB["Kibana 8 SIEM<br/>(:5601)"]
        LS --> ES --> KB
    end

    TPP -->|HTTPS / REST| F1
    INT -->|HTTPS / REST| F1
    F2 -.->|JWKS| IDP
    F2 <-->|JTI Blacklist| REDIS
    F3 <-->|Lua Script| REDIS
    F4 <-->|Nonce TTL| REDIS
    F6 <-->|Proxied Call| BANK
    F5 -.->|Policies| PG
    Shield -->|Append-Only Audit| PG
    Shield -->|ECS JSON Events| LS
```

---

## Key Capabilities

- **Zero Trust Authentication & Certificate Binding:** Validates RS256 JWTs against JWKS, enforces RFC 8705-style mTLS certificate thumbprint binding (`cnf.x5t#S256` vs `X-Client-Cert-Thumbprint`), and supports instant token revocation via Redis JTI blacklisting.
- **Attribute-Based Access Control (ABAC):** Evaluates Subject (`role`, `department`, `clearance_level`), Resource (`path`, `action`, `classification`), and Environment (`source_ip` CIDR, `request_time` business hours, `mtls_verified`) using **Default-Deny** and **Deny-Overrides** semantics.
- **Dynamic Context-Aware Data Masking:** Intercepts downstream JSON payloads and applies Jackson `FieldMaskingSerializer` (`@SensitiveField`) according to caller clearance and role (`STRICT`, `PARTIAL`, `TPP_MINIMAL`, `UNMASKED_WITH_AUDIT`).
- **HMAC-SHA256 Payload Integrity & Anti-Replay:** Guards state-changing and high-sensitivity endpoints with constant-time signature checks over `METHOD + PATH + TIMESTAMP + NONCE + SHA256(BODY)` within a ±300s clock skew window and single-use Redis nonces.
- **Atomic Distributed Rate Limiting:** Enforces per-tier Token Bucket quotas via an atomic Redis 7 Lua script (`token_bucket.lua`) with standard `X-RateLimit-*` and `Retry-After` headers and fail-closed semantics.
- **Tamper-Evident Audit & SIEM Anomaly Detection:** Stores every access decision in an append-only PostgreSQL 16 ledger protected by database triggers (`UPDATE`/`DELETE` blocked) and SHA-256 hash chaining (`prev_hash` → `event_hash`), while streaming structured events to Logstash/Elasticsearch/Kibana for brute-force and policy-violation alerting.

---

## Technology Stack & Rationale

| Component | Chosen Technology | Architectural Rationale |
|---|---|---|
| **Runtime & Concurrency** | Java 21 LTS (Virtual Threads) | Delivers high-concurrency I/O scalability (`spring.threads.virtual.enabled=true`) with clean synchronous code paths and deterministic thread-local security context propagation. |
| **API Gateway Core** | Spring Boot 3.4.x + Spring Cloud Gateway Server MVC | Pairs natively with Java 21 Virtual Threads, standard Spring Security `SecurityFilterChain`, JDBC audit writes, and Jackson serialization without reactive blocking hazards. |
| **AuthN & mTLS Simulation** | Spring Security OAuth2 Resource Server (JWT/JWKS) | Standards-compliant RS256 verification with extensible filter hooks for RFC 8705 certificate-bound tokens and Redis revocation checks. |
| **Dynamic Data Masking** | Jackson `FieldMaskingSerializer` (`@SensitiveField`) | Enforces PII/PCI masking centrally at the serialization layer so downstream banking microservices stay decoupled from presentation-level privacy policies. |
| **Distributed State & Rate Limit** | Redis 7 + Lua Scripting (`token_bucket.lua`) | Sub-millisecond atomic read-modify-write execution eliminates race conditions under burst traffic while unifying rate-limit counters, JTI blacklists, and anti-replay nonces. |
| **Immutable Audit Ledger** | PostgreSQL 16 + Flyway | Strong ACID guarantees, trigger-enforced append-only immutability, JSONB context indexing, and verifiable cryptographic hash chains. |
| **SIEM & Anomaly Analytics** | ELK Stack 8.x (Elasticsearch, Logstash, Kibana) | Decouples security analytics from transactional latency, enabling real-time aggregation of brute-force bursts, repeated HMAC failures, and out-of-hours access attempts. |
| **Verification & Quality** | JUnit 5, Mockito, Testcontainers, WireMock, JaCoCo (≥80%) | Verifies real Redis Lua scripts, PostgreSQL immutability triggers, and Elasticsearch queries inside ephemeral containers rather than brittle mocks. |

---

## Docker Compose Quick Start (Target Phase 1+ Setup)

> **Note:** `docker-compose.yml` and Maven modules will be scaffolded in **Phase 1**. The workflow below defines the target developer onboarding experience.

### Prerequisites
- Docker Engine 24+ & Docker Compose v2
- Java 21 JDK & Apache Maven 3.9+ (for local builds and Testcontainers runs)

### Launch the Platform
```bash
# 1. Clone the repository
git clone https://github.com/sametttclk/zero-trust-api-shield.git
cd zero-trust-api-shield

# 2. Configure environment variables (never commit real secrets)
cp .env.example .env

# 3. Start infrastructure & services
docker compose up -d --build

# 4. Verify gateway liveness
curl -s http://localhost:8080/actuator/health
```

### Run Verification Suite (Phase 1+)
```bash
# Executes unit tests, Testcontainers integration suites, and JaCoCo >= 80% coverage gate
mvn clean verify
```

---

## Port Map

| Service | Container Name | Host Port | Internal Port | Purpose |
|---|---|---|---|---|
| **Zero Trust API Gateway** | `shield-gateway` | `8080` (HTTP/dev) / `8443` (TLS/mTLS) | `8080` | Public Zero Trust entry point, proxied APIs, Admin & Actuator |
| **Mock Open Banking API** | `shield-mock-banking` | `8081` *(internal network)* | `8081` | Isolated downstream banking service (`customers`, `accounts`, `transfers`) |
| **Local Demo IdP / JWKS** | `shield-idp-mock` | `8082` | `8082` | Issues RS256 demo JWTs with ABAC claims & serves `/.well-known/jwks.json` |
| **Redis 7** | `shield-redis` | `6379` | `6379` | Atomic Token Bucket Lua script, JTI blacklist, HMAC nonce cache |
| **PostgreSQL 16** | `shield-postgres` | `5432` | `5432` | Append-only `audit_events` ledger & `abac_policies` store |
| **Elasticsearch 8** | `shield-elasticsearch` | `9200` | `9200` | SIEM event storage & anomaly detection queries |
| **Logstash 8** | `shield-logstash` | `5044` | `5044` | TCP/JSON structured security log ingestion pipeline |
| **Kibana 8** | `shield-kibana` | `5601` | `5601` | Zero Trust SIEM dashboards & alerting UI |

---

## Demo Roles & Zero Trust Profiles

| Role | Demo Identity | Dept / Clearance | Allowed CIDR | Business Hours (`08:00–18:00 TRT`) | Data Masking Profile | Rate Limit Tier |
|---|---|---|---|---|---|---|
| `ROLE_CUSTOMER_SUPPORT` | `support.agent@bank.local` | `SUPPORT` / `L1` | `10.10.0.0/16` | Enforced (Mon–Fri) | `STRICT` (TCKN `*******8901`, IBAN & Card heavily masked) | `STANDARD` (60/min, burst 10) |
| `ROLE_BRANCH_OFFICER` | `branch.officer@bank.local` | `RETAIL_BANKING` / `L2` | `10.20.0.0/16` | Enforced (Mon–Fri) | `PARTIAL` (TCKN `123*****901`, first/last 4 IBAN digits) | `ELEVATED` (120/min, burst 20) |
| `ROLE_COMPLIANCE_AUDITOR` | `auditor@bank.local` | `COMPLIANCE` / `L3` | `10.30.0.0/24` | 24/7 Read-Only | `UNMASKED_WITH_AUDIT` (Full PII + mandatory `HIGH_SENSITIVITY_READ` log) | `ELEVATED` (120/min, burst 20) |
| `ROLE_OPEN_BANKING_TPP` | `tpp-fintech-001` | `EXTERNAL_TPP` / `L2` | `198.51.100.0/24` | 24/7 + **mTLS Required** | `TPP_MINIMAL` (TCKN redacted `***********`, consented IBAN visible) | `TPP_TIER` (30/min, burst 5) |
| `ROLE_SECURITY_ADMIN` | `sec.admin@bank.local` | `APPSEC` / `L4` | `10.99.0.0/24` | 24/7 Admin Bastion | `STRICT` *(Separation of Duties: manages policies/revocations, no raw PII)* | `ADMIN` (300/min, burst 50) |

---

## Repository Structure

```text
zero-trust-api-shield/
├── PROJECT.md                # Project constitution, scope, AI engineering rules & Phase 0–5 roadmap
├── README.md                 # Portfolio showcase & quick-start guide (this file)
├── ARCHITECTURE.md           # C4 (C1/C2/C3) diagrams, ABAC engine, masking, Redis Lua, ELK & API contracts
├── V_MODEL_TEST_PLAN.md      # SYS-REQ-01..10, Requirements Traceability Matrix & TC-01..12 scenarios
├── shield-common/            # Shared security annotations, FieldMaskingSerializer & RFC 7807 errors
├── shield-gateway/           # Zero Trust API Gateway (Spring Cloud Gateway MVC + Virtual Threads)
├── shield-mock-banking/      # Downstream Open Banking microservice
├── shield-idp-mock/          # Local RS256 JWT / JWKS issuer for demos and integration tests
└── infra/                    # PostgreSQL init, Logstash pipeline, Elasticsearch templates & Kibana dashboards
```

---

## Roadmap

- [x] **Phase 0:** Specification, C4 Architecture, ABAC/Masking Design & V-Model Test Plan
- [ ] **Phase 1:** Maven Multi-Module Scaffold, Docker Compose Stack, Mock Services & Flyway Schema
- [ ] **Phase 2:** RS256 JWT + mTLS Binding, Redis JTI Revocation, HMAC-SHA256 Anti-Replay & Lua Rate Limiting
- [ ] **Phase 3:** ABAC Policy Engine (`PIP`/`PDP`/`PEP`) & Context-Aware Jackson Dynamic Field Masking
- [ ] **Phase 4:** Hash-Chained Append-Only PostgreSQL Audit Ledger & ELK SIEM Anomaly Dashboards
- [ ] **Phase 5:** Fail-Closed Hardening, Virtual Threads Load Verification, JaCoCo ≥ 80% Gate & OpenAPI 3.1

---

## Documentation Index

- [PROJECT.md](PROJECT.md) — Project Constitution, Engineering Rules & Roadmap (TR)
- [ARCHITECTURE.md](ARCHITECTURE.md) — C4 Architecture, ABAC, Masking, Redis Lua, ELK Pipeline & API Contracts (TR)
- [V_MODEL_TEST_PLAN.md](V_MODEL_TEST_PLAN.md) — V-Model System Requirements, RTM & Executable Test Cases `TC-01..12` (TR)
