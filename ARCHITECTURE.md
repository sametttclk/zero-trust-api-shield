# ARCHITECTURE.md — `zero-trust-api-shield` Sistem Mimarisi ve Teknik Tasarım

> **Durum:** Faz 0 — Mimari Tasarım ve Sözleşme Spesifikasyonu  
> **Mimari Stil:** Zero Trust API Gateway (Layered Security Filter Pipeline + Distributed State + Immutable Audit & SIEM)  
> **Runtime:** Java 21 LTS (Virtual Threads) · Spring Boot 3.4.x · Spring Cloud Gateway Server MVC

---

## 1. Mimari Yaklaşım ve Temel Kararlar (ADR Özeti)

| ADR | Karar | Gerekçe |
|---|---|---|
| **ADR-001** | Spring Cloud Gateway **Server MVC** + **Java 21 Virtual Threads** | `spring.threads.virtual.enabled=true` ile yüksek eşzamanlı I/O ölçeklenebilirliği sağlarken standart Servlet `SecurityFilterChain`, senkron JDBC (PostgreSQL append-only audit), Lettuce Redis Lua ve Jackson `FieldMaskingSerializer` entegrasyonunu reaktif blokaj riski olmadan sunar. |
| **ADR-002** | **Default-Deny** & **Deny-Overrides** ABAC Karar Motoru | Birden fazla kural eşleştiğinde tek bir `DENY` kararı her zaman kazanır; hiçbir kural eşleşmezse istek otomatik reddedilir. |
| **ADR-003** | **Fail-Closed** Dağıtık Güvenlik Politikası | Redis veya veritabanı erişilemez olduğunda hız sınırlama, token iptali ve nonce kontrolü bypass edilmez; sistem `503 Service Unavailable` (`SHIELD_SECURITY_DEPENDENCY_UNAVAILABLE`) döner. |
| **ADR-004** | Merkezi Jackson **Response Field Masking** | Arka uç Açık Bankacılık mikroservisi (`shield-mock-banking`) ham veriyi iş kurallarına göre üretir; maskeleme yalnızca ağ geçidinde çağıranın rolüne ve güvenlik seviyesine göre uygulanır. |
| **ADR-005** | **Çift Katmanlı Denetim** (PostgreSQL Hash-Chain + ELK SIEM) | PostgreSQL 16 yasal uyumluluk ve kurcalanamaz (append-only) kayıt bütünlüğü sağlarken, ELK Stack gerçek zamanlı korelasyon ve brute-force/anomali analitiğini ana işlem yolundan ayırır. |

---

## 2. C4 Model Mimari Diyagramları

### 2.1 C1 — Sistem Bağlam Diyagramı (System Context)

```mermaid
flowchart TB
    TPP["Açık Bankacılık TPP İstemcisi<br/>(Fintech / PSD2 Uygulaması)"]
    STAFF["Banka Personeli<br/>(Müşteri Destek / Şube Yetkilisi)"]
    AUDITOR["Uyum Denetçisi<br/>(Compliance Auditor)"]
    SECADMIN["Güvenlik Yöneticisi<br/>(AppSec Admin)"]

    SHIELD["Zero Trust API Shield<br/>(Merkezi Güvenlik Ağ Geçidi & SIEM Platformu)"]

    COREBANK["Açık Bankacılık Arka Uç API<br/>(shield-mock-banking)"]
    IDP["Kimlik Sağlayıcı / JWKS<br/>(shield-idp-mock)"]

    TPP -->|"HTTPS REST + JWT + mTLS + HMAC"| SHIELD
    STAFF -->|"Kurumsal VPN + JWT"| SHIELD
    AUDITOR -->|"Denetim Ağı + JWT (Salt Okunur)"| SHIELD
    SECADMIN -->|"Admin Bastion + JWT + HMAC"| SHIELD

    SHIELD -->|"Doğrulanmış İç Çağrı (İzole Ağ)"| COREBANK
    SHIELD -.->|"JWKS Açık Anahtar Çekimi"| IDP
```

### 2.2 C2 — Konteyner Diyagramı (Container Architecture)

```mermaid
flowchart LR
    CLIENT["API İstemcileri<br/>(TPP / Personel / Denetçi / Admin)"]

    subgraph DockerNet["Zero Trust İzole Ağ (shield-net)"]
        GW["shield-gateway<br/>Java 21 + Spring Cloud Gateway MVC<br/>(:8080 / :8443)"]
        BANK["shield-mock-banking<br/>Open Banking Servisi<br/>(:8081 - Dışa Kapalı)"]
        IDP["shield-idp-mock<br/>RS256 Token & JWKS<br/>(:8082)"]
        REDIS[("shield-redis<br/>Redis 7<br/>Token Bucket / JTI / Nonce<br/>(:6379)")]
        PG[("shield-postgres<br/>PostgreSQL 16<br/>Append-Only Audit & ABAC Policies<br/>(:5432)")]
        LS["shield-logstash<br/>Logstash 8 Pipeline<br/>(:5044)"]
        ES[("shield-elasticsearch<br/>Elasticsearch 8<br/>(:9200)")]
        KB["shield-kibana<br/>Kibana 8 SIEM UI<br/>(:5601)"]
    end

    CLIENT -->|"REST / HTTPS"| GW
    GW -.->|"JWKS Sync"| IDP
    GW <-->|"Lua Rate Limit / JTI / Nonce"| REDIS
    GW <-->|"Internal Proxied Request"| BANK
    GW -->|"Append-Only Audit & Policy Read"| PG
    GW -->|"Async ECS JSON Logs (TCP)"| LS
    LS -->|"Enriched Security Events"| ES
    KB <-->|"SIEM Queries & Alerts"| ES
```

### 2.3 C3 — `shield-gateway` Bileşen Diyagramı (Component Architecture)

```mermaid
flowchart TB
    REQ(["Gelen HTTP İsteği"])

    subgraph FilterChain["Zero Trust Security Filter Pipeline (Sıralı Zincir)"]
        C1["1. CorrelationAndMetricsFilter<br/>(X-Correlation-Id, Trusted Proxy IP)"]
        C2["2. TokenRevocationAndJwtAuthFilter<br/>(RS256 JWKS, mTLS cnf.x5t#S256, Redis JTI)"]
        C3["3. DistributedRateLimitFilter<br/>(Redis 7 Lua Token Bucket)"]
        C4["4. HmacPayloadIntegrityFilter<br/>(Timestamp ±300s, Redis Nonce, HMAC-SHA256)"]
        C5["5. AbacPolicyEnforcementFilter (PEP)<br/>(PDP & PIP Değerlendirmesi)"]
        C6["6. GatewayProxy & ResponseMaskingFilter<br/>(FieldMaskingSerializer / @SensitiveField)"]
        C1 --> C2 --> C3 --> C4 --> C5 --> C6
    end

    subgraph CoreEngines["Çekirdek Güvenlik Motorları"]
        PDP["AbacPolicyDecisionPoint (PDP)<br/>Deny-Overrides + Default-Deny"]
        PIP["AttributeResolver (PIP)<br/>JWT + CIDR + Saat + Risk"]
        MASK["MaskingContextResolver &<br/>FieldMaskingSerializer"]
        AUDIT["AuditTrailService<br/>PostgreSQL Hash-Chain + Logstash Emitter"]
        ADMIN["SecurityAdminController<br/>(/api/v1/admin/*)"]
    end

    REQ --> C1
    C5 <--> PDP
    PDP <--> PIP
    C6 <--> MASK
    C2 -.->|"Red / Olay"| AUDIT
    C3 -.->|"429 Olayı"| AUDIT
    C4 -.->|"HMAC / Replay İhlali"| AUDIT
    C5 -.->|"ABAC Kararı"| AUDIT
    C6 -.->|"Maskeleme & Başarı"| AUDIT
    C5 -->|"Admin Rotaları"| ADMIN
```

---

## 3. Uçtan Uca İstek / Yanıt Güvenlik Akışı

```mermaid
sequenceDiagram
    autonumber
    participant Client as API İstemcisi
    participant GW as shield-gateway
    participant Redis as Redis 7
    participant ABAC as ABAC PDP
    participant Bank as shield-mock-banking
    participant PG as PostgreSQL 16
    participant ELK as Logstash / ELK

    Client->>GW: POST /api/v1/transfers (JWT + mTLS Header + HMAC + Nonce)
    GW->>GW: X-Correlation-Id üret & Trusted Proxy IP çıkar
    GW->>GW: JWT RS256 imza, exp/iss/aud ve mTLS cnf.x5t#S256 doğrula
    GW->>Redis: EXISTS revoked:jti:{jti}
    Redis-->>GW: 0 (Aktif Token)
    GW->>Redis: EVALSHA token_bucket.lua (key, rate, burst, now)
    Redis-->>GW: [allowed=1, remaining=4, resetAt=...]
    GW->>GW: X-Shield-Timestamp ±300s kontrolü
    GW->>Redis: SET nonce:{client}:{nonce} 1 NX EX 300
    Redis-->>GW: OK (İlk Kullanım)
    GW->>GW: Constant-Time HMAC-SHA256 doğrulama
    GW->>ABAC: Evaluate(Subject, Resource, Environment)
    ABAC-->>GW: PERMIT (MaskingProfile=TPP_MINIMAL)
    GW->>Bank: Proxied Request (X-Correlation-Id, Internal-Auth)
    Bank-->>GW: 200 OK (Ham JSON Yanıt)
    GW->>GW: Jackson FieldMaskingSerializer uygula (TPP_MINIMAL)
    GW->>PG: INSERT audit_events (prev_hash -> event_hash)
    GW-->>ELK: Async ECS JSON Security Event (TCP:5044)
    GW-->>Client: 200 OK (Maskelenmiş JSON + X-RateLimit-* + X-Correlation-Id)
```

---

## 4. ABAC Politika Karar Motoru (Attribute-Based Access Control)

### 4.1 Mimari Bileşenler
- **PEP (Policy Enforcement Point):** `AbacPolicyEnforcementFilter`, her korumalı rotada bağlamı toplayarak PDP'ye sorar ve kararı uygular.
- **PIP (Policy Information Point):** Kimlik (`ShieldPrincipal`), kaynak sınıflandırması (`PUBLIC`, `INTERNAL`, `RESTRICTED`, `CRITICAL_PII`) ve ortam özniteliklerini (`source_ip`, `Europe/Istanbul` zamanı, `mtls_verified`) zenginleştirir.
- **PDP (Policy Decision Point):** Aktif politikaları (`abac-policies.json` + PostgreSQL `abac_policies` override) değerlendirerek `PERMIT` veya `DENY` + `matchedPolicyId` + `maskingProfile` döner.

### 4.2 Değerlendirilen Öznitelik Kümesi

| Kategori | Öznitelikler | Örnek Değerler |
|---|---|---|
| **Subject (Özne)** | `sub`, `role`, `department`, `clearance_level`, `client_type` | `ROLE_BRANCH_OFFICER`, `RETAIL_BANKING`, `L2` (`2`), `INTERNAL` |
| **Resource (Kaynak)** | `route_pattern`, `http_method`, `data_classification`, `require_hmac`, `require_mtls` | `/api/v1/transfers`, `POST`, `CRITICAL_PII`, `true`, `true` |
| **Environment (Ortam)** | `source_ip`, `request_time_trt`, `day_of_week`, `mtls_verified`, `risk_score` | `10.20.4.15`, `14:35`, `THURSDAY`, `true`, `12` |

### 4.3 Birleştirme Algoritması (Combining Algorithm)
1. Tüm etkin kurallar (`enabled: true`) hedef (`target`) eşleşmesine göre filtrelenir.
2. Eşleşen kurallar arasında **herhangi bir `DENY` kuralı** koşulu sağlarsa karar kesin olarak **`DENY`** olur (*Deny-Overrides*).
3. `DENY` yoksa ve en az bir **`PERMIT` kuralı** tüm koşullarını (departman, minimum `clearance_level`, izinli CIDR, mesai saati, mTLS gereksinimi) sağlarsa karar **`PERMIT`** olur.
4. Hiçbir kural eşleşmezse karar otomatik **`DENY`** (`SHIELD_ABAC_DEFAULT_DENY`) olur (*Default-Deny*).

### 4.4 Örnek ABAC Politika Şeması (`abac-policies.json`)

```json
{
  "policyVersion": "1.0.0",
  "combiningAlgorithm": "DENY_OVERRIDES_DEFAULT_DENY",
  "policies": [
    {
      "id": "POL-HOURS-001",
      "description": "Destek ve şube personeli mesai saatleri dışında müşteri verisine erişemez.",
      "effect": "DENY",
      "priority": 10,
      "target": {
        "roles": ["ROLE_CUSTOMER_SUPPORT", "ROLE_BRANCH_OFFICER"],
        "pathPattern": "/api/v1/**"
      },
      "conditions": {
        "outsideBusinessHours": {
          "timezone": "Europe/Istanbul",
          "days": ["MONDAY", "TUESDAY", "WEDNESDAY", "THURSDAY", "FRIDAY"],
          "start": "08:00",
          "end": "18:00"
        }
      }
    },
    {
      "id": "POL-TRANSFER-002",
      "description": "Para transferi için en az L2 yetki, izinli CIDR ve geçerli HMAC gerekir.",
      "effect": "PERMIT",
      "priority": 50,
      "target": {
        "roles": ["ROLE_BRANCH_OFFICER", "ROLE_OPEN_BANKING_TPP"],
        "methods": ["POST"],
        "pathPattern": "/api/v1/transfers"
      },
      "conditions": {
        "minClearanceLevel": 2,
        "allowedCidrsByRole": {
          "ROLE_BRANCH_OFFICER": ["10.20.0.0/16"],
          "ROLE_OPEN_BANKING_TPP": ["198.51.100.0/24"]
        },
        "requireMtlsForRoles": ["ROLE_OPEN_BANKING_TPP"],
        "requireHmac": true
      },
      "obligations": {
        "maskingProfileByRole": {
          "ROLE_BRANCH_OFFICER": "PARTIAL",
          "ROLE_OPEN_BANKING_TPP": "TPP_MINIMAL"
        },
        "auditLevel": "HIGH"
      }
    }
  ]
}
```

---

## 5. Dinamik Veri Maskeleme Motoru

### 5.1 Tasarım (`@SensitiveField` & `FieldMaskingSerializer`)
`shield-common` modülündeki `@SensitiveField(type = MaskingType.TCKN)` anotasyonu DTO alanlarına uygulanır. `shield-gateway` üzerinde yapılandırılan `SensitiveBeanSerializerModifier`, Jackson serileştirme aşamasında `FieldMaskingSerializer` örneğini devreye sokar. Serializer, aktif sanal iş parçacığındaki (Virtual Thread / `ScopedValue` veya `RequestAttributes`) `MaskingProfile` bilgisini okuyarak alanı dinamik dönüştürür.

> **Önemli Mimari Not:** Gateway üzerinden proxied olarak dönen JSON yanıtları bilinen Open Banking şema DTO'larına (`CustomerResponse`, `AccountBalanceResponse`, `TransferResponse`) veya alan-adı tabanlı `SensitiveJsonNodeMasker` yedek mekanizmasına bağlanır; böylece ham hassas veri hiçbir koşulda maskesiz sızmaz.

### 5.2 Rol ve Profil Bazlı Maskeleme Matrisi

| Hassas Alan (`MaskingType`) | Ham Değer Örneği | `STRICT` (`SUPPORT`, `SECURITY_ADMIN`) | `PARTIAL` (`BRANCH_OFFICER`) | `TPP_MINIMAL` (`OPEN_BANKING_TPP`) | `UNMASKED_WITH_AUDIT` (`COMPLIANCE_AUDITOR`) |
|---|---|---|---|---|---|
| `TCKN` | `12345678901` | `*******8901` | `123*****901` | `***********` | `12345678901` *(+ `HIGH_SENSITIVITY_READ` log)* |
| `IBAN` | `TR330006100519786457841326` | `TR33******************1326` | `TR330006**************1326` | `TR330006100519786457841326` *(izinli hesap)* | `TR330006100519786457841326` |
| `CREDIT_CARD` | `4543601234564242` | `************4242` | `4543********4242` | `************4242` | `4543601234564242` |
| `EMAIL` | `ahmet.yilmaz@bank.local` | `a***@***.local` | `ah***@bank.local` | `***@***` | `ahmet.yilmaz@bank.local` |
| `PHONE` | `+905321234567` | `+905*******67` | `+90532*****67` | `+90********67` | `+905321234567` |

---

## 6. HMAC-SHA256 Payload Bütünlük ve Replay Koruması

Durum değiştiren (`POST`, `PUT`, `PATCH`, `DELETE`) ve kritik admin uç noktaları `HmacPayloadIntegrityFilter` tarafından korunur.

### 6.1 Zorunlu Başlıklar
- `X-Shield-Client-Id`: Kayıtlı istemci tanımlayıcısı (ör. `tpp-fintech-001`).
- `X-Shield-Timestamp`: UTC Epoch saniye (ör. `1796287500`). İzin verilen saat sapması: **±300 saniye**.
- `X-Shield-Nonce`: İstemci tarafından üretilen benzersiz UUIDv4/v7 (en az 16 karakter).
- `X-Shield-Signature`: Hex kodlu `HMAC-SHA256` özeti.

### 6.2 Kanonik İmza Metni (Canonical String)
```text
canonical = HTTP_METHOD + "\n"
          + REQUEST_PATH + "\n"
          + X-Shield-Timestamp + "\n"
          + X-Shield-Nonce + "\n"
          + LOWERCASE_HEX(SHA256(RAW_REQUEST_BODY))

expectedSignature = LOWERCASE_HEX(HMAC_SHA256(clientSecret, canonical))
```

### 6.3 Doğrulama Kuralları
1. Gövde `CachedBodyHttpServletRequest` ile bellek sınırına (`maxBodyBytes = 1 MiB`) uyarak okunur.
2. `|now - timestamp| > 300` ise `401 Unauthorized` (`SHIELD_TIMESTAMP_EXPIRED`) dönülür.
3. Redis üzerinde atomik `SET nonce:{clientId}:{nonce} 1 NX EX 300` çalıştırılır; anahtar zaten varsa (`false`) `401 Unauthorized` (`SHIELD_REPLAY_DETECTED`) dönülür.
4. İmza karşılaştırması zamanlama saldırılarına (timing attack) karşı `MessageDigest.isEqual()` ile sabit zamanda yapılır; uyuşmazlıkta `401 Unauthorized` (`SHIELD_HMAC_INVALID`) dönülür.

---

## 7. Redis 7 Dağıtık Hız Sınırlama ve Durum Yönetimi

### 7.1 Redis Anahtar Uzayı (Keyspace)

| Amaç | Anahtar Deseni | Veri Yapısı | TTL |
|---|---|---|---|
| Token Bucket Rate Limit | `rl:{tier}:{subject}:{routeGroup}` | Hash (`tokens`, `last_refill_ms`) | `ceil(burst / refillRate) * 2` sn |
| JWT İptal Kara Listesi | `revoked:jti:{jti}` | String (`revokedBy:timestamp`) | Kalan JWT `exp - now` süresi |
| HMAC Anti-Replay Nonce | `nonce:{clientId}:{nonce}` | String (`1`) | `300` saniye |

### 7.2 Atomik Token Bucket Lua Betiği (`token_bucket.lua`)
Tüm okuma, doldurma (refill) ve tüketim tek bir Redis Lua çağrısında atomik olarak çalışır; böylece yüksek eşzamanlı burst trafiğinde yarış durumu (race condition) oluşmaz:

```lua
-- KEYS[1]: bucket key (rl:{tier}:{subject}:{routeGroup})
-- ARGV[1]: capacity (burst)
-- ARGV[2]: refill_rate_per_sec
-- ARGV[3]: now_ms
-- ARGV[4]: requested_tokens (default 1)
-- Returns: { allowed (0|1), remaining_tokens, reset_epoch_sec, retry_after_sec }
```

### 7.3 Katman Kotaları ve HTTP Yanıt Başlıkları
- `STANDARD` (`ROLE_CUSTOMER_SUPPORT`): 60 istek/dk (`refill = 1.0/sn`), burst `10`
- `ELEVATED` (`ROLE_BRANCH_OFFICER`, `ROLE_COMPLIANCE_AUDITOR`): 120 istek/dk (`refill = 2.0/sn`), burst `20`
- `TPP_TIER` (`ROLE_OPEN_BANKING_TPP`): 30 istek/dk (`refill = 0.5/sn`), burst `5`
- `ADMIN` (`ROLE_SECURITY_ADMIN`): 300 istek/dk (`refill = 5.0/sn`), burst `50`

Her yanıtta şu başlıklar döner: `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`. Limit aşımında `429 Too Many Requests` + `Retry-After` başlığı ve `SHIELD_RATE_LIMIT_EXCEEDED` RFC 7807 gövdesi üretilir. Redis erişilemezse **Fail-Closed** (`503`) uygulanır.

---

## 8. Değiştirilemez Denetim İzi (PostgreSQL 16) ve ELK SIEM Pipeline

### 8.1 PostgreSQL 16 Append-Only & Hash-Chained Şema (`audit_events`)

```sql
CREATE TABLE audit_events (
    id                 BIGSERIAL PRIMARY KEY,
    correlation_id     UUID NOT NULL,
    event_timestamp    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    subject            VARCHAR(128) NOT NULL,
    role               VARCHAR(64),
    department         VARCHAR(64),
    source_ip          INET NOT NULL,
    http_method        VARCHAR(10) NOT NULL,
    request_path       VARCHAR(255) NOT NULL,
    http_status        SMALLINT NOT NULL,
    decision           VARCHAR(32) NOT NULL,       -- PERMIT, DENY, RATE_LIMITED, AUTH_FAILED, HMAC_FAILED
    error_code         VARCHAR(64),
    matched_policy_id  VARCHAR(64),
    masking_profile    VARCHAR(32),
    sensitivity_flag   BOOLEAN NOT NULL DEFAULT FALSE,
    latency_ms         INTEGER NOT NULL,
    metadata           JSONB NOT NULL DEFAULT '{}'::jsonb,
    prev_hash          CHAR(64) NOT NULL,
    event_hash         CHAR(64) NOT NULL UNIQUE
);
```

- **Değiştirilemezlik (Immutability):** `BEFORE UPDATE OR DELETE ON audit_events` tetikleyicisi (`prevent_audit_mutation()`) her güncelleme/silme girişiminde `ERRCODE '42501'` (`Audit ledger is append-only`) fırlatır; uygulama veritabanı kullanıcısına yalnızca `INSERT` ve `SELECT` yetkisi verilir.
- **Kriptografik Zincirleme:** `event_hash = SHA256(prev_hash || correlation_id || event_timestamp || subject || request_path || decision || http_status)`. İlk kayıt sabit genesis özeti (`0000...0000`) ile başlar.

### 8.2 ELK Stack Log Pipeline & Anomali Tespiti

```mermaid
flowchart LR
    GW["shield-gateway<br/>(Logback LogstashTcpSocketAppender)"] -->|"ECS JSON (TCP:5044)"| LS["Logstash 8<br/>(shield.conf)"]
    LS -->|"Risk Etiketleme & PII Scrub"| ES[("Elasticsearch 8<br/>Index: shield-audit-YYYY.MM.dd")]
    ES -->|"Anomali Sorguları"| RULE["Anomaly Detection Rules<br/>(Brute-Force / HMAC / Out-of-Hours)"]
    ES -->|"Görselleştirme"| KB["Kibana 8<br/>Zero Trust SIEM Dashboard"]
```

#### Logstash Zenginleştirme ve Anomali Kuralları (`infra/elasticsearch/anomaly-rules.json`)
1. **ANOM-001 (Brute-Force / Credential Stuffing):** Aynı `source_ip` veya `subject` üzerinden **60 saniye içinde >= 5** adet `AUTH_FAILED` (`401`) olayı → `severity: HIGH`, `anomaly_type: BRUTE_FORCE_SUSPECTED`.
2. **ANOM-002 (Tekrarlayan HMAC / MITM Kurcalama):** Aynı istemciden **5 dakika içinde >= 3** adet `SHIELD_HMAC_INVALID` veya `SHIELD_REPLAY_DETECTED` olayı → `severity: CRITICAL`, `anomaly_type: PAYLOAD_TAMPERING_OR_REPLAY`.
3. **ANOM-003 (Mesai Dışı / Yasaklı CIDR Erişim Denemesi):** `POL-HOURS-001` veya CIDR ihlali ile **10 dakika içinde >= 3** adet `ABAC_DENIED` olayı → `severity: MEDIUM`, `anomaly_type: POLICY_PROBING`.
4. **ANOM-004 (Yüksek Hassasiyetli Toplu Okuma):** `ROLE_COMPLIANCE_AUDITOR` tarafından **5 dakika içinde >= 25** adet `UNMASKED_WITH_AUDIT` müşteri profili okuması → `severity: HIGH`, `anomaly_type: BULK_PII_EXFILTRATION_RISK`.

---

## 9. API Kontratları

### 9.1 Uç Nokta Kataloğu

| Metod & Yol | Erişim / Koruma | Maskeleme | Açıklama |
|---|---|---|---|
| `GET /api/v1/customers/{customerId}` | JWT + ABAC + Rate Limit | Rol Bazlı Dinamik | Müşteri profili (TCKN, IBAN, kart, iletişim) |
| `GET /api/v1/accounts/{accountId}/balance` | JWT + ABAC + Rate Limit | Rol Bazlı Dinamik | Hesap bakiyesi ve IBAN bilgisi |
| `POST /api/v1/transfers` | JWT + mTLS (TPP) + **HMAC-SHA256** + ABAC (`>= L2`) + Rate Limit | Rol Bazlı Dinamik | Açık Bankacılık para transferi başlatma |
| `POST /api/v1/admin/tokens/revoke` | JWT (`ROLE_SECURITY_ADMIN`) + **HMAC-SHA256** + Bastion CIDR | Yok | Aktif JWT `jti` değerini Redis kara listesine alır |
| `GET /api/v1/admin/policies` | JWT (`ROLE_SECURITY_ADMIN`) + Bastion CIDR | Yok | Aktif ABAC politikalarını listeler |
| `PUT /api/v1/admin/policies/{policyId}` | JWT (`ROLE_SECURITY_ADMIN`) + **HMAC-SHA256** + Bastion CIDR | Yok | ABAC politikasını günceller ve hot-reload eder |
| `GET /api/v1/admin/audit-logs` | JWT (`ROLE_COMPLIANCE_AUDITOR` / `ROLE_SECURITY_ADMIN`) | Yok (Loglar PII içermez) | Denetim izlerini filtreli sorgular |
| `GET /actuator/health` | Herkese Açık (Minimal) | Yok | Yalnızca `{"status":"UP"}` döner, iç detay gizlidir |

### 9.2 Örnek İstek ve Yanıt Sözleşmeleri

#### `GET /api/v1/customers/CUST-1001` (`ROLE_CUSTOMER_SUPPORT` — `STRICT` Maskeleme)
```json
{
  "customerId": "CUST-1001",
  "fullName": "Ahmet Yılmaz",
  "tckn": "*******8901",
  "iban": "TR33******************1326",
  "cardNumber": "************4242",
  "email": "a***@***.local",
  "phone": "+905*******67",
  "segment": "RETAIL",
  "maskingApplied": "STRICT"
}
```

#### `POST /api/v1/transfers` (İstek Gövdesi)
```json
{
  "fromIban": "TR330006100519786457841326",
  "toIban": "TR640001000234567890123456",
  "amount": 1250.50,
  "currency": "TRY",
  "reference": "INV-2026-8841"
}
```

#### `POST /api/v1/admin/tokens/revoke` (İstek Gövdesi)
```json
{
  "jti": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  "reason": "SUSPECTED_CREDENTIAL_COMPROMISE",
  "expiresAtEpochSec": 1796291100
}
```

### 9.3 Standart Hata Zarfı (RFC 7807 Problem Details)

```json
{
  "type": "https://shield.zerotrust.local/errors/abac-policy-denied",
  "title": "Access Denied by Zero Trust Policy",
  "status": 403,
  "detail": "Policy 'POL-HOURS-001' denied request outside permitted business hours.",
  "instance": "/api/v1/customers/CUST-1001",
  "errorCode": "SHIELD_ABAC_DENIED",
  "correlationId": "01938c1a-7e4b-7c82-9a10-2f88c341d9e0",
  "timestamp": "2026-12-03T19:15:42Z"
}
```

### 9.4 Kanonik Hata Kodları Sözlüğü

| HTTP Durumu | `errorCode` | Anlamı |
|---|---|---|
| `401` | `SHIELD_AUTH_INVALID_TOKEN` | Eksik, bozuk, imzası geçersiz veya süresi dolmuş JWT |
| `401` | `SHIELD_MTLS_THUMBPRINT_MISMATCH` | İstemci sertifika thumbprint'i JWT `cnf.x5t#S256` ile eşleşmiyor |
| `401` | `SHIELD_TOKEN_REVOKED` | JWT `jti` değeri Redis kara listesinde iptal edilmiş |
| `401` | `SHIELD_HMAC_INVALID` | HMAC-SHA256 imzası geçersiz (payload manipülasyonu veya yanlış secret) |
| `401` | `SHIELD_TIMESTAMP_EXPIRED` | `X-Shield-Timestamp` ±300 saniye toleransı dışında |
| `401` | `SHIELD_REPLAY_DETECTED` | `X-Shield-Nonce` daha önce kullanılmış (Replay Attack engellendi) |
| `403` | `SHIELD_ABAC_DENIED` | Açık bir ABAC `DENY` politikası tarafından reddedildi |
| `403` | `SHIELD_ABAC_DEFAULT_DENY` | Eşleşen `PERMIT` kuralı bulunamadı (Varsayılan Red) |
| `429` | `SHIELD_RATE_LIMIT_EXCEEDED` | Redis Token Bucket kotası aşıldı (`Retry-After` ile döner) |
| `503` | `SHIELD_SECURITY_DEPENDENCY_UNAVAILABLE` | Kritik güvenlik bağımlılığı (Redis / Policy Store) erişilemez — Fail-Closed |
| `502` | `SHIELD_UPSTREAM_UNAVAILABLE` | Arka uç servisine erişilemedi (ham stack trace gizlenir) |
