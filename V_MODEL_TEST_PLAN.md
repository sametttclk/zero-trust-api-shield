# V_MODEL_TEST_PLAN.md — V-Model Doğrulama Stratejisi, RTM ve Test Senaryoları

> **Durum:** Faz 0 — Gereksinim ve Doğrulama Spesifikasyonu  
> **Metodoloji:** V-Model (Gereksinim → Mimari → Uygulama ↔ Birim / Entegrasyon / Güvenlik / Performans Doğrulama)  
> **Kalite Kapısı:** `mvn verify` yeşil + **JaCoCo >= %80** satır ve dal (line & branch) kapsamı

---

## 1. V-Model Doğrulama Mimarisi

```mermaid
flowchart TB
    subgraph Left["Tanımlama ve Tasarım (Sol Kol)"]
        L1["Sistem Gereksinimleri<br/>(SYS-REQ-01..10)"]
        L2["Mimari Tasarım<br/>(ARCHITECTURE.md — C4, ABAC, ELK)"]
        L3["Bileşen & Modül Tasarımı<br/>(Filter Chain, Lua, Serializer, DDL)"]
        L1 --> L2 --> L3
    end

    IMPL["Kodlama & Derleme<br/>(Faz 1–5 / Java 21 + Maven)"]

    subgraph Right["Doğrulama ve Geçerleme (Sağ Kol)"]
        R3["Birim Testleri<br/>(JUnit 5 + Mockito — ABAC, Masking, HMAC)"]
        R2["Entegrasyon & Güvenlik Testleri<br/>(Testcontainers: Redis, PG, ES + WireMock)"]
        R1["Sistem, Dayanıklılık & Yük Testleri<br/>(Fail-Closed, SIEM, Virtual Threads p99)"]
        R3 --> R2 --> R1
    end

    L3 --> IMPL --> R3
    L1 -.->|"Kabul Doğrulaması (TC-01..12)"| R1
    L2 -.->|"Sözleşme & Altyapı Doğrulaması"| R2
    L3 -.->|"Bileşen Doğrulaması"| R3
```

---

## 2. Sistem Gereksinimleri (`SYS-REQ-01..10`)

| ID | Gereksinim Başlığı | Öncelik | Detaylı Gereksinim Tanımı | Kabul Kriteri |
|---|---|---|---|---|
| **SYS-REQ-01** | Zero Trust Kimlik Doğrulama & mTLS Sertifika Bağlama | Kritik | Gateway, her korumalı istekte RS256 JWT imzasını JWKS üzerinden doğrulamalı; `ROLE_OPEN_BANKING_TPP` veya `cnf.x5t#S256` taşıyan token'larda istemci sertifika thumbprint'ini sabit zamanlı olarak eşleştirmelidir. | Geçersiz, süresi dolmuş veya thumbprint uyumsuz her istek `401` (`SHIELD_AUTH_INVALID_TOKEN` / `SHIELD_MTLS_THUMBPRINT_MISMATCH`) ile reddedilir. |
| **SYS-REQ-02** | Dağıtık Anlık Token İptali | Kritik | `ROLE_SECURITY_ADMIN` tarafından iptal edilen bir JWT `jti` değeri Redis kara listesine kalan ömrü kadar TTL ile yazılmalı ve sonraki tüm istekler anında reddedilmelidir. | İptal çağrısından sonra 100 ms içinde aynı JWT ile yapılan istek `401` (`SHIELD_TOKEN_REVOKED`) alır. |
| **SYS-REQ-03** | ABAC Politika Karar Motoru | Kritik | Erişim kararları özne (`role`, `department`, `clearance_level`), kaynak (`path`, `method`) ve ortam (`source_ip` CIDR, `Europe/Istanbul` mesai saati, `mtls_verified`) özniteliklerine göre *Deny-Overrides + Default-Deny* ile verilmelidir. | Mesai dışı, izinli CIDR dışı veya yetersiz `clearance_level` istekleri `403` (`SHIELD_ABAC_DENIED` / `SHIELD_ABAC_DEFAULT_DENY`) döner. |
| **SYS-REQ-04** | Dinamik Rol & Bağlam Bazlı Veri Maskeleme | Kritik | Yanıttaki `TCKN`, `IBAN`, `CREDIT_CARD`, `EMAIL` ve `PHONE` alanları Jackson `FieldMaskingSerializer` ile `STRICT`, `PARTIAL`, `TPP_MINIMAL` veya `UNMASKED_WITH_AUDIT` profillerine göre maskelenmelidir. | Aynı müşteri uç noktası çağrıldığında her rol tam olarak matristeki formatı görür; `UNMASKED_WITH_AUDIT` okuması zorunlu `sensitivity_flag=true` denetim kaydı üretir. |
| **SYS-REQ-05** | HMAC-SHA256 Payload Bütünlüğü & Anti-Replay | Kritik | Durum değiştiren (`POST/PUT/PATCH/DELETE`) ve admin rotalarında kanonik metin üzerinden HMAC-SHA256 imzası, ±300 sn zaman penceresi ve Redis tek kullanımlık nonce kontrolü yapılmalıdır. | 1 baytlık gövde değişikliğinde `401` (`SHIELD_HMAC_INVALID`), aynı nonce tekrarında `401` (`SHIELD_REPLAY_DETECTED`), ±300 sn dışında `401` (`SHIELD_TIMESTAMP_EXPIRED`) döner. |
| **SYS-REQ-06** | Dağıtık Atomik Hız Sınırlama | Yüksek | Redis 7 üzerinde tek atomik Lua betiği (`token_bucket.lua`) ile rol katmanı bazlı Token Bucket uygulanmalı, eşzamanlı burst altında kota aşılmamalıdır. | Kota içindeki isteklerde `X-RateLimit-*` başlıkları doğru azalır; kota aşımında `429` (`SHIELD_RATE_LIMIT_EXCEEDED`) ve `Retry-After` döner. |
| **SYS-REQ-07** | Değiştirilemez & Hash Zincirli Denetim İzi | Kritik | Her güvenlik kararı PostgreSQL 16 `audit_events` tablosuna append-only olarak yazılmalı, `UPDATE`/`DELETE` veritabanı trigger'ı ile engellenmeli ve `prev_hash → event_hash` SHA-256 zinciri korunmalıdır. | `UPDATE`/`DELETE` girişimi `SQLSTATE 42501` ile reddedilir; ardışık kayıtların hash zinciri bağımsız doğrulayıcı ile %100 tutarlıdır. |
| **SYS-REQ-08** | Gerçek Zamanlı ELK SIEM & Anomali Tespiti | Yüksek | Gateway yapısal ECS JSON güvenlik olaylarını Logstash (`5044`) → Elasticsearch (`shield-audit-*`) hattına PII sızdırmadan aktarmalı ve brute-force / HMAC / ABAC anomali kuralları uyarı üretmelidir. | 60 sn içinde 5+ başarısız auth denemesi Elasticsearch'te `ANOM-001` (`BRUTE_FORCE_SUSPECTED`) anomali kaydı/sorgu eşleşmesi üretir; ham TCKN/IBAN loglarda bulunmaz. |
| **SYS-REQ-09** | Güvenli Hata Yönetimi & Fail-Closed | Yüksek | Tüm hatalar RFC 7807 `ApiErrorResponse` formatında ve `X-Correlation-Id` ile dönmeli; stack trace veya iç sınıf adı sızdırılmamalı; Redis kesintisinde trafik Fail-Closed (`503`) durdurulmalıdır. | Hiçbir 4xx/5xx yanıtı `java.`, `org.springframework`, `SQL` veya `Exception` sızıntısı içermez; Redis kapalıyken istekler `503` alır. |
| **SYS-REQ-10** | Eşzamanlılık, Performans & Test Kapsamı | Yüksek | Java 21 Virtual Threads altında Gateway ek gecikmesi 200 eşzamanlı istekte düşük kalmalı ve proje geneli JaCoCo test kapsamı en az %80 olmalıdır. | 200 eşzamanlı yükte Gateway overhead `p95 <= 15 ms`, `p99 <= 25 ms`, beklenmeyen 5xx oranı `%0`; `mvn verify` JaCoCo satır/dal kapsamı `>= %80`. |

---

## 3. Gereksinim İzlenebilirlik Matrisi (RTM)

| Gereksinim ID | İlgili Mimari Bileşen (`ARCHITECTURE.md`) | Test Seviyesi | Kullanılan Test Araçları | Doğrulayan Test Senaryoları | Hedef Faz |
|---|---|---|---|---|---|
| `SYS-REQ-01` | `TokenRevocationAndJwtAuthFilter`, `shield-idp-mock` | Unit, Integration, Security | JUnit 5, MockMvc/RestClient, WireMock | `TC-01` | Faz 2 |
| `SYS-REQ-02` | `TokenRevocationAndJwtAuthFilter`, `SecurityAdminController`, Redis 7 | Integration, Security | JUnit 5, Testcontainers (Redis) | `TC-02` | Faz 2 |
| `SYS-REQ-03` | `AbacPolicyEnforcementFilter`, PDP, PIP, `abac-policies.json` | Unit, Integration, Security | JUnit 5, Mockito, Testcontainers (PG) | `TC-03`, `TC-04` | Faz 3 |
| `SYS-REQ-04` | `FieldMaskingSerializer`, `@SensitiveField`, `ResponseMaskingFilter` | Unit, Integration, Data Privacy | JUnit 5, WireMock, Testcontainers (PG) | `TC-05` | Faz 3 |
| `SYS-REQ-05` | `HmacPayloadIntegrityFilter`, Redis Nonce Cache | Unit, Integration, Security | JUnit 5, Testcontainers (Redis) | `TC-06`, `TC-07` | Faz 2 |
| `SYS-REQ-06` | `DistributedRateLimitFilter`, `token_bucket.lua`, Redis 7 | Integration, Concurrency | JUnit 5, Testcontainers (Redis), ExecutorService | `TC-08`, `TC-11` | Faz 2, Faz 5 |
| `SYS-REQ-07` | `AuditTrailService`, PostgreSQL `audit_events` + Trigger | Integration, DB Security | JUnit 5, Testcontainers (PostgreSQL 16) | `TC-05`, `TC-09` | Faz 4 |
| `SYS-REQ-08` | Logstash `shield.conf`, Elasticsearch `shield-audit-*`, Anomaly Rules | Integration, SIEM | JUnit 5, Testcontainers (Elasticsearch 8) | `TC-10` | Faz 4 |
| `SYS-REQ-09` | Global Exception Handler, `ApiErrorResponse`, Fail-Closed Guards | Integration, Resilience | JUnit 5, Testcontainers (Redis), WireMock | `TC-01`, `TC-11` | Faz 2, Faz 5 |
| `SYS-REQ-10` | Virtual Threads (`spring.threads.virtual.enabled=true`), JaCoCo | Performance, Quality Gate | JUnit 5, Virtual Thread Load Harness, JaCoCo | `TC-08`, `TC-11`, `TC-12` | Faz 5 |

---

## 4. Çalıştırılabilir Güvenlik ve Performans Test Senaryoları (`TC-01..12`)

### `TC-01` — Geçersiz, Süresi Dolmuş ve mTLS Thumbprint Uyumsuz JWT Reddi
- **İlişkili Gereksinimler:** `SYS-REQ-01`, `SYS-REQ-09`
- **Seviye & Araçlar:** Integration / Security — JUnit 5, WireMock (JWKS), Testcontainers (Redis, PostgreSQL)
- **Ön Koşullar:** `shield-gateway` aktif; geçerli JWKS anahtar çifti tanımlı.
- **Çalıştırılabilir Adımlar:**
  1. Süresi dolmuş (`exp = now - 60s`) bir RS256 JWT ile `GET /api/v1/customers/CUST-1001` çağrısı yap.
  2. `ROLE_OPEN_BANKING_TPP` için geçerli `cnf.x5t#S256 = "sha256-AAA"` taşıyan JWT ile ancak `X-Client-Cert-Thumbprint: sha256-BBB` başlığıyla `GET /api/v1/accounts/ACC-1/balance` çağrısı yap.
- **Beklenen Sonuç:**
  - Adım 1: HTTP `401`, `errorCode = "SHIELD_AUTH_INVALID_TOKEN"`, `X-Correlation-Id` dolu, yanıt gövdesinde stack trace yok.
  - Adım 2: HTTP `401`, `errorCode = "SHIELD_MTLS_THUMBPRINT_MISMATCH"`; arka uç servisine (`WireMock`) `0` istek ulaşmış olmalı.

### `TC-02` — Redis JTI Kara Listesi ile Anlık Token İptali
- **İlişkili Gereksinimler:** `SYS-REQ-02`
- **Seviye & Araçlar:** Integration / Security — JUnit 5, Testcontainers (Redis 7, PostgreSQL 16)
- **Ön Koşullar:** `ROLE_BRANCH_OFFICER` için `jti = "jti-revoke-test-01"` (kalan ömür 600 sn) aktif token üretilmiş.
- **Çalıştırılabilir Adımlar:**
  1. Aktif token ile `GET /api/v1/customers/CUST-1001` çağrısı yap → `200 OK` doğrula.
  2. `ROLE_SECURITY_ADMIN` (IP `10.99.0.10`, geçerli HMAC) ile `POST /api/v1/admin/tokens/revoke` gövdesinde `jti-revoke-test-01` gönder.
  3. Aynı `jti-revoke-test-01` token'ı ile `GET /api/v1/customers/CUST-1001` çağrısını tekrarla.
- **Beklenen Sonuç:**
  - Adım 2: HTTP `200/204`; Redis'te `revoked:jti:jti-revoke-test-01` anahtarı `TTL > 0` olarak kayıtlı.
  - Adım 3: HTTP `401`, `errorCode = "SHIELD_TOKEN_REVOKED"`; `audit_events` tablosunda `decision = 'AUTH_FAILED'` kaydı oluşur.

### `TC-03` — ABAC Mesai Saati (`Europe/Istanbul`) ve IP CIDR İhlali Engelleme
- **İlişkili Gereksinimler:** `SYS-REQ-03`
- **Seviye & Araçlar:** Unit & Integration — JUnit 5, sabitlenebilir `Clock` bean'i, Testcontainers (PostgreSQL 16)
- **Ön Koşullar:** `ROLE_CUSTOMER_SUPPORT` (`10.10.0.0/16`, `08:00–18:00` hafta içi) aktif JWT'si hazır.
- **Çalıştırılabilir Adımlar:**
  1. Test saatini `2026-12-03T19:30:00+03:00` (mesai dışı) olarak ayarla; `X-Forwarded-For: 10.10.5.20` (güvenilir proxy arkasından) ile `GET /api/v1/customers/CUST-1001` gönder.
  2. Test saatini `2026-12-03T10:30:00+03:00` (mesai içi) yap; bu kez yetkisiz IP `172.16.99.5` ile aynı isteği gönder.
- **Beklenen Sonuç:**
  - Adım 1: HTTP `403`, `errorCode = "SHIELD_ABAC_DENIED"`, `matchedPolicyId = "POL-HOURS-001"`.
  - Adım 2: HTTP `403`, `errorCode = "SHIELD_ABAC_DEFAULT_DENY"` (CIDR koşulu sağlanmadığı için red).

### `TC-04` — ABAC Yetki Yükseltme (Privilege Escalation) ve Deny-Overrides Testi
- **İlişkili Gereksinimler:** `SYS-REQ-03`
- **Seviye & Araçlar:** Unit & Integration — JUnit 5, Mockito, Testcontainers (PostgreSQL 16)
- **Ön Koşullar:** `ROLE_CUSTOMER_SUPPORT` (`clearance_level = L1`) ve `ROLE_BRANCH_OFFICER` (`clearance_level = L2`) token'ları hazır.
- **Çalıştırılabilir Adımlar:**
  1. `ROLE_CUSTOMER_SUPPORT` (`L1`) ile geçerli HMAC kullanarak `POST /api/v1/transfers` (`minClearanceLevel = 2`) çağrısı yap.
  2. Aynı hedef için hem `PERMIT` hem de `DENY` kuralı tanımlı bir senaryoda `AbacPolicyDecisionPoint.evaluate()` çağır.
- **Beklenen Sonuç:**
  - Adım 1: HTTP `403`, `errorCode = "SHIELD_ABAC_DEFAULT_DENY"`; transfer arka uç servisine iletilmez.
  - Adım 2: PDP birleştirme algoritması kesin olarak `DENY` (*Deny-Overrides*) döner.

### `TC-05` — Rol Bazlı Dinamik Veri Maskeleme Matrisi ve Denetçi İz Kaydı
- **İlişkili Gereksinimler:** `SYS-REQ-04`, `SYS-REQ-07`
- **Seviye & Araçlar:** Unit & Integration / Data Privacy — JUnit 5, WireMock (ham müşteri yanıtı), Testcontainers (PostgreSQL 16)
- **Ön Koşullar:** WireMock `GET /api/v1/customers/CUST-1001` için ham `tckn: "12345678901"`, `iban: "TR330006100519786457841326"`, `cardNumber: "4543601234564242"` döner.
- **Çalıştırılabilir Adımlar:**
  1. `ROLE_CUSTOMER_SUPPORT` (`STRICT`), `ROLE_BRANCH_OFFICER` (`PARTIAL`), `ROLE_OPEN_BANKING_TPP` (`TPP_MINIMAL`) ve `ROLE_COMPLIANCE_AUDITOR` (`UNMASKED_WITH_AUDIT`) ile sırasıyla çağrı yap.
  2. `ROLE_SECURITY_ADMIN` ile aynı uç noktanın maskeleme profilini (`STRICT`) doğrula (Görevler Ayrılığı).
- **Beklenen Sonuç:**
  - `SUPPORT`: `tckn = "*******8901"`, `iban = "TR33******************1326"`, `cardNumber = "************4242"`.
  - `BRANCH_OFFICER`: `tckn = "123*****901"`, `iban = "TR330006**************1326"`, `cardNumber = "4543********4242"`.
  - `OPEN_BANKING_TPP`: `tckn = "***********"`, `iban` açık, `cardNumber = "************4242"`.
  - `COMPLIANCE_AUDITOR`: Tüm alanlar maskesiz döner ve PostgreSQL `audit_events` tablosunda `masking_profile = 'UNMASKED_WITH_AUDIT'` ve `sensitivity_flag = true` kaydı oluşur.

### `TC-06` — HMAC-SHA256 Payload Manipülasyonu (MITM Tampering) Tespiti
- **İlişkili Gereksinimler:** `SYS-REQ-05`
- **Seviye & Araçlar:** Integration / Security — JUnit 5, Testcontainers (Redis 7, PostgreSQL 16)
- **Ön Koşullar:** `ROLE_BRANCH_OFFICER` için geçerli JWT ve istemci HMAC gizli anahtarı tanımlı.
- **Çalıştırılabilir Adımlar:**
  1. `{"fromIban":"TR33...","toIban":"TR64...","amount":100.00,"currency":"TRY"}` gövdesi için geçerli `X-Shield-Signature` hesapla.
  2. İmzayı değiştirmeden gövdedeki tutarı `"amount":99999.00` olarak değiştirip `POST /api/v1/transfers` gönder.
- **Beklenen Sonuç:**
  - HTTP `401`, `errorCode = "SHIELD_HMAC_INVALID"`; arka uç transfer servisi çağrılmaz; denetim tablosuna `decision = 'HMAC_FAILED'` yazılır.

### `TC-07` — HMAC Replay Attack ve Süresi Dolmuş Timestamp Engelleme
- **İlişkili Gereksinimler:** `SYS-REQ-05`
- **Seviye & Araçlar:** Integration / Security — JUnit 5, Testcontainers (Redis 7)
- **Ön Koşullar:** Geçerli `POST /api/v1/transfers` HMAC imzalı isteği hazır (`X-Shield-Nonce: "nonce-replay-001"`).
- **Çalıştırılabilir Adımlar:**
  1. İsteği ilk kez gönder → `200 OK` doğrula.
  2. Birebir aynı gövde, `X-Shield-Timestamp`, `X-Shield-Nonce` ve `X-Shield-Signature` ile isteği 1 saniye sonra tekrar gönder.
  3. Yeni nonce ama `X-Shield-Timestamp = now - 360` (6 dk eski) ile imzalanmış istek gönder.
- **Beklenen Sonuç:**
  - Adım 2: HTTP `401`, `errorCode = "SHIELD_REPLAY_DETECTED"`.
  - Adım 3: HTTP `401`, `errorCode = "SHIELD_TIMESTAMP_EXPIRED"`.

### `TC-08` — Redis 7 Lua Token Bucket Atomik Hız Sınırlama (Eşzamanlı Burst)
- **İlişkili Gereksinimler:** `SYS-REQ-06`, `SYS-REQ-10`
- **Seviye & Araçlar:** Integration / Concurrency — JUnit 5, Testcontainers (Redis 7), `CountDownLatch` + 25 Virtual Thread
- **Ön Koşullar:** `ROLE_OPEN_BANKING_TPP` (`TPP_TIER`: burst `5`, 30 req/min) için temiz Redis bucket.
- **Çalıştırılabilir Adımlar:**
  1. Aynı TPP kimliği için aynı anda (`CountDownLatch` bariyeriyle) 25 adet paralel `GET /api/v1/accounts/ACC-1/balance` isteği ateşle.
  2. 2 saniye bekleyip (1 token dolumu: `0.5 token/sn * 2s = 1`) 1 yeni istek daha gönder.
- **Beklenen Sonuç:**
  - İlk 25 paralel istekte **tam olarak 5** adet `200 OK` ve **tam olarak 20** adet `429 Too Many Requests` (`SHIELD_RATE_LIMIT_EXCEEDED`, `Retry-After >= 1`) döner (yarış durumu / over-allocation yok).
  - 2 saniye sonraki ek istek `200 OK` ile geçer.

### `TC-09` — PostgreSQL 16 Append-Only Değiştirilemezlik ve SHA-256 Hash Zinciri
- **İlişkili Gereksinimler:** `SYS-REQ-07`
- **Seviye & Araçlar:** Integration / Database Security — JUnit 5, Testcontainers (PostgreSQL 16), JDBC
- **Ön Koşullar:** Flyway göçleri ve `prevent_audit_mutation()` trigger'ı uygulanmış.
- **Çalıştırılabilir Adımlar:**
  1. Gateway üzerinden ardışık 5 farklı API isteği gerçekleştirerek `audit_events` tablosuna 5 kayıt düşür.
  2. Uygulama veritabanı bağlantısı ile `UPDATE audit_events SET decision = 'PERMIT' WHERE id = 1` ve `DELETE FROM audit_events WHERE id = 1` sorgularını dene.
  3. Tüm 5 kaydı sırayla okuyup `record[i].prev_hash == record[i-1].event_hash` ve yeniden hesaplanan `SHA-256 == record[i].event_hash` doğrulamasını çalıştır.
- **Beklenen Sonuç:**
  - `UPDATE` ve `DELETE` sorguları `PSQLException` (`SQLSTATE 42501`) ile reddedilir; kayıt sayısı 5 olarak kalır.
  - Tüm 5 kaydın kriptografik hash zinciri %100 doğrulanır.

### `TC-10` — ELK Stack Anomali Tespiti (Brute-Force) ve Log PII Hijyeni
- **İlişkili Gereksinimler:** `SYS-REQ-08`
- **Seviye & Araçlar:** Integration / SIEM — JUnit 5, Testcontainers (Elasticsearch 8), JSON Log Assertions
- **Ön Koşullar:** `shield-audit-*` indeks şablonu ve `ANOM-001` sorgusu Elasticsearch test konteynerine yüklenmiş.
- **Çalıştırılabilir Adımlar:**
  1. Aynı `source_ip` (`203.0.113.45`) üzerinden 10 saniye içinde geçersiz JWT ile 6 kez `GET /api/v1/customers/CUST-1001` çağrısı yap.
  2. Ardından geçerli `ROLE_COMPLIANCE_AUDITOR` ile 1 kez maskesiz okuma yap (`tckn: 12345678901`).
  3. Elasticsearch üzerinde `ANOM-001` (60 sn içinde `>= 5` `AUTH_FAILED`) sorgusunu çalıştır ve tüm indekslenmiş dokümanlarda ham `12345678901` veya `Bearer ` metni ara.
- **Beklenen Sonuç:**
  - `ANOM-001` sorgusu `203.0.113.45` için `doc_count = 6` ile anomali eşleşmesi döner.
  - Elasticsearch dokümanlarında ham TCKN (`12345678901`), IBAN veya `Authorization: Bearer` dizesi **0 sonuç** döner.

### `TC-11` — Redis / Upstream Kesintisinde Fail-Closed ve RFC 7807 Güvenli Hata Zarfı
- **İlişkili Gereksinimler:** `SYS-REQ-06`, `SYS-REQ-09`, `SYS-REQ-10`
- **Seviye & Araçlar:** Integration / Resilience — JUnit 5, Testcontainers (Redis durdurma/duraklatma), WireMock (500/timeout)
- **Ön Koşullar:** Geçerli `ROLE_BRANCH_OFFICER` JWT'si hazır.
- **Çalıştırılabilir Adımlar:**
  1. Redis test konteynerini durdur (`redisContainer.stop()`) ve `GET /api/v1/customers/CUST-1001` çağrısı yap.
  2. Redis'i geri aç; WireMock arka ucunu dahili bir Java stack trace içeren `500` yanıtı dönecek şekilde yapılandır ve isteği tekrarla.
- **Beklenen Sonuç:**
  - Adım 1: Gateway trafiği korumasız geçirmek yerine **Fail-Closed** ile HTTP `503`, `errorCode = "SHIELD_SECURITY_DEPENDENCY_UNAVAILABLE"` döner.
  - Adım 2: Gateway dahili stack trace'i soyarak standart RFC 7807 HTTP `502`, `errorCode = "SHIELD_UPSTREAM_UNAVAILABLE"` + `correlationId` döner.

### `TC-12` — Java 21 Virtual Threads Eşzamanlı Yük ve Gecikme Bütçesi Testi
- **İlişkili Gereksinimler:** `SYS-REQ-10`
- **Seviye & Araçlar:** Performance / Load — JUnit 5 `@Tag("performance")`, Java 21 `Executors.newVirtualThreadPerTaskExecutor()`, Testcontainers (Redis, PostgreSQL), WireMock (sabit 1 ms stub)
- **Ön Koşullar:** `spring.threads.virtual.enabled=true` etkin; `ROLE_SECURITY_ADMIN` / yüksek kotalı test profili ile 500 istek ısınma (warm-up) tamamlanmış.
- **Çalıştırılabilir Adımlar:**
  1. 200 eşzamanlı sanal iş parçacığı ile toplam 2.000 adet JWT + ABAC + Rate Limit + Dynamic Masking + Audit içeren `GET /api/v1/customers/CUST-1001` isteği gönder.
  2. Gateway ek gecikmesini (`total_latency - upstream_stub_latency`) ölç ve `p50`, `p95`, `p99` yüzdeliklerini hesapla.
- **Beklenen Sonuç:**
  - Hata oranı (beklenmeyen 5xx): `%0`.
  - Gateway ek gecikmesi: `p95 <= 15 ms`, `p99 <= 25 ms`.
  - Tüm yanıtlar doğru maskeleme profiline ve geçerli `X-Correlation-Id` başlığına sahip.

---

## 5. CI Kalite Kapısı ve Test Yürütme Politikası

1. **Birim Testleri (`mvn test`):** Harici konteyner gerektirmez; ABAC karar motoru, Jackson `FieldMaskingSerializer`, HMAC kanonikleştirme ve hata zarfı mantığını saniyeler içinde doğrular.
2. **Entegrasyon & Güvenlik Testleri (`mvn verify`):** Testcontainers ile gerçek Redis 7, PostgreSQL 16 ve Elasticsearch 8 imajlarını kaldırır (`*IT.java`).
3. **Kapsam Kapısı (JaCoCo):** `pom.xml` içindeki `jacoco:check` kuralı, `shield-common` ve `shield-gateway` modüllerinde **minimum %80 satır (LINE) ve dal (BRANCH)** kapsamı sağlanmadığında derlemeyi başarısız (`BUILD FAILURE`) kılar.
4. **Güvenlik Regresyon Kuralı:** `TC-01..11` arasındaki tek bir güvenlik senaryosunun başarısızlığı veya atlanması (`@Disabled`) merge engelleyicisidir.
