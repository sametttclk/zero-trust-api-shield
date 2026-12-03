# PROJECT.md — `zero-trust-api-shield` Proje Anayasası

> **Durum:** Faz 0 — Spesifikasyon ve Mimari Tasarım (Kodlama Öncesi)  
> **Proje Adı:** `zero-trust-api-shield`  
> **Repo:** `https://github.com/sametttclk/zero-trust-api-shield.git`  
> **Sürüm:** `0.1.0-spec`

---

## 1. Vizyon ve Sistem Amacı

`zero-trust-api-shield`, kurumsal mikroservis ve **Açık Bankacılık (Open Banking / PSD2 & TCMB uyumlu)** API trafiğinin önünde **Sıfır Güven (Zero Trust — "Never Trust, Always Verify")** mimarisini uygulayan yüksek performanslı bir güvenlik ağ geçidi platformudur.

Geleneksel çevre güvenliğinin (perimeter security) aksine, ağ içinden veya dışından gelen **her bir API isteğini** bağımsız olarak doğrular, yetkilendirir, bütünlük kontrolünden geçirir, hız sınırına tabi tutar, yanıt üzerindeki hassas finansal/kişisel verileri (TCKN, IBAN, kredi kartı, e-posta, telefon) çağıranın rolü ve bağlamına göre dinamik olarak maskeler ve değiştirilemez (append-only) denetim izleri üreterek gerçek zamanlı SIEM anomali analizi sunar.

### Temel Güvenlik İlkeleri
1. **Default-Deny (Varsayılan Red):** Açıkça izin verilmeyen her istek, politika çakışmalarında ise *Deny-Overrides* kuralı ile reddedilir.
2. **Fail-Closed (Güvenli Kapanma):** Redis (hız sınırlama / token iptal / replay koruması) veya politika motoru erişilemez olduğunda sistem trafiği korumasız geçirmek yerine kontrollü olarak (`503 Service Unavailable`) durdurur.
3. **En Az Yetki & Görevler Ayrılığı (Least Privilege & SoD):** Güvenlik yöneticisi (`ROLE_SECURITY_ADMIN`) politika ve token iptal işlemlerini yönetir ancak müşteri PII/PCI verilerini maskesiz göremez; denetçi (`ROLE_COMPLIANCE_AUDITOR`) maskesiz okuma yapabilir ancak her okuma zorunlu yüksek hassasiyetli denetim kaydı üretir.
4. **Kriptografik Bütünlük & İzlenebilirlik:** Kritik istekler HMAC-SHA256 + zaman damgası + tek kullanımlık nonce ile korunur; denetim kayıtları PostgreSQL üzerinde append-only trigger ve SHA-256 hash zinciri ile kurcalamaya karşı korumalı tutulur.

---

## 2. Proje Kapsamı

### Kapsam İçi (In-Scope)
- **Zero Trust API Gateway (`shield-gateway`):** Java 21 Virtual Threads + Spring Boot 3.4.x + Spring Cloud Gateway Server MVC tabanlı merkezi güvenlik katmanı.
- **Kimlik Doğrulama & mTLS Simülasyonu:** OAuth2 Resource Server (RS256 JWT + JWKS doğrulaması), RFC 8705 Certificate-Bound Access Token simülasyonu (`cnf.x5t#S256` ↔ `X-Client-Cert-Thumbprint`), Redis tabanlı anlık JWT (`jti`) iptali.
- **ABAC Policy Engine:** Özne (`role`, `department`, `clearance_level`), kaynak (`path`, `action`, `classification`) ve ortam (`source_ip` CIDR, `request_time` mesai saati, `mtls_verified`) özniteliklerine dayalı dinamik politika değerlendirmesi.
- **Dinamik Veri Maskeleme:** Jackson `FieldMaskingSerializer` ve `@SensitiveField` anotasyonu ile yanıt gövdesindeki TCKN, IBAN, kredi kartı, telefon ve e-posta alanlarının bağlam bazlı maskelenmesi (`STRICT`, `PARTIAL`, `TPP_MINIMAL`, `UNMASKED_WITH_AUDIT`).
- **HMAC-SHA256 Bütünlük & Replay Koruması:** İstek metod, yol, zaman damgası (±300 sn), tek kullanımlık nonce ve gövde SHA-256 özeti üzerinden sabit zamanlı (`MessageDigest.isEqual`) imza doğrulama.
- **Dağıtık Hız Sınırlama:** Redis 7 üzerinde atomik Lua script (`token_bucket.lua`) ile rol/istemci katmanı bazlı Token Bucket hız sınırlama.
- **Değiştirilemez Denetim İzi & SIEM Analitiği:** PostgreSQL 16 append-only `audit_events` tablosu (hash zincirli) + ELK Stack (Logstash, Elasticsearch, Kibana) üzerinden brute-force, tekrarlayan HMAC hatası ve yetkisiz erişim anomali tespiti.
- **Açık Bankacılık Demo Ekosistemi:** `shield-mock-banking` (müşteri, hesap, transfer) ve `shield-idp-mock` (RS256 token & JWKS sağlayıcı) destekleyici servisleri.

### Kapsam Dışı (Out-of-Scope)
- Gerçek bir PKI/CA sertifika otoritesi işletimi veya HSM (Hardware Security Module) entegrasyonu (mTLS ve anahtar yönetimi lokal simülasyon / ortam değişkeni ile modellenir).
- Üretim ortamı için çok bölgeli (multi-region) Kubernetes/Istio dağıtım manifestleri (Faz 5 sonrası genişletme olarak bırakılır).
- Ön yüz (React/Angular) son kullanıcı bankacılık arayüzü (görselleştirme Kibana SIEM panoları ve OpenAPI/Swagger ile sınırlıdır).
- Ödeme ağı (FAST/SWIFT/BKM) gerçek entegrasyonu.

---

## 3. Zorunlu Teknoloji Yığını

| Katman | Teknoloji | Sürüm / Hedef |
|---|---|---|
| Dil & Runtime | Java (Virtual Threads etkin) | Java 21 LTS |
| Framework & Gateway | Spring Boot, Spring Cloud Gateway Server MVC, Spring Security (OAuth2 Resource Server) | Spring Boot 3.4.x / Spring Cloud 2024.0.x |
| Derleme & Kalite | Apache Maven (Multi-Module), JaCoCo, Spotless/Checkstyle | Maven 3.9+, JaCoCo >= %80 |
| Veri Maskeleme | Jackson (`BeanSerializerModifier`, `FieldMaskingSerializer`) | Spring Boot yönetimli |
| Dağıtık Durum & Rate Limit | Redis + Lua Scripting | Redis 7.x |
| İlişkisel Denetim Veritabanı | PostgreSQL + Flyway | PostgreSQL 16.x |
| SIEM & Log Analitiği | Elasticsearch, Logstash, Kibana (ELK Stack) | 8.x |
| Test Altyapısı | JUnit 5, Mockito, Testcontainers (Redis, PostgreSQL, Elasticsearch), WireMock | Güncel uyumlu sürümler |
| Konteynerizasyon | Docker & Docker Compose | Compose v2 |

---

## 4. Monorepo Dizin Yapısı

```text
zero-trust-api-shield/
├── PROJECT.md                              # Proje anayasası, kapsam, AI kuralları, Faz 0–5 yol haritası
├── README.md                               # İngilizce portfolyo vitrini, mimari özet ve kurulum rehberi
├── ARCHITECTURE.md                         # C4 (C1/C2/C3) diyagramları, ABAC, maskeleme, Redis, ELK, API kontratları
├── V_MODEL_TEST_PLAN.md                    # SYS-REQ-01..10, RTM matrisi ve TC-01..12 test senaryoları
├── pom.xml                                 # Parent Maven POM (bağımlılık yönetimi, Java 21, JaCoCo >= %80 kapısı)
├── docker-compose.yml                      # Gateway, Mock Banking, Mock IdP, Redis 7, PostgreSQL 16, ELK Stack
├── .env.example                            # Ortam değişkeni şablonu (gerçek gizli anahtar içermez)
├── shield-common/                          # Paylaşılan güvenlik sözleşmeleri ve maskeleme çekirdeği
│   └── src/main/java/com/zerotrust/shield/common/
│       ├── security/                       # @SensitiveField, MaskingType, MaskingProfile, ShieldPrincipal
│       ├── masking/                        # FieldMaskingSerializer, SensitiveBeanSerializerModifier
│       └── error/                          # ApiErrorResponse (RFC 7807), ShieldErrorCode
├── shield-gateway/                         # Ana Zero Trust API Gateway uygulaması
│   ├── src/main/java/com/zerotrust/shield/gateway/
│   │   ├── config/                         # Virtual Threads, SecurityFilterChain, Gateway route konfigürasyonu
│   │   ├── auth/                           # JWT/JWKS doğrulama, mTLS thumbprint kontrolü, Redis JTI revocation
│   │   ├── ratelimit/                      # Redis 7 Lua Token Bucket filtresi ve katman konfigürasyonu
│   │   ├── integrity/                      # HMAC-SHA256 imza doğrulama + Timestamp/Nonce replay koruması
│   │   ├── abac/                           # Policy Information Point (PIP), PDP, PEP ve kural yükleyici
│   │   ├── masking/                        # Yanıt yakalama (Response Buffering) ve dinamik Jackson maskeleme
│   │   ├── audit/                          # PostgreSQL append-only + SHA-256 hash zinciri + Logstash JSON gönderici
│   │   └── admin/                          # Token iptal, ABAC politika yönetimi ve denetim sorgulama uç noktaları
│   └── src/main/resources/
│       ├── lua/token_bucket.lua            # Atomik Redis Token Bucket Lua betiği
│       ├── policies/abac-policies.json     # Varsayılan ABAC politika kuralları
│       └── db/migration/                   # Flyway SQL göç dosyaları (audit_events + append-only trigger)
├── shield-mock-banking/                    # Arka uç Açık Bankacılık mikroservisi (Customers, Accounts, Transfers)
├── shield-idp-mock/                        # Demo RS256 JWT/JWKS sağlayıcısı ve rol bazlı token üretici
├── infra/
│   ├── postgres/init.sql                   # Veritabanı rolleri ve başlangıç güvenlik ayarları
│   ├── logstash/pipeline/shield.conf       # Logstash JSON ayrıştırma ve risk zenginleştirme hattı
│   ├── elasticsearch/
│   │   ├── index-template.json             # shield-audit-* indeks şablonu
│   │   └── anomaly-rules.json              # Brute-force, HMAC ihlali ve yetki dışı erişim anomali kuralları
│   └── kibana/dashboards/                  # Hazır Zero Trust SIEM Kibana panoları (NDJSON)
└── docs/                                   # ADR (Architecture Decision Records), OpenAPI 3.1 ve Postman koleksiyonları
```

---

## 5. Mühendislik ve AI Agent Çalışma Kuralları

Bu repoda çalışan her geliştirici ve AI Agent aşağıdaki bağlayıcı kurallara uymak zorundadır:

### 5.1 Mimari ve Doküman Tutarlılığı
1. **Spec-First (Önce Spesifikasyon):** Yeni bir güvenlik özelliği veya uç nokta eklenmeden önce ilgili gereksinim `V_MODEL_TEST_PLAN.md` ve sözleşme `ARCHITECTURE.md` içinde güncellenmelidir.
2. **Tek Doğruluk Kaynağı:** Port haritası, rol isimleri, hata kodları (`SHIELD_*`), ABAC öznitelikleri ve maskeleme profilleri dört kök doküman arasında birebir tutarlı kalmalıdır.
3. **Faz Disiplini:** Faz 0 tamamlanmadan uygulama kaynak kodu yazılmaz; her faz yalnızca kendi kapsamındaki görevleri ve ilgili V-Model test senaryolarını yeşil duruma getirerek kapatılır.

### 5.2 Güvenli Kodlama (AppSec) Kuralları
4. **Sıfır Hardcoded Secret:** JWT private key, HMAC shared secret, veritabanı veya Elasticsearch parolaları kaynak koda gömülemez; tümü ortam değişkenlerinden (`.env.example` belgeli) veya testlerde geçici olarak üretilen anahtarlardan okunur.
5. **Sabit Zamanlı Kriptografik Karşılaştırma:** HMAC imzaları ve sertifika özetleri (`thumbprint`) asla `String.equals()` ile değil, `MessageDigest.isEqual()` ile karşılaştırılır.
6. **Log Hijyeni (No PII in Logs):** Ham TCKN, IBAN, kredi kartı numarası, `Authorization` header'ı, JWT token gövdesi veya HMAC secret hiçbir uygulama veya SIEM loguna düz metin olarak yazılamaz.
7. **Güvenli Hata Yanıtları:** İstemciye dönen tüm hatalar RFC 7807 `ApiErrorResponse` formatında olmalı; stack trace, SQL mesajı veya dahili paket/sınıf adı sızdırılmamalıdır.
8. **Fail-Closed Kuralı:** Güvenlik bileşenlerinde (Redis bağlantı hatası, politika ayrıştırma hatası, bilinmeyen rol) istisna yakalanıp `allow` dönmek kesinlikle yasaktır.

### 5.3 Test, Kod Kalitesi ve Git Kuralları
9. **Test Kapsamı Kapısı:** Her PR/faz sonunda `mvn verify` komutu geçmeli ve JaCoCo satır/dal kapsamı **>= %80** olmalıdır.
10. **Gerçekçi Entegrasyon Testi:** Redis Lua betiği, PostgreSQL append-only trigger'ları ve Elasticsearch sorguları mock yerine **Testcontainers** ile gerçek konteynerler üzerinde doğrulanmalıdır.
11. **Conventional Commits:** Commit mesajları `docs:`, `feat:`, `fix:`, `security:`, `test:`, `chore:` öneklerini kullanmalıdır.
12. **Otomatik Push Yasağı:** AI Agent, kullanıcı açıkça onay vermeden uzak repoya (`git push`) gönderim yapmaz.

---

## 6. Faz 0–5 Yol Haritası

| Faz | Adı | Temel Çıktılar | Doğrulama / Çıkış Kriteri |
|---|---|---|---|
| **Faz 0** | **Spesifikasyon & Mimari (Mevcut)** | `PROJECT.md`, `README.md`, `ARCHITECTURE.md`, `V_MODEL_TEST_PLAN.md`, Git ilklendirme | 4 kök doküman eksiksiz ve birbiriyle tam tutarlı; ilk commit atılmış. |
| **Faz 1** | **Altyapı & Çekirdek İskelet** | Parent `pom.xml`, `docker-compose.yml`, `shield-common`, `shield-mock-banking`, `shield-idp-mock`, Flyway şeması, temel `shield-gateway` | `docker compose up` sağlıklı; `GET /actuator/health` 200; downstream direkt erişime kapalı. |
| **Faz 2** | **Kimlik, Bütünlük & Hız Sınırlama** | RS256 JWT + mTLS thumbprint bağlama, Redis JTI iptali, HMAC-SHA256 + Nonce replay koruması, Redis Lua Token Bucket | `TC-01`, `TC-02`, `TC-06`, `TC-07`, `TC-08` Testcontainers ile yeşil. |
| **Faz 3** | **ABAC Motoru & Dinamik Maskeleme** | ABAC Policy Engine (PIP/PDP/PEP, CIDR, mesai saati, clearance, Deny-Overrides), Jackson `FieldMaskingSerializer` + `@SensitiveField` | `TC-03`, `TC-04`, `TC-05` birim ve entegrasyon testleri yeşil. |
| **Faz 4** | **Append-Only Denetim & ELK SIEM** | PostgreSQL 16 append-only trigger + SHA-256 hash zinciri, Logstash pipeline, Elasticsearch şablonu, Kibana anomali panoları | `TC-09`, `TC-10` yeşil; Kibana üzerinde brute-force ve ABAC ihlal görselleştirmesi çalışıyor. |
| **Faz 5** | **Sertleştirme, Performans & Teslim** | Fail-closed dayanıklılık testleri, Virtual Threads yük testi, JaCoCo >= %80 doğrulama, OpenAPI 3.1 ve son güvenlik kontrolü | `TC-11`, `TC-12` yeşil; tüm `SYS-REQ-01..10` RTM üzerinden doğrulanmış; `mvn verify` temiz. |

---

## 7. Referans Dokümanlar

- Portfolyo özeti ve kurulum rehberi: [README.md](README.md)
- Detaylı sistem mimarisi, C4 diyagramları ve API sözleşmeleri: [ARCHITECTURE.md](ARCHITECTURE.md)
- V-Model gereksinimler, RTM ve test senaryoları: [V_MODEL_TEST_PLAN.md](V_MODEL_TEST_PLAN.md)
