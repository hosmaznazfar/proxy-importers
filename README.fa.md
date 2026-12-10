# Proxy Importers

**یک کتابخانه ماژولار Rust برای خواندن قالب‌های پیکربندی پراکسی و VPN.**

Proxy Importers قالب‌های گوناگون پیکربندی را به یک مدل داده مشترک و مناسب برای برنامه‌ها تبدیل می‌کند. می‌توان آن را در برنامه‌های Rust به‌کار برد، از طریق یک لایه با قابلیت انتخاب feature استفاده کرد یا crateهای موردنیاز را جداگانه یکپارچه کرد. Proxyctl یکی از مصرف‌کنندگان این کتابخانه است، اما برای استفاده از آن الزامی نیست.

**زبان‌ها:** [English](README.md) · فارسی · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## چرا این کتابخانه؟

پیکربندی‌های پراکسی و VPN ممکن است به شکل لینک، اشتراک متنی، JSON، YAML یا فایل پروفایل دریافت شوند. هر قالب ساختار و موارد خاص خود را دارد. این workspace یک API مشترک برای importerها، مدل‌های یکپارچه و گزارش‌های هماهنگ فراهم می‌کند تا برنامه‌ها مجبور نباشند همه parserها را از ابتدا بنویسند.

## قالب‌های پشتیبانی‌شده

| importer یا feature | ورودی |
|---|---|
| `share-link` | لینک‌های URI پراکسی و اشتراک‌های متنی Base64 |
| `sing-box` | خروجی‌های JSON مربوط به sing-box |
| `xray` | خروجی‌های JSON مربوط به Xray |
| `sip008` | قالب JSON استاندارد SIP008 برای Shadowsocks |
| `mihomo` | فایل YAML مربوط به Mihomo / Clash |
| `ovpn` | پروفایل‌های OpenVPN با پسوند `.ovpn` |
| `structured` | feature ترکیبی برای فعال‌سازی `sing-box`، `xray` و `sip008` |

مجموعه featureهای پیش‌فرض facade، importerهای پشتیبانی‌شده را فعال می‌کند. می‌توانید featureهای پیش‌فرض را غیرفعال کنید و فقط قالب‌های موردنیاز برنامه را بسازید.

## افزودن به پروژه Rust

برای نسخه فعلی API این workspace:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

برای نمونه، فعال‌سازی چند قالب مشخص:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

این facade فقط crateهای importer فعال‌شده را ثبت می‌کند. همچنین می‌توانید مستقیماً به یک crate وابسته شوید و آن را با `ImporterRegistry` ثبت کنید.

## ساختار workspace

| crate | مسئولیت |
|---|---|
| `proxy-import-model` | نوع‌های مشترک گره و پروفایل |
| `proxy-import-report` | گزارش واردسازی، هشدارها و تشخیص‌های امنیتی |
| `proxy-import-api` | قرارداد عمومی importer و گزینه‌ها |
| `proxy-import-core` | registry، dispatch و رمزگشایی مشترک |
| `proxy-import-share-link` | واردسازی URI و اشتراک متنی |
| `proxy-import-structured` | JSON مربوط به sing-box، Xray و SIP008 |
| `proxy-import-mihomo` | YAML مربوط به Mihomo / Clash |
| `proxy-import-openvpn` | پروفایل‌های OpenVPN |
| `proxy-import` | facade اختیاری با انتخاب feature |

## طراحی با توجه به امنیت ورودی

فایل‌های پیکربندی ورودی قابل اعتماد نیستند و ممکن است حاوی اطلاعات محرمانه یا ارجاع‌های ناامن باشند.

- importerها اسکریپت یا فرمان موجود در داده‌های واردشده را اجرا نمی‌کنند.
- فایل‌های منبع اصلی فقط خوانده می‌شوند.
- مقادیر محرمانه در گزارش‌های عادی و جزئیات توسعه‌دهنده پوشانده می‌شوند.
- هشدارها قالب ساختاریافته مشترکی دارند؛ برنامه می‌تواند پیام خوانا نشان دهد و هم‌زمان شدت و محل هشدار را به‌صورت ماشینی نگه دارد.
- محدودیت‌های پردازش و قواعد ارجاع به منابع خارجی بخشی از مدل امنیتی هستند.

پیش از استفاده از فایل‌های غیرقابل اعتماد، [الزامات امنیتی](docs/SECURITY.md) را بخوانید.

## مستندات

- [معماری](docs/ARCHITECTURE.md)
- [انتخاب featureها](docs/FEATURES.md)
- [توسعه importer](docs/IMPORTER_DEVELOPMENT.md)
- [راهنمای مهاجرت](docs/MIGRATION.md)
- [الزامات امنیتی](docs/SECURITY.md)

## ساخت و آزمون

این مخزن یک Rust workspace است. از ریشه پروژه اجرا کنید:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

برای ساخت کوچک‌تر، فقط قالب‌های موردنیاز برنامه را بررسی کنید. برای مثال:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

## وضعیت پروژه

این workspace در حال حاضر importerهای share-link، JSON ساختاریافته، YAML مربوط به Mihomo و پروفایل‌های OpenVPN را با API، مدل و لایه گزارش مشترک ارائه می‌کند. API عمومی و مجموعه قالب‌های پشتیبانی‌شده ممکن است هم‌زمان با توسعه یکپارچه‌سازی‌های بیشتر تغییر کنند.

## مجوز

[LICENSE-MIT](LICENSE-MIT) را ببینید.
