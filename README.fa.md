# Proxy Importers

<p dir="rtl" lang="fa">**یک مجموعه کتابخانه‌ای ماژولار با Rust برای واردسازی پیکربندی‌های پراکسی و VPN.**</p>

<p dir="rtl" lang="fa">Proxy Importers یک API مشترک برای خواندن لینک‌ها، اشتراک‌ها و فایل‌های پیکربندی پشتیبانی‌شده در اختیار برنامه‌های Rust قرار می‌دهد. استفاده از آن مستقل از Proxyctl است. می‌توانید از facade با قابلیت انتخاب feature استفاده کنید یا فقط crateهای موردنیاز را مستقیماً به پروژه اضافه کنید.</p>

**زبان:** [English](README.md) · فارسی · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

## قالب‌های پشتیبانی‌شده

| Cargo feature | ورودی |
|---|---|
| `share-link` | لینک‌های URI پراکسی و اشتراک متنی Base64 |
| `sing-box` | خروجی‌های JSON مربوط به sing-box |
| `xray` | خروجی‌های JSON مربوط به Xray و زیرمجموعه پشتیبانی‌شده TCP HTTP header |
| `sip008` | JSON استاندارد SIP008 برای Shadowsocks |
| `mihomo` | فایل YAML مربوط به Mihomo / Clash |
| `ovpn` | پروفایل‌های OpenVPN با پسوند `.ovpn` |
| `wireguard` | فایل `.conf` مربوط به WireGuard و خروجی‌های سازگار با قالب استاندارد WGTunnel |
| `amneziawg` | فایل `.conf` مربوط به AmneziaWG |
| `mobile-cleartext` | داده‌های متنی URI/JSON/Base64 برخی برنامه‌های موبایل و قالب‌های NapsternetV |
| `mobile-http-injector` | پشتیبانی محدود از خروجی‌های بازشده HTTP Injector با پسوند EHI |
| `mobile-http-custom` | پشتیبانی محدود از خروجی‌های HTTP Custom با پسوند HC |
| `mobile-ha-tunnel` | پشتیبانی محدود از خروجی‌های HA Tunnel Plus |
| `structured` | فعال‌سازی یک‌جای featureهای `sing-box`، `xray` و `sip008` |

facade به‌صورت پیش‌فرض خانواده‌های importer را فعال می‌کند. برای ساخت سبک‌تر، featureهای پیش‌فرض را غیرفعال کنید. جزئیات وابستگی featureها در [مستند انتخاب feature](docs/FEATURES.md) آمده است.

## سازگاری قالب‌های موبایل

واردسازی قالب‌های رایج موبایل، به‌ویژه گونه‌های متداول NapsternetV و HTTP Custom، به‌طور گسترده پشتیبانی می‌شود؛ از جمله فایل‌های `.nvpm`، `.nvpt` و `.hc`. بر اساس آزمون‌های واقعی انجام‌شده توسط کاربر، این قالب‌ها در حدود ۹۰ درصد موارد آزمایش‌شده با موفقیت وارد شده‌اند. این عدد نتیجه مشاهده‌شده در همان مجموعه آزمون است و تضمین سازگاری برای همه فایل‌ها یا نسخه‌ها محسوب نمی‌شود.

با این حال، برخی گونه‌های کم‌کاربرد، پروفایل‌های محافظت‌شده یا وابسته به دستگاه، روش‌های رمزگشایی/بازکردن جایگزین و تنظیمات اختصاصی برنامه‌ها ممکن است همچنان پشتیبانی نشوند یا فقط بخشی از آن‌ها تبدیل شود. از جمله موارد شناخته‌شده می‌توان به NPVTSUB1 و برخی روش‌های بازکردن NPVS و نیز محتوای رمزگذاری‌شده TLS Tunnel، DARK TUNNEL VPN و ZIVPN اشاره کرد. واردسازی موفق به معنی استخراج و تبدیل داده‌های پیکربندی است؛ نه تضمین حفظ تمام تنظیمات یا اجرای موفق آن در همه coreها. موارد ردشده و محدودیت‌های تبدیل باید در گزارش واردسازی مشخص شوند.

برای جزئیات دقیق، [وضعیت قالب‌ها](docs/FORMAT_STATUS.md) و [پژوهش قالب‌های موبایل](docs/MOBILE_FORMAT_RESEARCH.md) را ببینید.

## استفاده از facade

نسخه فعلی در workspace برابر `1.0.0` است. پیش از استفاده به‌عنوان وابستگی منتشرشده، وجود همین نسخه را در registry بررسی کنید.

```toml
[dependencies]
proxy-import = { version = "1.0.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

نمونه واردسازی با registry:

```rust
use proxy_import::{api::{ImportInput, ImportOptions}, default_registry};

fn import_profile(bytes: &[u8]) -> Result<(), proxy_import::api::ImportError> {
    let registry = default_registry();
    let input = ImportInput { name: Some("profile.conf"), bytes };
    let document = registry.import(&input, &ImportOptions::default())?;
    let _ = document;
    Ok(())
}
```

## اجزای workspace

- `proxy-import-model`: مدل مشترک گره‌ها و پروفایل‌ها.
- `proxy-import-report`: گزارش ساختاریافته، هشدارها و تشخیص‌های امنیتی.
- `proxy-import-api`: قرارداد عمومی importer، گزینه‌ها و خطاها.
- `proxy-import-core`: registry و dispatch.
- crateهای اختصاصی لینک، JSON ساختاریافته، Mihomo، OpenVPN و WireGuard.
- `proxy-import-mobile-cleartext`: پردازش محدود payloadهای موبایل و استخراج داده‌های متنی پشتیبانی‌شده.
- `proxy-import-mobile-decryptors`: primitiveهای رمزگشایی مجزا همراه با مجوزهای مربوط.
- `proxy-import`: facade با قابلیت انتخاب feature.

## خروجی و سازگاری

نتیجه واردسازی شامل گره‌های نرمال‌شده، پروفایل مشترک اختیاری و گزارش واردسازی است. هشدارها ساختار مشخصی دارند و می‌توان آن‌ها را به پیام ساده برای کاربر یا جزئیات توسعه‌دهنده تبدیل کرد.

موفقیت در تشخیص یا واردسازی به معنی سازگاری قطعی با تمام coreهای پراکسی نیست. برخی پروتکل‌ها فقط به شکل URL عمومی حفظ می‌شوند و هشدار سازگاری دارند. برنامه مصرف‌کننده مسئول ذخیره‌سازی، سازگاری با core مقصد و اجرای اتصال است. Proxyctl در حال حاضر رکوردهای نرمال‌شده گره‌ها را ذخیره می‌کند و تنظیمات سطح پروفایل که قابل ذخیره نیستند با هشدار تبدیل ناقص گزارش می‌شوند.

## امنیت

فایل‌های ناشناس را ورودی غیرقابل اعتماد در نظر بگیرید. importerها از پردازش محدودشده استفاده می‌کنند، فرمان یا اسکریپت واردشده را اجرا نمی‌کنند و نباید اطلاعات محرمانه را در خطاها، هشدارها یا خروجی debug افشا کنند. این کتابخانه داده واردشده را در پایگاه داده ذخیره نمی‌کند و قفل برنامه یا دستگاه را دور نمی‌زند. [الزامات امنیتی](docs/SECURITY.md) را مطالعه کنید.

## ساخت و آزمون

از پوشه اصلی workspace اجرا کنید:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

## مجوز

به [LICENSE-MIT](LICENSE-MIT) و اعلان مجوز اجزای مستقل مراجعه کنید. برخی decoderهای موبایل شرایط مجوز جداگانه دارند؛ پیش از فعال‌سازی یا بازتوزیع آن‌ها، اعلان مربوط را بررسی کنید.
