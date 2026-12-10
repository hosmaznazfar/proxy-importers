# Proxy Importers

<p dir="rtl" lang="fa">**کتابخانه‌ای ماژولار با Rust برای تبدیل پیکربندی‌های پراکسی و VPN به داده‌های قابل استفاده در برنامه‌ها.**</p>

<p dir="rtl" lang="fa">Proxy Importers روشی یکپارچه برای خواندن قالب‌های پشتیبانی‌شده در اختیار برنامه‌های Rust قرار می‌دهد. می‌توانید از facade با قابلیت انتخاب feature استفاده کنید یا فقط importerهای موردنیاز را مستقیماً به پروژه اضافه کنید. استفاده از این کتابخانه به proxyctl وابسته نیست.</p>

**مطالعه به زبان:** [English](README.md) · فارسی · [Русский](README.ru.md) · [简体中文](README.zh-CN.md)

---

## قالب‌های پشتیبانی‌شده

| feature | قالب ورودی |
|---|---|
| `share-link` | لینک‌های URI پراکسی و اشتراک‌های متنی Base64 |
| `sing-box` | خروجی‌های JSON مربوط به sing-box |
| `xray` | خروجی‌های JSON مربوط به Xray |
| `sip008` | JSON استاندارد SIP008 برای Shadowsocks |
| `mihomo` | فایل YAML مربوط به Mihomo / Clash |
| `ovpn` | پروفایل‌های OpenVPN با پسوند `.ovpn` |
| `structured` | feature ترکیبی برای فعال‌سازی `sing-box`، `xray` و `sip008` |

facade به‌صورت پیش‌فرض importerهای پشتیبانی‌شده را فعال می‌کند. می‌توانید featureهای پیش‌فرض را غیرفعال کنید و فقط قالب‌های موردنیاز برنامه را بسازید.

## افزودن به پروژه Rust

نام crate اصلی facade برابر با `proxy-import` است. نمونه زیر از نسخه فعلی بسته در workspace استفاده می‌کند:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

برای فعال‌سازی چند قالب:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

نسخه بالا نسخه فعلی بسته در workspace است؛ پیش از استفاده به‌عنوان وابستگی منتشرشده، در دسترس بودن آن را در مخزن بسته‌ها بررسی کنید.

## اجزای workspace

| crate | کاربرد |
|---|---|
| `proxy-import-model` | نوع‌های مشترک داده برای گره و پروفایل |
| `proxy-import-report` | گزارش واردسازی، هشدارها و تشخیص‌های امنیتی |
| `proxy-import-api` | رابط عمومی importer و گزینه‌ها |
| `proxy-import-core` | registry، dispatch و رمزگشایی مشترک |
| `proxy-import-share-link` | واردسازی URI و اشتراک متنی |
| `proxy-import-structured` | واردسازی JSON مربوط به sing-box، Xray و SIP008 |
| `proxy-import-mihomo` | واردسازی YAML مربوط به Mihomo / Clash |
| `proxy-import-openvpn` | واردسازی پروفایل OpenVPN |
| `proxy-import` | facade با قابلیت انتخاب feature |

می‌توانید از facade استفاده کنید یا مستقیماً به یک crate وابسته شوید و آن را با `ImporterRegistry` ثبت کنید.

## کار با پیکربندی‌های غیرقابل اعتماد

فایل‌های پیکربندی ممکن است شامل اطلاعات محرمانه، مقادیر غیرمنتظره یا ارجاع به منابع خارجی باشند. فایل‌هایی را که از منبع ناشناس دریافت می‌کنید، غیرقابل اعتماد در نظر بگیرید.

- importerها اسکریپت یا فرمان موجود در داده‌های واردشده را اجرا نمی‌کنند.
- فایل‌های منبع اصلی فقط خوانده می‌شوند و تغییر نمی‌کنند.
- اطلاعات محرمانه در گزارش‌های عادی و جزئیات توسعه‌دهنده پوشانده می‌شوند.
- هشدارها ساختار یکسانی دارند تا برنامه بتواند پیام خوانا، شدت و محل هشدار را نگه دارد.
- محدودیت‌های پردازش و قواعد منابع خارجی بخشی از مدل امنیتی هستند.

پیش از پذیرش فایل‌های غیرقابل اعتماد در برنامه، [الزامات امنیتی](docs/SECURITY.md) را بخوانید.

## ساخت و آزمون از کد منبع

این مخزن یک Rust workspace است. از پوشه اصلی پروژه اجرا کنید:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

برای بررسی مجموعه کوچک‌تری از قابلیت‌ها:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

برای ساخت مستندات API روی سیستم خود:

```sh
cargo doc --workspace --no-deps --open
```

## وضعیت پروژه

این workspace در حال حاضر importerهای share-link، JSON ساختاریافته، YAML مربوط به Mihomo و پروفایل‌های OpenVPN را همراه با API، مدل و crateهای گزارش مشترک ارائه می‌کند. با گسترش پروژه ممکن است API و قالب‌های پشتیبانی‌شده تغییر کنند.

## مجوز

به فایل [LICENSE-MIT](LICENSE-MIT) مراجعه کنید.
