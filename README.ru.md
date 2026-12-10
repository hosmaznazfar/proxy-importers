# Proxy Importers

**Модульная библиотека на Rust, которая преобразует конфигурации прокси и VPN в данные, удобные для приложений.**

Proxy Importers предоставляет Rust-приложениям единый способ чтения поддерживаемых форматов. Можно использовать фасад с выбором Cargo features или подключать только нужные crates. Библиотека не зависит от proxyctl.

**Язык:** [English](README.md) · [فارسی](README.fa.md) · Русский · [简体中文](README.zh-CN.md)

---

## Поддерживаемые форматы

| Feature | Входные данные |
|---|---|
| `share-link` | URI-ссылки прокси и текстовые подписки в Base64 |
| `sing-box` | JSON outbounds sing-box |
| `xray` | JSON outbounds Xray |
| `sip008` | Shadowsocks JSON в формате SIP008 |
| `mihomo` | YAML Mihomo / Clash |
| `ovpn` | Профили OpenVPN `.ovpn` |
| `structured` | Удобный feature для включения `sing-box`, `xray` и `sip008` |

По умолчанию фасад включает поддерживаемые импортёры. Можно отключить features по умолчанию и собирать только нужные приложению форматы.

## Подключение к Rust-проекту

Имя основного facade crate — `proxy-import`. Пример использует текущую версию пакета в workspace:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = ["ovpn"] }
```

Например, для нескольких форматов:

```toml
[dependencies]
proxy-import = { version = "0.1.0", default-features = false, features = [
  "share-link",
  "sing-box",
  "mihomo",
  "ovpn",
] }
```

Указана текущая версия пакета в workspace. Перед использованием в качестве опубликованной зависимости проверьте, доступна ли она в реестре пакетов.

## Состав workspace

| Crate | Назначение |
|---|---|
| `proxy-import-model` | Общие типы данных узлов и профилей |
| `proxy-import-report` | Отчёты импорта, предупреждения и диагностика безопасности |
| `proxy-import-api` | Публичный интерфейс импортёра и параметры |
| `proxy-import-core` | Реестр, диспетчеризация и общая декодировка |
| `proxy-import-share-link` | Импорт URI и текстовых подписок |
| `proxy-import-structured` | Импорт JSON sing-box, Xray и SIP008 |
| `proxy-import-mihomo` | Импорт YAML Mihomo / Clash |
| `proxy-import-openvpn` | Импорт профилей OpenVPN |
| `proxy-import` | Фасад с выбором features |

Можно использовать фасад или напрямую подключить отдельный crate и зарегистрировать его через `ImporterRegistry`.

## Безопасная обработка конфигураций

Файлы конфигурации могут содержать секреты, неожиданные значения или ссылки на внешние ресурсы. Считайте файлы из неизвестных источников недоверенными.

- Импортёры не выполняют скрипты и команды из импортируемых данных.
- Исходные файлы доступны только для чтения и не изменяются.
- Секреты скрываются в обычных отчётах и диагностике для разработчиков.
- Предупреждения имеют общий формат: приложение может показывать понятный текст, сохраняя уровень важности и местоположение.
- Ограничения парсинга и правила обработки внешних ссылок входят в модель безопасности.

Перед приёмом недоверенных файлов в приложении прочитайте [требования безопасности](docs/SECURITY.md).

## Сборка и тестирование из исходного кода

Это Rust workspace. Выполните команды в корне репозитория:

```sh
cargo check --workspace --all-features
cargo test --workspace --all-features
cargo clippy --workspace --all-features -- -D warnings
```

Для проверки меньшего набора возможностей:

```sh
cargo check -p proxy-import --no-default-features --features ovpn
```

Локальную документацию API можно создать командой:

```sh
cargo doc --workspace --no-deps --open
```

## Состояние проекта

Сейчас workspace включает импортёры share-link, структурированного JSON, YAML Mihomo и профилей OpenVPN, а также общие API, модель и crates отчётов. По мере развития проекта API и список форматов могут меняться.

## Лицензия

См. файл [LICENSE-MIT](LICENSE-MIT).
