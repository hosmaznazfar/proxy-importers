# Third-party notices

## HTTP Injector EHI and HTTP Custom HC decoders

The decoder implementations in `crates/proxy-import-mobile-decryptors` are
adapted from [kralonur/multi-vpn-decryptor-rs](https://github.com/kralonur/multi-vpn-decryptor-rs),
commit `22e105dff460757359c3575fb4a5eb36daf63dd3`, Copyright (c) 2026 kralonur,
distributed under the MIT License. The upstream MIT license is included as
`crates/proxy-import-mobile-decryptors/LICENSE`.

The vendored implementation removes the WebAssembly bindings, exposes native
Rust decoder modules behind compile-time features, and adds fail-closed checks
for EHI and HC password/device/provider/expiry access restrictions. The EHI
locked-payload decryption path is intentionally not called by this importer.

## HTTP Custom legacy manual-key decoder

The CJK-XOR/AES-128-ECB manual-key decoder in
`crates/proxy-import-mobile-decryptors/src/hc_legacy_manual.rs` is an
independent Rust adaptation of the documented legacy format in
[rroot4546-a11y/ConfigDecryptor](https://github.com/rroot4546-a11y/ConfigDecryptor),
commit `aebdc15c09571d8db572dda83caa17f91c7b072a`. It is distributed under
that project's custom license, included as
`crates/proxy-import-mobile-decryptors/LICENSE-ConfigDecryptor` and in the
crate's composite `LICENSES.md`. Only a caller-supplied key is accepted: the
implementation does not include the repository's built-in key list or any
HCTools/GPL key material. The manual key is not retained in imported metadata.


## NPVT1 legacy stream transform

The NPVT1 table-driven counter-mode transform in
`crates/proxy-import-mobile-cleartext/src/npvt_cipher.rs` is adapted from
[NPVT Terminal Converter](https://github.com/TheLouisMahdi/npvt-terminal-converter),
Copyright (c) 2026 Mahdi Gh.

The reference project is distributed under the MIT License:

> MIT License
>
> Copyright (c) 2026 Mahdi Gh
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.
