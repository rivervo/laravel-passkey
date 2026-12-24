# Changelog

All notable changes to this package are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## 0.6.0 — 2026-12-24

### Changed

- Requires laravel-rust 0.5 (`laravel-rust = "0.5"`). The crate needed no code changes. Applications on laravel-rust 0.4 keep using 0.5.x. Applications follow the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.5.0/docs/upgrade.md).
- Dependency updates in the lockfile, including tokio 1.55.0, libc 0.2.192 and uuid 1.30.0.

## 0.5.0 — 2026-12-17

### Changed

- Requires laravel-rust 0.4 (`laravel-rust = "0.4"`). The crate needed no code changes. Applications on laravel-rust 0.3 keep using 0.4.x. Thanks @MElkmeshi, #8.
- Remember me: `POST /passkeys/login` with `remember` still logs the user in through Laravel's session guard, which in laravel-rust 0.4 writes the cookie's expiry into its encrypted contents and rejects expired cookies. Remember cookies issued before the upgrade have no expiry, so users who chose "remember me" sign in again once their session expires. The cookie lifetime (400 days by default) is set with `AuthConfig::remember_for`. See the [laravel-rust upgrade guide](https://github.com/laravel/rust-framework/blob/v0.4.0/docs/upgrade.md).
- `webauthn-rs-core` 0.6.3 (was 0.6.2), #7.

## 0.4.0 — 2026-12-10

### Added

- `PasskeysServiceProvider::throttle_middleware` replaces the configured throttle on the options and submission routes; an empty group disables it. Thanks @HarryTheWulf, #5.
- Users with any signed or unsigned integer key that fits the `passkeys.user_id` column (`u64`, `u32`, `i32`…). Thanks @HarryTheWulf, #6.

### Changed

- `PasskeyAuthenticatable` now requires `Model<Key: TryFrom<i64> + TryInto<i64>> + Authenticatable<Id = Self::Key>` instead of `i64` keys, and `Passkey::user` accepts such models. Code that relied on `auth_id()` being `i64` through this trait needs a conversion.

## 0.3.0 — 2026-12-09

### Changed

- Requires laravel-rust 0.3 (unified database API without sqlx; migrations take `laravel::db::Transaction`). Applications on laravel-rust 0.2 keep using 0.2.x. Thanks @MElkmeshi, #4.

## 0.2.0 — 2026-12-04

### Changed

- Requires laravel-rust 0.2 (`laravel::db::migrations!` is now declared at module level). Applications on laravel-rust 0.1 keep using 0.1.x. Thanks @MElkmeshi, #3.
- Dependencies: base64 0.23 (#2); p256 0.14 in the test suite (#1).

## 0.1.1 — 2026-12-02

### Security

- A `throttle` setting the package can't apply, such as a named rate limiter (`throttle:passkeys`) or one with a key prefix, used to leave the passkey routes without any rate limit. The application now fails to boot with an error naming the setting. `None` or an empty string still turns throttling off.

## 0.1.0 — 2026-12-02

First release.
