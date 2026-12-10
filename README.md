# Passkeys for Laravel Rust

`laravel-passkey` is a port of [Laravel Passkeys](https://github.com/laravel/passkeys-server) (`laravel/passkeys`) to [Laravel Rust](https://crates.io/crates/laravel-rust). It adds passwordless authentication with WebAuthn passkeys: users register passkeys on their account, log in with them, and confirm sensitive actions with them.

> [!NOTE]
> This is a community port maintained by [Rivervo](https://github.com/rivervo). It is not an official Laravel package. It follows laravel/passkeys **v0.3.0**: the same `passkeys` table, routes, request and response JSON, status codes, configuration, events and messages, with Rust naming. The [`@laravel/passkeys`](https://www.npmjs.com/package/@laravel/passkeys) JavaScript client works with it unchanged. WebAuthn is handled by [`webauthn-rs-core`](https://crates.io/crates/webauthn-rs-core) 0.6, the maintained, audited WebAuthn implementation for Rust.

- [Installation](#installation)
- [JavaScript client](#javascript-client)
- [Routes](#routes)
- [Configuration](#configuration)
- [Events](#events)
- [Customization](#customization)
- [Authenticator icons](#authenticator-icons)
- [Testing](#testing)
- [Differences from PHP](#differences-from-php)
- [Not yet ported (planned for a later release)](#not-yet-ported-planned-for-a-later-release)
- [License](#license)

## Installation

Add the crate to your application:

```shell
cargo add laravel-passkey
```

Implement `PasskeyAuthenticatable` for your user model. As a PHP model `use`s the trait, the implementation is empty:

```rust
use laravel_passkey::PasskeyAuthenticatable;

impl PasskeyAuthenticatable for User {}
```

The user needs an integer key. Signed and unsigned keys are supported as long as their values fit in the signed 64-bit `passkeys.user_id` column. Authenticators show the user's `name` and `email`; override `passkey_display_name` and `passkey_username` for other values.

Register the service provider in `src/app.rs` with your user model:

```rust
use laravel_passkey::PasskeysServiceProvider;

Application::configure()
    .with_providers(|providers| {
        providers.add(PasskeysServiceProvider::<User>::new());
    })
```

Then run the migration, which creates the `passkeys` table with the same columns as PHP's:

```shell
laravel migrate
```

The relying party is your `APP_URL` host by default, so set `APP_URL` to the address users open in the browser.

## JavaScript client

Install the official client and use it as its documentation shows:

```shell
npm install @laravel/passkeys
```

```js
import { Passkeys } from '@laravel/passkeys'

// Registration (authenticated user)
await Passkeys.register({ name: 'My MacBook' })

// Verification (login)
await Passkeys.verify()
```

## Routes

The provider registers PHP's routes, with the same paths and middleware. Laravel Rust names a route by its handler, so the PHP route names are listed for reference:

| Method | Path | PHP name | Middleware |
|---|---|---|---|
| `GET` | `/passkeys/login/options` | `passkey.login-options` | guest, throttle |
| `POST` | `/passkeys/login` | `passkey.login` | guest, throttle |
| `GET` | `/passkeys/confirm/options` | `passkey.confirm-options` | auth, throttle |
| `POST` | `/passkeys/confirm` | `passkey.confirm` | auth, throttle |
| `GET` | `/user/passkeys/options` | `passkey.registration-options` | auth, password confirmation, throttle |
| `POST` | `/user/passkeys` | `passkey.store` | auth, password confirmation, throttle |
| `DELETE` | `/user/passkeys/{passkey}` | `passkey.destroy` | auth, password confirmation |

`POST /passkeys/login` accepts `remember` and logs the user in with a remember-me cookie, as in PHP. Challenges live in the session between the options request and the verification, as in PHP.

## Configuration

The settings are those of `config/passkeys.php`, with the same defaults:

| Setting | Default | Meaning |
|---|---|---|
| `relying_party_id` | the host of `APP_URL` | the domain passkeys are bound to |
| `allowed_origins` | `[APP_URL]` | the origins allowed to complete WebAuthn ceremonies |
| `user_handle_secret` | `PASSKEYS_USER_HANDLE_SECRET`, or `APP_KEY` | derives each user's stable WebAuthn user handle |
| `timeout` | `60000` | how long a ceremony may take, in milliseconds |
| `guard` | `web` | the guard that logs users in |
| `throttle` | `throttle:6,1` | the rate limit of the routes, as `throttle:{max},{minutes}`; `None` turns it off, and any other form stops the application from booting |
| `redirect` | `/` | where users go after a passkey login |
| `password_timeout` | `10800` | how long a password confirmation lasts, in seconds (Laravel's `auth.password_timeout`) |
| `password_confirm_url` | `/confirm-password` | where an unconfirmed browser is sent (Laravel's `password.confirm` route) |

Change them in your application's `with_config` callback:

```rust
use laravel_passkey::PasskeysConfig;

Application::configure()
    .with_config(|config, _| {
        let passkeys = config.section_mut::<PasskeysConfig>();
        passkeys.relying_party_id = Some("example.com".to_owned());
        passkeys.redirect = "/dashboard".to_owned();
    })
```

Set `PASSKEYS_USER_HANDLE_SECRET` if you ever rotate `APP_KEY`, or existing passkeys stop matching their users. With the same secret, user handles match those of a PHP application on the same database.

## Events

The package dispatches PHP's events. Each carries the user, of your model's type, and the passkey:

- `PasskeyRegistered<User>` when a user registers a passkey;
- `PasskeyVerified<User>` when a user logs in or confirms with a passkey;
- `PasskeyDeleted<User>` when a user deletes a passkey.

```rust
use laravel_passkey::events::PasskeyRegistered;

#[listener]
pub async fn notify(event: Event<PasskeyRegistered<User>>) -> laravel::Result<()> {
    // ...
    Ok(())
}
```

## Customization

### Login authorization callback

Decide whether a passkey-verified user may log in, as `Passkeys::authorizeLoginUsing`:

```rust
PasskeysServiceProvider::<User>::new().authorize_login_using(|_request, user, _passkey| {
    if user.banned_at.is_some() {
        laravel::validation::invalid!(credential => "This account has been banned.");
    }

    Ok(true)
})
```

Returning `Ok(false)` refuses the login with "Unable to sign in with this account."

### User-bound verification

The actions are public functions, so a sensitive-action flow can verify a passkey of the current user without logging in again, as PHP's `GenerateVerificationOptions` and `VerifyPasskey` do:

```rust
use laravel_passkey::actions::{generate_verification_options, verify_passkey};

let options = generate_verification_options(Some(&user)).await?;
// ... send the options to the browser, receive the credential ...
let passkey = verify_passkey(&credential, &options, Some(&user)).await?;
```

The other actions are `generate_registration_options`, `store_passkey` and `delete_passkey`.

### Management middleware

Creating and deleting passkeys requires a recently confirmed password, as Laravel's `password.confirm`. Replace or remove that middleware with `management_middleware(MiddlewareGroup::new())`.

Use `throttle_middleware(group)` to replace the configured throttle on options and submission routes, or pass an empty group to disable it.

### Disabling routes

`ignore_routes()` skips the routes, so you can register the handlers in `laravel_passkey::http` yourself, as `Passkeys::ignoreRoutes()`. `ignore_migrations()` skips the migration when you create the table yourself.

## Authenticator icons

Each passkey knows its authenticator from its AAGUID, from the same list PHP ships:

```rust
passkey.authenticator();             // Some("iCloud Keychain")
passkey.authenticator_icon_light();  // a data: URL
passkey.authenticator_icon_dark();
```

`Aaguids::label_for`, `Aaguids::icon_for` and `Aaguids::all` read the list directly.

## Testing

The package's tests run registration, login and confirmation end to end against SQLite, with a software authenticator that produces real WebAuthn signatures:

```shell
cargo test --all-features
```

## Differences from PHP

- **Laravel Rust has a single session guard**, called `web` here, so `guard` accepts only `web`.
- **Password confirmation is the package's own `RequirePassword` middleware**, reading the same `auth.password_confirmed_at` session key as Laravel's `password.confirm`, because Laravel Rust has no such middleware.
- **Actions are functions, not container-bound classes**, so they are customized by calling them from your own handlers rather than by binding subclasses.

## Not yet ported (planned for a later release)

- **Custom response contracts** (`PasskeyLoginResponse` and the others). Register the `http` handlers yourself with `ignore_routes()` to change the responses.
- **A custom passkey model** (`Passkeys::usePasskeyModel`). Use model events on `Passkey` instead.
- **Custom authenticator selection** through action subclasses: the registration options are PHP's defaults (discoverable credential, user verification required, any authenticator).

## License

Passkeys for Laravel Rust is open-sourced software licensed under the [MIT license](LICENSE.md). Laravel Passkeys is © Taylor Otwell.
