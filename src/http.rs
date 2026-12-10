//! The package's route handlers: `PasskeyLoginController`, `PasskeyConfirmationController`, and
//! `PasskeyRegistrationController`, with the validation of their form requests.
//!
//! The provider routes them as PHP's `routes/routes.php` does. An application that registers its
//! own routes (see [`PasskeysServiceProvider::ignore_routes`](crate::PasskeysServiceProvider::ignore_routes))
//! routes these handlers itself, for its user model `U`.

use laravel::auth::{Auth, Authenticated};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Redirect, Request, Response, StatusCode};
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};
use webauthn_rs_core::proto::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::actions;
use crate::config;
use crate::errors::InvalidPasskey;
use crate::passkey::Passkey;
use crate::passkeys::Passkeys;
use crate::user::{PasskeyAuthenticatable, user_id};
use crate::webauthn::{RegistrationOptions, VerificationOptions};

/// The session key of the pending registration ceremony.
pub const REGISTRATION_OPTIONS: &str = "passkey.registration_options";

/// The session key of the pending verification ceremony.
pub const VERIFICATION_OPTIONS: &str = "passkey.verification_options";

/// `GET /passkeys/login/options`: the options for a passwordless login, kept in the session
/// (`PasskeyLoginController@index`). The `passkey.login-options` route.
///
/// # Errors
///
/// Fails when the configuration is invalid.
pub async fn login_options<U: PasskeyAuthenticatable>(request: Request) -> laravel::Result<Response> {
    let options = actions::generate_verification_options::<U>(None).await?;

    request.session()?.put(VERIFICATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })).into_response())
}

/// `POST /passkeys/login`: verifies the passkey and logs its user in, remembering them when
/// `remember` is true (`PasskeyLoginController@store`). The `passkey.login` route.
///
/// Responds with `{"redirect": url}` to a JSON request and redirects a browser, to the page the
/// user was on their way to or else to [`PasskeysConfig::redirect`](crate::PasskeysConfig::redirect).
///
/// # Errors
///
/// Fails with a validation error on `credential` when the passkey doesn't verify, the session's
/// options expired, or [`authorize_login_using`](crate::PasskeysServiceProvider::authorize_login_using)
/// refuses the login ("Unable to sign in with this account.").
pub async fn login<U: PasskeyAuthenticatable>(
    auth: Auth<U>,
    passkeys: Inject<Passkeys<U>>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = VerificationInput::from_request(&mut request).await?;
    let options = verification_options(&request)?;

    let passkey = actions::verify_passkey::<U>(&input.credential, &options, None).await?;
    let user = passkey
        .user::<U>()
        .await?
        .ok_or_else(|| InvalidPasskey::make("Passkey not recognized. It may have been removed from your account."))?;

    if !passkeys.allows_login(&request, &user, &passkey)? {
        return Err(InvalidPasskey::make("Unable to sign in with this account."));
    }

    auth.login(&user).remember(input.remember).await?;

    let target = intended(&request, &config::current().redirect)?;

    Ok(redirect_or_json(&request, target))
}

/// `GET /passkeys/confirm/options`: the options for confirming the logged-in user with one of
/// their passkeys, kept in the session (`PasskeyConfirmationController@index`). The
/// `passkey.confirm-options` route.
///
/// # Errors
///
/// Fails when the configuration is invalid.
pub async fn confirm_options<U: PasskeyAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let options = actions::generate_verification_options(Some(&user)).await?;

    request.session()?.put(VERIFICATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })).into_response())
}

/// `POST /passkeys/confirm`: confirms the logged-in user's password with one of their passkeys,
/// without logging them in again (`PasskeyConfirmationController@store`). It sets the session's
/// `auth.password_confirmed_at`, as a password confirmation does. The `passkey.confirm` route.
///
/// Responds with `{"redirect": url}` to a JSON request and redirects a browser, to the page the
/// user was on their way to or else to `/`.
///
/// # Errors
///
/// Fails with a validation error on `credential` when the passkey doesn't verify, isn't the
/// user's, or the session's options expired.
pub async fn confirm<U: PasskeyAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = VerificationInput::from_request(&mut request).await?;
    let options = verification_options(&request)?;

    actions::verify_passkey(&input.credential, &options, Some(&user)).await?;

    request
        .session()?
        .put("auth.password_confirmed_at", laravel::now().timestamp().as_second());

    let target = intended(&request, "/")?;

    Ok(redirect_or_json(&request, target))
}

/// `GET /user/passkeys/options`: the options for the logged-in user to register a new passkey,
/// kept in the session (`PasskeyRegistrationController@index`). The
/// `passkey.registration-options` route.
///
/// # Errors
///
/// Fails when the configuration is invalid.
pub async fn registration_options<U: PasskeyAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    request: Request,
) -> laravel::Result<Response> {
    let options = actions::generate_registration_options(&user).await?;

    request.session()?.put(REGISTRATION_OPTIONS, options.to_json()?);

    Ok(Json(json!({ "options": options.to_browser() })).into_response())
}

/// `POST /user/passkeys`: verifies the new credential and stores it as a passkey named `name`
/// (`PasskeyRegistrationController@store`). The `passkey.store` route.
///
/// Responds with `{"status": "passkey-registered", "id": "1", "name": ..}` to a JSON request, and
/// redirects a browser back with the `passkey-registered` status flashed.
///
/// # Errors
///
/// Fails with a validation error when the input is invalid, the credential doesn't verify or is
/// already registered, or the session's options expired.
pub async fn store<U: PasskeyAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    mut request: Request,
) -> laravel::Result<Response> {
    let input = RegistrationInput::from_request(&mut request).await?;

    let serialized = request.session()?.pull::<String>(REGISTRATION_OPTIONS);
    let options = serialized
        .filter(|serialized| !serialized.is_empty())
        .and_then(|serialized| RegistrationOptions::from_json(&serialized).ok())
        .ok_or_else(|| InvalidPasskey::make("Passkey registration session expired. Please try again."))?;

    let passkey = actions::store_passkey(&user, &input.name, &input.credential, &options).await?;

    if !request.wants_json() {
        return Ok(Redirect::back().with("status", "passkey-registered").into_response());
    }

    Ok(Json(json!({
        "status": "passkey-registered",
        "id": passkey.id.to_string(),
        "name": passkey.name,
    }))
    .into_response())
}

/// `DELETE /user/passkeys/{passkey}`: deletes one of the logged-in user's passkeys
/// (`PasskeyRegistrationController@destroy`). The `passkey.destroy` route.
///
/// Responds with `{"status": "passkey-deleted"}` to a JSON request, and redirects a browser back
/// with the `passkey-deleted` status flashed.
///
/// # Errors
///
/// Fails with a `403` when the passkey belongs to another user, and a `404` when there's no such
/// passkey.
pub async fn destroy<U: PasskeyAuthenticatable>(
    Authenticated(user): Authenticated<U>,
    passkey: Passkey,
    request: Request,
) -> laravel::Result<Response> {
    if passkey.user_id != user_id(&user)? {
        laravel::abort!(403);
    }

    actions::delete_passkey(&user, passkey).await?;

    if request.wants_json() {
        return Ok((StatusCode::OK, Json(json!({ "status": "passkey-deleted" }))).into_response());
    }

    Ok(Redirect::back().with("status", "passkey-deleted").into_response())
}

/// The verification options the session keeps, which a request uses once:
/// `PasskeyVerificationRequest::verificationOptions`.
fn verification_options(request: &Request) -> laravel::Result<VerificationOptions> {
    request
        .session()?
        .pull::<String>(VERIFICATION_OPTIONS)
        .filter(|serialized| !serialized.is_empty())
        .and_then(|serialized| VerificationOptions::from_json(&serialized).ok())
        .ok_or_else(|| InvalidPasskey::make("Passkey verification session expired. Please try again."))
}

/// The page the user was on their way to, or else `fallback`, as an absolute URL:
/// `redirect()->intended($fallback)->getTargetUrl()`.
fn intended(request: &Request, fallback: &str) -> laravel::Result<String> {
    let intended = request.session()?.pull::<String>("url.intended");

    Ok(intended.unwrap_or_else(|| laravel::url::to(fallback)))
}

/// `{"redirect": target}` for a JSON request, or else a redirect to `target`.
fn redirect_or_json(request: &Request, target: String) -> Response {
    if request.wants_json() {
        return Json(json!({ "redirect": target })).into_response();
    }

    Redirect::to(target).into_response()
}

/// The validated input of `POST /user/passkeys`: `PasskeyRegistrationRequest`.
struct RegistrationInput {
    name: String,
    credential: RegisterPublicKeyCredential,
}

impl RegistrationInput {
    async fn from_request(request: &mut Request) -> laravel::Result<Self> {
        request.load_input().await?;
        let input = request.parse::<Map<String, Value>>().unwrap_or_default();

        let mut errors = InvalidInput::new();
        match input.get("name") {
            None | Some(Value::Null) => {
                errors.add("name", "The name field is required.");
            }
            Some(Value::String(name)) if name.trim().is_empty() => {
                errors.add("name", "The name field is required.");
            }
            Some(Value::String(name)) if name.chars().count() > 255 => {
                errors.add("name", "The name field must not be greater than 255 characters.");
            }
            Some(Value::String(_)) => {}
            Some(_) => {
                errors.add("name", "The name field must be a string.");
            }
        }
        credential_rules(&input, &mut errors);

        if !errors.is_empty() {
            return Err(errors.into());
        }

        let raw = input.get("credential").cloned().unwrap_or_default();
        let credential = serde_json::from_value::<RegisterPublicKeyCredential>(raw.clone()).map_err(|_| {
            // An assertion where an attestation belongs: "Unable to register passkey", as PHP's
            // `StorePasskey` answers a response of the wrong kind...
            if serde_json::from_value::<PublicKeyCredential>(raw).is_ok() {
                InvalidPasskey::make(InvalidPasskey::DEFAULT)
            } else {
                InvalidPasskey::make("Invalid credential format.")
            }
        })?;

        Ok(Self {
            name: input.get("name").and_then(Value::as_str).unwrap_or_default().to_owned(),
            credential,
        })
    }
}

/// The validated input of `POST /passkeys/login` and `POST /passkeys/confirm`:
/// `PasskeyVerificationRequest`.
struct VerificationInput {
    credential: PublicKeyCredential,
    remember: bool,
}

impl VerificationInput {
    async fn from_request(request: &mut Request) -> laravel::Result<Self> {
        request.load_input().await?;
        let input = request.parse::<Map<String, Value>>().unwrap_or_default();

        let mut errors = InvalidInput::new();
        credential_rules(&input, &mut errors);

        let remember = match input.get("remember") {
            None | Some(Value::Null) => Some(false),
            Some(Value::Bool(remember)) => Some(*remember),
            Some(Value::Number(number)) => match number.as_i64() {
                Some(0) => Some(false),
                Some(1) => Some(true),
                _ => None,
            },
            Some(Value::String(remember)) => match remember.as_str() {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            },
            Some(_) => None,
        };
        if remember.is_none() {
            errors.add("remember", "The remember field must be true or false.");
        }

        if !errors.is_empty() {
            return Err(errors.into());
        }

        let raw = input.get("credential").cloned().unwrap_or_default();
        let credential = serde_json::from_value::<PublicKeyCredential>(raw.clone()).map_err(|_| {
            // An attestation where an assertion belongs: "Unable to verify passkey", as PHP's
            // `VerifyPasskey` answers a response of the wrong kind...
            if serde_json::from_value::<RegisterPublicKeyCredential>(raw).is_ok() {
                InvalidPasskey::make("Unable to verify passkey. Please try again.")
            } else {
                InvalidPasskey::make("Invalid credential format.")
            }
        })?;

        Ok(Self {
            credential,
            remember: remember.unwrap_or_default(),
        })
    }
}

/// The `credential` rules both form requests share: `credential` is a required array whose `id`
/// and `rawId` are required strings, `type` is `public-key`, and `response` is a required array.
fn credential_rules(input: &Map<String, Value>, errors: &mut InvalidInput) {
    let credential = match input.get("credential") {
        None | Some(Value::Null) => {
            errors.add("credential", "The credential field is required.");
            return;
        }
        Some(Value::Object(credential)) if credential.is_empty() => {
            errors.add("credential", "The credential field is required.");
            return;
        }
        Some(Value::Object(credential)) => credential,
        // A JSON list is a PHP array too: empty, `required` fails; otherwise its keys are 0, 1...
        Some(Value::Array(list)) if list.is_empty() => {
            errors.add("credential", "The credential field is required.");
            return;
        }
        Some(Value::Array(list)) => {
            let credential: Map<String, Value> = list
                .iter()
                .enumerate()
                .map(|(index, value)| (index.to_string(), value.clone()))
                .collect();
            return credential_fields(&credential, errors);
        }
        Some(_) => {
            errors.add("credential", "The credential field must be an array.");
            return;
        }
    };

    credential_fields(credential, errors);
}

/// The rules on the fields of `credential`.
fn credential_fields(credential: &Map<String, Value>, errors: &mut InvalidInput) {
    for field in ["id", "rawId"] {
        match credential.get(field) {
            None | Some(Value::Null) => {
                errors.add(
                    format!("credential.{field}"),
                    format!("The credential.{field} field is required."),
                );
            }
            Some(Value::String(value)) if value.trim().is_empty() => {
                errors.add(
                    format!("credential.{field}"),
                    format!("The credential.{field} field is required."),
                );
            }
            Some(Value::String(_)) => {}
            Some(_) => {
                errors.add(
                    format!("credential.{field}"),
                    format!("The credential.{field} field must be a string."),
                );
            }
        }
    }

    match credential.get("type") {
        None | Some(Value::Null) => {
            errors.add("credential.type", "The credential.type field is required.");
        }
        Some(Value::String(kind)) if kind.trim().is_empty() => {
            errors.add("credential.type", "The credential.type field is required.");
        }
        Some(Value::String(kind)) if kind == "public-key" => {}
        Some(Value::String(_)) => {
            errors.add("credential.type", "The selected credential.type is invalid.");
        }
        Some(_) => {
            errors.add("credential.type", "The credential.type field must be a string.");
        }
    }

    match credential.get("response") {
        None | Some(Value::Null) => {
            errors.add("credential.response", "The credential.response field is required.");
        }
        Some(Value::Object(response)) if response.is_empty() => {
            errors.add("credential.response", "The credential.response field is required.");
        }
        Some(Value::Array(response)) if response.is_empty() => {
            errors.add("credential.response", "The credential.response field is required.");
        }
        Some(Value::Object(_) | Value::Array(_)) => {}
        Some(_) => {
            errors.add("credential.response", "The credential.response field must be an array.");
        }
    }
}
