mod common;

use common::{Authenticator, User, create_user};
use laravel::auth::{Authenticatable, RememberToken};
use laravel::hash::PasswordHash;
use laravel::http::MiddlewareGroup;
use laravel::http::middleware::Throttle;
use laravel::model::{create, model};
use laravel::testing::prelude::*;
use laravel::{event, time::Timestamp};
use laravel_passkey::events::PasskeyVerified;
use laravel_passkey::{Passkey, PasskeyAuthenticatable, PasskeysServiceProvider, actions};
use serde_json::json;

/// Registers the authenticator's passkey for the user, as the registration routes do.
async fn register(user: &impl PasskeyAuthenticatable, authenticator: &mut Authenticator) -> laravel::Result<Passkey> {
    let options = actions::generate_registration_options(user).await?;
    let credential = serde_json::from_value(authenticator.register(options.to_browser())).expect("an attestation");

    actions::store_passkey(user, "My MacBook", &credential, &options).await
}

/// The session holding the verification options.
fn verification_session(options: &laravel_passkey::VerificationOptions) -> laravel::Result<serde_json::Value> {
    Ok(json!({ "passkey": { "verification_options": options.to_json()? } }))
}

#[laravel::test(app = common::create_app)]
async fn a_user_logs_in_with_a_passkey(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;
    let events = event::fake();

    // The JS client fetches the options, then posts the assertion with the same session...
    let options = app
        .get("/passkeys/login/options")
        .header("accept", "application/json")
        .await;
    options
        .assert_ok()
        .assert_json(json!({ "options": { "rpId": "localhost", "timeout": 60000, "userVerification": "required", "allowCredentials": [] } }))
        .assert_session_present("passkey.verification_options");

    let credential = authenticator.assert(&options.json()["options"]);

    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential, "remember": true }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "http://localhost" }))
        .assert_authenticated_as(&user)
        .assert_session_missing("passkey.verification_options");

    let passkey = Passkey::query().first().await?.expect("a passkey");
    assert!(passkey.last_used_at.is_some());
    assert_eq!(passkey.credential["webauthn"]["counter"], 1);

    events.assert_dispatched_where::<PasskeyVerified<User>>(|event| event.user.id == user.id);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_browser_is_redirected_to_the_intended_page(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;

    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .with_session(json!({ "url": { "intended": "http://localhost/billing" } }))
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "http://localhost/billing" }));

    Ok(())
}

#[model(table = "users")]
#[derive(Authenticatable)]
struct UnsignedUser {
    id: u64,
    name: String,
    email: String,
    #[serde(skip)]
    password: PasswordHash,
    #[serde(skip)]
    remember_token: Option<RememberToken>,
    created_at: Option<Timestamp>,
    updated_at: Option<Timestamp>,
}

impl PasskeyAuthenticatable for UnsignedUser {}

fn unsigned_app() -> Application {
    common::base_configuration()
        .with_providers(|providers| {
            providers.add(PasskeysServiceProvider::<UnsignedUser>::new());
        })
        .with_auth(|auth, _| {
            auth.session::<laravel::model::Users<UnsignedUser>>();
        })
        .create()
}

#[laravel::test(app = unsigned_app)]
async fn a_user_with_an_unsigned_key_can_register_and_log_in(app: Application) -> laravel::Result<()> {
    let user = create!(UnsignedUser {
        name: "Taylor",
        email: "taylor@example.com",
        password: "password",
    })
    .await?;
    let mut authenticator = Authenticator::new(1);
    let passkey = register(&user, &mut authenticator).await?;
    assert_eq!(passkey.user::<UnsignedUser>().await?.unwrap().id, user.id);
    assert!(user.has_passkeys_enabled().await?);

    let options = app.get("/passkeys/login/options").await;
    let credential = authenticator.assert(&options.json()["options"]);
    app.post("/passkeys/login")
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_authenticated_as(&user);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn an_unknown_passkey_is_not_recognized(app: Application) -> laravel::Result<()> {
    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = Authenticator::new(9).assert(options.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[(
            "credential",
            "Passkey not recognized. It may have been removed from your account.",
        )])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn an_expired_ceremony_is_a_validation_error(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;
    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/login")
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Passkey verification session expired. Please try again.")]);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_wrong_signature_is_a_validation_error(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;

    let options = actions::generate_verification_options::<User>(None).await?;
    // An assertion for another ceremony's challenge...
    let other = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(other.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Unable to verify passkey. Please try again.")])
        .assert_guest();

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_changed_user_handle_asks_to_register_again(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;
    authenticator.user_handle = Some(b"corrupted".to_vec());

    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[(
            "credential",
            "This passkey can no longer be used. Please remove it from your account and register a new one.",
        )]);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn the_login_input_is_validated(app: Application) {
    app.post("/passkeys/login")
        .json(json!({ "remember": "maybe" }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[
            ("credential", "The credential field is required."),
            ("remember", "The remember field must be true or false."),
        ]);
}

fn refusing_logins() -> Application {
    common::configure_with(
        PasskeysServiceProvider::<User>::new().authorize_login_using(|_, user, _| Ok(user.name != "Banned")),
    )
    .create()
}

#[laravel::test(app = refusing_logins)]
async fn the_login_authorization_callback_can_refuse_a_login(app: Application) -> laravel::Result<()> {
    let banned = create_user("Banned", "banned@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&banned, &mut authenticator).await?;

    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[("credential", "Unable to sign in with this account.")])
        .assert_guest();

    let allowed = create_user("Allowed", "allowed@example.com").await?;
    let mut authenticator = Authenticator::new(2);
    register(&allowed, &mut authenticator).await?;

    let options = actions::generate_verification_options::<User>(None).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/login")
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential, "remember": true }))
        .await
        .assert_ok()
        .assert_authenticated_as(&allowed);

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn the_login_routes_are_for_guests(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;

    app.get("/passkeys/login/options")
        .acting_as(&user)
        .await
        .assert_redirect_to("http://localhost/");

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_user_confirms_their_password_with_a_passkey(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&user, &mut authenticator).await?;

    let options = app
        .get("/passkeys/confirm/options")
        .header("accept", "application/json")
        .acting_as(&user)
        .await;
    options.assert_ok().assert_json(
        json!({ "options": { "allowCredentials": [{ "type": "public-key", "id": authenticator.id() }] } }),
    );

    let credential = authenticator.assert(&options.json()["options"]);

    app.post("/passkeys/confirm")
        .acting_as(&user)
        .with_cookies_from(&options)
        .json(json!({ "credential": credential }))
        .await
        .assert_ok()
        .assert_json(json!({ "redirect": "http://localhost" }))
        .assert_session_present("auth.password_confirmed_at");

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn a_user_cannot_confirm_with_another_users_passkey(app: Application) -> laravel::Result<()> {
    let owner = create_user("Taylor", "taylor@example.com").await?;
    let other = create_user("Abigail", "abigail@example.com").await?;
    let mut authenticator = Authenticator::new(1);
    register(&owner, &mut authenticator).await?;

    let options = actions::generate_verification_options(Some(&other)).await?;
    let credential = authenticator.assert(options.to_browser());

    app.post("/passkeys/confirm")
        .acting_as(&other)
        .with_session(verification_session(&options)?)
        .json(json!({ "credential": credential }))
        .await
        .assert_status(422)
        .assert_invalid_messages(&[(
            "credential",
            "Passkey not recognized. It may have been removed from your account.",
        )])
        .assert_session_missing("auth.password_confirmed_at");

    Ok(())
}

#[laravel::test(app = common::create_app)]
async fn confirmation_requires_authentication(app: Application) {
    app.get("/passkeys/confirm/options")
        .header("accept", "application/json")
        .await
        .assert_status(401);
}

#[laravel::test]
async fn a_throttle_that_cant_be_applied_stops_the_application_from_booting() {
    for throttle in ["throttle:passkeys", "throttle:6,1,passkeys", "throttle:six,1"] {
        let error = common::configure()
            .with_config(move |config, _| {
                config.section_mut::<laravel_passkey::PasskeysConfig>().throttle = Some(throttle.to_owned());
            })
            .create()
            .boot()
            .await
            .expect_err("booting should fail")
            .to_string();

        assert!(error.contains("throttle"), "{throttle}: {error}");
    }
}

#[laravel::test(app = common::create_app)]
async fn the_login_routes_are_throttled(app: Application) {
    for _ in 0..3 {
        app.get("/passkeys/login/options").await.assert_ok();
        app.post("/passkeys/login").json(json!({})).await.assert_status(422);
    }

    app.get("/passkeys/login/options").await.assert_status(429);
    app.post("/passkeys/login").json(json!({})).await.assert_status(429);
}

fn custom_throttle_app() -> Application {
    let provider = PasskeysServiceProvider::<User>::new()
        .throttle_middleware(MiddlewareGroup::new().with(Throttle::per_minute(8)));
    common::configure_with(provider).create()
}

#[laravel::test(app = custom_throttle_app)]
async fn custom_throttle_middleware_replaces_the_configured_throttle(app: Application) {
    for _ in 0..4 {
        app.get("/passkeys/login/options").await.assert_ok();
        app.post("/passkeys/login").json(json!({})).await.assert_status(422);
    }

    app.get("/passkeys/login/options").await.assert_status(429);
    app.post("/passkeys/login").json(json!({})).await.assert_status(429);
}

#[laravel::test(app = custom_throttle_app)]
async fn custom_throttle_middleware_throttles_passkey_registration(app: Application) -> laravel::Result<()> {
    let user = create_user("Taylor", "taylor@example.com").await?;
    let options = || {
        app.get("/user/passkeys/options")
            .acting_as(&user)
            .with_session(common::confirmed())
    };
    let submit = || {
        app.post("/user/passkeys")
            .acting_as(&user)
            .with_session(common::confirmed())
            .json(json!({}))
    };

    for _ in 0..4 {
        options().await.assert_ok();
        submit().await.assert_status(422);
    }

    options().await.assert_status(429);
    submit().await.assert_status(429);

    Ok(())
}

#[laravel::test]
async fn empty_throttle_middleware_disables_the_configured_throttle() {
    let provider = PasskeysServiceProvider::<User>::new().throttle_middleware(MiddlewareGroup::new());
    let app = common::configure_with(provider).create();

    for _ in 0..12 {
        app.get("/passkeys/login/options").await.assert_ok();
        app.post("/passkeys/login").json(json!({})).await.assert_status(422);
    }
}
