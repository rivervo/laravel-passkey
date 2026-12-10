//! The actions that handle the WebAuthn logic: `Laravel\Passkeys\Actions`.
//!
//! The routes call them, and an application that registers its own routes, or confirms a user
//! with a passkey before a sensitive action, calls them directly:
//!
//! ```ignore
//! use laravel_passkey::actions;
//!
//! let options = actions::generate_verification_options(Some(&user)).await?;
//! // Send `options.to_browser()` to the browser, keep `options.to_json()?` in the session...
//! let passkey = actions::verify_passkey(&credential, &options, Some(&user)).await?;
//! ```

use laravel::db;
use laravel::model::create;
use webauthn_rs_core::proto::{
    AttestationConveyancePreference, AuthenticatorAttachment, COSEAlgorithm, PublicKeyCredential,
    RegisterPublicKeyCredential, UserVerificationPolicy,
};

use crate::config;
use crate::errors::InvalidPasskey;
use crate::events::{PasskeyDeleted, PasskeyRegistered, PasskeyVerified};
use crate::passkey::Passkey;
use crate::user::{PasskeyAuthenticatable, user_id};
use crate::webauthn::{self, RegistrationOptions, StoredCredential, VerificationOptions, encode};

/// "Passkey not recognized. It may have been removed from your account."
const NOT_RECOGNIZED: &str = "Passkey not recognized. It may have been removed from your account.";

/// Generates the options for a user to register a new passkey: `GenerateRegistrationOptions`.
///
/// The options ask for a discoverable credential (so users sign in without typing a username),
/// require user verification (a biometric or PIN rather than a tap), accept any authenticator,
/// accept ES256 and RS256 keys, don't ask for attestation, and exclude the user's existing
/// passkeys so an authenticator isn't registered twice.
///
/// # Errors
///
/// Fails when the configuration is invalid or the database query fails.
pub async fn generate_registration_options<U: PasskeyAuthenticatable>(
    user: &U,
) -> laravel::Result<RegistrationOptions> {
    let config = config::current();
    let relying_party = webauthn::relying_party(&config)?;
    let user_handle = user.passkey_user_handle();

    let excluded = user
        .passkeys()
        .await?
        .iter()
        .filter_map(|passkey| base64_decode(&passkey.credential_id))
        .collect();

    let builder = relying_party
        .new_challenge_register_builder(
            user_handle.as_bytes(),
            &user.passkey_username(),
            &user.passkey_display_name(),
        )
        .map_err(|error| crate::errors::fail(error.to_string()))?
        .attestation(AttestationConveyancePreference::None)
        .user_verification_policy(UserVerificationPolicy::Required)
        .exclude_credentials(Some(excluded))
        .credential_algorithms(vec![COSEAlgorithm::ES256, COSEAlgorithm::RS256])
        .require_resident_key(true)
        .authenticator_attachment(None::<AuthenticatorAttachment>);

    let (challenge, state) = relying_party
        .generate_challenge_register(builder)
        .map_err(|error| crate::errors::fail(error.to_string()))?;

    Ok(RegistrationOptions {
        browser: webauthn::browser_value(&challenge.public_key)?,
        state,
        user_handle: encode(user_handle.as_bytes()),
    })
}

/// Validates the browser's new credential against the registration options and stores it as a
/// passkey for the user: `StorePasskey`. Dispatches [`PasskeyRegistered`].
///
/// # Errors
///
/// Fails with an [`InvalidPasskey`] validation error when the credential doesn't verify ("Unable
/// to register passkey. Please try again.") or is already registered ("Unable to register this
/// passkey.").
pub async fn store_passkey<U: PasskeyAuthenticatable>(
    user: &U,
    name: &str,
    credential: &RegisterPublicKeyCredential,
    options: &RegistrationOptions,
) -> laravel::Result<Passkey> {
    let config = config::current();
    let relying_party = webauthn::relying_party(&config)?;

    let record = relying_party
        .register_credential(credential, &options.state, None)
        .map_err(|_| InvalidPasskey::make(InvalidPasskey::DEFAULT))?;

    let credential_id = encode(record.cred_id.as_ref());

    if Passkey::query()
        .filter(Passkey::credential_id.eq(&credential_id))
        .exists()
        .await?
    {
        return Err(InvalidPasskey::make("Unable to register this passkey."));
    }

    let stored = StoredCredential {
        aaguid: webauthn::aaguid(&credential.response.attestation_object),
        user_handle: options.user_handle.clone(),
        webauthn: record,
    }
    .to_value()?;

    let passkey = create!(Passkey {
        user_id: user_id(user)?,
        name: name,
        credential_id: credential_id,
        credential: stored,
    })
    .await?;

    PasskeyRegistered {
        user: user.clone(),
        passkey: passkey.clone(),
    }
    .dispatch()
    .await?;

    Ok(passkey)
}

/// Generates the options for a passwordless login, or, given a user, for confirming that user
/// with one of their passkeys: `GenerateVerificationOptions`. Without a user, the options allow
/// any discoverable credential.
///
/// # Errors
///
/// Fails when the configuration is invalid or the database query fails.
pub async fn generate_verification_options<U: PasskeyAuthenticatable>(
    user: Option<&U>,
) -> laravel::Result<VerificationOptions> {
    let config = config::current();
    let relying_party = webauthn::relying_party(&config)?;

    let credentials = match user {
        Some(user) => user
            .passkeys()
            .await?
            .iter()
            .filter_map(|passkey| StoredCredential::from_value(&passkey.credential))
            .map(|stored| stored.webauthn)
            .collect(),
        None => Vec::new(),
    };

    let builder = relying_party
        .new_challenge_authenticate_builder(credentials, Some(UserVerificationPolicy::Required))
        .map_err(|error| crate::errors::fail(error.to_string()))?
        .allow_backup_eligible_upgrade(true);

    let (challenge, state) = relying_party
        .generate_challenge_authenticate(builder)
        .map_err(|error| crate::errors::fail(error.to_string()))?;

    let mut browser = webauthn::browser_value(&challenge.public_key)?;

    // PHP describes the allowed credentials by type and ID only...
    if let Some(serde_json::Value::Array(allowed)) = browser.get_mut("allowCredentials") {
        for descriptor in allowed {
            if let Some(descriptor) = descriptor.as_object_mut() {
                descriptor.remove("transports");
            }
        }
    }

    Ok(VerificationOptions { browser, state })
}

/// Validates the browser's assertion against the verification options and returns the passkey it
/// used: `VerifyPasskey`. Given a user, the passkey must be theirs. The passkey's signature
/// counter and `last_used_at` are updated, and [`PasskeyVerified`] is dispatched.
///
/// # Errors
///
/// Fails with an [`InvalidPasskey`] validation error when the passkey isn't registered or isn't
/// the user's ("Passkey not recognized. It may have been removed from your account."), when the
/// authenticator returned a different user handle than the passkey was registered with ("This
/// passkey can no longer be used. Please remove it from your account and register a new one."),
/// or when the assertion doesn't verify ("Unable to verify passkey. Please try again.").
pub async fn verify_passkey<U: PasskeyAuthenticatable>(
    credential: &PublicKeyCredential,
    options: &VerificationOptions,
    user: Option<&U>,
) -> laravel::Result<Passkey> {
    let config = config::current();
    let relying_party = webauthn::relying_party(&config)?;
    let credential_id = encode(&credential.raw_id);
    let expected_user = user.map(user_id).transpose()?;

    let passkey = db::transaction(async |_| {
        let mut passkey = Passkey::query()
            .filter(Passkey::credential_id.eq(&credential_id))
            .lock_for_update()
            .first()
            .await?
            .ok_or_else(|| InvalidPasskey::make(NOT_RECOGNIZED))?;

        if let Some(expected) = expected_user
            && passkey.user_id != expected
        {
            return Err(InvalidPasskey::make(NOT_RECOGNIZED));
        }

        let mut stored = StoredCredential::from_value(&passkey.credential)
            .ok_or_else(|| InvalidPasskey::make("Unable to verify passkey. Please try again."))?;

        // Some platforms corrupt binary user handles by treating them as UTF-8 text, so the
        // handle the authenticator returns never matches the stored one again. Surface a
        // validation error so the user can register the passkey again...
        if let Some(handle) = credential.get_user_unique_id()
            && encode(handle) != stored.user_handle
        {
            return Err(InvalidPasskey::make(
                "This passkey can no longer be used. Please remove it from your account and register a new one.",
            ));
        }

        let result = relying_party
            .authenticate_single_credential(credential, &options.state, &stored.webauthn)
            .map_err(|_| InvalidPasskey::make("Unable to verify passkey. Please try again."))?;

        // Store the signature counter after each use, to detect cloned authenticators...
        if result.counter() > stored.webauthn.counter {
            stored.webauthn.counter = result.counter();
        }
        stored.webauthn.backup_state = result.backup_state();
        stored.webauthn.backup_eligible = result.backup_eligible();

        laravel::model::update!(passkey {
            credential: stored.to_value()?,
            last_used_at: Some(laravel::now()),
        })
        .await?;

        let owner = passkey
            .user::<U>()
            .await?
            .ok_or_else(|| InvalidPasskey::make(NOT_RECOGNIZED))?;

        PasskeyVerified {
            user: owner,
            passkey: passkey.clone(),
        }
        .dispatch()
        .await?;

        Ok(passkey)
    })
    .await?;

    Ok(passkey)
}

/// Deletes the passkey: `DeletePasskey`. Dispatches [`PasskeyDeleted`].
///
/// # Errors
///
/// Fails when the database query fails.
pub async fn delete_passkey<U: PasskeyAuthenticatable>(user: &U, passkey: Passkey) -> laravel::Result<()> {
    let deleted = passkey.clone();

    passkey.delete().await?;

    PasskeyDeleted {
        user: user.clone(),
        passkey: deleted,
    }
    .dispatch()
    .await
}

/// Decodes base64url, with or without padding.
fn base64_decode(value: &str) -> Option<Vec<u8>> {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    URL_SAFE_NO_PAD.decode(value.trim_end_matches('=')).ok()
}
