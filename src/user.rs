//! The `PasskeyAuthenticatable` trait for the user model: PHP's `PasskeyUser` contract and the
//! `PasskeyAuthenticatable` trait that implements it.

use std::borrow::Cow;
use std::future::Future;

use hmac::{Hmac, KeyInit, Mac};
use laravel::auth::Authenticatable;
use laravel::db::Value;
use laravel::model::Model;
use sha2::Sha256;

use crate::config;
use crate::passkey::Passkey;

/// A user who can register passkeys and log in with them.
///
/// Implement it with an empty block, as a PHP model `use`s the trait:
///
/// ```ignore
/// use laravel_passkey::PasskeyAuthenticatable;
///
/// impl PasskeyAuthenticatable for User {}
/// ```
///
/// The user needs an integer key that fits in the `passkeys` table's signed 64-bit `user_id` column. The trait
/// assumes a standard users table with `name` and `email` columns, which authenticators show
/// during registration and account selection; override
/// [`passkey_display_name`](Self::passkey_display_name) and
/// [`passkey_username`](Self::passkey_username) for other values.
pub trait PasskeyAuthenticatable: Model<Key: TryFrom<i64> + TryInto<i64>> + Authenticatable<Id = Self::Key> {
    /// The user's passkeys: the `passkeys` relation, oldest first.
    fn passkeys(&self) -> impl Future<Output = laravel::Result<Vec<Passkey>>> + Send {
        let id = user_id(self);

        async move {
            Passkey::query()
                .filter(Passkey::user_id.eq(id?))
                .order_by(Passkey::id)
                .get()
                .await
        }
    }

    /// Whether the user has any passkeys: `hasPasskeysEnabled`.
    fn has_passkeys_enabled(&self) -> impl Future<Output = laravel::Result<bool>> + Send {
        let id = user_id(self);

        async move { Passkey::query().filter(Passkey::user_id.eq(id?)).exists().await }
    }

    /// The user's WebAuthn user handle: a stable identifier that doesn't reveal personal data,
    /// `hash_hmac('sha256', "{table}|{key}", passkeys.user_handle_secret)`. It is hex-encoded
    /// because some platforms treat the handle as UTF-8 text and corrupt raw bytes.
    fn passkey_user_handle(&self) -> String {
        user_handle(
            Self::META.table,
            self.auth_id(),
            &config::current().user_handle_secret(),
        )
    }

    /// The name authenticators show prominently, in registration prompts and account pickers: the
    /// `name` column, or else `email`, or else the user's key.
    fn passkey_display_name(&self) -> String {
        column_text(self, "name")
            .or_else(|| column_text(self, "email"))
            .unwrap_or_else(|| self.auth_id().to_string())
    }

    /// The account identifier authenticators show, typically beneath the display name: the
    /// `email` column, or else the user's key.
    fn passkey_username(&self) -> String {
        column_text(self, "email").unwrap_or_else(|| self.auth_id().to_string())
    }
}

/// `hash_hmac('sha256', "{table}|{key}", $secret)`, in lowercase hex.
fn user_handle(table: &str, key: impl std::fmt::Display, secret: &str) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).expect("HMAC accepts keys of any length");
    mac.update(format!("{table}|{key}").as_bytes());

    hex::encode(mac.finalize().into_bytes())
}

pub(crate) fn user_id<U: PasskeyAuthenticatable>(user: &U) -> laravel::Result<i64> {
    user.auth_id()
        .try_into()
        .map_err(|_| crate::errors::fail("The user key does not fit in the passkeys.user_id column."))
}

/// The model's value of the column `name` as text, or `None` when the model has no such column
/// or it's null.
fn column_text<M: Model>(model: &M, name: &str) -> Option<String> {
    let field = M::META.columns.iter().find(|field| field.name == name)?;

    match (field.value)(model) {
        Value::Text(Some(text)) => Some(Cow::into_owned(text)),
        Value::SmallInteger(Some(number)) => Some(number.to_string()),
        Value::Integer(Some(number)) => Some(number.to_string()),
        Value::BigInteger(Some(number)) => Some(number.to_string()),
        Value::UnsignedInteger(Some(number)) => Some(number.to_string()),
        _ => None,
    }
}
