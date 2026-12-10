//! The `Passkey` model.

use laravel::model::{Model, model};
use laravel::time::Timestamp;
use serde_json::Value;

use crate::aaguids::Aaguids;

/// A row of the `passkeys` table: a passkey registered by a user.
///
/// `credential` holds the WebAuthn credential record as JSON: the credential's public key, its
/// signature counter, and the authenticator's AAGUID under `aaguid`, as in PHP.
#[model]
pub struct Passkey {
    pub id: i64,
    pub user_id: i64,
    pub name: String,
    /// The credential ID, base64url-encoded without padding.
    pub credential_id: String,
    pub credential: Value,
    pub last_used_at: Option<Timestamp>,
    pub created_at: Option<Timestamp>,
    pub updated_at: Option<Timestamp>,
}

impl Passkey {
    /// The user who owns the passkey: the `user` relation.
    ///
    /// # Errors
    ///
    /// Fails when the database query fails.
    pub async fn user<U: Model<Key: TryFrom<i64>>>(&self) -> laravel::Result<Option<U>> {
        let key = U::Key::try_from(self.user_id)
            .map_err(|_| crate::errors::fail("The passkey's user_id does not fit the user model's key."))?;
        laravel::model::__query::<U>().find(key).await
    }

    /// The authenticator's name, from the AAGUID stored on the credential, such as
    /// `iCloud Keychain`: the `authenticator` attribute.
    pub fn authenticator(&self) -> Option<&'static str> {
        Aaguids::label_for(self.resolved_aaguid()?)
    }

    /// The authenticator's light-mode icon (a `data:` URI): the `authenticator_icon_light`
    /// attribute.
    pub fn authenticator_icon_light(&self) -> Option<&'static str> {
        Aaguids::icon_for(self.resolved_aaguid()?, "light").ok().flatten()
    }

    /// The authenticator's dark-mode icon (a `data:` URI): the `authenticator_icon_dark`
    /// attribute.
    pub fn authenticator_icon_dark(&self) -> Option<&'static str> {
        Aaguids::icon_for(self.resolved_aaguid()?, "dark").ok().flatten()
    }

    /// The AAGUID stored on the credential, ignoring the unknown sentinel.
    pub fn resolved_aaguid(&self) -> Option<&str> {
        self.credential
            .get("aaguid")
            .and_then(Value::as_str)
            .filter(|aaguid| *aaguid != Aaguids::unknown())
    }

    /// The passkey as PHP's `toArray()` serializes it: every column, plus the `authenticator`
    /// name that PHP's model appends. Pass `icons` to append `authenticator_icon_light` and
    /// `authenticator_icon_dark` too, as `$passkey->append([..])` does.
    pub fn to_array(&self, icons: bool) -> Value {
        let mut array = serde_json::to_value(self).unwrap_or_default();

        if let Value::Object(map) = &mut array {
            map.insert("authenticator".to_owned(), self.authenticator().into());

            if icons {
                map.insert(
                    "authenticator_icon_light".to_owned(),
                    self.authenticator_icon_light().into(),
                );
                map.insert(
                    "authenticator_icon_dark".to_owned(),
                    self.authenticator_icon_dark().into(),
                );
            }
        }

        array
    }
}
