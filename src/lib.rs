#![forbid(unsafe_code)]
//! GDPR / ePrivacy cookie consent engine for Laravel for Rust.
//!
//! Register [`CookieConsentServiceProvider`] in `src/app.rs` to mount `GET` / `POST` / `DELETE`
//! `/consent` inside the `web` middleware group (encrypted cookies + CSRF protection) and inject
//! [`CookieConsentService`] into `HandleInertiaRequests` or route handlers.

pub mod config;
pub mod handlers;
pub mod service;
pub mod types;

use laravel::config::{Config, Env};
use laravel::container::Registrar;
use laravel::foundation::ServiceProvider;

pub use crate::config::{
    CookieConsentConfig, DEFAULT_CONSENT_PATH, DEFAULT_COOKIE_NAME, DEFAULT_COUNTRY_HEADER,
    DEFAULT_POLICY_VERSION, EU_EEA_UK_CH_COUNTRIES, GeoMode, is_eu_eea_country,
};
pub use crate::service::{CookieConsentService, decode_consent_cookie, encode_consent_cookie};
pub use crate::types::{
    ConsentCategories, ConsentCategory, ConsentState, CookieConsentUpdated, StoredConsent,
};

/// Registers [`CookieConsentService`] and mounts `GET`/`POST`/`DELETE` consent web routes.
pub struct CookieConsentServiceProvider;

impl ServiceProvider for CookieConsentServiceProvider {
    fn config(&self, config: &mut Config, env: &Env) {
        config.discover(env!("CARGO_CRATE_NAME"), env);
    }

    fn register(&self, app: &mut Registrar) {
        let cfg = app.config().section::<CookieConsentConfig>().clone();
        app.singleton(async |app| {
            let config = app.config().section::<CookieConsentConfig>().clone();
            config
                .validate_policy_version()
                .map_err(laravel::Error::msg)?;
            Ok(CookieConsentService::new(config))
        });

        if !cfg.enabled {
            return;
        }

        let path = cfg.normalized_path().unwrap_or_else(|err| {
            tracing::warn!(
                error = %err,
                fallback = DEFAULT_CONSENT_PATH,
                "Invalid COOKIE_CONSENT_PATH; falling back to default"
            );
            DEFAULT_CONSENT_PATH.to_owned()
        });
        app.routing().web(move |route| {
            route.get(&path, handlers::show);
            route.post(&path, handlers::update);
            route.delete(&path, handlers::destroy);
        });
    }
}
