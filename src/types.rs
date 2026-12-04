use laravel::event::Event;
use serde::{Deserialize, Serialize};

/// Standardized GDPR/ePrivacy consent categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentCategory {
    Necessary,
    Analytics,
    Marketing,
    Preferences,
}

/// Per-category consent permissions (`necessary` is always `true`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentCategories {
    pub necessary: bool,
    pub analytics: bool,
    pub marketing: bool,
    pub preferences: bool,
}

impl ConsentCategories {
    #[must_use]
    pub const fn necessary_only() -> Self {
        Self {
            necessary: true,
            analytics: false,
            marketing: false,
            preferences: false,
        }
    }

    #[must_use]
    pub const fn accept_all() -> Self {
        Self {
            necessary: true,
            analytics: true,
            marketing: true,
            preferences: true,
        }
    }

    #[must_use]
    pub const fn allows(self, category: ConsentCategory) -> bool {
        match category {
            ConsentCategory::Necessary => true,
            ConsentCategory::Analytics => self.analytics,
            ConsentCategory::Marketing => self.marketing,
            ConsentCategory::Preferences => self.preferences,
        }
    }
}

/// Compact payload serialized inside the Laravel-encrypted consent cookie.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredConsent {
    pub v: String,
    pub a: bool,
    pub m: bool,
    pub p: bool,
    pub ts: i64,
}

/// Resolved consent state for the current HTTP request, ready for both server-side gating
/// (PostHog, Affonso, templates) and Inertia shared props.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentState {
    /// Whether the visitor has recorded an explicit choice for the current `policy_version`.
    pub decided: bool,
    /// Whether the frontend should display the cookie consent banner.
    pub banner_required: bool,
    /// Whether the visitor's browser sent `Sec-GPC: 1` (Global Privacy Control).
    pub gpc_active: bool,
    /// Active consent policy version string.
    pub policy_version: String,
    /// Effective consent permissions for this request.
    pub categories: ConsentCategories,
    /// Unix timestamp (seconds) when the visitor made their decision, if decided.
    pub decided_at: Option<i64>,
    /// Endpoint path where the frontend submits updates (`POST` / `DELETE`).
    pub endpoint: String,
    /// Privacy policy URL for links inside the banner.
    pub privacy_url: String,
    /// Detected uppercase ISO-3166 country code (if present on the request).
    pub country: Option<String>,
}

impl ConsentState {
    #[must_use]
    pub const fn allows(&self, category: ConsentCategory) -> bool {
        self.categories.allows(category)
    }

    #[must_use]
    pub const fn allows_analytics(&self) -> bool {
        self.categories.analytics
    }

    #[must_use]
    pub const fn allows_marketing(&self) -> bool {
        self.categories.marketing
    }

    #[must_use]
    pub const fn allows_preferences(&self) -> bool {
        self.categories.preferences
    }
}

/// Dispatched whenever a visitor saves or resets their cookie consent preferences.
///
/// Listen to this event to persist an optional compliance audit log (`consent_records`) or
/// reset analytics state.
#[derive(Debug, Clone, Event)]
pub struct CookieConsentUpdated {
    pub policy_version: String,
    pub categories: ConsentCategories,
    pub decided: bool,
    pub gpc_active: bool,
    pub country: Option<String>,
    pub updated_at: i64,
}
