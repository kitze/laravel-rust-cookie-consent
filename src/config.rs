use laravel::config::Section;

pub const DEFAULT_COOKIE_NAME: &str = "cookie_consent";
pub const DEFAULT_POLICY_VERSION: &str = "2026-01";
pub const DEFAULT_CONSENT_PATH: &str = "/consent";
pub const DEFAULT_COUNTRY_HEADER: &str = "cf-ipcountry";
pub const MIN_MAX_AGE_DAYS: i64 = 1;
pub const MAX_MAX_AGE_DAYS: i64 = 730;

/// Controls which visitors are required to opt in via the consent banner.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GeoMode {
    /// Require explicit consent from all visitors (strictest global GDPR stance).
    Always,
    /// Require explicit opt-in from EU/EEA/UK/CH visitors (detected via `country_header`),
    /// while non-EU visitors do not see the banner and default to allowed unless GPC is set.
    EuOnly,
    /// Disable the consent banner completely (categories fall back to configured defaults).
    Never,
}

impl GeoMode {
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim().to_ascii_lowercase().as_str() {
            "eu_only" | "eu" | "eea" => Self::EuOnly,
            "never" | "off" | "disabled" => Self::Never,
            _ => Self::Always,
        }
    }

    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Always => "always",
            Self::EuOnly => "eu_only",
            Self::Never => "never",
        }
    }
}

/// ISO-3166 alpha-2 country codes for EU + EEA + UK + Switzerland + separately coded EU
/// outermost regions/territories (GDPR / ePrivacy scope).
pub const EU_EEA_UK_CH_COUNTRIES: &[&str] = &[
    "AT", "AX", "BE", "BG", "CH", "CY", "CZ", "DE", "DK", "EE", "ES", "FI", "FR", "GB", "GF",
    "GP", "GR", "HR", "HU", "IE", "IS", "IT", "LI", "LT", "LU", "LV", "MF", "MQ", "MT", "NL",
    "NO", "PL", "PT", "RE", "RO", "SE", "SI", "SK", "YT",
];

/// Returns `true` when the two-letter country code falls within EU/EEA/UK/CH GDPR scope.
#[must_use]
pub fn is_eu_eea_country(code: &str) -> bool {
    let normalized = code.trim().to_ascii_uppercase();
    EU_EEA_UK_CH_COUNTRIES.contains(&normalized.as_str())
}

/// Configuration for `laravel-rust-cookie-consent`, discovered automatically by
/// [`crate::CookieConsentServiceProvider`].
#[derive(Debug, Clone, Section)]
#[non_exhaustive]
pub struct CookieConsentConfig {
    /// Master switch for cookie consent evaluation and `/consent` routes (default `true`).
    #[env("COOKIE_CONSENT_ENABLED", default = true)]
    pub enabled: bool,

    /// Name of the Laravel-encrypted consent cookie (default `"cookie_consent"`).
    #[env("COOKIE_CONSENT_COOKIE_NAME", default = "cookie_consent")]
    pub cookie_name: String,

    /// Consent policy version string (e.g. `"2026-01"`). Bumping this automatically re-prompts
    /// visitors who consented under an older policy version.
    #[env("COOKIE_CONSENT_POLICY_VERSION", default = "2026-01")]
    pub policy_version: String,

    /// Cookie lifetime in days (`1..=730`, default `365`).
    #[env("COOKIE_CONSENT_MAX_AGE_DAYS", default = 365)]
    pub max_age_days: i64,

    /// Banner targeting mode: `"always"` (default), `"eu_only"`, or `"never"`.
    #[env("COOKIE_CONSENT_GEO_MODE", default = "always")]
    pub geo_mode: String,

    /// Proxy country header checked in `eu_only` mode (default `"cf-ipcountry"`).
    /// When the header is missing or `"XX"`/`"T1"` in `eu_only` mode, defaults fail-closed to
    /// requiring consent so EU visitors behind stripped headers are never tracked illegally.
    #[env("COOKIE_CONSENT_COUNTRY_HEADER", default = "cf-ipcountry")]
    pub country_header: String,

    /// Mounted web route path for `GET` / `POST` / `DELETE` consent updates (default `"/consent"`).
    #[env("COOKIE_CONSENT_PATH", default = "/consent")]
    pub path: String,

    /// Honor the browser's `Sec-GPC: 1` (Global Privacy Control) header by denying undecided
    /// analytics/marketing even in non-EU regions (default `true`).
    #[env("COOKIE_CONSENT_HONOR_GPC", default = true)]
    pub honor_gpc: bool,

    /// Optional privacy policy URL exposed to your frontend banner via shared props (default `"/privacy"`).
    #[env("COOKIE_CONSENT_PRIVACY_URL", default = "/privacy")]
    pub privacy_url: String,

    /// Default analytics permission when consent is disabled or `geo_mode=never` (default `false`).
    #[env("COOKIE_CONSENT_DEFAULT_ANALYTICS", default = false)]
    pub default_analytics: bool,

    /// Default marketing permission when consent is disabled or `geo_mode=never` (default `false`).
    #[env("COOKIE_CONSENT_DEFAULT_MARKETING", default = false)]
    pub default_marketing: bool,

    /// Default preferences permission when consent is disabled or `geo_mode=never` (default `false`).
    #[env("COOKIE_CONSENT_DEFAULT_PREFERENCES", default = false)]
    pub default_preferences: bool,
}

impl CookieConsentConfig {
    #[must_use]
    pub fn geo_mode_parsed(&self) -> GeoMode {
        GeoMode::parse(&self.geo_mode)
    }

    #[must_use]
    pub fn normalized_cookie_name(&self) -> &str {
        let trimmed = self.cookie_name.trim();
        if !trimmed.is_empty()
            && trimmed.len() <= 64
            && trimmed
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            trimmed
        } else {
            DEFAULT_COOKIE_NAME
        }
    }

    /// Validates `COOKIE_CONSENT_POLICY_VERSION` without silently substituting an older version.
    ///
    /// # Errors
    ///
    /// Returns an error message if the trimmed version is empty, exceeds 32 bytes, or contains
    /// control characters.
    pub fn validate_policy_version(&self) -> Result<&str, String> {
        let trimmed = self.policy_version.trim();
        if trimmed.is_empty() || trimmed.len() > 32 || trimmed.chars().any(char::is_control) {
            return Err(
                "COOKIE_CONSENT_POLICY_VERSION must contain 1..=32 non-control bytes.".to_owned(),
            );
        }
        Ok(trimmed)
    }

    #[must_use]
    pub fn normalized_policy_version(&self) -> &str {
        match self.validate_policy_version() {
            Ok(v) => v,
            Err(_) => DEFAULT_POLICY_VERSION,
        }
    }

    #[must_use]
    pub fn clamped_max_age_days(&self) -> i64 {
        self.max_age_days.clamp(MIN_MAX_AGE_DAYS, MAX_MAX_AGE_DAYS)
    }

    pub fn normalized_path(&self) -> Result<String, String> {
        let trimmed = self.path.trim().trim_end_matches('/');
        if !trimmed.starts_with('/')
            || trimmed.len() < 2
            || trimmed.contains("//")
            || trimmed.contains("..")
            || trimmed.contains(['?', '#'])
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err(format!(
                "Invalid COOKIE_CONSENT_PATH '{trimmed}'; must start with '/' and omit queries/fragments."
            ));
        }
        Ok(trimmed.to_owned())
    }

    #[must_use]
    pub fn normalized_country_header(&self) -> &str {
        let trimmed = self.country_header.trim();
        if trimmed.is_empty() {
            DEFAULT_COUNTRY_HEADER
        } else {
            trimmed
        }
    }

    #[must_use]
    pub fn normalized_privacy_url(&self) -> &str {
        let trimmed = self.privacy_url.trim();
        if trimmed.starts_with('/') || trimmed.starts_with("https://") {
            trimmed
        } else {
            "/privacy"
        }
    }
}
