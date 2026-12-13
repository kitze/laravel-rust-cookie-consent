use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::cookie::{Cookie, SameSite};
use laravel::http::Request;
use laravel::time::ToSpan;

use crate::config::{CookieConsentConfig, DEFAULT_CONSENT_PATH, GeoMode, is_eu_eea_country};
use crate::types::{ConsentCategories, ConsentState, StoredConsent};

const MAX_DECODED_CONSENT_BYTES: usize = 1024;
/// Maximum unpadded base64url length representing `MAX_DECODED_CONSENT_BYTES` bytes:
/// `ceil(1024 * 4 / 3) = 1366`.
const MAX_ENCODED_CONSENT_BYTES: usize = 1366;

/// Sorted list of all 249 officially assigned ISO 3166-1 alpha-2 country codes.
/// Any sentinel or unrecognized value (e.g. `"XX"`, `"ZZ"`, `"T1"`, `"EU"`) is rejected
/// so `eu_only` mode fails closed to requiring explicit opt-in.
const ISO_3166_ALPHA2_COUNTRIES: &[&str] = &[
    "AD", "AE", "AF", "AG", "AI", "AL", "AM", "AO", "AQ", "AR", "AS", "AT", "AU", "AW", "AX", "AZ",
    "BA", "BB", "BD", "BE", "BF", "BG", "BH", "BI", "BJ", "BL", "BM", "BN", "BO", "BQ", "BR", "BS",
    "BT", "BV", "BW", "BY", "BZ", "CA", "CC", "CD", "CF", "CG", "CH", "CI", "CK", "CL", "CM", "CN",
    "CO", "CR", "CU", "CV", "CW", "CX", "CY", "CZ", "DE", "DJ", "DK", "DM", "DO", "DZ", "EC", "EE",
    "EG", "EH", "ER", "ES", "ET", "FI", "FJ", "FK", "FM", "FO", "FR", "GA", "GB", "GD", "GE", "GF",
    "GG", "GH", "GI", "GL", "GM", "GN", "GP", "GQ", "GR", "GS", "GT", "GU", "GW", "GY", "HK", "HM",
    "HN", "HR", "HT", "HU", "ID", "IE", "IL", "IM", "IN", "IO", "IQ", "IR", "IS", "IT", "JE", "JM",
    "JO", "JP", "KE", "KG", "KH", "KI", "KM", "KN", "KP", "KR", "KW", "KY", "KZ", "LA", "LB", "LC",
    "LI", "LK", "LR", "LS", "LT", "LU", "LV", "LY", "MA", "MC", "MD", "ME", "MF", "MG", "MH", "MK",
    "ML", "MM", "MN", "MO", "MP", "MQ", "MR", "MS", "MT", "MU", "MV", "MW", "MX", "MY", "MZ", "NA",
    "NC", "NE", "NF", "NG", "NI", "NL", "NO", "NP", "NR", "NU", "NZ", "OM", "PA", "PE", "PF", "PG",
    "PH", "PK", "PL", "PM", "PN", "PR", "PS", "PT", "PW", "PY", "QA", "RE", "RO", "RS", "RU", "RW",
    "SA", "SB", "SC", "SD", "SE", "SG", "SH", "SI", "SJ", "SK", "SL", "SM", "SN", "SO", "SR", "SS",
    "ST", "SV", "SX", "SY", "SZ", "TC", "TD", "TF", "TG", "TH", "TJ", "TK", "TL", "TM", "TN", "TO",
    "TR", "TT", "TV", "TW", "TZ", "UA", "UG", "UM", "US", "UY", "UZ", "VA", "VC", "VE", "VG", "VI",
    "VN", "VU", "WF", "WS", "YE", "YT", "ZA", "ZM", "ZW",
];

/// Encodes [`StoredConsent`] into a compact URL-safe base64 cookie value.
pub fn encode_consent_cookie(payload: &StoredConsent) -> Result<String, serde_json::Error> {
    let json = serde_json::to_vec(payload)?;
    Ok(URL_SAFE_NO_PAD.encode(json))
}

/// Decodes a compact URL-safe base64 consent cookie value, returning `None` if malformed or oversized.
#[must_use]
pub fn decode_consent_cookie(raw: &str) -> Option<StoredConsent> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > MAX_ENCODED_CONSENT_BYTES {
        return None;
    }
    let bytes = URL_SAFE_NO_PAD.decode(trimmed).ok()?;
    if bytes.len() > MAX_DECODED_CONSENT_BYTES {
        return None;
    }
    serde_json::from_slice(&bytes).ok()
}

/// Stateless service resolving cookie consent from incoming requests and creating consent cookies.
#[derive(Debug, Clone)]
pub struct CookieConsentService {
    config: CookieConsentConfig,
}

impl CookieConsentService {
    #[must_use]
    pub fn new(config: CookieConsentConfig) -> Self {
        Self { config }
    }

    #[must_use]
    pub fn config(&self) -> &CookieConsentConfig {
        &self.config
    }

    /// Resolves the effective [`ConsentState`] for `request`, evaluating:
    /// 1. Existing decrypted consent cookie (must match `COOKIE_CONSENT_POLICY_VERSION`; a valid
    ///    cookie from an older policy version re-prompts with optional categories denied rather
    ///    than silently falling back to non-EU auto-acceptance).
    /// 2. `Sec-GPC: 1` Global Privacy Control header (when `COOKIE_CONSENT_HONOR_GPC=true`).
    /// 3. Geo targeting mode (`always`, `eu_only` via `COOKIE_CONSENT_COUNTRY_HEADER`, or `never`).
    #[must_use]
    pub fn evaluate(&self, request: &Request) -> ConsentState {
        let valid_policy = self.config.validate_policy_version().ok();
        let policy_version = valid_policy
            .unwrap_or(crate::config::DEFAULT_POLICY_VERSION)
            .to_owned();
        let endpoint = self
            .config
            .normalized_path()
            .unwrap_or_else(|_| DEFAULT_CONSENT_PATH.to_owned());
        let privacy_url = self.config.normalized_privacy_url().to_owned();
        let gpc_active = has_gpc_signal(request);
        let enforce_gpc = self.config.honor_gpc && gpc_active;
        let country = extract_country(request, self.config.normalized_country_header());

        if !self.config.enabled || self.config.geo_mode_parsed() == GeoMode::Never {
            return self.build_disabled_or_never_state(
                policy_version,
                endpoint,
                privacy_url,
                gpc_active,
                enforce_gpc,
                country,
            );
        }

        // Check existing consent cookie; distinguish current-version decisions from outdated
        // decisions so a policy bump never silently converts an explicit refusal into `accept_all`.
        if let Some(raw_cookie) = request.cookie(self.config.normalized_cookie_name())
            && let Some(stored) = decode_consent_cookie(&raw_cookie)
        {
            if valid_policy.is_some_and(|v| stored.v == v) {
                return ConsentState {
                    decided: true,
                    banner_required: false,
                    gpc_active,
                    policy_version,
                    categories: ConsentCategories {
                        necessary: true,
                        analytics: stored.a,
                        marketing: stored.m,
                        preferences: stored.p,
                    },
                    decided_at: Some(stored.ts),
                    endpoint,
                    privacy_url,
                    country,
                };
            }

            return ConsentState {
                decided: false,
                banner_required: true,
                gpc_active,
                policy_version,
                categories: ConsentCategories::necessary_only(),
                decided_at: None,
                endpoint,
                privacy_url,
                country,
            };
        }

        self.build_undecided_state(
            policy_version,
            endpoint,
            privacy_url,
            gpc_active,
            enforce_gpc,
            country,
        )
    }

    /// Resolves the effective undecided [`ConsentState`] for `request`, ignoring any existing
    /// consent cookie (used to report accurate post-reset state on `DELETE /consent`).
    #[must_use]
    pub fn evaluate_undecided(&self, request: &Request) -> ConsentState {
        let policy_version = self.config.normalized_policy_version().to_owned();
        let endpoint = self
            .config
            .normalized_path()
            .unwrap_or_else(|_| DEFAULT_CONSENT_PATH.to_owned());
        let privacy_url = self.config.normalized_privacy_url().to_owned();
        let gpc_active = has_gpc_signal(request);
        let enforce_gpc = self.config.honor_gpc && gpc_active;
        let country = extract_country(request, self.config.normalized_country_header());

        if !self.config.enabled || self.config.geo_mode_parsed() == GeoMode::Never {
            return self.build_disabled_or_never_state(
                policy_version,
                endpoint,
                privacy_url,
                gpc_active,
                enforce_gpc,
                country,
            );
        }

        self.build_undecided_state(
            policy_version,
            endpoint,
            privacy_url,
            gpc_active,
            enforce_gpc,
            country,
        )
    }

    fn build_disabled_or_never_state(
        &self,
        policy_version: String,
        endpoint: String,
        privacy_url: String,
        gpc_active: bool,
        enforce_gpc: bool,
        country: Option<String>,
    ) -> ConsentState {
        let categories = if enforce_gpc {
            ConsentCategories::necessary_only()
        } else {
            ConsentCategories {
                necessary: true,
                analytics: self.config.default_analytics,
                marketing: self.config.default_marketing,
                preferences: self.config.default_preferences,
            }
        };
        ConsentState {
            decided: false,
            banner_required: false,
            gpc_active,
            policy_version,
            categories,
            decided_at: None,
            endpoint,
            privacy_url,
            country,
        }
    }

    fn build_undecided_state(
        &self,
        policy_version: String,
        endpoint: String,
        privacy_url: String,
        gpc_active: bool,
        enforce_gpc: bool,
        country: Option<String>,
    ) -> ConsentState {
        let requires_opt_in = match self.config.geo_mode_parsed() {
            GeoMode::Always => true,
            GeoMode::EuOnly => match country.as_deref() {
                Some(code) => is_eu_eea_country(code),
                // Missing or unknown country header fails closed to requiring opt-in.
                None => true,
            },
            GeoMode::Never => false,
        };

        if requires_opt_in {
            ConsentState {
                decided: false,
                banner_required: true,
                gpc_active,
                policy_version,
                categories: ConsentCategories::necessary_only(),
                decided_at: None,
                endpoint,
                privacy_url,
                country,
            }
        } else {
            // Non-EU visitor in `eu_only` mode: no banner needed, unless GPC denies tracking.
            let categories = if enforce_gpc {
                ConsentCategories::necessary_only()
            } else {
                ConsentCategories::accept_all()
            };
            ConsentState {
                decided: false,
                banner_required: false,
                gpc_active,
                policy_version,
                categories,
                decided_at: None,
                endpoint,
                privacy_url,
                country,
            }
        }
    }

    /// Builds the HTTP `Set-Cookie` value storing `categories` for the configured policy version.
    pub fn build_cookie(
        &self,
        categories: ConsentCategories,
        decided_at: i64,
    ) -> Result<Cookie, serde_json::Error> {
        let payload = StoredConsent {
            v: self.config.normalized_policy_version().to_owned(),
            a: categories.analytics,
            m: categories.marketing,
            p: categories.preferences,
            ts: decided_at,
        };
        let encoded = encode_consent_cookie(&payload)?;
        let days = self.config.clamped_max_age_days();

        // Leave `Secure` unset so Laravel's cookie defaults apply `SESSION_SECURE_COOKIE` /
        // `APP_URL` cleanly and `build_cookie` remains safe to call outside an app context.
        Ok(Cookie::new(self.config.normalized_cookie_name(), encoded)
            .path("/")
            .max_age(days.days())
            .same_site(SameSite::Lax)
            .http_only(true))
    }

    /// Builds a cookie removal directive to reset consent cleanly (pass to `without_cookie`).
    pub fn removal_cookie(&self) -> Cookie {
        Cookie::new(self.config.normalized_cookie_name(), "").path("/")
    }
}

fn has_gpc_signal(request: &Request) -> bool {
    request
        .header("sec-gpc")
        .is_some_and(|v| v.trim() == "1" || v.trim().eq_ignore_ascii_case("true"))
}

fn extract_country(request: &Request, header_name: &str) -> Option<String> {
    let raw = request.header(header_name)?.trim().to_ascii_uppercase();
    if ISO_3166_ALPHA2_COUNTRIES
        .binary_search(&raw.as_str())
        .is_ok()
    {
        Some(raw)
    } else {
        None
    }
}
