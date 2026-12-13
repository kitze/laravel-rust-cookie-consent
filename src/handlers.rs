use laravel::container::Inject;
use laravel::http::StatusCode;
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use serde::Deserialize;

use crate::service::CookieConsentService;
use crate::types::{ConsentCategories, ConsentState, CookieConsentUpdated};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct UpdateConsentInput {
    /// Optional shortcut: `"accept_all"` or `"reject_all"`.
    #[serde(default)]
    pub preset: Option<String>,
    #[serde(default)]
    pub analytics: Option<bool>,
    #[serde(default)]
    pub marketing: Option<bool>,
    #[serde(default)]
    pub preferences: Option<bool>,
    /// Optional policy version displayed to the visitor when submitting consent. When supplied
    /// and older than the active policy, opt-in acceptances are rejected with `409 Conflict`.
    #[serde(default)]
    pub policy_version: Option<String>,
}

/// `GET /consent` — returns the visitor's resolved [`ConsentState`] as JSON.
pub async fn show(
    consent: Inject<CookieConsentService>,
    request: Request,
) -> laravel::Result<Response> {
    let state = consent.evaluate(&request);
    Ok(Json(state).with_header("cache-control", "private, no-store"))
}

/// `POST /consent` — stores explicit consent preferences in the encrypted cookie, dispatches
/// [`CookieConsentUpdated`], and returns either JSON or an Inertia redirect back.
pub async fn update(
    consent: Inject<CookieConsentService>,
    request: Request,
) -> laravel::Result<Response> {
    if !consent.config().enabled || consent.config().geo_mode_parsed() == crate::GeoMode::Never {
        return Err(laravel::abort(404));
    }

    let body = request.content().ok_or_else(|| {
        laravel::Error::from(InvalidInput::new().with("preset", "Missing consent payload."))
    })?;
    let input: UpdateConsentInput = serde_json::from_slice(body.as_ref()).map_err(|_| {
        laravel::Error::from(InvalidInput::new().with("preset", "Invalid JSON consent payload."))
    })?;

    if input
        .preset
        .as_deref()
        .is_some_and(|s| s.trim().is_empty())
    {
        return Err(InvalidInput::new()
            .with("preset", "Preset must be 'accept_all' or 'reject_all'.")
            .into());
    }

    let preset = input
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let has_preset = preset.is_some();
    let has_categories =
        input.analytics.is_some() || input.marketing.is_some() || input.preferences.is_some();

    if has_preset == has_categories {
        return Err(InvalidInput::new()
            .with(
                "preset",
                "Provide either a preset or explicit categories, not both.",
            )
            .into());
    }

    let categories = match preset {
        Some("accept_all" | "accept") => ConsentCategories::accept_all(),
        Some("reject_all" | "reject" | "necessary_only") => ConsentCategories::necessary_only(),
        Some(_) => {
            return Err(InvalidInput::new()
                .with("preset", "Preset must be 'accept_all' or 'reject_all'.")
                .into());
        }
        None => ConsentCategories {
            necessary: true,
            analytics: input.analytics.unwrap_or(false),
            marketing: input.marketing.unwrap_or(false),
            preferences: input.preferences.unwrap_or(false),
        },
    };

    let prior = consent.evaluate(&request);
    let grants_optional = categories.analytics || categories.marketing || categories.preferences;
    if grants_optional
        && let Some(submitted_version) = input.policy_version.as_deref()
        && submitted_version.trim() != prior.policy_version
    {
        return Ok(Json(serde_json::json!({
            "error": "policy_version_mismatch",
            "message": "Consent policy version is outdated; refresh consent state before accepting.",
            "state": prior,
        }))
        .with_status(StatusCode::CONFLICT)
        .with_header("cache-control", "private, no-store")
        .into_response());
    }

    let now = laravel::now().timestamp().as_second();
    let cookie = consent
        .build_cookie(categories, now)
        .map_err(|err| laravel::Error::msg(format!("Failed to encode consent cookie: {err}")))?;

    if let Err(err) = (CookieConsentUpdated {
        policy_version: prior.policy_version.clone(),
        categories,
        decided: true,
        gpc_active: prior.gpc_active,
        country: prior.country.clone(),
        updated_at: now,
    })
    .dispatch()
    .await
    {
        tracing::error!(
            error = %err,
            "Failed to dispatch CookieConsentUpdated event"
        );
    }

    let next_state = ConsentState {
        decided: true,
        banner_required: false,
        gpc_active: prior.gpc_active,
        policy_version: prior.policy_version,
        categories,
        decided_at: Some(now),
        endpoint: prior.endpoint,
        privacy_url: prior.privacy_url,
        country: prior.country,
    };

    if request.header("x-inertia").is_some() {
        return Ok(Redirect::to(safe_back_target(&request))
            .status(StatusCode::SEE_OTHER)
            .with_cookie(cookie)
            .with_header("cache-control", "private, no-store")
            .into_response());
    }

    Ok(Json(next_state)
        .with_cookie(cookie)
        .with_header("cache-control", "private, no-store")
        .into_response())
}

/// `DELETE /consent` — clears the visitor's consent cookie and dispatches [`CookieConsentUpdated`].
pub async fn destroy(
    consent: Inject<CookieConsentService>,
    request: Request,
) -> laravel::Result<Response> {
    if !consent.config().enabled || consent.config().geo_mode_parsed() == crate::GeoMode::Never {
        return Err(laravel::abort(404));
    }

    let now = laravel::now().timestamp().as_second();
    let next_state = consent.evaluate_undecided(&request);

    if let Err(err) = (CookieConsentUpdated {
        policy_version: next_state.policy_version.clone(),
        categories: next_state.categories,
        decided: false,
        gpc_active: next_state.gpc_active,
        country: next_state.country.clone(),
        updated_at: now,
    })
    .dispatch()
    .await
    {
        tracing::error!(
            error = %err,
            "Failed to dispatch CookieConsentUpdated reset event"
        );
    }

    let removal = consent.removal_cookie();
    if request.header("x-inertia").is_some() {
        return Ok(Redirect::to(safe_back_target(&request))
            .status(StatusCode::SEE_OTHER)
            .without_cookie(removal)
            .with_header("cache-control", "private, no-store")
            .into_response());
    }

    Ok(Json(serde_json::json!({
        "cleared": true,
        "state": next_state,
    }))
    .without_cookie(removal)
    .with_header("cache-control", "private, no-store")
    .into_response())
}

/// Resolves a safe same-origin redirect target from the `Referer` header, falling back to `"/"`.
///
/// Rejects external origins, protocol-relative URLs (`//...`), backslashes, userinfo credentials,
/// and control characters so Inertia redirects can never be abused as open redirects.
fn safe_back_target(request: &Request) -> String {
    let Some(raw) = request.header("referer") else {
        return "/".to_owned();
    };
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return "/".to_owned();
    }

    if trimmed.starts_with('/') {
        return if trimmed.starts_with("//") {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        };
    }

    let Some((ref_scheme, ref_rest)) = trimmed.split_once("://") else {
        return "/".to_owned();
    };
    if !ref_scheme.eq_ignore_ascii_case("http") && !ref_scheme.eq_ignore_ascii_case("https") {
        return "/".to_owned();
    }

    let authority_end = ref_rest.find(['/', '?', '#']).unwrap_or(ref_rest.len());
    let (ref_authority, suffix) = ref_rest.split_at(authority_end);
    if ref_authority.is_empty() || ref_authority.contains('@') {
        return "/".to_owned();
    }

    let origin = request.origin();
    let Some((orig_scheme, orig_authority)) = origin.split_once("://") else {
        return "/".to_owned();
    };

    if !ref_scheme.eq_ignore_ascii_case(orig_scheme)
        || !authorities_match(orig_scheme, orig_authority, ref_authority)
    {
        return "/".to_owned();
    }

    if suffix.is_empty() {
        "/".to_owned()
    } else if suffix.starts_with('/') {
        if suffix.starts_with("//") {
            "/".to_owned()
        } else {
            suffix.to_owned()
        }
    } else if suffix.starts_with('?') {
        format!("/{suffix}")
    } else {
        "/".to_owned()
    }
}

fn authorities_match(scheme: &str, expected: &str, actual: &str) -> bool {
    normalize_default_port(scheme, expected)
        .eq_ignore_ascii_case(normalize_default_port(scheme, actual))
}

fn normalize_default_port<'a>(scheme: &str, authority: &'a str) -> &'a str {
    if scheme.eq_ignore_ascii_case("https") {
        authority.strip_suffix(":443").unwrap_or(authority)
    } else if scheme.eq_ignore_ascii_case("http") {
        authority.strip_suffix(":80").unwrap_or(authority)
    } else {
        authority
    }
}
