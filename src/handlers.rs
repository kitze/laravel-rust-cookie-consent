use laravel::container::Inject;
use laravel::prelude::*;
use laravel::validation::InvalidInput;
use serde::Deserialize;

use crate::service::CookieConsentService;
use crate::types::{ConsentCategories, ConsentState, CookieConsentUpdated};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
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
    if !consent.config().enabled {
        return Err(laravel::abort(404));
    }

    let body = request.content().ok_or_else(|| {
        laravel::Error::from(InvalidInput::new().with("preset", "Missing consent payload."))
    })?;
    let input: UpdateConsentInput = serde_json::from_slice(body.as_ref()).map_err(|_| {
        laravel::Error::from(InvalidInput::new().with("preset", "Invalid JSON consent payload."))
    })?;

    let categories = match input
        .preset
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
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

    let now = laravel::now().timestamp().as_second();
    let prior = consent.evaluate(&request);
    let cookie = consent
        .build_cookie(categories, now)
        .map_err(|err| laravel::Error::msg(format!("Failed to encode consent cookie: {err}")))?;

    CookieConsentUpdated {
        policy_version: prior.policy_version.clone(),
        categories,
        decided: true,
        gpc_active: prior.gpc_active,
        country: prior.country.clone(),
        updated_at: now,
    }
    .dispatch()
    .await?;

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
        return Ok(Redirect::back()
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
    if !consent.config().enabled {
        return Err(laravel::abort(404));
    }

    let now = laravel::now().timestamp().as_second();
    let prior = consent.evaluate(&request);

    CookieConsentUpdated {
        policy_version: prior.policy_version.clone(),
        categories: ConsentCategories::necessary_only(),
        decided: false,
        gpc_active: prior.gpc_active,
        country: prior.country.clone(),
        updated_at: now,
    }
    .dispatch()
    .await?;

    let removal = consent.removal_cookie();
    if request.header("x-inertia").is_some() {
        return Ok(Redirect::back()
            .without_cookie(removal)
            .with_header("cache-control", "private, no-store")
            .into_response());
    }

    Ok(Json(serde_json::json!({ "cleared": true }))
        .without_cookie(removal)
        .with_header("cache-control", "private, no-store")
        .into_response())
}
