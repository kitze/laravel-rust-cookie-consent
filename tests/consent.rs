use laravel::event;
use laravel::testing::prelude::*;
use laravel_rust_cookie_consent::{
    ConsentCategories, ConsentState, CookieConsentServiceProvider, CookieConsentUpdated,
    is_eu_eea_country,
};
use serde_json::json;

fn create_always() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "always"),
            ("COOKIE_CONSENT_POLICY_VERSION", "2026-01"),
        ])
        .create()
}

fn create_eu_only() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "eu_only"),
            ("COOKIE_CONSENT_POLICY_VERSION", "2026-01"),
        ])
        .create()
}

fn create_v2_policy() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "always"),
            ("COOKIE_CONSENT_POLICY_VERSION", "2026-02"),
        ])
        .create()
}

fn parse_state(val: serde_json::Value) -> ConsentState {
    serde_json::from_value(val).expect("valid ConsentState JSON")
}

#[test]
fn eu_eea_country_classification_works() {
    assert!(is_eu_eea_country("DE"));
    assert!(is_eu_eea_country("fr"));
    assert!(is_eu_eea_country("GB"));
    assert!(is_eu_eea_country("CH"));
    assert!(!is_eu_eea_country("US"));
    assert!(!is_eu_eea_country("JP"));
}

#[laravel::test(app = create_always)]
async fn consent_lifecycle_accept_custom_reset_and_event_dispatch(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();

    // 1. Fresh visitor sees bannerRequired=true and all optional categories denied.
    let initial_resp = app.get("/consent").await;
    initial_resp.assert_ok();
    let initial = parse_state(initial_resp.json());
    assert!(!initial.decided);
    assert!(initial.banner_required);
    assert!(initial.categories.necessary);
    assert!(!initial.allows_analytics());
    assert!(!initial.allows_marketing());

    // 2. Accept all sets encrypted cookie and dispatches CookieConsentUpdated.
    let accepted_resp = app
        .post("/consent")
        .json(json!({ "preset": "accept_all" }))
        .await;
    accepted_resp.assert_ok();
    let accepted = parse_state(accepted_resp.json());
    assert!(accepted.decided);
    assert!(!accepted.banner_required);
    assert_eq!(accepted.categories, ConsentCategories::accept_all());
    events.assert_dispatched_times::<CookieConsentUpdated>(1);

    // 3. Subsequent GET with the returned encrypted cookie remembers decision!
    let set_cookie = accepted_resp
        .header("set-cookie")
        .expect("set-cookie header")
        .split(';')
        .next()
        .expect("cookie pair")
        .to_owned();
    let remembered_resp = app
        .get("/consent")
        .header("cookie", &set_cookie)
        .await;
    remembered_resp.assert_ok();
    let remembered = parse_state(remembered_resp.json());
    assert!(remembered.decided);
    assert!(!remembered.banner_required);
    assert!(remembered.allows_analytics());

    // 4. Granular update (analytics only, marketing off).
    let custom_resp = app
        .post("/consent")
        .json(json!({ "analytics": true, "marketing": false, "preferences": true }))
        .await;
    custom_resp.assert_ok();
    let custom = parse_state(custom_resp.json());
    assert!(custom.allows_analytics());
    assert!(!custom.allows_marketing());
    assert!(custom.allows_preferences());

    // 5. Invalid preset returns 422.
    app.post("/consent")
        .json(json!({ "preset": "unknown" }))
        .await
        .assert_unprocessable();

    // 6. DELETE /consent clears cookie and dispatches event.
    app.delete("/consent").await.assert_ok();
    events.assert_dispatched_times::<CookieConsentUpdated>(3);

    Ok(())
}

#[laravel::test(app = create_eu_only)]
async fn eu_only_geo_mode_and_gpc_header_behavior(app: Application) -> laravel::Result<()> {
    // EU visitor (DE) must opt in.
    let de_resp = app.get("/consent").header("cf-ipcountry", "DE").await;
    de_resp.assert_ok();
    let de = parse_state(de_resp.json());
    assert!(de.banner_required);
    assert!(!de.allows_analytics());
    assert_eq!(de.country.as_deref(), Some("DE"));

    // US visitor skips banner and defaults to allowed.
    let us_resp = app.get("/consent").header("cf-ipcountry", "US").await;
    us_resp.assert_ok();
    let us = parse_state(us_resp.json());
    assert!(!us.banner_required);
    assert!(us.allows_analytics());
    assert!(us.allows_marketing());

    // US visitor WITH Sec-GPC: 1 has analytics & marketing denied automatically!
    let us_gpc_resp = app
        .get("/consent")
        .header("cf-ipcountry", "US")
        .header("sec-gpc", "1")
        .await;
    us_gpc_resp.assert_ok();
    let us_gpc = parse_state(us_gpc_resp.json());
    assert!(us_gpc.gpc_active);
    assert!(!us_gpc.banner_required);
    assert!(!us_gpc.allows_analytics());
    assert!(!us_gpc.allows_marketing());

    // Missing country header fails closed (requires opt-in).
    let unknown_resp = app.get("/consent").await;
    unknown_resp.assert_ok();
    let unknown = parse_state(unknown_resp.json());
    assert!(unknown.banner_required);
    assert!(!unknown.allows_analytics());

    Ok(())
}

#[laravel::test(app = create_v2_policy)]
async fn policy_version_bump_invalidates_old_consent(app: Application) -> laravel::Result<()> {
    let resp = app
        .get("/consent")
        .header("cookie", "cookie_consent=stale_unencrypted_or_old")
        .await;
    resp.assert_ok();
    let state = parse_state(resp.json());
    assert!(!state.decided);
    assert!(state.banner_required);
    assert_eq!(state.policy_version, "2026-02");
    Ok(())
}
