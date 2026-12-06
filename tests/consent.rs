use laravel::event;
use laravel::testing::prelude::*;
use laravel_rust_cookie_consent::{
    ConsentCategories, ConsentState, CookieConsentConfig, CookieConsentService,
    CookieConsentServiceProvider, CookieConsentUpdated, decode_consent_cookie, is_eu_eea_country,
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

fn create_proxied_https() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("APP_URL", "http://internal.local"),
            ("SESSION_SECURE_COOKIE", "true"),
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "always"),
        ])
        .create()
}

#[laravel::test(app = create_always)]
async fn inertia_update_and_destroy_use_303_and_reject_external_referer(
    app: Application,
) -> laravel::Result<()> {
    // Same-origin Referer on DELETE /consent must return 303 See Other (never 302) so
    // browsers do not replay DELETE against the referring page.
    let del_same = app
        .delete("/consent")
        .header("x-inertia", "true")
        .header("referer", "http://localhost/posts/42?tab=privacy")
        .await;
    del_same.assert_status(303);
    assert_eq!(del_same.header("location"), Some("/posts/42?tab=privacy"));

    // External Referer on POST /consent and DELETE /consent must fall back to "/".
    for bad_ref in [
        "https://attacker.example/phish",
        "//attacker.example/phish",
        "http://localhost//attacker.example/phish",
        "http://localhost@attacker.example/phish",
        r"http://localhost\attacker.example",
    ] {
        let post_resp = app
            .post("/consent")
            .header("x-inertia", "true")
            .header("referer", bad_ref)
            .json(json!({ "preset": "reject_all" }))
            .await;
        post_resp.assert_status(303);
        assert_eq!(
            post_resp.header("location"),
            Some("/"),
            "POST open-redirect check failed for referer={bad_ref}"
        );

        let del_resp = app
            .delete("/consent")
            .header("x-inertia", "true")
            .header("referer", bad_ref)
            .await;
        del_resp.assert_status(303);
        assert_eq!(
            del_resp.header("location"),
            Some("/"),
            "DELETE open-redirect check failed for referer={bad_ref}"
        );
    }

    Ok(())
}

#[laravel::test(app = create_proxied_https)]
async fn honors_session_secure_cookie_behind_http_app_url(
    app: Application,
) -> laravel::Result<()> {
    let resp = app
        .post("/consent")
        .json(json!({ "preset": "accept_all" }))
        .await;
    resp.assert_ok();
    let set_cookie = resp
        .header("set-cookie")
        .expect("set-cookie header")
        .to_ascii_lowercase();
    assert!(
        set_cookie.contains("; secure"),
        "expected Secure flag from SESSION_SECURE_COOKIE=true, got: {set_cookie}"
    );
    Ok(())
}

#[laravel::test(app = create_eu_only)]
async fn unknown_and_sentinel_country_codes_fail_closed_in_eu_only_mode(
    app: Application,
) -> laravel::Result<()> {
    for code in ["ZZ", "XX", "T1", "EU", "UK", "A1", "QO"] {
        let resp = app.get("/consent").header("cf-ipcountry", code).await;
        resp.assert_ok();
        let state = parse_state(resp.json());
        assert_eq!(state.country, None, "sentinel {code} must not be accepted");
        assert!(
            state.banner_required,
            "sentinel {code} must fail closed and require banner"
        );
        assert!(
            !state.allows_analytics() && !state.allows_marketing(),
            "sentinel {code} must deny tracking before opt-in"
        );
    }
    Ok(())
}

#[test]
fn build_cookie_works_outside_app_context_and_decoder_rejects_oversized_input() {
    let service = CookieConsentService::new(CookieConsentConfig::default());
    let cookie = service
        .build_cookie(ConsentCategories::accept_all(), 1_700_000_000)
        .expect("build_cookie must not panic outside Laravel app context");
    let _ = cookie;

    let huge = "A".repeat(4096);
    assert_eq!(decode_consent_cookie(&huge), None);
    assert_eq!(decode_consent_cookie(""), None);
}
