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

    // 6. DELETE /consent with the issued cookie returns a removal directive and clears consent.
    let del_resp = app
        .delete("/consent")
        .header("cookie", &set_cookie)
        .await;
    del_resp.assert_ok();
    let del_set_cookie = del_resp
        .header("set-cookie")
        .expect("DELETE must emit removal Set-Cookie header")
        .to_ascii_lowercase();
    assert!(
        del_set_cookie.contains("cookie_consent=")
            && del_set_cookie.contains("path=/")
            && (del_set_cookie.contains("max-age=0") || del_set_cookie.contains("expires=")),
        "expected removal cookie directive, got: {del_set_cookie}"
    );
    events.assert_dispatched_times::<CookieConsentUpdated>(3);

    // Subsequent GET without cookie reflects undecided state under Always mode.
    let after_reset = parse_state(app.get("/consent").await.json());
    assert!(!after_reset.decided);
    assert!(after_reset.banner_required);
    assert_eq!(after_reset.decided_at, None);
    assert_eq!(after_reset.categories, ConsentCategories::necessary_only());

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

const SHARED_APP_KEY: &str = "base64:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

fn create_shared_v1_eu_only() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("APP_KEY", SHARED_APP_KEY),
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "eu_only"),
            ("COOKIE_CONSENT_POLICY_VERSION", "2026-01"),
        ])
        .create()
}

fn create_shared_v2_eu_only() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("APP_KEY", SHARED_APP_KEY),
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "eu_only"),
            ("COOKIE_CONSENT_POLICY_VERSION", "2026-02"),
        ])
        .create()
}

#[test]
fn eu_territories_policy_version_and_path_validation() {
    for territory in ["AX", "GF", "GP", "MF", "MQ", "RE", "YT"] {
        assert!(
            is_eu_eea_country(territory),
            "EU territory {territory} should be classified as EU"
        );
    }
    for non_eu in ["BL", "PF", "PM", "NC", "GL", "FO", "US"] {
        assert!(
            !is_eu_eea_country(non_eu),
            "non-EU territory {non_eu} should not be classified as EU"
        );
    }

    let mut cfg = CookieConsentConfig::default();
    cfg.policy_version = "".into();
    assert!(cfg.validate_policy_version().is_err());
    cfg.policy_version = "   ".into();
    assert!(cfg.validate_policy_version().is_err());
    cfg.policy_version = "x".repeat(32);
    assert!(cfg.validate_policy_version().is_ok());
    cfg.policy_version = "x".repeat(33);
    assert!(cfg.validate_policy_version().is_err());

    cfg.path = "/consent?source=banner".into();
    assert!(cfg.normalized_path().is_err());
    cfg.path = "/consent#top".into();
    assert!(cfg.normalized_path().is_err());
}

#[laravel::test(app = create_v2_policy)]
async fn rejects_stale_policy_acceptance_and_empty_or_contradictory_inputs(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();

    // Stale policyVersion acceptance returns 409 Conflict with no consent cookie or event.
    let stale_accept = app
        .post("/consent")
        .json(json!({ "preset": "accept_all", "policyVersion": "2026-01" }))
        .await;
    stale_accept.assert_status(409);
    assert!(
        !stale_accept
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.starts_with("cookie_consent=")),
        "stale acceptance must not set cookie_consent"
    );
    events.assert_not_dispatched::<CookieConsentUpdated>();

    // Refusal with an older policyVersion remains allowed.
    let stale_reject = app
        .post("/consent")
        .json(json!({ "preset": "reject_all", "policyVersion": "2026-01" }))
        .await;
    stale_reject.assert_ok();
    assert!(
        stale_reject
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .any(|v| v.starts_with("cookie_consent=")),
        "stale refusal must still set cookie_consent"
    );
    events.assert_dispatched_times::<CookieConsentUpdated>(1);

    // Empty, misspelled, null-only, blank preset, and contradictory inputs all return 422.
    for bad in [
        json!({}),
        json!({ "analitics": true }),
        json!({ "analytics": null }),
        json!({ "preset": "   " }),
        json!({ "preset": "accept_all", "marketing": false }),
    ] {
        let resp = app.post("/consent").json(bad.clone()).await;
        resp.assert_unprocessable();
        assert!(
            !resp
                .headers()
                .get_all("set-cookie")
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.starts_with("cookie_consent=")),
            "bad payload {bad} must not set cookie_consent"
        );
    }
    events.assert_dispatched_times::<CookieConsentUpdated>(1);

    Ok(())
}

#[tokio::test]
async fn real_policy_bump_never_reverses_non_eu_rejection_to_accept_all() -> laravel::Result<()> {
    let app_v1 = create_shared_v1_eu_only();
    let reject_resp = app_v1
        .post("/consent")
        .header("cf-ipcountry", "US")
        .json(json!({ "preset": "reject_all", "policyVersion": "2026-01" }))
        .await;
    reject_resp.assert_ok();
    let v1_cookie = reject_resp
        .header("set-cookie")
        .expect("v1 consent cookie")
        .split(';')
        .next()
        .unwrap()
        .to_owned();

    // Verify v1 recognizes the genuine encrypted cookie as decided rejection.
    let v1_state = parse_state(
        app_v1
            .get("/consent")
            .header("cf-ipcountry", "US")
            .header("cookie", &v1_cookie)
            .await
            .json(),
    );
    assert!(v1_state.decided);
    assert_eq!(v1_state.categories, ConsentCategories::necessary_only());

    // Submit the exact same genuine v1 cookie to v2 app for a US visitor without GPC.
    let app_v2 = create_shared_v2_eu_only();
    let v2_state = parse_state(
        app_v2
            .get("/consent")
            .header("cf-ipcountry", "US")
            .header("cookie", &v1_cookie)
            .await
            .json(),
    );
    assert!(!v2_state.decided);
    assert!(v2_state.banner_required);
    assert_eq!(v2_state.policy_version, "2026-02");
    assert_eq!(v2_state.categories, ConsentCategories::necessary_only());

    Ok(())
}

fn create_geo_never() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "never"),
            ("COOKIE_CONSENT_DEFAULT_ANALYTICS", "true"),
        ])
        .create()
}

#[laravel::test(app = create_geo_never)]
async fn geo_mode_never_rejects_updates_and_resets_consistently(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();

    let state = parse_state(app.get("/consent").await.json());
    assert!(!state.decided);
    assert!(!state.banner_required);
    assert!(state.allows_analytics());

    app.post("/consent")
        .json(json!({ "preset": "reject_all" }))
        .await
        .assert_status(404);
    app.delete("/consent").await.assert_status(404);
    events.assert_not_dispatched::<CookieConsentUpdated>();

    Ok(())
}

fn create_disabled_with_custom_route() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_routing(|routing, _| {
            routing.routes(|route| {
                route.get("/consent", || async { "custom-app-route" });
            });
        })
        .with_envs([("COOKIE_CONSENT_ENABLED", "false")])
        .create()
}

#[laravel::test(app = create_disabled_with_custom_route)]
async fn disabled_switch_skips_route_registration_while_keeping_service(
    app: Application,
) -> laravel::Result<()> {
    let resp = app.get("/consent").await;
    resp.assert_ok();
    assert_eq!(resp.text(), "custom-app-route");

    let svc = app.resolve::<CookieConsentService>().await;
    assert!(!svc.config().enabled);
    Ok(())
}

fn create_gpc_unhonored() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "eu_only"),
            ("COOKIE_CONSENT_HONOR_GPC", "false"),
        ])
        .create()
}

#[laravel::test(app = create_gpc_unhonored)]
async fn reports_gpc_signal_presence_separately_from_enforcement(
    app: Application,
) -> laravel::Result<()> {
    let resp = app
        .get("/consent")
        .header("cf-ipcountry", "US")
        .header("sec-gpc", "1")
        .await;
    resp.assert_ok();
    let state = parse_state(resp.json());
    assert!(state.gpc_active);
    assert!(state.allows_analytics());
    assert!(state.allows_marketing());
    Ok(())
}

fn create_invalid_policy_version_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_envs([("COOKIE_CONSENT_POLICY_VERSION", "   ")])
        .create()
}

#[laravel::test(app = create_invalid_policy_version_app)]
async fn invalid_policy_version_fails_singleton_resolution(
    _app: Application,
) -> laravel::Result<()> {
    let err = laravel::container::resolve::<CookieConsentService>()
        .await
        .expect_err("blank policy version must fail singleton resolution");
    assert!(err.to_string().contains("COOKIE_CONSENT_POLICY_VERSION"));
    Ok(())
}

#[laravel::test(app = create_eu_only)]
async fn reset_event_and_response_match_post_reset_effective_state(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake();

    // Non-EU visitor without GPC: resetting returns effective state accept_all.
    let del_us = app.delete("/consent").header("cf-ipcountry", "US").await;
    del_us.assert_ok();
    let body = del_us.json();
    assert_eq!(body["cleared"], json!(true));
    let reset_state: ConsentState = serde_json::from_value(body["state"].clone()).unwrap();
    assert_eq!(reset_state.categories, ConsentCategories::accept_all());
    events.assert_dispatched_where::<CookieConsentUpdated>(|e| {
        !e.decided && e.categories == ConsentCategories::accept_all()
    });

    // Non-EU visitor WITH GPC: resetting returns necessary_only.
    let del_gpc = app
        .delete("/consent")
        .header("cf-ipcountry", "US")
        .header("sec-gpc", "1")
        .await;
    del_gpc.assert_ok();
    let gpc_state: ConsentState = serde_json::from_value(del_gpc.json()["state"].clone()).unwrap();
    assert_eq!(gpc_state.categories, ConsentCategories::necessary_only());

    // EU territory AX requires banner and denies optional categories.
    let ax_state = parse_state(app.get("/consent").header("cf-ipcountry", "AX").await.json());
    assert!(ax_state.banner_required);
    assert_eq!(ax_state.categories, ConsentCategories::necessary_only());

    Ok(())
}

fn create_failing_listener_app() -> Application {
    Application::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_providers(|providers| {
            providers.add(CookieConsentServiceProvider);
        })
        .with_events(|events, _| {
            events.listen(|_e: laravel::event::Event<CookieConsentUpdated>| async {
                Err::<(), laravel::Error>(laravel::Error::msg("audit database unavailable"))
            });
        })
        .with_envs([
            ("COOKIE_CONSENT_ENABLED", "true"),
            ("COOKIE_CONSENT_GEO_MODE", "always"),
        ])
        .create()
}

#[laravel::test(app = create_failing_listener_app)]
async fn listener_failure_does_not_block_consent_update_or_reset_delivery(
    app: Application,
) -> laravel::Result<()> {
    let update_resp = app
        .post("/consent")
        .json(json!({ "preset": "reject_all" }))
        .await;
    update_resp.assert_ok();
    assert!(update_resp.header("set-cookie").is_some());

    let del_resp = app.delete("/consent").await;
    del_resp.assert_ok();
    assert!(del_resp.header("set-cookie").is_some());

    Ok(())
}
