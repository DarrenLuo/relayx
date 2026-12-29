pub fn session_cookie(response: &reqwest::Response, secure: bool) -> String {
    let header = response.headers()["set-cookie"].to_str().unwrap();
    let (cookie, attributes) = header.split_once(';').unwrap();
    assert!(!cookie.strip_prefix("relayx_session=").unwrap().is_empty());
    assert_eq!(
        attributes,
        if secure {
            " HttpOnly; SameSite=Strict; Path=/api/v5; Secure"
        } else {
            " HttpOnly; SameSite=Strict; Path=/api/v5"
        }
    );
    cookie.to_owned()
}
