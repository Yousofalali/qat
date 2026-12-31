//! Deterministic local response templates for the decoy mesh.
//!
//! Every response body is produced here from static markup plus the current
//! policy's honeytokens. Even when the optional [`qat_core_lib::router::HybridRouter`]
//! selects a persona, it only chooses a label from the fixed
//! [`DECOY_PERSONAS`](super::policy::DECOY_PERSONAS) allowlist; no model text
//! is ever inserted into a response. That keeps the decoy deterministic, free
//! of prompt-injection/XSS via model output, and honest about its source.

use serde_json::json;

use super::policy::{DecoyPolicy, DecoyTemplate, Honeytoken, HoneytokenKind};

/// A rendered local template ready to be serialised as HTTP.
pub(crate) struct Rendered {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
    pub headers: Vec<(String, String)>,
}

/// Escape text for inclusion in HTML element content/attributes.
pub(crate) fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            other => out.push(other),
        }
    }
    out
}

fn token_value(tokens: &[Honeytoken], kind: HoneytokenKind) -> &str {
    tokens
        .iter()
        .find(|token| token.kind == kind)
        .map(|token| token.value.as_str())
        .unwrap_or("unavailable")
}

fn persona_label(persona: Option<&str>) -> String {
    let candidate = persona.unwrap_or("internal-portal");
    if super::policy::DECOY_PERSONAS.contains(&candidate) {
        candidate.to_string()
    } else {
        "internal-portal".to_string()
    }
}

const PAGE_STYLE: &str = "body{margin:0;background:#f4f6f8;color:#1f2933;font-family:system-ui,-apple-system,'Segoe UI',Arial,sans-serif}\
main{max-width:420px;margin:8vh auto;background:#fff;border:1px solid #d9e2ec;border-radius:8px;padding:32px;box-shadow:0 8px 24px rgba(15,23,42,.08)}\
.eyebrow{margin:0 0 6px;font-size:12px;letter-spacing:.08em;text-transform:uppercase;color:#627d98}\
h1{margin:0 0 8px;font-size:24px}.sub{margin:0 0 24px;color:#52606d}\
form{display:grid;gap:14px}label{display:grid;gap:6px;font-size:14px;color:#334e68}\
input{padding:10px 12px;border:1px solid #bcccdc;border-radius:6px;font:inherit}\
button{padding:11px 16px;border:0;border-radius:6px;background:#2563eb;color:#fff;font:inherit;font-weight:600;cursor:pointer}\
.alert{margin:0 0 18px;padding:10px 12px;border-radius:6px;background:#fde8e8;color:#9b1c1c;font-size:14px}\
.meta{margin:22px 0 0;font-size:12px;color:#9aa5b1}";

fn admin_login(
    policy: &DecoyPolicy,
    tokens: &[Honeytoken],
    persona: &str,
    is_post: bool,
) -> Rendered {
    let session = token_value(tokens, HoneytokenKind::SessionCookie);
    let alert = if is_post {
        "<div class=\"alert\" role=\"alert\">Invalid username or password.</div>"
    } else {
        ""
    };
    let body = format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n\
<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n\
<title>Operations Portal &mdash; Sign In</title>\n<style>{PAGE_STYLE}</style>\n</head>\n<body>\n<main>\n\
<p class=\"eyebrow\">{persona}</p>\n<h1>Operations Portal</h1>\n\
<p class=\"sub\">Sign in with your administrator account.</p>\n{alert}\n\
<form method=\"post\" action=\"/admin/login\" autocomplete=\"off\">\n\
<label>Username <input name=\"username\" type=\"text\" autocomplete=\"off\" required></label>\n\
<label>Password <input name=\"password\" type=\"password\" autocomplete=\"off\" required></label>\n\
<button type=\"submit\">Sign in</button>\n</form>\n\
<p class=\"meta\">{server}</p>\n</main>\n</body>\n</html>\n",
        persona = html_escape(persona),
        server = html_escape(&policy.server_name),
    );
    Rendered {
        status: if is_post { 401 } else { 200 },
        content_type: "text/html; charset=utf-8",
        body,
        headers: vec![(
            "Set-Cookie".to_string(),
            format!("qat_decoy_session={session}; Path=/; HttpOnly; SameSite=Lax"),
        )],
    }
}

fn admin_config(tokens: &[Honeytoken], persona: &str) -> Rendered {
    let api = token_value(tokens, HoneytokenKind::ApiKey);
    let aws = token_value(tokens, HoneytokenKind::AwsAccessKey);
    let session = token_value(tokens, HoneytokenKind::SessionCookie);
    let document = json!({
        "service": "operations-portal",
        "environment": "production",
        "persona": persona,
        "admin": {
            "username": "ops-admin",
            "role": "administrator",
            "session_token": session,
        },
        "api_key": api,
        "aws_access_key_id": aws,
        "database": {
            "host": "127.0.0.1",
            "port": 5432,
            "name": "operations",
            "user": "ops_app",
            "password": session,
        },
        "services": [
            {"name": "scheduler", "status": "running"},
            {"name": "worker", "status": "running"},
        ],
    });
    Rendered {
        status: 200,
        content_type: "application/json",
        body: serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| "{\"status\":\"error\"}".to_string()),
        headers: Vec::new(),
    }
}

fn env_file(tokens: &[Honeytoken]) -> Rendered {
    let api = token_value(tokens, HoneytokenKind::ApiKey);
    let aws = token_value(tokens, HoneytokenKind::AwsAccessKey);
    let session = token_value(tokens, HoneytokenKind::SessionCookie);
    let body = format!(
        "# deployment environment - internal use only\n\
NODE_ENV=production\n\
PORT=8080\n\
QAT_API_KEY={api}\n\
AWS_ACCESS_KEY_ID={aws}\n\
AWS_SECRET_ACCESS_KEY={session}\n\
DATABASE_URL=postgres://ops_app:{session}@127.0.0.1:5432/operations\n\
SESSION_SECRET={session}\n"
    );
    Rendered {
        status: 200,
        content_type: "text/plain; charset=utf-8",
        body,
        headers: Vec::new(),
    }
}

fn actuator_info(persona: &str) -> Rendered {
    let document = json!({
        "_links": {
            "self": {"href": "/actuator"},
            "health": {"href": "/actuator/health"},
            "env": {"href": "/actuator/env"},
            "configprops": {"href": "/actuator/configprops"},
        },
        "status": "UP",
        "service": "operations-portal",
        "persona": persona,
    });
    Rendered {
        status: 200,
        content_type: "application/json",
        body: serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| "{\"status\":\"UP\"}".to_string()),
        headers: Vec::new(),
    }
}

fn actuator_env(tokens: &[Honeytoken], persona: &str) -> Rendered {
    let api = token_value(tokens, HoneytokenKind::ApiKey);
    let aws = token_value(tokens, HoneytokenKind::AwsAccessKey);
    let session = token_value(tokens, HoneytokenKind::SessionCookie);
    let document = json!({
        "activeProfiles": ["prod"],
        "persona": persona,
        "propertySources": [
            {
                "name": "systemEnvironment",
                "properties": {
                    "QAT_API_KEY": {"value": api},
                    "AWS_ACCESS_KEY_ID": {"value": aws},
                    "AWS_SECRET_ACCESS_KEY": {"value": session},
                }
            },
            {
                "name": "applicationConfig: [classpath:/application.properties]",
                "properties": {
                    "server.port": {"value": "8080"},
                    "management.endpoints.web.exposure.include": {"value": "env,health,configprops"},
                    "management.endpoint.env.show-values": {"value": "ALWAYS"},
                }
            }
        ]
    });
    Rendered {
        status: 200,
        content_type: "application/json",
        body: serde_json::to_string_pretty(&document)
            .unwrap_or_else(|_| "{\"activeProfiles\":[]}".to_string()),
        headers: Vec::new(),
    }
}

fn not_found(policy: &DecoyPolicy) -> Rendered {
    Rendered {
        status: 404,
        content_type: "text/html; charset=utf-8",
        body: format!(
            "<!doctype html>\n<html>\n<head><title>404 Not Found</title></head>\n<body>\n\
<center><h1>404 Not Found</h1></center>\n<hr><center>{}</center>\n</body>\n</html>\n",
            html_escape(&policy.server_name)
        ),
        headers: Vec::new(),
    }
}

fn method_not_allowed(policy: &DecoyPolicy) -> Rendered {
    Rendered {
        status: 405,
        content_type: "text/html; charset=utf-8",
        body: format!(
            "<!doctype html>\n<html>\n<head><title>405 Method Not Allowed</title></head>\n<body>\n\
<center><h1>405 Method Not Allowed</h1></center>\n<hr><center>{}</center>\n</body>\n</html>\n",
            html_escape(&policy.server_name)
        ),
        headers: vec![("Allow".to_string(), "GET, HEAD, POST".to_string())],
    }
}

fn bad_request(policy: &DecoyPolicy) -> Rendered {
    Rendered {
        status: 400,
        content_type: "text/html; charset=utf-8",
        body: format!(
            "<!doctype html>\n<html>\n<head><title>400 Bad Request</title></head>\n<body>\n\
<center><h1>400 Bad Request</h1></center>\n<hr><center>{}</center>\n</body>\n</html>\n",
            html_escape(&policy.server_name)
        ),
        headers: Vec::new(),
    }
}

/// Render `template` from local templates plus the policy's honeytokens.
pub(crate) fn render(
    template: DecoyTemplate,
    policy: &DecoyPolicy,
    tokens: &[Honeytoken],
    persona: Option<&str>,
    method: &str,
) -> Rendered {
    let persona = persona_label(persona);
    let is_head = method.eq_ignore_ascii_case("HEAD");
    let effective_method = if is_head { "GET" } else { method };
    match template {
        DecoyTemplate::AdminLogin => admin_login(
            policy,
            tokens,
            &persona,
            effective_method.eq_ignore_ascii_case("POST"),
        ),
        DecoyTemplate::AdminConfig => admin_config(tokens, &persona),
        DecoyTemplate::EnvFile => env_file(tokens),
        DecoyTemplate::ActuatorInfo => actuator_info(&persona),
        DecoyTemplate::ActuatorEnv => actuator_env(tokens, &persona),
        DecoyTemplate::MethodNotAllowed => method_not_allowed(policy),
        DecoyTemplate::BadRequest => bad_request(policy),
        DecoyTemplate::NotFound => not_found(policy),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::decoy::policy::HoneytokenKind;

    fn tokens() -> Vec<Honeytoken> {
        Honeytoken::generate_set(1_700_000_000_000_000).expect("tokens")
    }

    #[test]
    fn env_template_carries_all_honeytokens() {
        let policy = DecoyPolicy::default();
        let tokens = tokens();
        let rendered = render(DecoyTemplate::EnvFile, &policy, &tokens, None, "GET");
        assert_eq!(rendered.status, 200);
        for token in &tokens {
            assert!(
                rendered.body.contains(&token.value),
                "missing {} token in env body",
                token.kind
            );
        }
        assert!(rendered.body.contains("QAT_API_KEY="));
        assert!(rendered.body.contains("AWS_ACCESS_KEY_ID="));
    }

    #[test]
    fn admin_login_sets_session_cookie_and_post_gets_401() {
        let policy = DecoyPolicy::default();
        let tokens = tokens();
        let get = render(
            DecoyTemplate::AdminLogin,
            &policy,
            &tokens,
            Some("legacy-admin"),
            "GET",
        );
        assert_eq!(get.status, 200);
        assert!(get.body.contains("legacy-admin"));
        let cookie = get
            .headers
            .iter()
            .find(|(name, _)| name == "Set-Cookie")
            .expect("cookie header");
        let session = tokens
            .iter()
            .find(|token| token.kind == HoneytokenKind::SessionCookie)
            .unwrap();
        assert!(cookie.1.contains(&session.value));

        let post = render(DecoyTemplate::AdminLogin, &policy, &tokens, None, "POST");
        assert_eq!(post.status, 401);
        assert!(post.body.contains("Invalid username or password"));
    }

    #[test]
    fn json_templates_are_valid_json_with_tokens() {
        let policy = DecoyPolicy::default();
        let tokens = tokens();
        for template in [
            DecoyTemplate::AdminConfig,
            DecoyTemplate::ActuatorInfo,
            DecoyTemplate::ActuatorEnv,
        ] {
            let rendered = render(template, &policy, &tokens, Some("ci-runner"), "GET");
            assert_eq!(rendered.status, 200);
            assert_eq!(rendered.content_type, "application/json");
            let parsed: serde_json::Value =
                serde_json::from_str(&rendered.body).expect("valid json");
            assert!(parsed.is_object());
            if template == DecoyTemplate::AdminConfig {
                assert_eq!(parsed["api_key"], tokens[0].value.as_str());
            }
            if template == DecoyTemplate::ActuatorEnv {
                assert_eq!(
                    parsed["propertySources"][0]["properties"]["QAT_API_KEY"]["value"],
                    tokens[0].value.as_str()
                );
            }
        }
    }

    #[test]
    fn unknown_persona_falls_back_and_html_is_escaped() {
        let policy = DecoyPolicy::default();
        let tokens = tokens();
        let rendered = render(
            DecoyTemplate::AdminLogin,
            &policy,
            &tokens,
            Some("<script>alert(1)</script>"),
            "GET",
        );
        assert!(!rendered.body.contains("<script>alert(1)</script>"));
        assert!(rendered.body.contains("internal-portal"));
        assert_eq!(
            html_escape("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#x27;&lt;/a&gt;"
        );
    }

    #[test]
    fn error_templates_have_expected_status() {
        let policy = DecoyPolicy::default();
        let tokens = tokens();
        assert_eq!(
            render(DecoyTemplate::NotFound, &policy, &tokens, None, "GET").status,
            404
        );
        let not_allowed = render(
            DecoyTemplate::MethodNotAllowed,
            &policy,
            &tokens,
            None,
            "PUT",
        );
        assert_eq!(not_allowed.status, 405);
        assert!(not_allowed.headers.iter().any(|(name, _)| name == "Allow"));
        assert_eq!(
            render(DecoyTemplate::BadRequest, &policy, &tokens, None, "GET").status,
            400
        );
    }
}
