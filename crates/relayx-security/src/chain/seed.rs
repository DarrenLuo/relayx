//! Default [`AuthnChain`] and [`AuthzChain`] seeders hydrated from [`SecurityConfig`].

use super::{
    AuthnChain, AuthnSource, AuthzChain, AuthzSource, AUTHN_SRC_BUILTIN, AUTHN_SRC_CINFO,
    AUTHN_SRC_HTTP, AUTHN_SRC_JWT, AUTHN_SRC_LDAP, AUTHN_SRC_MONGODB, AUTHN_SRC_MYSQL,
    AUTHN_SRC_POSTGRESQL, AUTHN_SRC_REDIS, AUTHZ_SRC_BUILTIN, AUTHZ_SRC_HTTP, AUTHZ_SRC_JWT,
    AUTHZ_SRC_LDAP, AUTHZ_SRC_MONGODB, AUTHZ_SRC_MYSQL, AUTHZ_SRC_POSTGRESQL,
};
use crate::SecurityConfig;

/// Seed the default [`AuthnChain`] matching configured backends in [`SecurityConfig`].
pub(crate) fn seed_authn_chain(config: &SecurityConfig) -> AuthnChain {
    let mut sources = Vec::new();
    if let Some(cinfo) = &config.cinfo_auth {
        sources.push(AuthnSource {
            id: AUTHN_SRC_CINFO.to_string(),
            mechanism: "cinfo".to_string(),
            backend: "cinfo".to_string(),
            enable: cinfo.enabled,
            config: serde_json::json!({ "rules": cinfo.rules.len() }),
        });
    }
    sources.push(AuthnSource {
        id: AUTHN_SRC_BUILTIN.to_string(),
        mechanism: "password_based".to_string(),
        backend: "built_in_database".to_string(),
        enable: true,
        config: serde_json::json!({ "algorithm": format!("{:?}", config.default_hash_algo) }),
    });
    let has_jwks = config
        .jwks
        .as_ref()
        .and_then(|j| j.jwks_endpoint.as_deref())
        .is_some_and(|u| !u.is_empty());
    if config.jwt_secret.is_some() || has_jwks {
        sources.push(AuthnSource {
            id: AUTHN_SRC_JWT.to_string(),
            mechanism: "jwt".to_string(),
            backend: "jwt".to_string(),
            enable: true,
            config: serde_json::json!({ "jwks": has_jwks }),
        });
    }
    if config.redis_auth.is_some() || config.redis_auth_url.is_some() {
        sources.push(AuthnSource {
            id: AUTHN_SRC_REDIS.to_string(),
            mechanism: "password_based".to_string(),
            backend: "redis".to_string(),
            enable: true,
            config: serde_json::json!({}),
        });
    }
    if let Some(pg) = &config.pg_auth {
        sources.push(AuthnSource {
            id: AUTHN_SRC_POSTGRESQL.to_string(),
            mechanism: "password_based".to_string(),
            backend: "postgresql".to_string(),
            enable: pg.enabled,
            config: serde_json::json!({ "host": pg.host, "port": pg.port, "database": pg.database }),
        });
    }
    if let Some(my) = &config.mysql_auth {
        sources.push(AuthnSource {
            id: AUTHN_SRC_MYSQL.to_string(),
            mechanism: "password_based".to_string(),
            backend: "mysql".to_string(),
            enable: my.enabled,
            config: serde_json::json!({ "host": my.host, "port": my.port, "database": my.database }),
        });
    }
    if let Some(mg) = &config.mongo_auth {
        sources.push(AuthnSource {
            id: AUTHN_SRC_MONGODB.to_string(),
            mechanism: "password_based".to_string(),
            backend: "mongodb".to_string(),
            enable: mg.enabled,
            config: serde_json::json!({ "database": mg.database, "collection": mg.collection }),
        });
    }
    if let Some(ldap) = &config.ldap_auth {
        sources.push(AuthnSource {
            id: AUTHN_SRC_LDAP.to_string(),
            mechanism: "password_based".to_string(),
            backend: "ldap".to_string(),
            enable: ldap.enabled,
            config: serde_json::json!({ "server": ldap.server, "base_dn": ldap.base_dn }),
        });
    }
    if let Some(url) = &config.http_auth_url {
        sources.push(AuthnSource {
            id: AUTHN_SRC_HTTP.to_string(),
            mechanism: "password_based".to_string(),
            backend: "http".to_string(),
            enable: true,
            config: serde_json::json!({ "url": url }),
        });
    }
    AuthnChain::from_sources(sources)
}

/// Seed the default [`AuthzChain`] matching configured AuthZ sources in [`SecurityConfig`].
pub(crate) fn seed_authz_chain(config: &SecurityConfig) -> AuthzChain {
    let mut sources = vec![
        AuthzSource {
            id: AUTHZ_SRC_JWT.to_string(),
            kind: "jwt_acl".to_string(),
            enable: true,
            config: serde_json::json!({}),
        },
        AuthzSource {
            id: AUTHZ_SRC_BUILTIN.to_string(),
            kind: "built_in_database".to_string(),
            enable: true,
            config: serde_json::json!({}),
        },
    ];
    if let Some(pg) = &config.pg_auth {
        if pg.enabled && pg.authz_query.is_some() {
            sources.push(AuthzSource {
                id: AUTHZ_SRC_POSTGRESQL.to_string(),
                kind: "postgresql".to_string(),
                enable: true,
                config: serde_json::json!({ "host": pg.host, "database": pg.database }),
            });
        }
    }
    if let Some(my) = &config.mysql_auth {
        if my.enabled && my.authz_query.is_some() {
            sources.push(AuthzSource {
                id: AUTHZ_SRC_MYSQL.to_string(),
                kind: "mysql".to_string(),
                enable: true,
                config: serde_json::json!({ "host": my.host, "database": my.database }),
            });
        }
    }
    if let Some(mg) = &config.mongo_auth {
        if mg.enabled
            && mg
                .authz_collection
                .as_deref()
                .is_some_and(|c| !c.is_empty())
        {
            sources.push(AuthzSource {
                id: AUTHZ_SRC_MONGODB.to_string(),
                kind: "mongodb".to_string(),
                enable: true,
                config: serde_json::json!({ "database": mg.database, "collection": mg.authz_collection }),
            });
        }
    }
    if let Some(ldap) = &config.ldap_auth {
        if ldap.enabled && ldap.authz_enabled {
            sources.push(AuthzSource {
                id: AUTHZ_SRC_LDAP.to_string(),
                kind: "ldap".to_string(),
                enable: true,
                config: serde_json::json!({ "server": ldap.server, "base_dn": ldap.base_dn }),
            });
        }
    }
    if let Some(url) = &config.http_authz_url {
        sources.push(AuthzSource {
            id: AUTHZ_SRC_HTTP.to_string(),
            kind: "http".to_string(),
            enable: true,
            config: serde_json::json!({ "url": url }),
        });
    }
    AuthzChain::from_sources(sources)
}
