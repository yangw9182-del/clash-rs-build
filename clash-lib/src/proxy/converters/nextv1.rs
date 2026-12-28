use std::sync::Arc;

use tracing::warn;

use crate::{
    common::tls::{DefaultTlsVerifier, build_tls_client_config},
    config::internal::proxy::{OutboundNextV1, OutboundNextV2},
    proxy::{
        HandlerCommonOptions,
        nextv1::{CaServerVerifier, Endpoint, Handler, HandlerOptions, TlsParams},
    },
};

/// Input for [`build_tls_params`].
pub(super) struct TlsBuildInput<'a> {
    pub name: &'a str,
    pub password: &'a str,
    pub skip_cert_verify: bool,
    pub ca: Option<&'a str>,
    pub certificate: Option<&'a str>,
    pub private_key: Option<&'a str>,
    pub servername: Option<&'a str>,
    pub udp: bool,
    pub padding_min: Option<u16>,
    pub padding_max: Option<u16>,
    pub is_v2: bool,
    pub endpoints: Vec<Endpoint>,
}

fn validate_endpoints(
    name: &str,
    endpoints: &[Endpoint],
) -> Result<(), crate::Error> {
    if endpoints.is_empty() {
        return Err(crate::Error::InvalidConfig(format!(
            "next-v1 outbound '{name}' has no endpoints"
        )));
    }
    for ep in endpoints {
        if ep.server.trim().is_empty() || ep.port == 0 {
            return Err(crate::Error::InvalidConfig(format!(
                "next-v1 outbound '{name}' has an endpoint with an empty server or port 0"
            )));
        }
    }
    Ok(())
}

pub(super) fn build_tls_params(
    input: TlsBuildInput<'_>,
) -> Result<TlsParams, crate::Error> {
    let TlsBuildInput {
        name,
        password,
        skip_cert_verify,
        ca,
        certificate,
        private_key,
        servername,
        udp,
        padding_min,
        padding_max,
        is_v2,
        mut endpoints,
    } = input;

    validate_endpoints(name, &endpoints)?;
    endpoints.sort_by_key(|e| e.priority);

    let pad_min = padding_min.unwrap_or(0);
    let pad_max = padding_max.unwrap_or(64);
    if pad_min > pad_max || pad_max > 0x400 {
        return Err(crate::Error::InvalidConfig(format!(
            "invalid next-v1 padding range for '{name}': min={pad_min} max={pad_max}"
        )));
    }

    // Certificate verification: `skip-cert-verify: true` disables it entirely;
    // otherwise a node-provided `ca` bundle is added to the trust anchors (the
    // chain is still verified, only the hostname is not enforced because
    // endpoints are dialed as IPs without SNI). Without a `ca`, the system
    // roots verify the chain.
    let verifier: Arc<dyn rustls::client::danger::ServerCertVerifier> =
        if skip_cert_verify {
            Arc::new(DefaultTlsVerifier::new(None, true))
        } else if let Some(ca) = ca {
            CaServerVerifier::new(ca).map_err(|e| {
                crate::Error::InvalidConfig(format!(
                    "next-v1 outbound '{name}' has an invalid ca: {e}"
                ))
            })?
        } else {
            Arc::new(DefaultTlsVerifier::new(None, false))
        };
    let mut config = build_tls_client_config(verifier, certificate, private_key)?;
    config.alpn_protocols = vec![b"next-v1".to_vec()];
    // Next-V1 endpoints reject ClientHello messages carrying SNI.
    config.enable_sni = false;
    let tls_connector = tokio_rustls::TlsConnector::from(Arc::new(config));

    // `servername` is only a certificate-verification hint (never sent as SNI).
    // It only makes sense for hostname verification with a non-skipping
    // verifier; CaServerVerifier ignores hostnames, and the default verifier
    // would fail for the IP placeholder, so use it only when a ca is present
    // or when explicitly skipped (no-op there).
    let verify_name = match (servername, ca, skip_cert_verify) {
        (Some(name), _, false) => Some(name.to_owned()),
        _ => None,
    };

    Ok(TlsParams {
        password: password.to_owned(),
        padding_min: pad_min,
        padding_max: pad_max,
        udp,
        is_v2,
        endpoints: Arc::new(endpoints),
        tls_connector: Arc::new(tls_connector),
        last_good: Arc::new(tokio::sync::RwLock::new(None)),
        verify_name,
    })
}

impl TryFrom<OutboundNextV1> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundNextV1) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundNextV1> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundNextV1) -> Result<Self, Self::Error> {
        if s.client_fingerprint.is_some() {
            warn!(
                "next-v1 client-fingerprint is parsed but not applied yet for {}",
                s.common_opts.name
            );
        }
        if s.alpn.is_some() {
            warn!(
                "next-v1 alpn override ignored; next-v1 requires ALPN next-v1 for {}",
                s.common_opts.name
            );
        }
        if s.udp_association_idle_timeout.is_some()
            || s.udp_association_limit.is_some()
        {
            warn!(
                "next-v1 UDP association idle/limit fields are parsed but not applied yet for {}",
                s.common_opts.name
            );
        }
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!("skipping TLS cert verification for {}", s.common_opts.name);
        }
        let tls = build_tls_params(TlsBuildInput {
            name: &s.common_opts.name,
            password: &s.password,
            skip_cert_verify,
            ca: s.ca.as_deref(),
            certificate: s.certificate.as_deref(),
            private_key: s.private_key.as_deref(),
            servername: s.servername.as_deref(),
            udp: s.udp,
            padding_min: s.padding_min,
            padding_max: s.padding_max,
            is_v2: false,
            endpoints: vec![Endpoint {
                server: s.common_opts.server.clone(),
                port: s.common_opts.port,
                priority: 0,
            }],
        })?;
        Ok(Handler::new(HandlerOptions {
            name: s.common_opts.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.common_opts.connect_via.clone(),
                ..Default::default()
            },
            tls,
        }))
    }
}

impl TryFrom<OutboundNextV2> for Handler {
    type Error = crate::Error;

    fn try_from(value: OutboundNextV2) -> Result<Self, Self::Error> {
        (&value).try_into()
    }
}

impl TryFrom<&OutboundNextV2> for Handler {
    type Error = crate::Error;

    fn try_from(s: &OutboundNextV2) -> Result<Self, Self::Error> {
        if s.client_fingerprint.is_some() {
            warn!(
                "next-v2 client-fingerprint is parsed but not applied yet for {}",
                s.name
            );
        }
        if s.alpn.is_some() {
            warn!(
                "next-v2 alpn override ignored; next-v2 requires ALPN next-v1 for {}",
                s.name
            );
        }
        if s.udp_association_idle_timeout.is_some()
            || s.udp_association_limit.is_some()
        {
            warn!(
                "next-v2 UDP association idle/limit fields are parsed but not applied yet for {}",
                s.name
            );
        }
        if s.policy.is_some() {
            warn!(
                "next-v2 policy is parsed but endpoint selection uses priority + sticky last-good for {}",
                s.name
            );
        }
        let skip_cert_verify = s.skip_cert_verify.unwrap_or_default();
        if skip_cert_verify {
            warn!("skipping TLS cert verification for {}", s.name);
        }
        let endpoints: Vec<Endpoint> = s
            .endpoints
            .iter()
            .enumerate()
            .map(|(i, e)| Endpoint {
                server: e.server.clone(),
                port: e.port,
                priority: e.priority.unwrap_or(i as u32),
            })
            .collect();
        let tls = build_tls_params(TlsBuildInput {
            name: &s.name,
            password: &s.password,
            skip_cert_verify,
            ca: s.ca.as_deref(),
            certificate: s.certificate.as_deref(),
            private_key: s.private_key.as_deref(),
            servername: s.servername.as_deref(),
            udp: s.udp,
            padding_min: s.padding_min,
            padding_max: s.padding_max,
            is_v2: true,
            endpoints,
        })?;
        Ok(Handler::new(HandlerOptions {
            name: s.name.to_owned(),
            common_opts: HandlerCommonOptions {
                connector: s.connect_via.clone(),
                ..Default::default()
            },
            tls,
        }))
    }
}
