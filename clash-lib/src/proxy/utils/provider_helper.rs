use crate::{
    app::remote_content_manager::providers::proxy_provider::ArcProxyProvider,
    proxy::AnyOutboundHandler,
};
use std::collections::HashSet;

pub async fn get_proxies_from_providers(
    providers: &Vec<ArcProxyProvider>,
    touch: bool,
) -> Vec<AnyOutboundHandler> {
    let Some((first, rest)) = providers.split_first() else {
        return Vec::new();
    };

    // Fast path: a group built from `proxies:` has exactly one provider, and
    // that provider hands out its own already-unique list.  Cloning the list a
    // second time and re-hashing every node name (one String allocation per
    // node) bought nothing here, and this runs on every connection for every
    // selector hop.
    if rest.is_empty() {
        if touch {
            first.touch().await;
        }
        return first.proxies().await;
    }

    // Multi-provider (GLOBAL, url-test over several providers): dedupe by name
    // while borrowing the names instead of allocating a String per node.
    let mut chunks: Vec<Vec<AnyOutboundHandler>> =
        Vec::with_capacity(providers.len());
    for provider in providers {
        if touch {
            provider.touch().await;
        }
        chunks.push(provider.proxies().await);
    }

    let mut seen: HashSet<&str> = HashSet::new();
    let mut proxies = Vec::new();
    for chunk in &chunks {
        for proxy in chunk {
            if seen.insert(proxy.name()) {
                proxies.push(proxy.clone());
            }
        }
    }
    proxies
}
