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

    if rest.is_empty() {
        if touch {
            first.touch().await;
        }
        let proxies = first.proxies().await;
        // Preserve the original de-duplication semantics even for a single
        // provider (a provider's list may repeat a name).  Borrow the names
        // so the check allocates no `String`s; only rebuild the list when a
        // duplicate is actually present, which is the uncommon case.
        if proxies.len() > 1 {
            let mut seen: HashSet<&str> =
                HashSet::with_capacity(proxies.len());
            let has_duplicate =
                proxies.iter().any(|p| !seen.insert(p.name()));
            if has_duplicate {
                seen.clear();
                let mut deduped = Vec::with_capacity(proxies.len());
                for proxy in &proxies {
                    if seen.insert(proxy.name()) {
                        deduped.push(proxy.clone());
                    }
                }
                return deduped;
            }
        }
        return proxies;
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

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::Arc,
    };

    use async_trait::async_trait;
    use erased_serde::Serialize;

    use super::get_proxies_from_providers;
    use crate::{
        app::remote_content_manager::providers::{
            Provider, ProviderType, ProviderVehicleType,
            proxy_provider::{ArcProxyProvider, ProxyProvider},
        },
        proxy::{AnyOutboundHandler, direct},
    };

    struct ListProvider(Vec<AnyOutboundHandler>);

    #[async_trait]
    impl Provider for ListProvider {
        fn name(&self) -> &str {
            "list-provider"
        }
        fn vehicle_type(&self) -> ProviderVehicleType {
            ProviderVehicleType::Compatible
        }
        fn typ(&self) -> ProviderType {
            ProviderType::Proxy
        }
        async fn initialize(&self) -> std::io::Result<()> {
            Ok(())
        }
        async fn update(&self) -> std::io::Result<()> {
            Ok(())
        }
        async fn as_map(
            &self,
        ) -> HashMap<String, Box<dyn Serialize + Send>> {
            HashMap::new()
        }
    }

    #[async_trait]
    impl ProxyProvider for ListProvider {
        async fn proxies(&self) -> Vec<AnyOutboundHandler> {
            self.0.clone()
        }
        async fn touch(&self) {}
        async fn healthcheck(&self) {}
    }

    fn node(name: &str) -> AnyOutboundHandler {
        Arc::new(direct::Handler::new(name))
    }

    fn provider(names: &[&str]) -> ArcProxyProvider {
        Arc::new(ListProvider(
            names.iter().map(|n| node(n)).collect(),
        ))
    }

    #[tokio::test]
    async fn single_provider_dedupes_duplicate_names() {
        let providers = vec![provider(&["a", "b", "a", "c", "b"])];
        let got = get_proxies_from_providers(&providers, false).await;
        let names: Vec<&str> = got.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[tokio::test]
    async fn single_provider_keeps_unique_list() {
        let providers = vec![provider(&["a", "b", "c"])];
        let got = get_proxies_from_providers(&providers, true).await;
        let names: Vec<&str> = got.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[tokio::test]
    async fn multi_provider_dedupes_across_providers() {
        let providers =
            vec![provider(&["a", "b"]), provider(&["b", "c", "c"])];
        let got = get_proxies_from_providers(&providers, false).await;
        let names: Vec<&str> = got.iter().map(|p| p.name()).collect();
        assert_eq!(names, ["a", "b", "c"]);
    }

    #[tokio::test]
    async fn empty_provider_list_returns_empty() {
        let got = get_proxies_from_providers(&vec![], true).await;
        assert!(got.is_empty());
    }
}
