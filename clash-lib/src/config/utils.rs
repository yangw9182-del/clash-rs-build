use serde::Deserialize;

use std::{fmt::Display, str::FromStr};

pub fn deserialize_download_urls<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Urls {
        Single(String),
        List(Vec<String>),
    }
    match Option::<Urls>::deserialize(deserializer)? {
        None => Ok(None),
        Some(Urls::Single(url)) => Ok(Some(vec![url])),
        Some(Urls::List(urls)) if urls.is_empty() => Err(serde::de::Error::custom(
            "geosite-download-url must contain at least one URL",
        )),
        Some(Urls::List(urls)) => Ok(Some(urls)),
    }
}

/// Accepts both the legacy single-string and the mihomo list form for each
/// `nameserver-policy` entry.
pub fn deserialize_nameserver_policy<'de, D>(
    deserializer: D,
) -> Result<std::collections::HashMap<String, Vec<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Servers {
        Single(String),
        List(Vec<String>),
    }

    let raw =
        std::collections::HashMap::<String, Servers>::deserialize(deserializer)?;
    let mut policy = std::collections::HashMap::with_capacity(raw.len());
    for (domain, servers) in raw {
        let list = match servers {
            Servers::Single(server) => vec![server],
            Servers::List(list) => list,
        };
        if list.is_empty() {
            return Err(serde::de::Error::custom(format!(
                "nameserver-policy entry '{domain}' must contain at least one nameserver"
            )));
        }
        policy.insert(domain, list);
    }
    Ok(policy)
}

pub fn deserialize_u64<'de, T, D>(deserializer: D) -> Result<T, D::Error>
where
    D: serde::Deserializer<'de>,
    T: FromStr + serde::Deserialize<'de>,
    <T as FromStr>::Err: Display,
{
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum StringOrNum<T> {
        String(String),
        Num(T),
    }

    match StringOrNum::<T>::deserialize(deserializer)? {
        StringOrNum::String(s) => s.parse().map_err(serde::de::Error::custom),
        StringOrNum::Num(n) => Ok(n),
    }
}
