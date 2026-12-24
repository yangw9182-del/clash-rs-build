use std::{net, sync::Arc};

use crate::Error;

use async_trait::async_trait;
use byteorder::{BigEndian, ByteOrder};
use tokio::sync::RwLock;

mod file_store;
mod filter;
mod mem_store;

pub use file_store::FileStore;
pub use filter::{FilterSet, PatternHit, Stats as FilterStats, day_number};
pub use mem_store::InMemStore;

pub struct Opts {
    pub ipnet: ipnet::IpNet,
    pub skipped_hostnames: Option<Arc<FilterSet>>,
    pub store: Box<dyn Store>,
}

#[async_trait]
pub trait Store: Sync + Send {
    async fn get_by_host(&mut self, host: &str) -> Option<net::IpAddr>;
    async fn get_by_ip(&mut self, ip: net::IpAddr) -> Option<String>;
    async fn put_by_ip(&mut self, ip: net::IpAddr, host: &str);
    async fn del_by_ip(&mut self, ip: net::IpAddr);
    async fn exist(&mut self, ip: net::IpAddr) -> bool;
    async fn copy_to(&self, store: &mut Box<dyn Store>);
    async fn flush(&mut self);
}

pub type ThreadSafeFakeDns = Arc<RwLock<FakeDns>>;

/// Allocatable IPv4 bounds `(min, max)` of the pool served by [`FakeDns`]
/// for `ipnet`.  The network address, the gateway (`network + 1`) and the
/// subnet's directed broadcast address are never handed out, so callers
/// checking "is this a stale allocation" must not treat them as pool
/// members.  Returns `None` when the subnet is too small to hold at least
/// one usable address (`/31` and shorter are rejected).
pub fn pool_bounds(
    ipnet: ipnet::IpNet,
) -> Option<(net::Ipv4Addr, net::Ipv4Addr)> {
    let net::IpAddr::V4(network) = ipnet.network() else {
        return None;
    };
    let host_bits =
        ipnet.max_prefix_len().checked_sub(ipnet.prefix_len())?;
    if host_bits < 2 {
        return None;
    }
    let total = (1u64 << host_bits) - 3;
    let min = u32::from(network) as u64 + 2;
    let max = min + total - 1;
    if max > u32::MAX as u64 {
        return None;
    }
    Some((
        net::Ipv4Addr::from(min as u32),
        net::Ipv4Addr::from(max as u32),
    ))
}

/// Whether `ipnet` lies entirely inside the RFC 2544 benchmark range
/// `198.18.0.0/15`.  Only such a pool is guaranteed never to collide with a
/// real destination, so only then can an unmapped address be dropped.
pub fn is_reserved_pool(ipnet: ipnet::IpNet) -> bool {
    let net::IpAddr::V4(_) = ipnet.network() else {
        return false;
    };
    if ipnet.prefix_len() < 15 {
        return false;
    }
    let Ok(reserved) = "198.18.0.0/15".parse::<ipnet::IpNet>() else {
        return false;
    };
    reserved.contains(&ipnet.network())
}

pub struct FakeDns {
    max: u32,
    min: u32,
    #[allow(dead_code)]
    gateway: u32,
    offset: u32,
    skipped_hostnames: Option<Arc<FilterSet>>,
    ipnet: ipnet::IpNet,
    store: Box<dyn Store>,
}

impl FakeDns {
    pub fn new(opt: Opts) -> Result<Self, Error> {
        let Some((min_ip, max_ip)) = pool_bounds(opt.ipnet) else {
            return Err(Error::InvalidConfig(format!(
                "fakeip range {} is not a usable IPv4 subnet",
                opt.ipnet
            )));
        };
        let min = Self::ip_to_uint(&min_ip);
        let max = Self::ip_to_uint(&max_ip);
        let total = max - min + 1;

        Ok(Self {
            max,
            min,
            gateway: min - 1,
            offset: total - 1,
            skipped_hostnames: opt.skipped_hostnames,
            ipnet: opt.ipnet,
            store: opt.store,
        })
    }

    pub async fn lookup(&mut self, host: &str) -> net::IpAddr {
        if let Some(ip) = self.store.get_by_host(host).await {
            return ip;
        }

        // `get` already writes both directions through `put_by_ip`.
        self.get(host).await
    }

    pub async fn reverse_lookup(&mut self, ip: net::IpAddr) -> Option<String> {
        if ip.is_ipv4() {
            self.store.get_by_ip(ip).await
        } else {
            None
        }
    }

    pub async fn flush(&mut self) {
        let pool_size = self.max - self.min + 1;
        self.offset = pool_size - 1;
        self.store.flush().await;
    }

    pub fn should_skip(&self, domain: &str) -> bool {
        self.skipped_hostnames
            .as_ref()
            .is_some_and(|set| set.matches(domain))
    }

    /// Filter corpus sizes plus how many skip decisions matched.  Powers the
    /// `/memory` endpoint so the router can show what the filter really costs.
    ///
    /// Read through `EnhancedResolver`'s own handle rather than through the
    /// `FakeDns` lock: the filter is immutable after construction, so stats
    /// need no await and must not contend with fake-IP allocation.
    #[allow(dead_code)]
    pub fn filter_stats(&self) -> Option<FilterStats> {
        self.skipped_hostnames.as_ref().map(|set| set.stats())
    }

    #[allow(dead_code)]
    pub async fn exist(&mut self, ip: net::IpAddr) -> bool {
        ip.is_ipv4() && self.store.exist(ip).await
    }

    /// Whether `ip` falls inside the fake-IP pool, whether or not a mapping
    /// still exists for it.
    ///
    /// The dispatcher needs both halves separately.  `is_fake_ip` answers
    /// "is this a *live* fake IP", which is the wrong question for a client
    /// that is reusing an address whose mapping has since been evicted: the
    /// address is still inside the pool, so it can never be a real upstream
    /// server, but the reverse lookup will miss.  Dialing such an address
    /// only burns the 10s connect timeout before the client retries.
    ///
    /// The limited broadcast and multicast are excluded, and the bounds come
    /// from [`pool_bounds`]: the network address, gateway and the pool's own
    /// directed broadcast (e.g. `198.18.255.255` for `198.18.0.0/16`) are
    /// never part of the pool.  A broadcast of a sub-network *inside* the
    /// pool (e.g. `198.18.0.255` inside a `/16`) cannot be told apart from a
    /// plain address here and still falls within `min..=max`; dropping it is
    /// still correct, since nothing real lives there.
    pub fn range_contains(&self, ip: net::IpAddr) -> bool {
        let net::IpAddr::V4(v4) = ip else {
            return false;
        };
        if v4.is_broadcast() || v4.is_multicast() {
            return false;
        }
        let v4u = u32::from(v4);
        (self.min..=self.max).contains(&v4u)
    }

    pub async fn is_fake_ip(&mut self, ip: net::IpAddr) -> bool {
        // Only IPs that are both within the fake-IP range *and* have actually
        // been allocated in the store should be treated as fake IPs.  This
        // prevents directed-broadcast addresses (e.g. 198.18.0.255 for the
        // /24 TUN subnet) that fall inside the wider fake-IP /16 range from
        // triggering a failed reverse-lookup in the dispatcher.
        self.range_contains(ip) && self.store.exist(ip).await
    }

    #[allow(dead_code)]
    pub fn gateway(&self) -> net::Ipv4Addr {
        net::Ipv4Addr::from(self.gateway)
    }

    #[allow(dead_code)]
    pub fn ipnet(&self) -> ipnet::IpNet {
        self.ipnet
    }

    #[allow(dead_code)]
    pub async fn copy_from(&mut self, src: &Self) {
        src.store.copy_to(&mut self.store).await;
    }

    fn current_ip(&self) -> net::IpAddr {
        net::IpAddr::V4(net::Ipv4Addr::from(self.min + self.offset))
    }

    async fn get(&mut self, host: &str) -> net::IpAddr {
        let pool_size = self.max - self.min + 1;
        let current = self.offset;

        loop {
            self.offset = (self.offset + 1) % pool_size;
            let ip = self.current_ip();

            if self.offset == current {
                self.offset = (self.offset + 1) % pool_size;
                let ip = self.current_ip();
                self.store.del_by_ip(ip).await;
                break;
            }

            if !self.store.exist(ip).await {
                break;
            }
        }

        let ip = self.current_ip();
        self.store.put_by_ip(ip, host).await;
        ip
    }

    fn ip_to_uint(ip: &net::Ipv4Addr) -> u32 {
        BigEndian::read_u32(&ip.octets())
    }
}

#[cfg(test)]
mod tests {
    use std::{net, sync::Arc};

    use crate::app::dns::fakeip::mem_store::InMemStore;

    use super::{FakeDns, Opts};

    #[tokio::test]
    async fn test_inmem_basic() {
        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let store = Box::new(InMemStore::new(10));
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let first = pool.lookup("foo.com").await;
        let last = pool.lookup("bar.com").await;

        let bar = pool.reverse_lookup(last).await;

        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(
            pool.lookup("foo.com").await,
            net::IpAddr::from([192, 168, 0, 2])
        );
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));
        assert!(bar.is_some());
        assert_eq!(bar, Some("bar.com".into()));
        assert_eq!(pool.gateway(), net::IpAddr::from([192, 168, 0, 1]));
        assert_eq!(pool.ipnet().to_string(), ipnet.to_string());
        assert!(pool.exist(net::IpAddr::from([192, 168, 0, 3])).await);
        assert!(!pool.exist(net::IpAddr::from([192, 168, 0, 4])).await);
        assert!(!pool.exist("::1".parse().unwrap()).await);
    }

    #[tokio::test]
    async fn test_inmem_cycle_used() {
        let store = Box::new(InMemStore::new(10));

        let ipnet = "192.168.0.0/29".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let foo = pool.lookup("foo.com").await;
        let bar = pool.lookup("bar.com").await;

        // Fill all 5 IPs in the /29 pool (min=192.168.0.2, max=192.168.0.6;
        // the directed broadcast .7 is excluded).  foo and bar already use 2,
        // so 3 more are needed to fill the pool.
        for i in 0..3 {
            pool.lookup(&format!("{}.com", i)).await;
        }

        // Pool is now full — baz must recycle foo's IP (oldest entry).
        let baz = pool.lookup("baz.com").await;
        // foo.com's forward mapping was cleaned up by put_by_ip, so the next
        // lookup allocates a fresh IP (bar's recycled IP).
        let next = pool.lookup("foo.com").await;
        assert_eq!(foo, baz);
        assert_eq!(next, bar);
    }

    #[tokio::test]
    async fn test_pool_skip() {
        let store = Box::new(InMemStore::new(10));

        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();
        let filter = super::FilterSet::from_patterns(["example.com"]).unwrap();

        let pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: Some(Arc::new(filter)),
            store,
        })
        .unwrap();

        assert!(pool.should_skip("example.com"));
        assert!(!pool.should_skip("foo.com"));
    }

    #[tokio::test]
    async fn test_pool_max_cache_size() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let first = pool.lookup("foo.com").await;

        pool.lookup("bar.com").await;
        pool.lookup("baz.com").await;
        let next = pool.lookup("foo.com").await;

        assert_ne!(first, next);
    }

    #[tokio::test]
    #[ignore = "copy not implemented"]
    async fn test_pool_clone() {
        let store = Box::new(InMemStore::new(2));

        let ipnet = "192.168.0.0/24".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let first = pool.lookup("foo.com").await;
        let last = pool.lookup("bar.com").await;
        assert_eq!(first, net::IpAddr::from([192, 168, 0, 2]));
        assert_eq!(last, net::IpAddr::from([192, 168, 0, 3]));

        let store = Box::new(InMemStore::new(2));

        let mut new_pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        new_pool.copy_from(&pool).await;

        assert!(new_pool.reverse_lookup(first).await.is_some());
        assert!(new_pool.reverse_lookup(last).await.is_some());
    }

    #[tokio::test]
    async fn test_is_fake_ip_excludes_broadcast_and_unallocated() {
        let store = Box::new(InMemStore::new(10));

        // Use 198.18.0.0/16 (the default fake-ip-range) to mirror the real
        // production setup described in the bug report, where the TUN gateway
        // is 198.18.0.1/24 and its subnet broadcast 198.18.0.255 fell inside
        // the wider /16 fake-ip range.
        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        // Allocate one real fake IP.
        let allocated = pool.lookup("foo.com").await;
        assert!(
            pool.is_fake_ip(allocated).await,
            "allocated IP must be fake"
        );

        // Directed broadcast for the /24 TUN subnet (198.18.0.0/24) – never
        // allocated, yet it falls inside the /16 range.
        let directed_broadcast: net::IpAddr = "198.18.0.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(directed_broadcast).await,
            "directed broadcast must not be treated as a fake IP"
        );

        // Global broadcast must never be a fake IP.
        let global_broadcast: net::IpAddr = "255.255.255.255".parse().unwrap();
        assert!(
            !pool.is_fake_ip(global_broadcast).await,
            "255.255.255.255 must not be a fake IP"
        );

        // A multicast address must never be a fake IP.
        let multicast: net::IpAddr = "224.0.0.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(multicast).await,
            "multicast must not be a fake IP"
        );

        // An IP in the range that was never allocated must not be fake.
        let unallocated: net::IpAddr = "198.18.1.1".parse().unwrap();
        assert!(
            !pool.is_fake_ip(unallocated).await,
            "unallocated in-range IP must not be treated as a fake IP"
        );

        // ...but it IS in range: that is what lets the dispatcher reject a
        // stale/evicted allocation immediately instead of dialing it.
        assert!(pool.range_contains(unallocated));
        assert!(pool.range_contains(allocated));
        // Out-of-range addresses stay ordinary.
        assert!(!pool.range_contains("1.1.1.1".parse().unwrap()));
        // A directed broadcast of a sub-network inside the pool is
        // indistinguishable from a normal address, so it counts as in-range
        // and gets dropped — which is still the right outcome for an address
        // nothing can live at.
        assert!(pool.range_contains(directed_broadcast));
        // The network address, gateway and the pool's own directed broadcast
        // are outside the pool bounds entirely.
        assert!(!pool.range_contains("198.18.0.0".parse().unwrap()));
        assert!(!pool.range_contains("198.18.0.1".parse().unwrap()));
        assert!(!pool.range_contains("198.18.255.255".parse().unwrap()));
        assert!(pool.range_contains("198.18.255.254".parse().unwrap()));
        // Limited broadcast / multicast are not stale allocations.
        assert!(!pool.range_contains(multicast));
        assert!(!pool.range_contains(global_broadcast));
    }

    #[tokio::test]
    async fn test_fake_ip_flush() {
        let store = Box::new(InMemStore::new(10));
        let ipnet = "198.18.0.0/16".parse::<ipnet::IpNet>().unwrap();
        let mut pool = FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store,
        })
        .unwrap();

        let ip1 = pool.lookup("foo.com").await;
        assert!(pool.is_fake_ip(ip1).await);
        assert_eq!(pool.reverse_lookup(ip1).await, Some("foo.com".to_string()));

        pool.flush().await;

        assert!(!pool.is_fake_ip(ip1).await);
        assert_eq!(pool.reverse_lookup(ip1).await, None);

        // After flush, offset resets so lookup allocates from beginning
        let ip2 = pool.lookup("bar.com").await;
        assert_eq!(ip1, ip2);
        assert_eq!(pool.reverse_lookup(ip2).await, Some("bar.com".to_string()));
    }

    #[test]
    fn test_pool_bounds_and_reserved() {
        let bounds = |s: &str| {
            super::pool_bounds(s.parse::<ipnet::IpNet>().unwrap())
        };
        // /24: skip the network (.0), gateway (.1) and directed broadcast
        // (.255); last usable host is .254.
        assert_eq!(
            bounds("192.168.10.0/24"),
            Some((
                "192.168.10.2".parse::<net::Ipv4Addr>().unwrap(),
                "192.168.10.254".parse::<net::Ipv4Addr>().unwrap()
            ))
        );
        // /16: min 198.18.0.2, max 198.18.255.254 (.255.255 is broadcast).
        assert_eq!(
            bounds("198.18.0.0/16"),
            Some((
                "198.18.0.2".parse::<net::Ipv4Addr>().unwrap(),
                "198.18.255.254".parse::<net::Ipv4Addr>().unwrap()
            ))
        );
        // /29: usable .2..=.6 (5 addresses).
        assert_eq!(
            bounds("192.168.0.0/29"),
            Some((
                "192.168.0.2".parse::<net::Ipv4Addr>().unwrap(),
                "192.168.0.6".parse::<net::Ipv4Addr>().unwrap()
            ))
        );
        // /30: only one usable address, .2.
        assert_eq!(
            bounds("192.168.0.0/30"),
            Some((
                "192.168.0.2".parse::<net::Ipv4Addr>().unwrap(),
                "192.168.0.2".parse::<net::Ipv4Addr>().unwrap()
            ))
        );
        // Prefixes with fewer than 2 host bits have no usable pool, and a
        // pool that would cross the end of IPv4 space is rejected.
        assert_eq!(bounds("192.168.0.0/31"), None);
        assert_eq!(bounds("192.168.0.0/32"), None);
        // /0 spans the whole IPv4 space: .0.0.2 .. 255.255.255.254.
        assert_eq!(
            bounds("0.0.0.0/0"),
            Some((
                "0.0.0.2".parse::<net::Ipv4Addr>().unwrap(),
                "255.255.255.254".parse::<net::Ipv4Addr>().unwrap()
            ))
        );
        assert_eq!(bounds("::/64"), None);

        let reserved = |s: &str| {
            super::is_reserved_pool(s.parse::<ipnet::IpNet>().unwrap())
        };
        // RFC 2544 benchmarking space inside 198.18.0.0/15.
        assert!(reserved("198.18.0.1/16"));
        assert!(reserved("198.18.0.0/15"));
        assert!(reserved("198.19.0.0/16"));
        // Outside the reserved block or broader than it.  (198.19.0.0/15
        // normalizes to 198.18.0.0/15, so it is reserved.)
        assert!(reserved("198.19.0.0/15"));
        assert!(!reserved("198.18.0.0/14"));
        assert!(!reserved("10.0.0.0/8"));
        assert!(!reserved("192.168.1.0/24"));
    }

    #[test]
    fn fake_dns_new_rejects_unusable_ranges() {
        for range in ["192.168.0.0/31", "192.168.0.0/32", "2001:db8::/64"] {
            let ipnet = range.parse::<ipnet::IpNet>().unwrap();
            let res = FakeDns::new(Opts {
                ipnet,
                skipped_hostnames: None,
                store: Box::new(InMemStore::new(10)),
            });
            assert!(res.is_err(), "{range} must be rejected");
        }
        // A /30 still has exactly one usable address.
        let ipnet = "192.168.0.0/30".parse::<ipnet::IpNet>().unwrap();
        assert!(FakeDns::new(Opts {
            ipnet,
            skipped_hostnames: None,
            store: Box::new(InMemStore::new(10)),
        })
        .is_ok());
    }
}
