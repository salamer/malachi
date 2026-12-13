//! Local integration tests. No subscription, public DNS or provider is contacted.
use crate::dns::DnsEngine;
use crate::{
    Engine,
    addr::{Host, Network, Target},
    config::{self, Mode},
    profile::{Format, inspect},
    rules::{Meta, RuleKind},
    runtime::{self, Runtime},
};
use std::collections::HashMap;
use std::sync::Arc;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
};

struct Temp(std::path::PathBuf);
impl Temp {
    fn new() -> Self {
        let dir =
            std::env::temp_dir().join(format!("malachi-check-{:016x}", rand::random::<u64>()));
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn meta(host: &str) -> Meta {
    Meta {
        network: Network::Tcp,
        source_ip: "127.0.0.1".parse().unwrap(),
        source_port: 7788,
        inbound_port: 7890,
        target: Target::new(Host::parse(host), 443),
        user_agent: String::new(),
    }
}

#[tokio::test]
async fn provider_profile_offline() {
    let text = if let Some(path) = std::env::var_os("MALACHI_SURGE_FIXTURE") {
        std::fs::read_to_string(path).unwrap()
    } else {
        include_str!("../../../../examples/managed.surge.conf").to_string()
    };
    let report = inspect(&text, Format::Surge, false);
    assert!(report.applicable);
    let mut cfg = config::parse_config(&report.yaml.unwrap()).unwrap();
    let tmp = Temp::new();
    let dir = tmp.0.join("rules");
    std::fs::create_dir_all(&dir).unwrap();
    let mut checks = Vec::new();
    // Substitute local fixtures in memory before hydration. Do not persist profile data.
    for (i, (name, p)) in cfg.rule_providers.iter_mut().enumerate() {
        let hostname = format!("fixture-{i}.example");
        let body = if p.domains_only {
            format!(".{hostname}")
        } else {
            format!("DOMAIN-SUFFIX,{hostname}\n")
        };
        p.url = format!("https://example.invalid/{i}");
        std::fs::write(dir.join(crate::provider_cache_name(name, &p.url)), body).unwrap();
        checks.push((name.clone(), hostname, p.policy.clone()));
    }
    std::fs::write(
        dir.join("geoip-cn.txt"),
        "203.0.113.0/24\n203.0.113.16/28\n",
    )
    .unwrap();
    crate::ruleset::hydrate(&mut cfg, &tmp.0).await.unwrap();
    let rt = Runtime::compile(&cfg, &HashMap::new()).unwrap();
    assert_eq!(rt.rule_sets.len(), checks.len());
    let dns = DnsEngine::new(rt.dns.clone(), Arc::default());
    for (name, host, policy) in &checks {
        let req = meta(host);
        let chosen = runtime::choose(&rt, &dns, Mode::Rule, &req).await.unwrap();
        assert_eq!(chosen.policy, policy);
        assert!(chosen.rule.starts_with(&format!("RULE-SET,{name},")));
        let paths = runtime::routes(&rt, chosen.policy, &req.target, Network::Tcp);
        assert!(!paths.is_empty());
        let leaf = paths[0].last().unwrap().as_str();
        assert!(matches!(leaf, "DIRECT" | "REJECT") || rt.proxies.contains_key(leaf));
    }
    if let Some(geo) = rt
        .rules
        .iter()
        .find(|rule| matches!(rule.kind, RuleKind::GeoIp { .. }))
    {
        let cn = runtime::choose(&rt, &dns, Mode::Rule, &meta("203.0.113.222"))
            .await
            .unwrap();
        assert_eq!(cn.rule, geo.text());
    }
    let last = runtime::choose(&rt, &dns, Mode::Rule, &meta("192.0.2.241"))
        .await
        .unwrap();
    assert_eq!(last.rule, rt.rules.last().unwrap().text());
    let mut quic = meta("192.0.2.241");
    quic.network = Network::Udp;
    if rt.rules.iter().any(|r| matches!(r.kind, RuleKind::Quic)) {
        assert_eq!(
            runtime::choose(&rt, &dns, Mode::Rule, &quic)
                .await
                .unwrap()
                .policy,
            "REJECT"
        );
    }
    let mut members = 0;
    for group in cfg
        .groups
        .iter()
        .filter(|g| g.kind == config::GroupKind::Select)
    {
        for member in &group.proxies {
            rt.select(&group.name, member).unwrap();
            let paths = runtime::routes(&rt, &group.name, &quic.target, Network::Tcp);
            assert!(
                paths
                    .first()
                    .is_some_and(|path| path.get(1) == Some(member))
            );
            members += 1;
        }
    }
    println!(
        "offline: nodes={} groups={} providers={} tested_selections={} top_level={}",
        cfg.proxies.len(),
        cfg.groups.len(),
        checks.len(),
        members,
        cfg.rules.len()
    );
}

#[test]
fn surge_dns_group_and_alias_options() {
    for general in [
        "dns-server=192.0.2.1\nencrypted-dns-server=https://resolver.example/dns-query",
        "encrypted-dns-server=https://resolver.example/dns-query\ndns-server=192.0.2.1",
    ] {
        let profile = format!(
            "[General]\n{general}\nproxy-test-url=http://test.example/204\nuse-local-host-item-for-proxy=true\n[Host]\nnode.example=alias.example\nalias.example=192.0.2.10\n[Proxy]\nA=anytls,node.example,443,password=secret\n[Proxy Group]\nAuto=url-test,A,DIRECT,interval=99,tolerance=120\nBackup=fallback,A,DIRECT,url=https://probe.example\nBalance=load-balance,A,DIRECT\n[Rule]\nRULE-SET,https://example.invalid/foo.list?token=do-not-log,Backup,no-resolve,update-interval=3600\nDEST-PORT,80,Auto // comment\nPROTOCOL,UDP,Balance\nFINAL,Auto"
        );
        let report = inspect(&profile, Format::Auto, false);
        assert!(report.applicable, "{:?}", report.diagnostics);
        let cfg = config::parse_config(&report.yaml.unwrap()).unwrap();
        assert_eq!(cfg.dns.nameserver, ["https://resolver.example/dns-query"]);
        assert_eq!(cfg.dns.default_nameserver, ["192.0.2.1"]);
        assert!(cfg.rule_providers["foo"].no_resolve);
        assert_eq!(cfg.groups[0].tolerance, 120);
        assert_eq!(cfg.groups[0].url, "http://test.example/204");
        assert_eq!(cfg.groups[1].url, "https://probe.example");
        let rt = Runtime::compile(&cfg, &HashMap::new()).unwrap();
        assert_eq!(rt.proxy_snap("A", None).unwrap().server, "192.0.2.10");
        assert!(!rt.rules[0].text().contains("do-not-log"));
        assert!(
            !inspect(
                &profile.replace("alias.example=192.0.2.10", "alias.example=node.example"),
                Format::Auto,
                false
            )
            .applicable
        );
    }
}

#[tokio::test]
async fn dns_failure_only_uses_final_when_explicit() {
    for flag in ["", ",dns-failed"] {
        let text = format!(
            "[Host]\nunit.example=2001:db8::1\n[Rule]\nIP-CIDR,10.0.0.0/8,DIRECT\nDOMAIN,unit.example,DIRECT\nFINAL,REJECT{flag}"
        );
        let cfg = config::parse_config(&inspect(&text, Format::Auto, false).yaml.unwrap()).unwrap();
        let rt = Runtime::compile(&cfg, &HashMap::new()).unwrap();
        let dns = DnsEngine::new(rt.dns.clone(), Arc::default());
        let decision = runtime::choose(&rt, &dns, Mode::Rule, &meta("unit.example")).await;
        if flag.is_empty() {
            assert!(decision.is_err());
        } else {
            assert_eq!(decision.unwrap().policy, "REJECT");
        }
    }
    for text in [
        "[Rule]\nDOMAIN,a.test,DIRECT",
        "[Rule]\nFINAL,DIRECT\nFINAL,REJECT",
    ] {
        assert!(!inspect(text, Format::Auto, false).applicable);
    }
}

#[tokio::test]
async fn selections_survive_restart_and_stay_scoped() {
    let tmp = Temp::new();
    let engine = Engine::new(tmp.0.clone()).await;
    let yaml = "proxy-groups:\n  - { name: Apps, type: select, proxies: [DIRECT, REJECT] }\nrules: [\"MATCH,Apps\"]";
    engine.apply(yaml, "a", None).await.unwrap();
    engine.select("Apps", "REJECT").await.unwrap();
    engine.set_mode(Mode::Global).await.unwrap();
    assert_eq!(
        engine.apply(yaml, "a", None).await.unwrap().mode,
        Mode::Global
    );
    drop(engine);
    let engine = Engine::new(tmp.0.clone()).await;
    let now = || engine.with_runtime(|rt| rt.unwrap().0.group_snap("Apps").unwrap().now);
    engine.apply(yaml, "b", None).await.unwrap();
    assert_eq!(now(), "DIRECT");
    engine.apply(yaml, "a", None).await.unwrap();
    assert_eq!(now(), "REJECT");
    engine
        .apply(&yaml.replace("DIRECT, REJECT", "DIRECT"), "a", None)
        .await
        .unwrap();
    assert_eq!(now(), "DIRECT");
}

#[tokio::test]
async fn manual_probe_uses_profile_url() {
    let tmp = Temp::new();
    let engine = Engine::new(tmp.0.clone()).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let text = format!(
        "[General]\nproxy-test-url=http://{}/check-probe\n[Rule]\nFINAL,DIRECT",
        listener.local_addr().unwrap()
    );
    engine
        .apply(
            &inspect(&text, Format::Auto, false).yaml.unwrap(),
            "a",
            None,
        )
        .await
        .unwrap();
    let server = tokio::spawn(async move {
        let (mut io, _) = listener.accept().await.unwrap();
        let mut bytes = Vec::new();
        while bytes.len() < 4096 && !bytes.ends_with(b"\r\n\r\n") {
            bytes.push(io.read_u8().await.unwrap());
        }
        assert!(bytes.starts_with(b"GET /check-probe HTTP/1.1"));
        io.write_all(b"HTTP/1.1 204 No Content\r\n\r\n")
            .await
            .unwrap();
    });
    let (_, probe) = engine
        .probe_generation("DIRECT".into(), "".into(), 2000, 0, 64)
        .unwrap();
    let (results, _) = probe.await.unwrap();
    assert!(results[0].delay_ms.is_some());
    server.await.unwrap();
}

#[tokio::test]
async fn cancelled_update_does_not_publish() {
    let tmp = Temp::new();
    let engine = Engine::new(tmp.0.clone()).await;
    engine
        .apply("rules: [\"MATCH,DIRECT\"]", "old", None)
        .await
        .unwrap();
    let before = engine.set_mode(Mode::Global).await.unwrap();
    let cancel = tokio_util::sync::CancellationToken::new();
    cancel.cancel();
    let failed = engine
        .apply_cancellable(
            "rules: [\"MATCH,REJECT\"]".into(),
            "new".into(),
            None,
            &cancel,
        )
        .await;
    assert!(failed.is_err());
    assert_eq!(engine.generation(), before.generation);
    let active = engine.active().unwrap();
    assert_eq!(active.config.profile, "old");
    assert_eq!(active.mode, Mode::Global);
}
