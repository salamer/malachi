use std::sync::Arc;

use malachi_core::config::{LogLevel, Mode};
use malachi_core::profile::{Format, Inspection};
use malachi_core::snapshot::*;
use tokio::sync::broadcast;
use tokio_util::sync::CancellationToken;

use crate::{mailbox::Mailbox, pb};

pub async fn events(
    mut rx: broadcast::Receiver<CoreEvent>,
    mailbox: Arc<Mailbox>,
    cancel: CancellationToken,
) {
    use pb::event::Body;
    loop {
        let item = tokio::select! {
            biased;
            _ = cancel.cancelled() => return,
            result = rx.recv() => result,
        };
        match item {
            Ok(CoreEvent::State(snapshot)) => {
                mailbox.event(snapshot.generation, Body::State(state(snapshot)))
            }
            Ok(CoreEvent::Traffic(sample)) => mailbox.traffic(traffic(sample)),
            Ok(CoreEvent::Connection(row)) => {
                mailbox.event(row.generation, Body::Connection(connection(row)))
            }
            Ok(CoreEvent::Log(row)) => mailbox.event(0, Body::Log(log(row))),
            Ok(CoreEvent::Delay { generation, sample }) => {
                mailbox.event(generation, Body::Delay(delay(sample)))
            }
            Ok(CoreEvent::GroupsChanged(generation)) => {
                mailbox.event(generation, Body::GroupsChanged(pb::Empty {}))
            }
            Err(broadcast::error::RecvError::Lagged(n)) => mailbox.lagged(n),
            Err(broadcast::error::RecvError::Closed) => return,
        }
    }
}

pub fn state(item: StateSnap) -> pb::State {
    pb::State {
        revision: item.revision,
        generation: item.generation,
        running: item.running,
        mode: match item.mode {
            Mode::Rule => pb::Mode::Rule,
            Mode::Global => pb::Mode::Global,
            Mode::Direct => pb::Mode::Direct,
        } as i32,
        profile_name: item.profile_name,
        system_proxy: match item.system_proxy {
            SystemProxyState::Unsupported => pb::SystemProxyState::Unsupported,
            SystemProxyState::Off => pb::SystemProxyState::Off,
            SystemProxyState::Enabled => pb::SystemProxyState::Enabled,
            SystemProxyState::RestorePending => pb::SystemProxyState::RestorePending,
        } as i32,
        configured_listen: item.configured_listen.map(listen),
        active_listen: item.active_listen.map(listen),
        traffic: Some(traffic(item.traffic)),
        has_config: item.generation != 0,
        log_level: log_level(item.log_level) as i32,
        warning_count: item.warning_count as u32,
    }
}

pub fn proxy(item: ProxySnap) -> pb::ProxyView {
    pb::ProxyView {
        name: item.name,
        kind: item.kind,
        server: item.server,
        port: item.port.into(),
        delay_ms: item.delay_ms,
        delay_sample_id: item.delay_sample_id,
        error: item.error,
        udp: item.udp,
    }
}

pub fn group(item: GroupSnap) -> pb::GroupView {
    pb::GroupView {
        name: item.name,
        kind: item.kind,
        now: item.now,
        member_count: item.member_count as u32,
    }
}

pub fn rule(item: RuleSnap) -> pb::RuleView {
    pb::RuleView {
        r#type: item.kind,
        payload: item.payload,
        target: item.target,
        text: item.text,
    }
}

pub fn connection(item: ConnectionSnap) -> pb::ConnectionView {
    pb::ConnectionView {
        id: item.id,
        network: item.network.as_str().into(),
        source: item.source,
        destination: item.destination,
        host: item.host,
        rule: item.rule,
        policy: item.policy,
        leaf: item.leaf,
        chain: item.chain,
        upload: item.upload,
        download: item.download,
        start_unix_ms: item.start_unix_ms,
        end_unix_ms: item.end_unix_ms,
        active: item.end_unix_ms.is_none(),
        generation: item.generation,
        revision: item.revision,
    }
}

pub fn log(item: LogSnap) -> pb::LogView {
    pb::LogView {
        id: item.id,
        unix_ms: item.unix_ms,
        level: log_level(item.level) as i32,
        message: item.message,
    }
}

pub fn delay(item: DelaySnap) -> pb::DelaySample {
    pb::DelaySample {
        name: item.name,
        sample_id: item.sample_id,
        delay_ms: item.delay_ms,
        error: item.error,
    }
}

pub fn inspect(item: Inspection) -> pb::InspectResult {
    pb::InspectResult {
        format: format(item.format) as i32,
        applicable: item.applicable,
        diagnostics: item
            .diagnostics
            .into_iter()
            .map(|item| pb::Diagnostic {
                severity: if item.warning {
                    pb::diagnostic::Severity::Warning
                } else {
                    pb::diagnostic::Severity::Error
                } as i32,
                code: item.code.into(),
                path: item.path,
                line: item.line,
                message: item.message,
            })
            .collect(),
        yaml: item.yaml,
        proxy_count: item.proxy_count as u32,
        group_count: item.group_count as u32,
        rule_count: item.rule_count as u32,
    }
}

pub fn format(format: Format) -> pb::ProfileFormat {
    match format {
        Format::Auto => pb::ProfileFormat::Auto,
        Format::ClashYaml => pb::ProfileFormat::ClashYaml,
        Format::Surge => pb::ProfileFormat::Surge,
    }
}

fn log_level(level: LogLevel) -> pb::LogLevel {
    match level {
        LogLevel::Debug => pb::LogLevel::Debug,
        LogLevel::Info => pb::LogLevel::Info,
        LogLevel::Warning => pb::LogLevel::Warning,
        LogLevel::Error => pb::LogLevel::Error,
        LogLevel::Silent => pb::LogLevel::Silent,
    }
}

fn listen(item: ListenSnap) -> pb::ListenView {
    pb::ListenView {
        http_port: item.http_port.into(),
        socks_port: item.socks_port.into(),
        mixed_port: item.mixed_port.into(),
        allow_lan: item.allow_lan,
        bind: item.bind,
        dns_listen: item.dns_listen,
    }
}

fn traffic(item: TrafficSnap) -> pb::Traffic {
    pb::Traffic {
        upload_total: item.upload_total,
        download_total: item.download_total,
        upload_bytes_per_second: item.upload_speed,
        download_bytes_per_second: item.download_speed,
        rate_sample_id: item.rate_sample_id,
    }
}
