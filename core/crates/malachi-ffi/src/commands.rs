use std::panic::AssertUnwindSafe;
use std::sync::Arc;
use std::time::Duration;

use futures_util::FutureExt;
use malachi_core::config::{ListenOverride, LogLevel, MAX_PROFILE_BYTES, Mode};
use malachi_core::profile::{self, Format};
use malachi_core::runtime::Runtime;
use malachi_core::{Engine, Error, ErrorKind, Result};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::mailbox::Mailbox;
use crate::pb::client_message::Body as Cmd;
use crate::pb::failure::Code;
use crate::pb::reply::Body;
use crate::{ABI_VERSION, Command, MAX_BATCH, MAX_PAGE, MAX_PENDING, PB_MAX_BYTES, pb, wire};

const MAX_JOBS: usize = 3;
const JOB_TIMEOUT: Duration = Duration::from_secs(150);

pub async fn run(
    mut rx: mpsc::Receiver<Command>,
    engine: Arc<Engine>,
    mailbox: Arc<Mailbox>,
    cancel: CancellationToken,
) {
    let mut jobs = JoinSet::new();
    loop {
        let command = tokio::select! {
            biased;
            _ = cancel.cancelled() => break,
            result = jobs.join_next(), if !jobs.is_empty() => { let _ = result; continue; }
            item = rx.recv() => match item { Some(item) => item, None => break },
        };
        let Command {
            request,
            input,
            output,
        } = command;
        let id = request.request_id;
        let generation = engine.generation();
        if request
            .if_generation
            .is_some_and(|expected| expected != generation)
        {
            mailbox.reply(
                failed(id, generation, Code::Conflict, "配置已更新，请重新读取状态"),
                input,
                output,
            );
            continue;
        }
        let Some(command) = request.body else {
            mailbox.reply(
                failed(id, generation, Code::InvalidArgument, "缺少命令"),
                input,
                output,
            );
            continue;
        };
        if matches!(
            command,
            Cmd::Inspect(_) | Cmd::TestDelay(_) | Cmd::FetchSubscription(_)
        ) {
            if jobs.len() >= MAX_JOBS {
                mailbox.reply(
                    failed(id, generation, Code::Busy, "后台任务已满"),
                    input,
                    output,
                );
                continue;
            }
            let engine = engine.clone();
            let mailbox = mailbox.clone();
            // Pin the test generation before the next Apply can enter the command lane.
            let job = make_job(engine, command);
            jobs.spawn(async move {
                let result = AssertUnwindSafe(tokio::time::timeout(JOB_TIMEOUT, job))
                    .catch_unwind()
                    .await;
                let reply = match result {
                    Ok(Ok(result)) => complete(id, generation, result, None),
                    Ok(Err(_)) => failed(id, generation, Code::Network, "后台任务超时"),
                    Err(_) => failed(id, generation, Code::Internal, "后台任务中断"),
                };
                mailbox.reply(reply, input, output);
            });
        } else {
            let result = AssertUnwindSafe(control(&engine, &mailbox, command, &cancel))
                .catch_unwind()
                .await;
            let generation = engine.generation();
            let response = match result {
                Ok(result) => {
                    let state = result
                        .as_ref()
                        .err()
                        .filter(|err| matches!(err.kind, ErrorKind::SystemProxy))
                        .map(|_| wire::state(engine.state()));
                    complete(id, generation, result, state)
                }
                Err(_) => failed(id, generation, Code::Internal, "命令执行中断"),
            };
            mailbox.reply(response, input, output);
        }
    }
    jobs.shutdown().await;
}

fn make_job(engine: Arc<Engine>, command: Cmd) -> impl Future<Output = Result<Body>> + Send {
    let probe = match &command {
        Cmd::TestDelay(req) => Some(engine.probe_generation(
            req.target.clone(),
            req.url.clone(),
            req.timeout_ms,
            req.offset as usize,
            limit(req.limit),
        )),
        _ => None,
    };
    async move {
        match command {
            Cmd::Inspect(req) => {
                let format = match pb::ProfileFormat::try_from(req.format) {
                    Ok(pb::ProfileFormat::Auto) => Format::Auto,
                    Ok(pb::ProfileFormat::ClashYaml) => Format::ClashYaml,
                    Ok(pb::ProfileFormat::Surge) => Format::Surge,
                    _ => return Err(Error::new("配置格式无效")),
                };
                let report = tokio::task::spawn_blocking(move || {
                    profile::inspect(&req.text, format, req.surge_nodes_only)
                })
                .await
                .map_err(|_| Error::with_kind(ErrorKind::Internal, "配置检查任务中断"))?;
                Ok(Body::Inspection(wire::inspect(report)))
            }
            Cmd::FetchSubscription(req) => {
                let (format, text) = engine.fetch_subscription(&req.url, &req.user_agent).await?;
                Ok(Body::Fetched(pb::FetchResult {
                    text,
                    format: wire::format(format) as i32,
                }))
            }
            Cmd::TestDelay(_) => {
                let (_, future) = probe.expect("test job")?;
                let (samples, next) = future.await?;
                Ok(Body::Probe(pb::ProbeResult {
                    samples: samples.into_iter().map(wire::delay).collect(),
                    next_offset: next.map(|n| n as u32),
                }))
            }
            _ => unreachable!(),
        }
    }
}

async fn control(
    engine: &Arc<Engine>,
    mailbox: &Mailbox,
    command: Cmd,
    cancel: &CancellationToken,
) -> Result<Body> {
    let state = match command {
        Cmd::Hello(_) => {
            return Ok(Body::Hello(pb::Hello {
                protocol_major: ABI_VERSION,
                core_version: malachi_core::VERSION.into(),
                max_request_bytes: PB_MAX_BYTES as u32,
                max_pending: MAX_PENDING as u32,
                max_page_size: MAX_PAGE as u32,
                max_batch_items: MAX_BATCH as u32,
                max_profile_bytes: MAX_PROFILE_BYTES as u32,
                system_proxy_supported: cfg!(target_os = "macos"),
            }));
        }
        Cmd::Apply(req) => {
            let listen = req.listen.map(listen_override).transpose()?;
            engine
                .apply_cancellable(req.yaml, req.profile_name, listen, cancel)
                .await?
        }
        Cmd::GetState(_) => engine.state(),
        Cmd::Start(_) => engine.start().await?,
        Cmd::Stop(_) => engine.stop().await?,
        Cmd::SetMode(req) => {
            let mode = match pb::Mode::try_from(req.mode) {
                Ok(pb::Mode::Rule) => Mode::Rule,
                Ok(pb::Mode::Global) => Mode::Global,
                Ok(pb::Mode::Direct) => Mode::Direct,
                _ => return Err(Error::new("出站模式无效")),
            };
            engine.set_mode(mode).await?
        }
        Cmd::Select(req) => engine.select(&req.group, &req.proxy).await?,
        Cmd::SetLogLevel(req) => {
            let level = match pb::LogLevel::try_from(req.level) {
                Ok(pb::LogLevel::Debug) => LogLevel::Debug,
                Ok(pb::LogLevel::Info) => LogLevel::Info,
                Ok(pb::LogLevel::Warning) => LogLevel::Warning,
                Ok(pb::LogLevel::Error) => LogLevel::Error,
                Ok(pb::LogLevel::Silent) => LogLevel::Silent,
                _ => return Err(Error::new("日志级别无效")),
            };
            engine.set_log_level(level).await
        }
        Cmd::SetSystemProxy(req) => engine.set_system_proxy(req.enabled).await?,
        Cmd::CloseConnection(req) => {
            engine.close_connection(req.id)?;
            return Ok(Body::Ack(pb::Empty {}));
        }
        Cmd::GetPage(req) => return page(engine, req).map(Body::Page),
        Cmd::SetEvents(req) => {
            mailbox.set_filter(req);
            return Ok(Body::Ack(pb::Empty {}));
        }
        Cmd::Inspect(_) | Cmd::FetchSubscription(_) | Cmd::TestDelay(_) => unreachable!(),
    };
    Ok(Body::State(wire::state(state)))
}

fn listen_override(req: pb::ListenOverride) -> Result<ListenOverride> {
    let checked = |port: Option<u32>| {
        port.map(u16::try_from)
            .transpose()
            .map_err(|_| Error::new("端口必须在 0 至 65535 之间"))
    };
    Ok(ListenOverride {
        http: checked(req.http_port)?,
        socks: checked(req.socks_port)?,
        mixed: checked(req.mixed_port)?,
        allow_lan: req.allow_lan,
    })
}

fn page(engine: &Engine, req: pb::PageRequest) -> Result<pb::Page> {
    let section = pb::Section::try_from(req.section).map_err(|_| Error::new("分页类型无效"))?;
    let limit = limit(req.limit);
    let offset = req.offset as usize;
    let mut page = pb::Page {
        section: req.section,
        ..Default::default()
    };
    use pb::Section::*;
    match section {
        Unspecified => return Err(Error::new("分页需要指定 section")),
        Connections => {
            let mut rows = engine
                .monitor()
                .connections(req.before_id, limit + 1, req.active_only);
            if rows.len() > limit {
                rows.truncate(limit);
                page.next_before_id = rows.last().map(|row| row.id);
            }
            page.connections = rows.into_iter().map(wire::connection).collect();
        }
        Logs => {
            let mut rows = engine.monitor().logs(req.before_id, limit + 1);
            if rows.len() > limit {
                rows.truncate(limit);
                page.next_before_id = rows.last().map(|row| row.id);
            }
            page.logs = rows.into_iter().map(wire::log).collect();
        }
        _ => engine.with_runtime(|active| -> Result<()> {
            let Some((rt, probes)) = active else {
                return Ok(());
            };
            let total = match section {
                Proxies => {
                    page.proxies = rt
                        .proxy_order
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .filter_map(|name| rt.proxy_snap(name, probes.get(name).as_ref()))
                        .map(wire::proxy)
                        .collect();
                    rt.proxy_order.len()
                }
                Groups => {
                    page.groups = rt
                        .group_order
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .filter_map(|name| rt.group_snap(name))
                        .map(wire::group)
                        .collect();
                    rt.group_order.len()
                }
                Members => {
                    let group = rt
                        .groups
                        .get(&req.group)
                        .ok_or_else(|| Error::with_kind(ErrorKind::NotFound, "没有该策略组"))?;
                    page.members = group
                        .config
                        .proxies
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .cloned()
                        .collect();
                    page.group = req.group;
                    group.config.proxies.len()
                }
                Rules => {
                    page.rules = rt
                        .rules
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .map(Runtime::rule_snap)
                        .map(wire::rule)
                        .collect();
                    rt.rules.len()
                }
                Warnings => {
                    page.warnings = rt
                        .warnings
                        .iter()
                        .skip(offset)
                        .take(limit)
                        .cloned()
                        .collect();
                    rt.warnings.len()
                }
                _ => unreachable!(),
            };
            let next = offset.saturating_add(limit);
            page.next_offset = (next < total).then_some(next as u32);
            Ok(())
        })?,
    }
    Ok(page)
}

fn limit(value: u32) -> usize {
    if value == 0 {
        32
    } else {
        (value as usize).min(MAX_PAGE)
    }
}

fn complete(id: u64, generation: u64, result: Result<Body>, state: Option<pb::State>) -> pb::Reply {
    match result {
        Ok(body) => pb::Reply {
            request_id: id,
            generation,
            body: Some(body),
        },
        Err(error) => {
            let code = match error.kind {
                ErrorKind::InvalidArgument => Code::InvalidArgument,
                ErrorKind::ConfigInvalid => Code::ConfigInvalid,
                ErrorKind::FailedPrecondition => Code::FailedPrecondition,
                ErrorKind::BindFailed => Code::BindFailed,
                ErrorKind::NotFound => Code::NotFound,
                ErrorKind::Conflict => Code::Conflict,
                ErrorKind::Network => Code::Network,
                ErrorKind::Unsupported => Code::Unsupported,
                ErrorKind::SystemProxy => Code::SystemProxy,
                ErrorKind::Internal => Code::Internal,
            };
            let mut reply = failed(id, generation, code, error.message);
            if let Some(Body::Failure(error)) = &mut reply.body {
                error.state = state;
            }
            reply
        }
    }
}

pub fn failed(id: u64, generation: u64, code: Code, message: impl Into<String>) -> pb::Reply {
    let message = malachi_core::monitor::limit_text(message.into(), 1024);
    let diagnostics = if code == Code::ConfigInvalid {
        vec![pb::Diagnostic {
            severity: pb::diagnostic::Severity::Error as i32,
            code: "CONFIG_INVALID".into(),
            message: message.clone(),
            ..Default::default()
        }]
    } else {
        Vec::new()
    };
    pb::Reply {
        request_id: id,
        generation,
        body: Some(Body::Failure(pb::Failure {
            code: code as i32,
            message,
            diagnostics,
            ..Default::default()
        })),
    }
}
