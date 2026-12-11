use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use crate::runtime::Runtime;
use crate::snapshot::SystemProxyState;
use crate::{Error, ErrorKind, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProxyTarget {
    host: IpAddr,
    http: Option<u16>,
    socks: Option<u16>,
    bypass: Vec<String>,
}

impl ProxyTarget {
    pub fn for_runtime(runtime: &Runtime) -> Result<Self> {
        if !runtime.auth.is_empty() {
            return Err(Error::with_kind(
                ErrorKind::FailedPrecondition,
                "系统代理需要一个无需认证的本机监听端口",
            ));
        }
        let host = match runtime.bind {
            IpAddr::V4(ip) if ip.is_unspecified() => Ipv4Addr::LOCALHOST.into(),
            IpAddr::V6(ip) if ip.is_unspecified() => Ipv6Addr::LOCALHOST.into(),
            ip => ip,
        };
        let http = runtime.mixed_port.or(runtime.http_port);
        let socks = runtime.mixed_port.or(runtime.socks_port);
        if http.is_none() && socks.is_none() {
            return Err(Error::with_kind(
                ErrorKind::FailedPrecondition,
                "没有可用于系统代理的端口",
            ));
        }
        Ok(Self {
            host,
            http,
            socks,
            bypass: runtime.bypass.clone(),
        })
    }
}

#[cfg(not(target_os = "macos"))]
pub struct SystemProxy;

#[cfg(not(target_os = "macos"))]
impl SystemProxy {
    pub fn new(_: PathBuf) -> Self {
        Self
    }
    pub fn state(&self) -> SystemProxyState {
        SystemProxyState::Unsupported
    }
    pub fn enabled(&self) -> bool {
        false
    }
    pub async fn disable(&mut self) -> Result<()> {
        Ok(())
    }
    pub async fn enable(&mut self, _: ProxyTarget) -> Result<()> {
        Err(Error::with_kind(
            ErrorKind::Unsupported,
            "系统代理仅在 macOS 上可用",
        ))
    }
}

#[cfg(target_os = "macos")]
pub use macos::SystemProxy;

#[cfg(any(target_os = "macos", test))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod macos {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::Duration;

    use serde::{Deserialize, Serialize};
    use tokio::process::Command;

    use super::*;

    #[derive(Debug, Clone, Copy, Serialize, Deserialize)]
    enum Scheme {
        Web,
        SecureWeb,
        Socks,
    }

    const SCHEMES: [Scheme; 3] = [Scheme::Web, Scheme::SecureWeb, Scheme::Socks];

    impl Scheme {
        fn commands(self) -> [&'static str; 3] {
            match self {
                Self::Web => ["-getwebproxy", "-setwebproxy", "-setwebproxystate"],
                Self::SecureWeb => [
                    "-getsecurewebproxy",
                    "-setsecurewebproxy",
                    "-setsecurewebproxystate",
                ],
                Self::Socks => [
                    "-getsocksfirewallproxy",
                    "-setsocksfirewallproxy",
                    "-setsocksfirewallproxystate",
                ],
            }
        }

        fn port(self, target: &ProxyTarget) -> Option<u16> {
            match self {
                Self::Web | Self::SecureWeb => target.http,
                Self::Socks => target.socks,
            }
        }
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    struct ProxySetting {
        enabled: bool,
        server: String,
        port: u16,
    }

    #[derive(Debug, Serialize, Deserialize)]
    struct ServiceBackup {
        name: String,
        settings: [ProxySetting; 3],
        #[serde(default)]
        legacy_bypass: Option<Vec<String>>,
    }

    #[derive(Deserialize)]
    struct LegacyService {
        name: String,
        web_enabled: bool,
        web_server: String,
        web_port: String,
        secure_enabled: bool,
        secure_server: String,
        secure_port: String,
        socks_enabled: bool,
        socks_server: String,
        socks_port: String,
        bypass: Vec<String>,
    }

    #[derive(Deserialize)]
    #[serde(untagged)]
    enum Journal {
        Current { services: Vec<ServiceBackup> },
        Legacy { services: Vec<LegacyService> },
    }

    impl Journal {
        fn services(self) -> Result<Vec<ServiceBackup>> {
            match self {
                Self::Current { services } => Ok(services),
                Self::Legacy { services } => services
                    .into_iter()
                    .map(|row| {
                        Ok(ServiceBackup {
                            name: row.name,
                            settings: [
                                old_setting(row.web_enabled, row.web_server, &row.web_port)?,
                                old_setting(
                                    row.secure_enabled,
                                    row.secure_server,
                                    &row.secure_port,
                                )?,
                                old_setting(row.socks_enabled, row.socks_server, &row.socks_port)?,
                            ],
                            legacy_bypass: Some(row.bypass),
                        })
                    })
                    .collect(),
            }
        }
    }

    fn old_setting(enabled: bool, server: String, port: &str) -> Result<ProxySetting> {
        let port = port.parse().unwrap_or(0);
        if enabled && (port == 0 || server.is_empty()) {
            return Err(failure("旧版系统代理备份中存在无效的地址"));
        }
        Ok(ProxySetting {
            enabled,
            server,
            port,
        })
    }

    pub struct SystemProxy {
        dir: PathBuf,
        owned: Option<ProxyTarget>,
        pending: bool,
        lock: Option<fs::File>,
    }

    impl SystemProxy {
        pub fn new(dir: PathBuf) -> Self {
            Self {
                dir,
                owned: None,
                pending: false,
                lock: None,
            }
        }

        fn path(&self) -> PathBuf {
            self.dir.join("system-proxy-backup.json")
        }

        pub fn state(&self) -> SystemProxyState {
            if self.pending {
                SystemProxyState::RestorePending
            } else if self.owned.is_some() {
                SystemProxyState::Enabled
            } else {
                SystemProxyState::Off
            }
        }

        pub fn enabled(&self) -> bool {
            self.owned.is_some() && !self.pending
        }

        pub async fn enable(&mut self, target: ProxyTarget) -> Result<()> {
            if self.pending {
                return Err(failure("请先恢复上一次系统代理设置"));
            }
            if self.owned.as_ref() == Some(&target) {
                return Ok(());
            }
            let initial = self.owned.is_none();
            self.lock()?;
            if initial && self.path().exists() {
                self.pending = true;
                return Err(failure("有系统代理备份待恢复"));
            }
            let services = if initial {
                let result = snapshot_all().await.and_then(|services| {
                    self.write_backup(&services)?;
                    Ok(services)
                });
                match result {
                    Ok(services) => services,
                    Err(err) => {
                        self.pending = self.path().exists();
                        if !self.pending {
                            self.lock = None;
                        }
                        return Err(err);
                    }
                }
            } else {
                self.read_backup()?
            };
            match apply_all(&services, &target).await {
                Ok(()) => {
                    self.owned = Some(target);
                    Ok(())
                }
                Err(err) => {
                    let rolled_back = match &self.owned {
                        Some(previous) => apply_all(&services, previous).await,
                        None => restore_all(&services)
                            .await
                            .and_then(|()| self.remove_backup()),
                    };
                    if initial && rolled_back.is_ok() {
                        self.lock = None;
                    }
                    if rolled_back.is_err() {
                        self.owned = None;
                        self.pending = true;
                        return Err(failure(format!("{err}，回滚失败，保留系统代理备份")));
                    }
                    Err(err)
                }
            }
        }

        pub async fn disable(&mut self) -> Result<()> {
            if !self.path().exists() {
                if self.owned.is_some() {
                    self.pending = true;
                    return Err(failure("系统代理备份缺失"));
                }
                self.pending = false;
                self.lock = None;
                return Ok(());
            }
            self.pending = true;
            self.lock()?;
            let services = self.read_backup()?;
            restore_all(&services).await?;
            self.remove_backup()?;
            self.owned = None;
            self.pending = false;
            self.lock = None;
            Ok(())
        }

        fn lock(&mut self) -> Result<()> {
            if self.lock.is_some() {
                return Ok(());
            }
            fs::create_dir_all(&self.dir).map_err(|_| failure("无法创建系统代理备份目录"))?;
            let file = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .open(self.dir.join("system-proxy.lock"))
                .map_err(|_| failure("无法打开系统代理锁"))?;
            // File stays open while the settings are owned by this process.
            if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
                return Err(failure("另一个 Malachi 进程正在管理系统代理"));
            }
            self.lock = Some(file);
            Ok(())
        }

        fn read_backup(&self) -> Result<Vec<ServiceBackup>> {
            let bytes = fs::read(self.path()).map_err(|_| failure("无法读取系统代理备份"))?;
            if bytes.len() > 256 * 1024 {
                return Err(failure("系统代理备份过大"));
            }
            let journal: Journal =
                serde_json::from_slice(&bytes).map_err(|_| failure("系统代理备份损坏"))?;
            journal.services()
        }

        fn write_backup(&self, services: &[ServiceBackup]) -> Result<()> {
            let bytes = serde_json::to_vec(&serde_json::json!({ "services": services }))
                .map_err(|_| failure("无法编码系统代理备份"))?;
            let temp = self
                .dir
                .join(format!("system-proxy-backup.{}.tmp", std::process::id()));
            let result = (|| -> std::io::Result<()> {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(&temp)?;
                file.write_all(&bytes)?;
                file.sync_all()?;
                fs::rename(&temp, self.path())?;
                fs::File::open(&self.dir)?.sync_all()
            })();
            if result.is_err() {
                let _ = fs::remove_file(temp);
            }
            result.map_err(|_| failure("无法持久化系统代理备份"))
        }

        fn remove_backup(&self) -> Result<()> {
            fs::remove_file(self.path()).map_err(|_| failure("无法删除已经恢复的系统代理备份"))
        }
    }

    async fn list_services() -> Result<Vec<(String, bool)>> {
        let text = networksetup(&["-listallnetworkservices"]).await?;
        Ok(text
            .lines()
            .skip(1)
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(|line| {
                (
                    line.trim_start_matches('*').trim().to_owned(),
                    !line.starts_with('*'),
                )
            })
            .collect())
    }

    async fn snapshot_all() -> Result<Vec<ServiceBackup>> {
        let mut services = Vec::new();
        for (name, _) in list_services()
            .await?
            .into_iter()
            .filter(|(_, enabled)| *enabled)
        {
            let mut settings = Vec::with_capacity(SCHEMES.len());
            for scheme in SCHEMES {
                let [get, _, _] = scheme.commands();
                settings.push(setting_from(&networksetup(&[get, &name]).await?)?);
            }
            for command in ["-getautoproxyurl", "-getproxyautodiscovery"] {
                if enabled(field(&networksetup(&[command, &name]).await?, "Enabled")) {
                    return Err(failure("请先在系统网络设置里关闭 PAC 或自动代理发现"));
                }
            }
            let bypass = bypass_domains(&name).await.unwrap_or_default();
            services.push(ServiceBackup {
                name,
                settings: settings.try_into().expect("one entry per scheme"),
                legacy_bypass: Some(bypass),
            });
        }
        if services.is_empty() {
            return Err(failure("没有启用的网络服务"));
        }
        Ok(services)
    }

    fn setting_from(text: &str) -> Result<ProxySetting> {
        if enabled(field(text, "Authenticated Proxy Enabled")) {
            return Err(failure("现有系统代理包含认证，无法安全接管"));
        }
        let state = field(text, "Enabled");
        if state.is_empty() {
            return Err(failure("无法识别系统代理状态"));
        }
        old_setting(
            enabled(state),
            field(text, "Server").into(),
            field(text, "Port"),
        )
    }

    async fn apply_all(services: &[ServiceBackup], target: &ProxyTarget) -> Result<()> {
        let host = target.host.to_string();
        for service in services {
            for scheme in SCHEMES {
                let [_, set, toggle] = scheme.commands();
                if let Some(port) = scheme.port(target) {
                    networksetup(&[set, &service.name, &host, &port.to_string()]).await?;
                    networksetup(&[toggle, &service.name, "on"]).await?;
                } else {
                    networksetup(&[toggle, &service.name, "off"]).await?;
                }
            }
            if !target.bypass.is_empty() {
                let mut args = vec!["-setproxybypassdomains", service.name.as_str()];
                args.extend(target.bypass.iter().map(String::as_str));
                networksetup(&args).await?;
            }
        }
        Ok(())
    }

    async fn restore_all(services: &[ServiceBackup]) -> Result<()> {
        let current = list_services().await?;
        let mut first_error = None;
        for service in services
            .iter()
            .filter(|row| current.iter().any(|(name, _)| name == &row.name))
        {
            for (scheme, setting) in SCHEMES.into_iter().zip(&service.settings) {
                let [_, set, toggle] = scheme.commands();
                if setting.port != 0
                    && !setting.server.is_empty()
                    && let Err(err) = networksetup(&[
                        set,
                        &service.name,
                        &setting.server,
                        &setting.port.to_string(),
                    ])
                    .await
                {
                    first_error.get_or_insert(err);
                }
                let state = if setting.enabled { "on" } else { "off" };
                if let Err(err) = networksetup(&[toggle, &service.name, state]).await {
                    first_error.get_or_insert(err);
                }
            }
            if let Some(bypass) = &service.legacy_bypass {
                let mut args = vec!["-setproxybypassdomains", service.name.as_str()];
                if bypass.is_empty() {
                    args.push("Empty");
                } else {
                    args.extend(bypass.iter().map(String::as_str));
                }
                if let Err(err) = networksetup(&args).await {
                    first_error.get_or_insert(err);
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    async fn bypass_domains(name: &str) -> Result<Vec<String>> {
        let text = networksetup(&["-getproxybypassdomains", name]).await?;
        let lower = text.to_ascii_lowercase();
        if lower.contains("aren't any") || lower.contains("there are no") {
            return Ok(Vec::new());
        }
        Ok(text
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.to_ascii_lowercase().starts_with("there "))
            .map(str::to_owned)
            .collect())
    }

    async fn networksetup(args: &[&str]) -> Result<String> {
        let output = tokio::time::timeout(
            Duration::from_secs(4),
            Command::new("/usr/sbin/networksetup")
                .env("LC_ALL", "C")
                .args(args)
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| failure(format!("networksetup {} 超时", args[0])))?
        .map_err(|_| failure("无法执行 networksetup"))?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        if !output.status.success() || stdout.contains("Error:") || !output.stderr.is_empty() {
            return Err(failure(format!(
                "networksetup {} 失败，请检查系统网络设置权限",
                args[0]
            )));
        }
        Ok(stdout.into_owned())
    }

    fn field<'a>(text: &'a str, key: &str) -> &'a str {
        text.lines()
            .filter_map(|line| line.split_once(':'))
            .find(|(name, _)| name.trim().eq_ignore_ascii_case(key))
            .map_or("", |(_, value)| value.trim())
    }

    fn enabled(text: &str) -> bool {
        text.eq_ignore_ascii_case("yes") || text == "1"
    }

    fn failure(message: impl Into<String>) -> Error {
        Error::with_kind(ErrorKind::SystemProxy, message)
    }

    #[cfg(test)]
    #[test]
    fn reads_proxy_state_and_legacy_backup() {
        let text = "Enabled: Yes\nServer: ::1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
        assert_eq!(setting_from(text).unwrap().server, "::1");
        let legacy = r#"{"services":[{"name":"Wi-Fi","web_enabled":false,"web_server":"","web_port":"0","secure_enabled":false,"secure_server":"","secure_port":"0","socks_enabled":false,"socks_server":"","socks_port":"0","bypass":["localhost"]}]}"#;
        let journal: Journal = serde_json::from_str(legacy).unwrap();
        assert_eq!(
            journal.services().unwrap()[0].legacy_bypass,
            Some(vec!["localhost".to_owned()])
        );
    }
}
