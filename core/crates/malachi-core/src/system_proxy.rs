use std::fs;
use std::path::PathBuf;
use std::process::Command;

use serde::{Deserialize, Serialize};

use crate::{bail, Error, Result};

#[derive(Clone, Debug, Serialize, Deserialize)]
struct ServiceBackup {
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

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BackupFile {
    services: Vec<ServiceBackup>,
}

pub struct SystemProxy {
    path: PathBuf,
    active: bool,
}

impl SystemProxy {
    pub fn new(data_dir: PathBuf) -> Self {
        Self {
            path: data_dir.join("system-proxy-backup.json"),
            active: false,
        }
    }

    pub fn active(&self) -> bool {
        self.active
    }

    pub fn recover_if_needed(&mut self) -> Result<()> {
        if !self.path.exists() {
            return Ok(());
        }
        let result = self.restore_file();
        if result.is_ok() {
            let _ = fs::remove_file(&self.path);
            self.active = false;
        }
        result
    }

    pub fn enable(&mut self, host: &str, http_port: u16, socks_port: u16) -> Result<()> {
        if !self.path.exists() {
            let backup = snapshot_all()?;
            if let Some(parent) = self.path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(&self.path, serde_json::to_vec_pretty(&backup).unwrap())?;
        }
        let services = list_services()?;
        if services.is_empty() {
            bail!("没有找到可设置的网络服务");
        }
        for service in services {
            apply_service(&service, host, http_port, socks_port)?;
        }
        self.active = true;
        Ok(())
    }

    pub fn disable(&mut self) -> Result<()> {
        if self.path.exists() {
            self.restore_file()?;
            let _ = fs::remove_file(&self.path);
        }
        self.active = false;
        Ok(())
    }

    fn restore_file(&self) -> Result<()> {
        let bytes = fs::read(&self.path)?;
        let backup: BackupFile = serde_json::from_slice(&bytes)
            .map_err(|err| Error::new(format!("系统代理备份损坏：{err}")))?;
        for service in backup.services {
            restore_service(&service)?;
        }
        Ok(())
    }
}

fn list_services() -> Result<Vec<String>> {
    let output = networksetup(&["-listallnetworkservices"])?;
    let mut services = Vec::new();
    for line in output.lines().skip(1) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('*') || line.starts_with("An asterisk") {
            continue;
        }
        services.push(line.to_string());
    }
    Ok(services)
}

fn snapshot_all() -> Result<BackupFile> {
    let mut services = Vec::new();
    for name in list_services()? {
        services.push(ServiceBackup {
            web_enabled: flag(&networksetup(&["-getwebproxy", &name])?, "Enabled"),
            web_server: field(&networksetup(&["-getwebproxy", &name])?, "Server"),
            web_port: field(&networksetup(&["-getwebproxy", &name])?, "Port"),
            secure_enabled: flag(&networksetup(&["-getsecurewebproxy", &name])?, "Enabled"),
            secure_server: field(&networksetup(&["-getsecurewebproxy", &name])?, "Server"),
            secure_port: field(&networksetup(&["-getsecurewebproxy", &name])?, "Port"),
            socks_enabled: flag(&networksetup(&["-getsocksfirewallproxy", &name])?, "Enabled"),
            socks_server: field(&networksetup(&["-getsocksfirewallproxy", &name])?, "Server"),
            socks_port: field(&networksetup(&["-getsocksfirewallproxy", &name])?, "Port"),
            bypass: networksetup(&["-getproxybypassdomains", &name])?
                .lines()
                .map(|line| line.trim().to_string())
                .filter(|line| !line.is_empty() && !line.contains("There aren't any"))
                .collect(),
            name,
        });
    }
    Ok(BackupFile { services })
}

fn apply_service(service: &str, host: &str, http_port: u16, socks_port: u16) -> Result<()> {
    networksetup(&[
        "-setwebproxy",
        service,
        host,
        &http_port.to_string(),
    ])?;
    networksetup(&["-setwebproxystate", service, "on"])?;
    networksetup(&[
        "-setsecurewebproxy",
        service,
        host,
        &http_port.to_string(),
    ])?;
    networksetup(&["-setsecurewebproxystate", service, "on"])?;
    networksetup(&[
        "-setsocksfirewallproxy",
        service,
        host,
        &socks_port.to_string(),
    ])?;
    networksetup(&["-setsocksfirewallproxystate", service, "on"])?;
    networksetup(&[
        "-setproxybypassdomains",
        service,
        "localhost",
        "127.0.0.1",
        "::1",
        "*.local",
    ])?;
    Ok(())
}

fn restore_service(service: &ServiceBackup) -> Result<()> {
    let web_state = if service.web_enabled { "on" } else { "off" };
    let secure_state = if service.secure_enabled { "on" } else { "off" };
    let socks_state = if service.socks_enabled { "on" } else { "off" };
    if !service.web_server.is_empty() {
        networksetup(&[
            "-setwebproxy",
            &service.name,
            &service.web_server,
            &service.web_port,
        ])?;
    }
    networksetup(&["-setwebproxystate", &service.name, web_state])?;
    if !service.secure_server.is_empty() {
        networksetup(&[
            "-setsecurewebproxy",
            &service.name,
            &service.secure_server,
            &service.secure_port,
        ])?;
    }
    networksetup(&["-setsecurewebproxystate", &service.name, secure_state])?;
    if !service.socks_server.is_empty() {
        networksetup(&[
            "-setsocksfirewallproxy",
            &service.name,
            &service.socks_server,
            &service.socks_port,
        ])?;
    }
    networksetup(&["-setsocksfirewallproxystate", &service.name, socks_state])?;
    if service.bypass.is_empty() {
        let _ = networksetup(&["-setproxybypassdomains", &service.name, "Empty"]);
    } else {
        let mut args = vec!["-setproxybypassdomains", service.name.as_str()];
        for item in &service.bypass {
            args.push(item);
        }
        networksetup(&args)?;
    }
    Ok(())
}

fn networksetup(args: &[&str]) -> Result<String> {
    let output = Command::new("/usr/sbin/networksetup")
        .args(args)
        .output()
        .map_err(|err| Error::new(format!("无法执行 networksetup：{err}")))?;
    let stdout = String::from_utf8_lossy(&output.stdout).to_string();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !output.status.success() {
        bail!(
            "设置系统代理失败：{}",
            if stderr.is_empty() { stdout.trim() } else { &stderr }
        );
    }
    Ok(stdout)
}

fn field(text: &str, key: &str) -> String {
    text.lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case(key) {
                Some(value.trim().to_string())
            } else {
                None
            }
        })
        .unwrap_or_default()
}

fn flag(text: &str, key: &str) -> bool {
    field(text, key).eq_ignore_ascii_case("yes")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_networksetup_output() {
        let text = "Enabled: Yes\nServer: 127.0.0.1\nPort: 7890\nAuthenticated Proxy Enabled: 0\n";
        assert!(flag(text, "Enabled"));
        assert_eq!(field(text, "Server"), "127.0.0.1");
        assert_eq!(field(text, "Port"), "7890");
    }
}
