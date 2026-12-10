use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::{bail, Error, Result};

#[derive(Debug)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

pub fn basic_auth(username: &str, password: &str) -> String {
    let token = base64::Engine::encode(
        &base64::engine::general_purpose::STANDARD,
        format!("{username}:{password}"),
    );
    format!("Basic {token}")
}

pub async fn read_http_response<R>(reader: &mut R, read_body: bool) -> Result<HttpResponse>
where
    R: AsyncRead + Unpin,
{
    let (head, extra) = read_until(reader, b"\r\n\r\n", 64 * 1024).await?;
    let text = String::from_utf8_lossy(&head);
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let mut pieces = status_line.split_whitespace();
    let _version = pieces.next().unwrap_or("");
    let status: u16 = pieces
        .next()
        .unwrap_or("0")
        .parse()
        .map_err(|_| Error::new(format!("无法解析 HTTP 状态：{status_line}")))?;
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    if !read_body {
        return Ok(HttpResponse {
            status,
            headers,
            body: extra,
        });
    }
    let mut body = extra;
    if header_is(&headers, "transfer-encoding", "chunked") {
        body = read_chunked(reader, body).await?;
    } else if let Some(length) = header_value(&headers, "content-length") {
        let length: usize = length
            .parse()
            .map_err(|_| Error::new("Content-Length 无效"))?;
        if body.len() < length {
            let mut rest = vec![0u8; length - body.len()];
            reader.read_exact(&mut rest).await?;
            body.extend_from_slice(&rest);
        } else {
            body.truncate(length);
        }
    } else {
        let mut rest = Vec::new();
        reader.read_to_end(&mut rest).await?;
        body.extend_from_slice(&rest);
    }
    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(key, _)| key == name)
        .map(|(_, value)| value.as_str())
}

fn header_is(headers: &[(String, String)], name: &str, needle: &str) -> bool {
    header_value(headers, name).is_some_and(|value| value.to_ascii_lowercase().contains(needle))
}

async fn read_chunked<R: AsyncRead + Unpin>(reader: &mut R, mut pending: Vec<u8>) -> Result<Vec<u8>> {
    let mut body = Vec::new();
    loop {
        let (line, extra) = if let Some(index) = find_slice(&pending, b"\r\n") {
            let line = pending[..index].to_vec();
            let extra = pending[index + 2..].to_vec();
            (line, extra)
        } else {
            let (line, extra) = read_until_with_prefix(reader, &pending, b"\r\n", 16 * 1024).await?;
            (line, extra)
        };
        pending = extra;
        let line = String::from_utf8_lossy(&line);
        let size_text = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_text, 16)
            .map_err(|_| Error::new(format!("无效的 chunk 长度 {line}")))?;
        if size == 0 {
            break;
        }
        if pending.len() < size + 2 {
            let mut rest = vec![0u8; size + 2 - pending.len()];
            reader.read_exact(&mut rest).await?;
            pending.extend_from_slice(&rest);
        }
        body.extend_from_slice(&pending[..size]);
        pending = pending[size + 2..].to_vec();
    }
    Ok(body)
}

async fn read_until_with_prefix<R: AsyncRead + Unpin>(
    reader: &mut R,
    prefix: &[u8],
    marker: &[u8],
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    let mut buf = prefix.to_vec();
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(index) = find_slice(&buf, marker) {
            let head = buf[..index].to_vec();
            let extra = buf[index + marker.len()..].to_vec();
            return Ok((head, extra));
        }
        if buf.len() > limit {
            bail!("HTTP 头部过大");
        }
        let n = reader.read(&mut tmp).await?;
        if n == 0 {
            bail!("HTTP 响应在头部结束前关闭");
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_until<R: AsyncRead + Unpin>(
    reader: &mut R,
    marker: &[u8],
    limit: usize,
) -> Result<(Vec<u8>, Vec<u8>)> {
    read_until_with_prefix(reader, &[], marker, limit).await
}

fn find_slice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

pub async fn write_all<W: AsyncWrite + Unpin>(writer: &mut W, bytes: &[u8]) -> Result<()> {
    writer.write_all(bytes).await?;
    writer.flush().await?;
    Ok(())
}

pub fn split_host_path(url: &str) -> Result<(String, u16, String)> {
    let parsed = url::Url::parse(url).map_err(|err| Error::new(format!("URL 无效：{err}")))?;
    if parsed.scheme() != "http" {
        bail!("延迟测试目前只支持 http URL");
    }
    let host = parsed
        .host_str()
        .ok_or_else(|| Error::new("URL 缺少主机名"))?
        .to_string();
    let port = parsed.port().unwrap_or(80);
    let mut path = parsed.path().to_string();
    if path.is_empty() {
        path = "/".into();
    }
    if let Some(query) = parsed.query() {
        path.push('?');
        path.push_str(query);
    }
    Ok((host, port, path))
}
