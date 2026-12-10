use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, BufReader, ReadBuf,
};

use crate::{Error, Result, bail};

const MAX_HEAD: usize = 32 * 1024;

pub struct HttpResponse {
    pub status: u16,
    headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find_map(|(key, value)| (key == name).then_some(value.as_str()))
    }
}

pub fn basic_auth(username: &str, password: &str) -> String {
    use base64::Engine as _;
    let token = base64::engine::general_purpose::STANDARD.encode(format!("{username}:{password}"));
    format!("Basic {token}")
}

/// With no limit, read the header and preserve bytes already buffered after it.
pub async fn read_http_response(
    reader: &mut (impl AsyncRead + Unpin),
    limit: Option<usize>,
) -> Result<HttpResponse> {
    let mut reader = BufReader::with_capacity(4096, reader);
    for _ in 0..5 {
        let head = read_fields(&mut reader, MAX_HEAD).await?;
        let mut headers = [httparse::EMPTY_HEADER; 64];
        let mut parsed = httparse::Response::new(&mut headers);
        if !parsed
            .parse(&head)
            .map_err(|_| Error::new("HTTP 响应头无效"))?
            .is_complete()
        {
            bail!("HTTP 响应头不完整");
        }
        let status = parsed
            .code
            .ok_or_else(|| Error::new("HTTP 响应缺少状态码"))?;
        if (100..200).contains(&status) && status != 101 {
            continue;
        }
        let headers = parsed
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.to_ascii_lowercase(),
                    String::from_utf8_lossy(header.value).trim().to_owned(),
                )
            })
            .collect();
        let mut response = HttpResponse {
            status,
            headers,
            body: Vec::new(),
        };
        if let Some(limit) = limit {
            if status != 204 && status != 304 && !(300..400).contains(&status) {
                response.body = read_body(&mut reader, &response, limit).await?;
            }
        } else {
            response.body = reader.buffer().to_vec();
        }
        return Ok(response);
    }
    bail!("HTTP 临时响应过多")
}

async fn read_line(reader: &mut (impl AsyncBufRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let buf = reader.fill_buf().await?;
        if buf.is_empty() {
            bail!("HTTP 流在行结束前关闭");
        }
        let newline = buf.iter().position(|byte| *byte == b'\n');
        let take = newline.map_or(buf.len(), |index| index + 1);
        if take > limit.saturating_sub(line.len()) {
            bail!("HTTP 行或头部过大");
        }
        line.extend_from_slice(&buf[..take]);
        reader.consume(take);
        if newline.is_some() {
            if !line.ends_with(b"\r\n") {
                bail!("HTTP 行没有以 CRLF 结束");
            }
            return Ok(line);
        }
    }
}

async fn read_fields(reader: &mut (impl AsyncBufRead + Unpin), limit: usize) -> Result<Vec<u8>> {
    let mut head = Vec::new();
    loop {
        let line = read_line(reader, limit - head.len()).await?;
        let end = line == b"\r\n";
        head.extend(line);
        if end {
            return Ok(head);
        }
    }
}

async fn read_body(
    reader: &mut (impl AsyncBufRead + Unpin),
    response: &HttpResponse,
    limit: usize,
) -> Result<Vec<u8>> {
    let chunked = response.header("transfer-encoding");
    let mut lengths = response
        .headers
        .iter()
        .filter_map(|(name, value)| (name == "content-length").then_some(value));
    let length = lengths.next();
    if lengths.next().is_some() || chunked.is_some() && length.is_some() {
        bail!("HTTP 响应的长度字段存在歧义");
    }
    if let Some(encoding) = response.header("content-encoding")
        && !encoding.eq_ignore_ascii_case("identity")
    {
        bail!("HTTP 响应使用了未协商的压缩编码");
    }
    if let Some(encoding) = chunked {
        if !encoding.eq_ignore_ascii_case("chunked") {
            bail!("不支持 HTTP Transfer-Encoding");
        }
        let mut output = Vec::new();
        loop {
            let field = read_line(reader, 1024).await?;
            let line = std::str::from_utf8(&field[..field.len() - 2])
                .map_err(|_| Error::new("HTTP 分块行无效"))?;
            let length = usize::from_str_radix(line.split(';').next().unwrap_or_default(), 16)
                .map_err(|_| Error::new("HTTP 分块长度无效"))?;
            if length == 0 {
                read_fields(reader, 8192).await?;
                return Ok(output);
            }
            let start = output.len();
            if length > limit - start {
                bail!("HTTP 响应体超过大小限制");
            }
            output.resize(start + length, 0);
            reader.read_exact(&mut output[start..]).await?;
            if reader.read_u16().await? != u16::from_be_bytes(*b"\r\n") {
                bail!("HTTP 分块缺少 CRLF");
            }
        }
    }
    if let Some(length) = length {
        let length: usize = length
            .parse()
            .map_err(|_| Error::new("Content-Length 无效"))?;
        if length > limit {
            bail!("HTTP 响应体超过大小限制");
        }
        let mut output = vec![0; length];
        reader.read_exact(&mut output).await?;
        return Ok(output);
    }
    let mut output = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut output)
        .await?;
    if output.len() > limit {
        bail!("HTTP 响应体超过大小限制");
    }
    Ok(output)
}

pub fn parse_web_url(input: &str, https_only: bool) -> Result<url::Url> {
    if input.len() > 4096 || input.chars().any(|c| c.is_control() || c.is_whitespace()) {
        bail!("URL 长度或字符无效");
    }
    let parsed = url::Url::parse(input).map_err(|_| Error::new("URL 无效"))?;
    let accepted = parsed.scheme() == "https" || !https_only && parsed.scheme() == "http";
    if !accepted
        || parsed.host().is_none()
        || parsed.port() == Some(0)
        || !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.fragment().is_some()
    {
        bail!("URL 必须包含主机，且不得包含用户信息或片段");
    }
    Ok(parsed)
}

pub fn http_authority(url: &url::Url) -> String {
    let host = url.host_str().unwrap_or_default();
    url.port()
        .map_or_else(|| host.into(), |port| format!("{host}:{port}"))
}

pub fn request_path(url: &url::Url) -> String {
    let mut path = url.path().to_owned();
    if let Some(query) = url.query() {
        path.push('?');
        path.push_str(query);
    }
    path
}

pub struct Prefixed<T> {
    pub stream: T,
    pub prefix: bytes::Bytes,
}

impl<T: AsyncRead + Unpin> AsyncRead for Prefixed<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.prefix.is_empty() {
            return Pin::new(&mut self.stream).poll_read(cx, buf);
        }
        let count = self.prefix.len().min(buf.remaining());
        buf.put_slice(&self.prefix.split_to(count));
        Poll::Ready(Ok(()))
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Prefixed<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(cx, data)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.stream).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_large_response_before_reading_body() {
        let mut response = b"HTTP/1.1 200 OK\r\nContent-Length: 4294967295\r\n\r\n".as_slice();
        let error = read_http_response(&mut response, Some(512))
            .await
            .err()
            .unwrap();
        assert!(error.message.contains("大小限制"));
    }

    #[tokio::test]
    async fn retains_tunnel_bytes_in_header_read() {
        let mut response = b"HTTP/1.1 200 OK\r\n\r\nearly data".as_slice();
        assert_eq!(
            read_http_response(&mut response, None).await.unwrap().body,
            b"early data"
        );
    }
}
