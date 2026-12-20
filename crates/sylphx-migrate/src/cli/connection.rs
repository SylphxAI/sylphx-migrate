use std::{
    net::{SocketAddr, ToSocketAddrs},
    path::Path,
};

use sylphx_pgwire::tls::TlsClientConfig;

use super::args::{Credential, Target};

impl Target {
    pub(super) fn connect_options(
        &self,
    ) -> Result<(SocketAddr, Option<TlsClientConfig>, String), String> {
        let tls = self
            .tls
            .as_ref()
            .map(|(path, name)| {
                TlsClientConfig::from_ca_pem_file(path, name)
                    .map_err(|_| "invalid TLS CA certificate or server name")
            })
            .transpose()?;
        let addr = if tls.is_some() {
            self.addr
                .to_socket_addrs()
                .map_err(|_| "invalid or unresolvable --addr")?
                .next()
                .ok_or("--addr did not resolve to an address")?
        } else {
            self.addr.parse::<SocketAddr>().ok()
                .filter(|addr| addr.ip().is_loopback())
                .ok_or("plaintext requires a literal loopback address; supply both TLS options for other targets")?
        };
        if addr.port() == 0 {
            return Err("--addr requires a nonzero port".into());
        }
        Ok((addr, tls, self.credential.load()?))
    }
}

impl Credential {
    pub(super) fn load(&self) -> Result<String, &'static str> {
        let secret = match self {
            Self::File(path) => password_file(path)?,
            Self::Env(var) => std::env::var(var)
                .map_err(|_| "password environment variable is unavailable or not UTF-8")?,
        };
        if secret.is_empty() {
            return Err("password is empty");
        }
        Ok(secret)
    }
}

#[cfg(unix)]
fn password_file(path: &Path) -> Result<String, &'static str> {
    use std::{fs::File, io::Read, os::unix::fs::MetadataExt};

    const MAX_BYTES: u64 = 64 * 1024;
    const INVALID: &str =
        "--password-file requires a regular file with mode 0400 or 0600; symlinks are not allowed";
    let validate = |meta: std::fs::Metadata| {
        if meta.is_file() && matches!(meta.mode() & 0o7777, 0o400 | 0o600) {
            Ok((meta.dev(), meta.ino()))
        } else {
            Err(INVALID)
        }
    };
    // Match the daemon's secret-file checks: validate the path before opening
    // and compare the opened file and path identities before reading any bytes.
    let before = validate(path.symlink_metadata().map_err(|_| INVALID)?)?;
    let file = File::open(path).map_err(|_| INVALID)?;
    if validate(file.metadata().map_err(|_| INVALID)?)? != before
        || validate(path.symlink_metadata().map_err(|_| INVALID)?)? != before
    {
        return Err(INVALID);
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "cannot read password file")?;
    if bytes.len() as u64 > MAX_BYTES {
        return Err("password file exceeds 64 KiB");
    }
    let trimmed = if bytes.ends_with(b"\r\n") {
        bytes.len() - 2
    } else if bytes.ends_with(b"\n") {
        bytes.len() - 1
    } else {
        bytes.len()
    };
    bytes.truncate(trimmed);
    String::from_utf8(bytes).map_err(|_| "password file is not UTF-8")
}

#[cfg(not(unix))]
fn password_file(_: &Path) -> Result<String, &'static str> {
    Err("--password-file requires Unix file permissions")
}
