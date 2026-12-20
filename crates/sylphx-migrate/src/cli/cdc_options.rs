use std::{
    collections::BTreeMap,
    ffi::OsString,
    net::{SocketAddr, ToSocketAddrs},
    path::PathBuf,
    time::Duration,
};

use sylphx_migrate::{CdcEndpoint, LiveTransport, TruncateScope};
use sylphx_pgwire::{Lsn, tls::TlsClientConfig};

use super::args::Credential;

pub(super) struct CdcEndpointArgs {
    pub(super) addr: String,
    pub(super) user: String,
    pub(super) database: String,
    pub(super) auth: CdcAuth,
    pub(super) tls: Option<(PathBuf, String)>,
}

pub(super) enum CdcAuth {
    Trust,
    Password(Credential),
}

pub(super) struct CdcFollowOptions {
    pub(super) source: CdcEndpointArgs,
    pub(super) target: CdcEndpointArgs,
    pub(super) slot_name: String,
    pub(super) publication_name: String,
    pub(super) create_slot_if_missing: bool,
    pub(super) snapshot_tables: Vec<(String, String)>,
    pub(super) snapshot_publication: bool,
    pub(super) skip_rls: bool,
    pub(super) truncate_scope: TruncateScope,
    pub(super) watermark_table: String,
    pub(super) metrics_listen: Option<SocketAddr>,
    pub(super) io_timeout: Duration,
    pub(super) status_interval: Duration,
    pub(super) reconnect_delay: Duration,
    pub(super) stop_at_lsn: Option<Lsn>,
}

pub(super) struct ResolvedEndpoint {
    addr: SocketAddr,
    tls: Option<TlsClientConfig>,
    password: Option<String>,
}

impl CdcEndpointArgs {
    pub(super) fn resolve(&self, label: &str) -> Result<ResolvedEndpoint, String> {
        let tls = self
            .tls
            .as_ref()
            .map(|(path, name)| {
                TlsClientConfig::from_ca_pem_file(path, name)
                    .map_err(|_| format!("invalid {label} TLS CA certificate or server name"))
            })
            .transpose()?;

        let addr = if tls.is_some() {
            self.addr
                .to_socket_addrs()
                .map_err(|_| format!("invalid or unresolvable --{label}-addr"))?
                .next()
                .ok_or_else(|| format!("--{label}-addr did not resolve to an address"))?
        } else {
            self.addr
                .parse::<SocketAddr>()
                .ok()
                .filter(|a| a.ip().is_loopback())
                .ok_or_else(|| {
                    format!(
                        "--{label}-addr without TLS requires a literal loopback address; supply --{label}-tls-ca-cert and --{label}-tls-server-name for remote hosts"
                    )
                })?
        };
        if addr.port() == 0 {
            return Err(format!("--{label}-addr requires a nonzero port"));
        }

        let password = match &self.auth {
            CdcAuth::Trust => {
                if tls.is_some() {
                    return Err(format!(
                        "--{label}-trust cannot be combined with TLS; use --{label}-password-file or --{label}-password-env"
                    ));
                }
                None
            }
            CdcAuth::Password(credential) => {
                Some(credential.load().map_err(|msg| format!("{label} {msg}"))?)
            }
        };

        Ok(ResolvedEndpoint {
            addr,
            tls,
            password,
        })
    }

    pub(super) fn as_endpoint<'a>(
        &'a self,
        resolved: &'a ResolvedEndpoint,
        io_timeout: Duration,
    ) -> CdcEndpoint<'a> {
        let transport = match (&resolved.tls, resolved.password.as_deref()) {
            (Some(tls), Some(pw)) => LiveTransport::TlsScramPlus { tls, password: pw },
            (None, Some(pw)) => LiveTransport::LoopbackScram(pw),
            (None, None) => LiveTransport::LoopbackTrust,
            (Some(_), None) => unreachable!("validated in resolve"),
        };
        CdcEndpoint {
            addr: resolved.addr,
            role: &self.user,
            database: &self.database,
            transport,
            io_timeout,
        }
    }
}

impl CdcFollowOptions {
    pub(super) fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self, String> {
        let sub = args.next();
        if sub.as_deref().and_then(|s| s.to_str()) != Some("follow") {
            return Err("expected `cdc follow`".into());
        }

        let mut flags: BTreeMap<&'static str, OsString> = BTreeMap::new();
        let mut snapshot_tables = Vec::new();
        let mut exclusive_truncate_tables = Vec::new();
        let mut filtered_tables = Vec::new();
        while let Some(flag) = args.next() {
            let Some(raw) = flag.to_str() else {
                return Err("unknown non-UTF-8 option".into());
            };
            let canonical = match raw {
                "--source-addr" => "--source-addr",
                "--source-user" => "--source-user",
                "--source-database" => "--source-database",
                "--source-password-file" => "--source-password-file",
                "--source-password-env" => "--source-password-env",
                "--source-trust" => {
                    if flags.insert("--source-trust", OsString::new()).is_some() {
                        return Err("duplicate --source-trust".into());
                    }
                    continue;
                }
                "--source-tls-ca-cert" => "--source-tls-ca-cert",
                "--source-tls-server-name" => "--source-tls-server-name",
                "--target-addr" => "--target-addr",
                "--target-user" => "--target-user",
                "--target-database" => "--target-database",
                "--target-password-file" => "--target-password-file",
                "--target-password-env" => "--target-password-env",
                "--target-trust" => {
                    if flags.insert("--target-trust", OsString::new()).is_some() {
                        return Err("duplicate --target-trust".into());
                    }
                    continue;
                }
                "--target-tls-ca-cert" => "--target-tls-ca-cert",
                "--target-tls-server-name" => "--target-tls-server-name",
                "--slot" => "--slot",
                "--publication" => "--publication",
                "--watermark-table" => "--watermark-table",
                "--metrics-listen" => "--metrics-listen",
                "--io-timeout-ms" => "--io-timeout-ms",
                "--status-interval-ms" => "--status-interval-ms",
                "--reconnect-delay-ms" => "--reconnect-delay-ms",
                "--stop-at-lsn" => "--stop-at-lsn",
                "--no-create-slot" => {
                    if flags.insert("--no-create-slot", OsString::new()).is_some() {
                        return Err("duplicate --no-create-slot".into());
                    }
                    continue;
                }
                "--snapshot-publication" => {
                    if flags
                        .insert("--snapshot-publication", OsString::new())
                        .is_some()
                    {
                        return Err("duplicate --snapshot-publication".into());
                    }
                    continue;
                }
                "--skip-rls" => {
                    if flags.insert("--skip-rls", OsString::new()).is_some() {
                        return Err("duplicate --skip-rls".into());
                    }
                    continue;
                }
                "--recreate-slot-if-empty" => {
                    return Err(
                        "--recreate-slot-if-empty is not supported: automatic DROP_REPLICATION_SLOT is forbidden; use a dedicated --slot name after approved source cleanup"
                            .into(),
                    );
                }
                "--allow-stream-truncate" => {
                    if flags
                        .insert("--allow-stream-truncate", OsString::new())
                        .is_some()
                    {
                        return Err("duplicate --allow-stream-truncate".into());
                    }
                    continue;
                }
                "--allow-truncate-restart-identity" => {
                    if flags
                        .insert("--allow-truncate-restart-identity", OsString::new())
                        .is_some()
                    {
                        return Err("duplicate --allow-truncate-restart-identity".into());
                    }
                    continue;
                }
                "--allow-truncate-triggers" => {
                    if flags
                        .insert("--allow-truncate-triggers", OsString::new())
                        .is_some()
                    {
                        return Err("duplicate --allow-truncate-triggers".into());
                    }
                    continue;
                }
                "--allow-truncate-cascade" => {
                    if flags
                        .insert("--allow-truncate-cascade", OsString::new())
                        .is_some()
                    {
                        return Err("duplicate --allow-truncate-cascade".into());
                    }
                    continue;
                }
                "--snapshot-table" => {
                    snapshot_tables.push(parse_qualified_table(&mut args, "--snapshot-table")?);
                    continue;
                }
                "--exclusive-truncate-table" => {
                    exclusive_truncate_tables.push(parse_qualified_table(
                        &mut args,
                        "--exclusive-truncate-table",
                    )?);
                    continue;
                }
                "--filtered-table" => {
                    filtered_tables.push(parse_qualified_table(&mut args, "--filtered-table")?);
                    continue;
                }
                other => return Err(format!("unknown cdc follow option '{other}'")),
            };
            let value = args
                .next()
                .ok_or_else(|| format!("missing value for {canonical}"))?;
            if flags.insert(canonical, value).is_some() {
                return Err(format!("duplicate {canonical}"));
            }
        }

        let source = parse_endpoint_args(&mut flags, "source")?;
        let target = parse_endpoint_args(&mut flags, "target")?;
        let slot_name = req_utf8(&mut flags, "--slot")?;
        let publication_name = req_utf8(&mut flags, "--publication")?;
        let create_slot_if_missing = flags.remove("--no-create-slot").is_none();
        let snapshot_publication = flags.remove("--snapshot-publication").is_some();
        let skip_rls = flags.remove("--skip-rls").is_some();
        let truncate_scope = TruncateScope {
            exclusive_tables: exclusive_truncate_tables,
            filtered_tables,
            allow_stream_truncate: flags.remove("--allow-stream-truncate").is_some(),
            allow_restart_identity: flags.remove("--allow-truncate-restart-identity").is_some(),
            allow_truncate_triggers: flags.remove("--allow-truncate-triggers").is_some(),
            allow_cascade: flags.remove("--allow-truncate-cascade").is_some(),
        };
        let watermark_table = opt_utf8(&mut flags, "--watermark-table")?
            .unwrap_or_else(|| "_data_cdc_watermarks".to_owned());
        let metrics_listen = opt_utf8(&mut flags, "--metrics-listen")?
            .map(|s| {
                s.parse::<SocketAddr>().map_err(|_| {
                    "--metrics-listen requires a valid host:port socket address".to_owned()
                })
            })
            .transpose()?;
        let io_timeout = Duration::from_millis(opt_millis(&mut flags, "--io-timeout-ms", 500)?);
        let status_interval =
            Duration::from_millis(opt_millis(&mut flags, "--status-interval-ms", 5_000)?);
        let reconnect_delay =
            Duration::from_millis(opt_millis(&mut flags, "--reconnect-delay-ms", 1_000)?);
        let stop_at_lsn = opt_utf8(&mut flags, "--stop-at-lsn")?
            .map(|s| {
                s.parse::<Lsn>()
                    .map_err(|_| "--stop-at-lsn requires a valid PostgreSQL LSN (HI/LO)".to_owned())
            })
            .transpose()?;

        Ok(Self {
            source,
            target,
            slot_name,
            publication_name,
            create_slot_if_missing,
            snapshot_tables,
            snapshot_publication,
            skip_rls,
            truncate_scope,
            watermark_table,
            metrics_listen,
            io_timeout,
            status_interval,
            reconnect_delay,
            stop_at_lsn,
        })
    }
}

fn parse_qualified_table(
    args: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<(String, String), String> {
    let val = args
        .next()
        .ok_or_else(|| format!("{flag} requires <schema.table>"))?;
    let s = val
        .into_string()
        .map_err(|_| format!("{flag} requires UTF-8"))?;
    let (schema, table) = s
        .split_once('.')
        .filter(|(sch, tbl)| !sch.is_empty() && !tbl.is_empty())
        .ok_or_else(|| format!("{flag} requires <schema.table>"))?;
    Ok((schema.to_owned(), table.to_owned()))
}

fn parse_endpoint_args(
    flags: &mut BTreeMap<&'static str, OsString>,
    prefix: &str,
) -> Result<CdcEndpointArgs, String> {
    let (k_addr, k_user, k_db, k_pwf, k_pwe, k_trust, k_ca, k_sni) = if prefix == "source" {
        (
            "--source-addr",
            "--source-user",
            "--source-database",
            "--source-password-file",
            "--source-password-env",
            "--source-trust",
            "--source-tls-ca-cert",
            "--source-tls-server-name",
        )
    } else {
        (
            "--target-addr",
            "--target-user",
            "--target-database",
            "--target-password-file",
            "--target-password-env",
            "--target-trust",
            "--target-tls-ca-cert",
            "--target-tls-server-name",
        )
    };
    let addr = req_utf8(flags, k_addr)?;
    let user = req_utf8(flags, k_user)?;
    let database = req_utf8(flags, k_db)?;
    let tls = match (flags.remove(k_ca), flags.remove(k_sni)) {
        (None, None) => None,
        (Some(ca), Some(sni)) => Some((
            PathBuf::from(ca),
            sni.into_string()
                .map_err(|_| format!("{k_sni} requires UTF-8"))?,
        )),
        _ => return Err(format!("{k_ca} and {k_sni} must be provided together")),
    };
    let auth = match (
        flags.remove(k_trust),
        flags.remove(k_pwf),
        flags.remove(k_pwe),
    ) {
        (Some(_), None, None) => CdcAuth::Trust,
        (None, Some(path), None) => CdcAuth::Password(Credential::File(path.into())),
        (None, None, Some(var)) => CdcAuth::Password(Credential::Env(var)),
        (None, None, None) => {
            return Err(format!(
                "{prefix} requires {k_pwf}, {k_pwe}, or loopback {k_trust}"
            ));
        }
        _ => {
            return Err(format!(
                "{k_trust}, {k_pwf}, and {k_pwe} are mutually exclusive"
            ));
        }
    };
    Ok(CdcEndpointArgs {
        addr,
        user,
        database,
        auth,
        tls,
    })
}

fn req_utf8(
    flags: &mut BTreeMap<&'static str, OsString>,
    key: &'static str,
) -> Result<String, String> {
    let raw = flags
        .remove(key)
        .ok_or_else(|| format!("cdc follow requires {key}"))?;
    raw.into_string()
        .map_err(|_| format!("{key} requires UTF-8"))
}

fn opt_utf8(
    flags: &mut BTreeMap<&'static str, OsString>,
    key: &'static str,
) -> Result<Option<String>, String> {
    flags
        .remove(key)
        .map(|v| v.into_string().map_err(|_| format!("{key} requires UTF-8")))
        .transpose()
}

fn opt_millis(
    flags: &mut BTreeMap<&'static str, OsString>,
    key: &'static str,
    default: u64,
) -> Result<u64, String> {
    let Some(raw) = opt_utf8(flags, key)? else {
        return Ok(default);
    };
    raw.parse::<u64>()
        .ok()
        .filter(|n| (1..=i32::MAX as u64).contains(n))
        .ok_or_else(|| format!("{key} requires milliseconds in 1..={}", i32::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn os(items: &[&str]) -> impl Iterator<Item = OsString> {
        items
            .iter()
            .map(OsString::from)
            .collect::<Vec<_>>()
            .into_iter()
    }

    #[test]
    fn parses_cdc_follow_options_and_enforces_transport_boundaries() {
        let opts = CdcFollowOptions::parse(os(&[
            "follow",
            "--source-addr",
            "127.0.0.1:5432",
            "--source-user",
            "repl",
            "--source-database",
            "app",
            "--source-trust",
            "--target-addr",
            "127.0.0.1:5433",
            "--target-user",
            "postgres",
            "--target-database",
            "postgres",
            "--target-trust",
            "--slot",
            "app_slot",
            "--publication",
            "app_pub",
            "--snapshot-table",
            "public.users",
            "--snapshot-table",
            "public.events",
            "--metrics-listen",
            "127.0.0.1:9190",
            "--stop-at-lsn",
            "0/2000",
        ]))
        .expect("parse cdc follow");
        assert_eq!(opts.slot_name, "app_slot");
        assert_eq!(opts.publication_name, "app_pub");
        assert_eq!(
            opts.snapshot_tables,
            vec![
                ("public".to_owned(), "users".to_owned()),
                ("public".to_owned(), "events".to_owned()),
            ]
        );
        assert_eq!(opts.stop_at_lsn, Some(Lsn::new(0x2000)));
        assert!(opts.source.resolve("source").is_ok());

        // Plaintext non-loopback must fail closed.
        let remote = CdcEndpointArgs {
            addr: "10.0.0.5:5432".to_owned(),
            user: "repl".to_owned(),
            database: "app".to_owned(),
            auth: CdcAuth::Trust,
            tls: None,
        };
        assert!(remote.resolve("source").is_err());
    }

    #[test]
    fn parses_cdc_follow_snapshot_publication_truncate_scope_and_rejects_recreate_flag() {
        let opts = CdcFollowOptions::parse(os(&[
            "follow",
            "--source-addr",
            "127.0.0.1:5432",
            "--source-user",
            "repl",
            "--source-database",
            "app",
            "--source-trust",
            "--target-addr",
            "127.0.0.1:5433",
            "--target-user",
            "postgres",
            "--target-database",
            "postgres",
            "--target-trust",
            "--slot",
            "app_slot",
            "--publication",
            "app_pub",
            "--snapshot-publication",
            "--skip-rls",
            "--exclusive-truncate-table",
            "public.scratch",
            "--filtered-table",
            "public.tenant_rows",
            "--allow-stream-truncate",
            "--allow-truncate-restart-identity",
            "--allow-truncate-triggers",
            "--allow-truncate-cascade",
        ]))
        .expect("parse publication snapshot and truncate scope flags");
        assert!(opts.snapshot_publication);
        assert!(opts.skip_rls);
        assert!(opts.snapshot_tables.is_empty());
        assert_eq!(
            opts.truncate_scope.exclusive_tables,
            vec![("public".to_owned(), "scratch".to_owned())]
        );
        assert_eq!(
            opts.truncate_scope.filtered_tables,
            vec![("public".to_owned(), "tenant_rows".to_owned())]
        );
        assert!(opts.truncate_scope.allow_stream_truncate);
        assert!(opts.truncate_scope.allow_restart_identity);
        assert!(opts.truncate_scope.allow_truncate_triggers);
        assert!(opts.truncate_scope.allow_cascade);

        let legacy_recreate = CdcFollowOptions::parse(os(&[
            "follow",
            "--source-addr",
            "127.0.0.1:5432",
            "--source-user",
            "repl",
            "--source-database",
            "app",
            "--source-trust",
            "--target-addr",
            "127.0.0.1:5433",
            "--target-user",
            "postgres",
            "--target-database",
            "postgres",
            "--target-trust",
            "--slot",
            "app_slot",
            "--publication",
            "app_pub",
            "--recreate-slot-if-empty",
        ]));
        let err = legacy_recreate
            .err()
            .expect("legacy --recreate-slot-if-empty must be rejected");
        assert!(err.contains("DROP_REPLICATION_SLOT"), "err={err}");

        let dup = CdcFollowOptions::parse(os(&[
            "follow",
            "--source-addr",
            "127.0.0.1:5432",
            "--source-user",
            "repl",
            "--source-database",
            "app",
            "--source-trust",
            "--target-addr",
            "127.0.0.1:5433",
            "--target-user",
            "postgres",
            "--target-database",
            "postgres",
            "--target-trust",
            "--slot",
            "app_slot",
            "--publication",
            "app_pub",
            "--snapshot-publication",
            "--snapshot-publication",
        ]));
        assert!(dup.is_err());
    }
}
