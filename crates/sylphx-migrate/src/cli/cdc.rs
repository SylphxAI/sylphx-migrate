use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::Duration,
};

use sylphx_migrate::{CdcConfig, CdcStats, CdcStep, PgLogicalFollower};
use sylphx_pgwire::Lsn;

pub(super) use super::cdc_options::CdcFollowOptions;

struct MetricsState {
    slot: String,
    stats: Mutex<CdcStats>,
    connected: AtomicBool,
    reconnects: AtomicU64,
}

impl MetricsState {
    fn render_metrics(&self) -> String {
        let stats = *self
            .stats
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut out = stats.prometheus_metrics(&self.slot);
        let escaped = self.slot.replace('\\', "\\\\").replace('"', "\\\"");
        let up = u8::from(self.connected.load(Ordering::Relaxed));
        let reconns = self.reconnects.load(Ordering::Relaxed);
        out.push_str(&format!(
            concat!(
                "# TYPE datad_cdc_up gauge\n",
                "datad_cdc_up{{slot=\"{s}\"}} {up}\n",
                "# TYPE datad_cdc_reconnects_total counter\n",
                "datad_cdc_reconnects_total{{slot=\"{s}\"}} {reconns}\n",
            ),
            s = escaped,
            up = up,
            reconns = reconns,
        ));
        out
    }
}

fn spawn_metrics_server(
    bind: SocketAddr,
    state: Arc<MetricsState>,
    stop: Arc<AtomicBool>,
) -> Result<thread::JoinHandle<()>, String> {
    let listener = TcpListener::bind(bind)
        .map_err(|e| format!("failed to bind --metrics-listen {bind}: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to set metrics listener nonblocking: {e}"))?;
    Ok(thread::spawn(move || {
        while !stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                    let mut req = [0u8; 1024];
                    let n = stream.read(&mut req).unwrap_or(0);
                    let first_line = std::str::from_utf8(&req[..n])
                        .unwrap_or("")
                        .lines()
                        .next()
                        .unwrap_or("");
                    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
                    let (status, content_type, body) = match path {
                        "/metrics" => (
                            "200 OK",
                            "text/plain; version=0.0.4; charset=utf-8",
                            state.render_metrics(),
                        ),
                        "/healthz" => {
                            if state.connected.load(Ordering::Relaxed) {
                                ("200 OK", "text/plain; charset=utf-8", "ok\n".to_owned())
                            } else {
                                (
                                    "503 Service Unavailable",
                                    "text/plain; charset=utf-8",
                                    "reconnecting\n".to_owned(),
                                )
                            }
                        }
                        _ => (
                            "404 Not Found",
                            "text/plain; charset=utf-8",
                            "not found\n".to_owned(),
                        ),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len(),
                    );
                    let _ = stream.write_all(resp.as_bytes());
                    let _ = stream.flush();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(_) => break,
            }
        }
    }))
}

pub(super) fn run_cdc_follow(opts: &CdcFollowOptions) -> Result<ExitCode, String> {
    let src_resolved = opts.source.resolve("source")?;
    let dst_resolved = opts.target.resolve("target")?;

    let mut cfg = CdcConfig::new(&opts.slot_name, &opts.publication_name);
    cfg.create_slot_if_missing = opts.create_slot_if_missing;
    cfg.snapshot_tables = opts.snapshot_tables.clone();
    cfg.snapshot_publication = opts.snapshot_publication;
    cfg.skip_rls = opts.skip_rls;
    cfg.truncate_scope = opts.truncate_scope.clone();
    cfg.watermark_table = opts.watermark_table.clone();
    cfg.status_interval = opts.status_interval;

    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop_sig = Arc::clone(&stop);
        let _ = ctrlc::set_handler(move || {
            stop_sig.store(true, Ordering::SeqCst);
        });
    }

    let metrics_state = Arc::new(MetricsState {
        slot: opts.slot_name.clone(),
        stats: Mutex::new(CdcStats::default()),
        connected: AtomicBool::new(false),
        reconnects: AtomicU64::new(0),
    });

    let metrics_handle = opts
        .metrics_listen
        .map(|bind| spawn_metrics_server(bind, Arc::clone(&metrics_state), Arc::clone(&stop)))
        .transpose()?;

    let mut first_connect = true;
    let mut stop_reason = if opts.stop_at_lsn.is_some() {
        "interrupted_before_target_lsn"
    } else {
        "stopped"
    };
    let mut exit_success = opts.stop_at_lsn.is_none();
    let mut durable_known = true;
    let mut transport_error: Option<String> = None;

    while !stop.load(Ordering::Relaxed) {
        let src_ep = opts.source.as_endpoint(&src_resolved, opts.io_timeout);
        let dst_ep = opts
            .target
            .as_endpoint(&dst_resolved, Duration::from_secs(30));

        match PgLogicalFollower::connect(&src_ep, &dst_ep, cfg.clone()) {
            Ok(mut follower) => {
                if !first_connect {
                    metrics_state.reconnects.fetch_add(1, Ordering::Relaxed);
                }
                first_connect = false;
                metrics_state.connected.store(true, Ordering::Relaxed);
                let source_identity = follower.source_identity().to_owned();
                if let Ok(mut s) = metrics_state.stats.lock() {
                    *s = follower.stats();
                }

                let mut break_outer = false;
                loop {
                    if let Some(target_lsn) = opts.stop_at_lsn
                        && follower.stats().confirmed_flush_lsn >= target_lsn
                    {
                        let feedback_ok = if follower.stats().last_feedback_lsn
                            >= Some(follower.stats().confirmed_flush_lsn)
                        {
                            Ok(())
                        } else {
                            follower.acknowledge_flush()
                        };
                        if let Ok(mut s) = metrics_state.stats.lock() {
                            *s = follower.stats();
                        }
                        match feedback_ok {
                            Ok(()) => {
                                follower.graceful_shutdown();
                                stop_reason = "reached_target_lsn";
                                exit_success = true;
                            }
                            Err(err) => {
                                stop_reason = "upstream_feedback_failed";
                                transport_error = Some(err.to_string());
                                exit_success = false;
                            }
                        }
                        break_outer = true;
                        break;
                    }
                    if stop.load(Ordering::Relaxed) {
                        follower.graceful_shutdown();
                        if let Ok(mut s) = metrics_state.stats.lock() {
                            *s = follower.stats();
                        }
                        if opts.stop_at_lsn.is_some() {
                            stop_reason = "interrupted_before_target_lsn";
                            exit_success = false;
                        } else {
                            stop_reason = "stopped";
                            exit_success = true;
                        }
                        break_outer = true;
                        break;
                    }
                    match follower.step() {
                        Ok(CdcStep::StreamEnded) => {
                            if let Ok(mut s) = metrics_state.stats.lock() {
                                *s = follower.stats();
                            }
                            if let Some(target_lsn) = opts.stop_at_lsn {
                                let st = follower.stats();
                                if st.confirmed_flush_lsn >= target_lsn {
                                    if st.last_feedback_lsn >= Some(target_lsn) {
                                        stop_reason = "reached_target_lsn";
                                        exit_success = true;
                                    } else {
                                        stop_reason = "upstream_feedback_failed";
                                        transport_error = Some(
                                            "replication stream ended before target LSN feedback was acknowledged"
                                                .to_owned(),
                                        );
                                        exit_success = false;
                                    }
                                } else {
                                    stop_reason = "stream_ended_before_target_lsn";
                                    exit_success = false;
                                }
                                break_outer = true;
                            }
                            break;
                        }
                        Ok(_) => {
                            if let Ok(mut s) = metrics_state.stats.lock() {
                                *s = follower.stats();
                            }
                        }
                        Err(err) => {
                            let mut st = follower.stats();
                            if let Ok(mut s) = metrics_state.stats.lock() {
                                *s = st;
                            }
                            if let Some(target_lsn) = opts.stop_at_lsn {
                                let probe_ep = opts.target.as_endpoint(
                                    &dst_resolved,
                                    opts.io_timeout.max(Duration::from_secs(2)),
                                );
                                match PgLogicalFollower::read_verified_watermark(
                                    &probe_ep,
                                    &cfg.watermark_table,
                                    &cfg.slot_name,
                                    &source_identity,
                                ) {
                                    Ok(durable_opt) => {
                                        let (durable_lsn, durable_txns) =
                                            durable_opt.unwrap_or((Lsn::ZERO, 0));
                                        if durable_lsn > st.confirmed_flush_lsn {
                                            st.confirmed_flush_lsn = durable_lsn;
                                        }
                                        if durable_txns > st.applied_txns {
                                            st.applied_txns = durable_txns;
                                        }
                                        if let Ok(mut s) = metrics_state.stats.lock() {
                                            *s = st;
                                        }
                                        durable_known = true;
                                        transport_error = Some(err.to_string());
                                        if st.confirmed_flush_lsn >= target_lsn {
                                            stop_reason = "upstream_feedback_failed";
                                        } else if stop.load(Ordering::Relaxed) {
                                            stop_reason = "interrupted_before_target_lsn";
                                        } else {
                                            stop_reason = "stream_error_before_target_lsn";
                                        }
                                    }
                                    Err(probe_err) => {
                                        durable_known = false;
                                        stop_reason = "durable_progress_unknown";
                                        transport_error = Some(format!(
                                            "{err}; durable watermark check failed: {probe_err}"
                                        ));
                                    }
                                }
                                exit_success = false;
                                break_outer = true;
                                break;
                            }
                            eprintln!(
                                "sylphx-migrate cdc: stream interrupted ({err}); reconnecting in {}ms",
                                opts.reconnect_delay.as_millis()
                            );
                            break;
                        }
                    }
                }
                metrics_state.connected.store(false, Ordering::Relaxed);
                if break_outer || stop.load(Ordering::Relaxed) {
                    break;
                }
            }
            Err(err) => {
                metrics_state.connected.store(false, Ordering::Relaxed);
                if opts.stop_at_lsn.is_some() {
                    stop.store(true, Ordering::SeqCst);
                    if let Some(h) = metrics_handle {
                        let _ = h.join();
                    }
                    return Err(format!("cdc follow failed to connect: {err}"));
                }
                eprintln!(
                    "sylphx-migrate cdc: connect error ({err}); retrying in {}ms",
                    opts.reconnect_delay.as_millis()
                );
                first_connect = false;
            }
        }

        // Interruptible reconnect sleep so SIGTERM exits promptly.
        let mut waited = Duration::ZERO;
        while waited < opts.reconnect_delay && !stop.load(Ordering::Relaxed) {
            let slice = (opts.reconnect_delay - waited).min(Duration::from_millis(50));
            thread::sleep(slice);
            waited += slice;
        }
    }

    stop.store(true, Ordering::SeqCst);
    if let Some(h) = metrics_handle {
        let _ = h.join();
    }

    let final_stats = *metrics_state
        .stats
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let confirmed_value = if durable_known {
        serde_json::Value::String(final_stats.confirmed_flush_lsn.to_string())
    } else {
        serde_json::Value::String("unknown".to_owned())
    };
    let mut summary = serde_json::Map::new();
    summary.insert(
        "slot".into(),
        serde_json::Value::String(opts.slot_name.clone()),
    );
    summary.insert("applied_txns".into(), final_stats.applied_txns.into());
    summary.insert("applied_inserts".into(), final_stats.applied_inserts.into());
    summary.insert("applied_updates".into(), final_stats.applied_updates.into());
    summary.insert("applied_deletes".into(), final_stats.applied_deletes.into());
    summary.insert(
        "applied_truncates".into(),
        final_stats.applied_truncates.into(),
    );
    summary.insert("snapshot_rows".into(), final_stats.snapshot_rows.into());
    summary.insert("confirmed_flush_lsn".into(), confirmed_value);
    summary.insert("lag_bytes".into(), final_stats.lag_bytes().into());
    if let Some(target_lsn) = opts.stop_at_lsn {
        summary.insert("stop_at_lsn".into(), target_lsn.to_string().into());
    }
    summary.insert("stop_reason".into(), stop_reason.into());
    summary.insert("durable_progress_known".into(), durable_known.into());
    summary.insert(
        "last_feedback_lsn".into(),
        match final_stats.last_feedback_lsn {
            Some(lsn) => serde_json::Value::String(lsn.to_string()),
            None => serde_json::Value::Null,
        },
    );
    if let Some(ref err) = transport_error {
        summary.insert(
            "transport_error".into(),
            serde_json::Value::String(err.clone()),
        );
    }
    println!("{}", serde_json::Value::Object(summary));
    if !exit_success {
        if let Some(target_lsn) = opts.stop_at_lsn {
            let actual = if durable_known {
                final_stats.confirmed_flush_lsn.to_string()
            } else {
                "unknown".to_owned()
            };
            let detail = transport_error
                .as_deref()
                .map(|e| format!(" ({e})"))
                .unwrap_or_default();
            eprintln!(
                "sylphx-migrate cdc follow did not complete cleanly: stop_reason={stop_reason} target_lsn={target_lsn} confirmed_flush_lsn={actual}{detail}"
            );
        }
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}
