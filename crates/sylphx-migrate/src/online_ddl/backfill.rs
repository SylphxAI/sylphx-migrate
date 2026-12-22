use std::{thread, time::Duration};

use sylphx_pgwire::TxStatus::InTransaction;

use crate::{
    dialect::{DatabaseDialect, PostgresDialect},
    pg_wire::Connection,
};

use super::{
    JOBS_TABLE, OnlineDdlError, OnlineDdlOp, OnlineDdlPlan, OnlineDdlReport, OnlineDdlStage,
    ensure_jobs_table, persist_stage, read_job, run_transaction, sql_escape,
};

pub(super) fn execute_backfill_batches(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
    cursor: &mut Option<String>,
    rows_backfilled: &mut u64,
    pause_after_one_batch: bool,
) -> Result<(usize, bool), OnlineDdlError> {
    let pg = PostgresDialect;
    let qtable = pg.qualify(&plan.table);
    let step = plan
        .steps
        .iter()
        .find(|s| s.stage == OnlineDdlStage::ChunkedBackfill)
        .ok_or_else(|| OnlineDdlError::CorruptJobState {
            detail: "missing ChunkedBackfill step".into(),
        })?;
    if step.sql.is_empty() {
        run_transaction(conn, |conn| {
            persist_stage(conn, plan, OnlineDdlStage::Validate, InTransaction)
        })?;
        return Ok((0, true));
    }

    let base_update = &step.sql[0];
    let (set_clause, where_clause) =
        split_update_set_where(base_update).ok_or_else(|| OnlineDdlError::CorruptJobState {
            detail: "invalid backfill UPDATE SQL".into(),
        })?;
    let mut batches = 0usize;

    loop {
        let (key_expr, cmp_col, cursor_pred) = match (&plan.primary_key_column, cursor.as_ref()) {
            (Some(pk), None) => (pg.quote_ident(pk), pg.quote_ident(pk), String::new()),
            (Some(pk), Some(prev)) => {
                let qpk = pg.quote_ident(pk);
                let lit = if plan.pk_is_integer {
                    prev.clone()
                } else {
                    format!("'{}'", sql_escape(prev))
                };
                (qpk.clone(), qpk.clone(), format!(" WHERE {qpk} > {lit}"))
            }
            (None, None) => ("ctid::text".to_owned(), "ctid".to_owned(), String::new()),
            (None, Some(prev)) => (
                "ctid::text".to_owned(),
                "ctid".to_owned(),
                format!(" WHERE ctid > '{}'::tid", sql_escape(prev)),
            ),
        };
        let select_sql = format!(
            "SELECT {key_expr} FROM {qtable}{cursor_pred} ORDER BY {cmp_col} LIMIT {}",
            plan.config.batch_size
        );
        let checkpoint = run_transaction(conn, |conn| {
            let batch_rows = conn.query(&select_sql, InTransaction)?;
            if batch_rows.rows.is_empty() {
                persist_stage(conn, plan, OnlineDdlStage::Validate, InTransaction)?;
                return Ok(None);
            }

            let mut keys = Vec::with_capacity(batch_rows.rows.len());
            let mut last_key = "";
            for row in &batch_rows.rows {
                let Some(Some(bytes)) = row.first() else {
                    return Err(OnlineDdlError::CorruptJobState {
                        detail: "NULL key returned during chunked backfill".into(),
                    });
                };
                let raw =
                    std::str::from_utf8(bytes).map_err(|_| OnlineDdlError::CorruptJobState {
                        detail: "non-UTF-8 key during backfill".into(),
                    })?;
                last_key = raw;
                if plan.primary_key_column.is_some() {
                    if plan.pk_is_integer {
                        keys.push(raw.to_owned());
                    } else {
                        keys.push(format!("'{}'", sql_escape(raw)));
                    }
                } else {
                    keys.push(format!("'{}'::tid", sql_escape(raw)));
                }
            }
            let batch_update = format!(
                "{set_clause} WHERE {cmp_col} IN ({}) AND ({where_clause})",
                keys.join(", ")
            );
            let updated = conn.query(&batch_update, InTransaction)?;
            let affected = parse_update_count(&updated.tag);
            let total = rows_backfilled.saturating_add(affected);
            conn.command(
                &format!(
                    "UPDATE {JOBS_TABLE} SET cursor = '{}', rows_backfilled = {} WHERE job_id = '{}'",
                    sql_escape(last_key),
                    total,
                    sql_escape(&plan.job_id)
                ),
                InTransaction,
                "UPDATE 1",
            )?;
            Ok(Some((last_key.to_owned(), total)))
        })?;
        let Some((last_key, total)) = checkpoint else {
            return Ok((batches, true));
        };
        *rows_backfilled = total;
        *cursor = Some(last_key);
        batches += 1;

        if pause_after_one_batch {
            return Ok((batches, false));
        }
        if plan.config.throttle_ms > 0 {
            thread::sleep(Duration::from_millis(plan.config.throttle_ms));
        }
    }
}

pub(super) fn abort_job(
    conn: &mut Connection<'_>,
    plan: &OnlineDdlPlan,
) -> Result<OnlineDdlReport, OnlineDdlError> {
    ensure_jobs_table(conn)?;
    let Some(job) = read_job(conn, plan)? else {
        return Err(OnlineDdlError::CorruptJobState {
            detail: format!("job {} does not exist", plan.job_id),
        });
    };
    if !job.stage.is_abortable() {
        return Err(OnlineDdlError::AbortPastCutover { stage: job.stage });
    }
    let pg = PostgresDialect;
    let qtable = pg.qualify(&plan.table);
    run_transaction(conn, |conn| {
        conn.command(
            &format!("LOCK TABLE {qtable} IN ACCESS EXCLUSIVE MODE NOWAIT"),
            InTransaction,
            "LOCK TABLE",
        )?;
        for trg in &plan.trigger_names {
            conn.query(
                &format!("DROP TRIGGER IF EXISTS {trg} ON {qtable}"),
                InTransaction,
            )?;
        }
        for f in &plan.function_names {
            conn.query(&format!("DROP FUNCTION IF EXISTS {f}()"), InTransaction)?;
        }
        match &plan.operation {
            OnlineDdlOp::AlterColumnType { .. } | OnlineDdlOp::RenameColumn { .. } => {
                if let Some(shadow) = &plan.shadow_column {
                    conn.query(
                        &format!(
                            "ALTER TABLE {qtable} DROP COLUMN IF EXISTS {}",
                            pg.quote_ident(shadow)
                        ),
                        InTransaction,
                    )?;
                }
                let short = plan.job_id.strip_prefix("sm_").unwrap_or(&plan.job_id);
                conn.query(
                    &format!("ALTER TABLE {qtable} DROP CONSTRAINT IF EXISTS _sm_nn_{short}"),
                    InTransaction,
                )?;
            }
            OnlineDdlOp::SetNotNull { .. } | OnlineDdlOp::AddConstraint { .. } => {
                if let Some(ck) = &plan.retired_artifact {
                    conn.query(
                        &format!(
                            "ALTER TABLE {qtable} DROP CONSTRAINT IF EXISTS {}",
                            pg.quote_ident(ck)
                        ),
                        InTransaction,
                    )?;
                }
            }
        }
        conn.command(
            &format!(
                "UPDATE {JOBS_TABLE} SET stage = '{}', aborted = true WHERE job_id = '{}'",
                OnlineDdlStage::Aborted.as_str(),
                sql_escape(&plan.job_id)
            ),
            InTransaction,
            "UPDATE 1",
        )?;
        Ok(())
    })?;
    Ok(OnlineDdlReport {
        job_id: plan.job_id.clone(),
        resumed_from_stage: Some(job.stage),
        final_stage: OnlineDdlStage::Aborted,
        rows_backfilled: job.rows_backfilled,
        batches_executed: 0,
        aborted: true,
    })
}

fn split_update_set_where(sql: &str) -> Option<(&str, &str)> {
    let idx = sql.find(" WHERE ")?;
    let set_part = &sql[..idx];
    let where_part = &sql[idx + " WHERE ".len()..];
    Some((set_part, where_part))
}

fn parse_update_count(tag: &str) -> u64 {
    tag.strip_prefix("UPDATE ")
        .and_then(|n| n.trim().parse::<u64>().ok())
        .unwrap_or(0)
}
