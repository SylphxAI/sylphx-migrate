use super::file_error;
use std::{fs, path::Path};
use sylphx_migrate::{SchemaModel, parse_schema_dir, parse_schema_sql};

pub(super) fn read_schema_spec(spec: &str) -> Result<SchemaModel, String> {
    if spec == "empty" {
        return Ok(SchemaModel::default());
    }
    let path = Path::new(spec);
    if path.is_dir() {
        parse_schema_dir(path).map_err(file_error)
    } else {
        parse_schema_sql(&read_schema_file(spec)?).map_err(file_error)
    }
}

pub(super) fn read_schema_sql_text(spec: &str) -> Result<String, String> {
    if spec == "empty" {
        return Ok(String::new());
    }
    let path = Path::new(spec);
    if path.is_dir() {
        let mut entries: Vec<_> = fs::read_dir(path)
            .map_err(|_| format!("cannot read schema directory: {spec}"))?
            .collect::<Result<_, _>>()
            .map_err(|_| format!("cannot enumerate schema directory: {spec}"))?;
        entries.sort_by_key(fs::DirEntry::file_name);
        let mut combined = String::new();
        let mut count = 0usize;
        for entry in entries {
            let kind = entry
                .file_type()
                .map_err(|_| "cannot inspect schema directory entry")?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                return Err("schema filenames must be UTF-8".into());
            };
            if !name_str.ends_with(".sql") {
                continue;
            }
            if !kind.is_file() {
                return Err("schema directory entries must be regular files (not symlinks)".into());
            }
            let bytes = fs::read(entry.path()).map_err(|_| "cannot read schema file")?;
            let sql =
                String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())?;
            if !combined.is_empty() {
                combined.push('\n');
            }
            combined.push_str(&sql);
            count += 1;
        }
        if count == 0 {
            return Err(format!("schema directory has no SQL files: {spec}"));
        }
        Ok(combined)
    } else {
        read_schema_file(spec)
    }
}

fn read_schema_file(spec: &str) -> Result<String, String> {
    let bytes = fs::read(spec).map_err(|_| format!("cannot read schema file: {spec}"))?;
    String::from_utf8(bytes).map_err(|_| sylphx_migrate::SQL_LEX_ERROR.to_owned())
}
