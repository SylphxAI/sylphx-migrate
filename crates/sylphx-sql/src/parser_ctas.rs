use crate::{
    ast::Statement,
    ast_ctas::{CreateTableAs, CreateTableAsExecute, QueryTable},
    parser::{Parser, Result},
    token::{Keyword as K, TokenKind as T},
};

impl Parser<'_> {
    // Probe only the ambiguous suffix after CREATE TABLE's common prefix.
    // If it is not AS, restore the cursor for the ordinary table definition.
    pub(crate) fn table_as(
        &mut self,
        persistence: Option<&'static str>,
    ) -> Result<Option<Statement>> {
        let tail = self.checkpoint(|p| {
            let if_not_exists = p.if_absent()?;
            let name = p.name()?;
            let columns = p.columns()?;
            let method = if p.kw(K::Using) {
                Some(p.ident()?)
            } else {
                None
            };
            let options = if p.kw(K::With) {
                p.parens(|p| p.list(Self::reloption))?
            } else {
                if p.kw(K::Without) {
                    p.need(K::Oids)?;
                }
                Vec::new()
            };
            let (on_commit_explicit, on_commit_delete_rows, on_commit_drop) = p.on_commit()?;
            let tablespace = if p.kw(K::Tablespace) {
                Some(p.ident()?)
            } else {
                None
            };
            p.need(K::As)?;
            Ok((
                if_not_exists,
                QueryTable {
                    name,
                    persistence,
                    columns,
                    method,
                    tablespace,
                    options,
                    on_commit_explicit,
                    on_commit_delete_rows,
                    on_commit_drop,
                },
            ))
        });
        let Some((if_not_exists, table)) = tail else {
            return Ok(None);
        };
        if self.is_kw(K::Execute) {
            return Ok(Some(Statement::CreateTableAsExecute(Box::new(
                CreateTableAsExecute {
                    table,
                    execute: self.execute()?,
                    if_not_exists,
                    no_data: self.table_as_no_data()?,
                },
            ))));
        }
        Ok(Some(Statement::CreateTableAs(Box::new(CreateTableAs {
            table,
            query: self.query()?,
            select_into: false,
            if_not_exists,
            no_data: self.table_as_no_data()?,
        }))))
    }

    pub(crate) fn table_as_no_data(&mut self) -> Result<bool> {
        Ok(if self.kw(K::With) {
            let no = self.kw(K::No);
            self.need(K::Data)?;
            no
        } else {
            false
        })
    }

    pub(crate) fn select_into_target(&mut self) -> Result<QueryTable> {
        let local = self.word("local") || self.word("global");
        let persistence = if self.kw(K::Temp) || self.kw(K::Temporary) {
            Some("TEMPORARY")
        } else if local {
            return Err(self.expected("TEMPORARY"));
        } else if self.kw(K::Unlogged) {
            Some("UNLOGGED")
        } else {
            None
        };
        self.kw(K::Table);
        Ok(QueryTable {
            name: self.name()?,
            persistence,
            columns: Vec::new(),
            method: None,
            tablespace: None,
            options: Vec::new(),
            on_commit_explicit: false,
            on_commit_delete_rows: false,
            on_commit_drop: false,
        })
    }

    pub(crate) fn maybe_table_as(&mut self) -> Result<Option<Statement>> {
        if !self.is_kw(K::Create) {
            return Ok(None);
        }
        let prefix = self.checkpoint(|p| {
            p.need(K::Create)?;
            let local = p.word("local") || p.word("global");
            let persistence = if p.kw(K::Temp) || p.kw(K::Temporary) {
                Some("TEMPORARY")
            } else if local {
                return Err(p.expected("TEMPORARY"));
            } else if p.kw(K::Unlogged) {
                Some("UNLOGGED")
            } else {
                None
            };
            p.require(&T::Keyword(K::Table), "TABLE")?;
            Ok(persistence)
        });
        if let Some(persistence) = prefix {
            self.table_as(persistence)
        } else {
            Ok(None)
        }
    }
}
