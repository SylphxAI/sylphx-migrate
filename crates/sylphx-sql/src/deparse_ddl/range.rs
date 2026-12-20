//! Deparsing for range definitions.

use crate::{
    ast_ddl::{CreateRange, RangeOption},
    deparse::Writer,
};

impl Writer<'_> {
    pub(super) fn create_range(&mut self, range: &CreateRange) {
        self.push("CREATE TYPE ");
        self.name(&range.name);
        self.push(" AS RANGE (");
        self.list(&range.options, Self::range_option);
        self.push(")");
    }

    fn range_option(&mut self, option: &RangeOption) {
        let (key, name) = match option {
            RangeOption::Subtype(ty) => {
                self.push("SUBTYPE = ");
                self.type_name(ty);
                return;
            }
            RangeOption::SubtypeOpclass(name) => ("SUBTYPE_OPCLASS", name),
            RangeOption::Collation(name) => ("COLLATION", name),
            RangeOption::Canonical(name) => ("CANONICAL", name),
            RangeOption::SubtypeDiff(name) => ("SUBTYPE_DIFF", name),
            RangeOption::MultirangeTypeName(name) => ("MULTIRANGE_TYPE_NAME", name),
        };
        self.push(key);
        self.push(" = ");
        self.name(name);
    }
}
