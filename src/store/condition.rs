//! Conditions on changing an object: `If-Match` and `If-None-Match`.

use super::Entry;
use crate::error::{Result, S3Error};

/// Whether `etag` is among those a conditional header lists; `*` lists all.
pub fn etag_listed(list: &str, etag: &str) -> bool {
    list.split(',')
        .map(str::trim)
        .any(|t| t == "*" || t.trim_start_matches("W/").trim_matches('"') == etag.trim_matches('"'))
}

/// What must hold of the object now under a key for it to be changed.
#[derive(Debug, Default)]
pub struct Precondition {
    pub if_match: Option<String>,
    pub if_none_match: Option<String>,
}

impl Precondition {
    pub fn is_empty(&self) -> bool {
        self.if_match.is_none() && self.if_none_match.is_none()
    }

    pub fn check(&self, current: Option<&Entry>) -> Result<()> {
        let failed = || {
            Err(S3Error::new(
                412,
                "PreconditionFailed",
                "At least one of the preconditions did not hold",
            ))
        };
        if let Some(list) = &self.if_match {
            match current {
                None => return Err(S3Error::no_such_key()),
                Some(e) if !etag_listed(list, &e.etag()) => return failed(),
                Some(_) => {}
            }
        }
        if let (Some(list), Some(e)) = (&self.if_none_match, current)
            && etag_listed(list, &e.etag())
        {
            return failed();
        }
        Ok(())
    }
}
