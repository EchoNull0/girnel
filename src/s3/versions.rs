//! Bucket versioning, listing versions, and deletion.

use super::*;
use crate::store::Deleted;

/// `<VersioningConfiguration>`.
fn parse_versioning(body: &[u8]) -> Result<Versioning> {
    let text = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(text).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "VersioningConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let mut state = None;
    for field in root.children().filter(|n| n.is_element()) {
        match (field.tag_name().name(), field.text().unwrap_or("").trim()) {
            ("Status", "Enabled") => state = Some(Versioning::Enabled),
            ("Status", "Suspended") => state = Some(Versioning::Suspended),
            ("MfaDelete" | "MFADelete", "Disabled") => {}
            ("MfaDelete" | "MFADelete", _) => {
                return Err(S3Error::not_implemented("MFA delete is not implemented"));
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    state.ok_or_else(S3Error::malformed_xml)
}

struct Deletion {
    key: String,
    version: Option<String>,
    /// Delete only the object that has this ETag.
    etag: Option<String>,
}

fn parse_delete(body: &[u8]) -> Result<(Vec<Deletion>, bool)> {
    let text = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(text).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "Delete" {
        return Err(S3Error::malformed_xml());
    }
    let (mut keys, mut quiet) = (Vec::new(), false);
    for node in root.children().filter(|n| n.is_element()) {
        match node.tag_name().name() {
            "Quiet" => quiet = node.text() == Some("true"),
            "Object" => {
                let (mut key, mut version, mut etag) = (None, None, None);
                for field in node.children().filter(|n| n.is_element()) {
                    let value = field.text().unwrap_or("").to_string();
                    match field.tag_name().name() {
                        "Key" => key = Some(value),
                        "VersionId" => version = Some(value),
                        "ETag" => etag = Some(value),
                        // Other conditions must not be ignored.
                        other => {
                            return Err(S3Error::not_implemented(format!(
                                "Deletion field {other} is not implemented"
                            )));
                        }
                    }
                }
                keys.push(Deletion {
                    key: key
                        .filter(|k| !k.is_empty())
                        .ok_or_else(S3Error::malformed_xml)?,
                    version,
                    etag,
                });
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    if keys.is_empty() || keys.len() > MAX_KEYS {
        return Err(S3Error::malformed_xml());
    }
    Ok((keys, quiet))
}

impl Service {
    pub(super) fn get_versioning(&self, bucket: &str) -> Result<Response> {
        let state = self.store.versioning(bucket)?;
        let xml = Xml::new().root("VersioningConfiguration", |x| {
            if let Some(name) = state.name() {
                x.text("Status", name);
            }
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn put_versioning(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        self.store.set_versioning(bucket, parse_versioning(body)?)?;
        Ok(Response::new(200))
    }

    pub(super) fn list_versions(&self, bucket: &str, query: &Query) -> Result<Response> {
        query.only(&[
            "versions",
            "prefix",
            "delimiter",
            "max-keys",
            "key-marker",
            "version-id-marker",
            "encoding-type",
        ])?;
        let page = Page::parse(query)?;
        let key_marker = query.get("key-marker")?.unwrap_or("");
        let version_marker = query.get("version-id-marker")?.filter(|v| !v.is_empty());
        if version_marker.is_some() && key_marker.is_empty() {
            return Err(S3Error::invalid_argument(
                "A version id marker needs a key marker",
            ));
        }
        let list = self.store.list_versions(
            bucket,
            page.prefix,
            page.delimiter,
            key_marker,
            version_marker,
            page.max,
        )?;
        let xml = Xml::new().root("ListVersionsResult", |x| {
            x.text("Name", bucket);
            x.text("Prefix", &page.encode(page.prefix));
            x.text("KeyMarker", &page.encode(key_marker));
            x.text("VersionIdMarker", version_marker.unwrap_or(""));
            x.text("MaxKeys", &page.max.to_string());
            x.text("IsTruncated", &list.truncated.to_string());
            if page.url {
                x.text("EncodingType", "url");
            }
            page.delimiter(x);
            if list.truncated
                && let Some((key, item)) = &list.last
            {
                x.text("NextKeyMarker", &page.encode(key));
                // A rolled-up prefix is not a version.
                if let Some(item) = item {
                    x.text("NextVersionIdMarker", &item.version.id());
                }
            }
            for (key, listed) in &list.items {
                let version = &listed.version;
                let name = if version.marker {
                    "DeleteMarker"
                } else {
                    "Version"
                };
                x.element(name, |x| {
                    x.text("Key", &page.encode(key));
                    x.text("VersionId", &version.id());
                    x.text("IsLatest", &listed.latest.to_string());
                    if version.marker {
                        x.text("LastModified", &iso8601(version.entry.modified));
                    } else {
                        describe(x, &version.entry);
                    }
                    self.owner(x);
                });
            }
            page.common_prefixes(x, &list.prefixes);
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn delete_object(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        query: &Query,
    ) -> Result<Response> {
        query.only(&["versionId"])?;
        let done = self.store.delete(
            bucket,
            key,
            query.get("versionId")?,
            super::lock::bypasses(request),
            &request.precondition(),
        )?;
        let r = Response::new(204).version(done.version);
        Ok(if done.marker {
            r.header("x-amz-delete-marker", "true")
        } else {
            r
        })
    }

    pub(super) fn delete_objects(
        &self,
        bucket: &str,
        body: &[u8],
        bypass: bool,
    ) -> Result<Response> {
        let (keys, quiet) = parse_delete(body)?;
        let results: Vec<(Deletion, Result<Deleted>)> = keys
            .into_iter()
            .map(|d| {
                let precondition = Precondition {
                    if_match: d.etag.clone(),
                    ..Precondition::default()
                };
                let version = d.version.as_deref();
                let result = self
                    .store
                    .delete(bucket, &d.key, version, bypass, &precondition);
                (d, result)
            })
            .collect();
        let xml = Xml::new().root("DeleteResult", |x| {
            for (asked, result) in &results {
                let entry = |x: &mut Xml| {
                    x.text("Key", &asked.key);
                    if let Some(v) = &asked.version {
                        x.text("VersionId", v);
                    }
                };
                match result {
                    Ok(_) if quiet => {}
                    Ok(done) => x.element("Deleted", |x| {
                        entry(x);
                        if done.marker {
                            x.text("DeleteMarker", "true");
                            if let Some(v) = &done.version {
                                x.text("DeleteMarkerVersionId", v);
                            }
                        }
                    }),
                    Err(e) => x.element("Error", |x| {
                        entry(x);
                        x.text("Code", e.code);
                        x.text("Message", &e.message);
                    }),
                }
            }
        });
        Ok(Response::xml(200, xml))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delete_documents() {
        let (keys, quiet) = parse_delete(
            b"<Delete><Object><Key>a&amp;b</Key></Object><Quiet>true</Quiet></Delete>",
        )
        .unwrap();
        assert_eq!((keys[0].key.as_str(), quiet), ("a&b", true));
        let deep = format!(
            "<Delete>{}{}</Delete>",
            "<a>".repeat(200_000),
            "</a>".repeat(200_000)
        );
        // On a thread with the stack size of a worker: must not overflow.
        std::thread::spawn(move || assert!(parse_delete(deep.as_bytes()).is_err()))
            .join()
            .unwrap();
        assert!(parse_delete(b"<!DOCTYPE x []><Delete/>").is_err());
    }

    #[test]
    fn versioning_documents() {
        let parse = |inner: &str| {
            parse_versioning(
                format!("<VersioningConfiguration>{inner}</VersioningConfiguration>").as_bytes(),
            )
        };
        assert_eq!(
            parse("<Status>Enabled</Status><MfaDelete>Disabled</MfaDelete>").unwrap(),
            Versioning::Enabled
        );
        assert_eq!(
            parse("<Status>Suspended</Status>").unwrap(),
            Versioning::Suspended
        );
        for bad in [
            "",
            "<Status>On</Status>",
            "<MfaDelete>Enabled</MfaDelete>",
            "<x/>",
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
