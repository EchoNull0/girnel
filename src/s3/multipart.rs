//! The multipart upload operations.

use super::*;
use crate::store::{Chosen, MAX_PARTS, rolled_up};

pub(super) fn part_number(query: &Query) -> Result<u32> {
    query
        .get("partNumber")?
        .and_then(|v| v.parse().ok())
        .filter(|n| (1..=MAX_PARTS).contains(n))
        .ok_or_else(|| S3Error::invalid_argument("partNumber must be from 1 to 10000"))
}

fn parse_complete(body: &[u8]) -> Result<Vec<Chosen>> {
    let text = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(text).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "CompleteMultipartUpload" {
        return Err(S3Error::malformed_xml());
    }
    let mut parts = Vec::new();
    for node in root.children().filter(|n| n.is_element()) {
        if node.tag_name().name() != "Part" || parts.len() >= MAX_PARTS as usize {
            return Err(S3Error::malformed_xml());
        }
        let (mut number, mut etag, mut crc32) = (None, None, None);
        for field in node.children().filter(|n| n.is_element()) {
            let value = field.text().unwrap_or("").trim();
            match field.tag_name().name() {
                "PartNumber" => number = value.parse().ok(),
                "ETag" => etag = Some(value.to_string()),
                "ChecksumCRC32" => {
                    let raw = base64_decode(value).and_then(|d| <[u8; 4]>::try_from(d).ok());
                    crc32 = Some(u32::from_be_bytes(raw.ok_or_else(S3Error::malformed_xml)?));
                }
                other => {
                    return Err(S3Error::not_implemented(format!(
                        "Part field {other} is not implemented"
                    )));
                }
            }
        }
        match (number, etag) {
            (Some(number), Some(etag)) => parts.push(Chosen {
                number,
                etag,
                crc32,
            }),
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    Ok(parts)
}

impl Service {
    pub(super) fn create_upload(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
    ) -> Result<Response> {
        if request
            .header("x-amz-checksum-algorithm")
            .is_some_and(|a| !a.eq_ignore_ascii_case("CRC32"))
        {
            return Err(S3Error::not_implemented(
                "Only the CRC32 checksum is implemented",
            ));
        }
        let id = self
            .store
            .create_upload(bucket, key, stored_headers(request)?)?;
        let xml = Xml::new().root("InitiateMultipartUploadResult", |x| {
            x.text("Bucket", bucket);
            x.text("Key", key);
            x.text("UploadId", &id);
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn complete_upload(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        id: &str,
        body: &[u8],
    ) -> Result<Response> {
        let size = request
            .header("x-amz-mp-object-size")
            .map(|v| {
                v.parse()
                    .map_err(|_| S3Error::invalid_argument("Bad object size"))
            })
            .transpose()?;
        let chosen = parse_complete(body)?;
        let meta = self.store.complete_upload(bucket, key, id, &chosen, size)?;
        let xml = Xml::new().root("CompleteMultipartUploadResult", |x| {
            let host = request.header("host").unwrap_or_default();
            x.text(
                "Location",
                &format!(
                    "http://{host}/{bucket}/{}",
                    uri_encode(key.as_bytes(), true)
                ),
            );
            x.text("Bucket", bucket);
            x.text("Key", key);
            x.text("ETag", &meta.etag());
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn list_parts(&self, bucket: &str, key: &str, query: &Query) -> Result<Response> {
        query.only(&["uploadId", "max-parts", "part-number-marker"])?;
        let id = query.get("uploadId")?.unwrap_or_default();
        let max = count(query, "max-parts")?;
        let marker: u32 = match query.get("part-number-marker")? {
            None => 0,
            Some(v) => v
                .parse()
                .map_err(|_| S3Error::invalid_argument("Bad part-number-marker"))?,
        };
        let mut parts = self.store.list_parts(bucket, key, id)?;
        parts.retain(|p| p.number > marker);
        let truncated = max > 0 && parts.len() > max;
        parts.truncate(max);
        let xml = Xml::new().root("ListPartsResult", |x| {
            x.text("Bucket", bucket);
            x.text("Key", key);
            x.text("UploadId", id);
            x.element("Initiator", |x| {
                x.text("ID", &self.credentials.access_key);
                x.text("DisplayName", &self.credentials.access_key);
            });
            self.owner(x);
            x.text("StorageClass", "STANDARD");
            x.text("PartNumberMarker", &marker.to_string());
            if let Some(last) = parts.last() {
                x.text("NextPartNumberMarker", &last.number.to_string());
            }
            x.text("MaxParts", &max.to_string());
            x.text("IsTruncated", &truncated.to_string());
            for p in &parts {
                x.element("Part", |x| {
                    x.text("PartNumber", &p.number.to_string());
                    x.text("LastModified", &iso8601(p.modified));
                    x.text("ETag", &crate::store::etag(&p.md5, 0));
                    x.text("Size", &p.size.to_string());
                });
            }
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn list_uploads(&self, bucket: &str, query: &Query) -> Result<Response> {
        query.only(&[
            "uploads",
            "prefix",
            "delimiter",
            "max-uploads",
            "key-marker",
            "upload-id-marker",
            "encoding-type",
        ])?;
        let page = Page::parse(query)?;
        let max = count(query, "max-uploads")?;
        let key_marker = query.get("key-marker")?.unwrap_or("");
        let id_marker = query.get("upload-id-marker")?.unwrap_or("");
        let all = self.store.list_uploads(bucket)?;
        // Within the marker's key, continue after the marker's upload.
        let resume = (!id_marker.is_empty())
            .then(|| {
                all.iter()
                    .position(|u| u.key == key_marker && u.id == id_marker)
            })
            .flatten();
        let rest = match resume {
            Some(at) => &all[at + 1..],
            None => &all[all.partition_point(|u| u.key.as_str() <= key_marker)..],
        };
        let (mut uploads, mut prefixes) = (Vec::new(), Vec::<&str>::new());
        let mut last: Option<(&str, Option<&str>)> = None;
        let mut truncated = false;
        for u in rest.iter().filter(|u| u.key.starts_with(page.prefix)) {
            let group = rolled_up(&u.key, page.prefix, page.delimiter);
            if group.is_some_and(|g| g <= key_marker || prefixes.last() == Some(&g)) {
                continue;
            }
            if uploads.len() + prefixes.len() == max {
                truncated = max > 0;
                break;
            }
            match group {
                Some(g) => {
                    prefixes.push(g);
                    last = Some((g, None));
                }
                None => {
                    uploads.push(u);
                    last = Some((&u.key, Some(&u.id)));
                }
            }
        }
        let xml = Xml::new().root("ListMultipartUploadsResult", |x| {
            x.text("Bucket", bucket);
            x.text("Prefix", &page.encode(page.prefix));
            x.text("KeyMarker", &page.encode(key_marker));
            x.text("UploadIdMarker", id_marker);
            x.text("MaxUploads", &max.to_string());
            x.text("IsTruncated", &truncated.to_string());
            if page.url {
                x.text("EncodingType", "url");
            }
            page.delimiter(x);
            if truncated && let Some((key, id)) = last {
                x.text("NextKeyMarker", &page.encode(key));
                x.text("NextUploadIdMarker", id.unwrap_or(""));
            }
            for u in &uploads {
                x.element("Upload", |x| {
                    x.text("Key", &page.encode(&u.key));
                    x.text("UploadId", &u.id);
                    x.element("Initiator", |x| {
                        x.text("ID", &self.credentials.access_key);
                        x.text("DisplayName", &self.credentials.access_key);
                    });
                    self.owner(x);
                    x.text("StorageClass", "STANDARD");
                    x.text("Initiated", &iso8601(u.initiated));
                });
            }
            let prefixes: Vec<String> = prefixes.iter().map(|p| p.to_string()).collect();
            page.common_prefixes(x, &prefixes);
        });
        Ok(Response::xml(200, xml))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completion_documents() {
        let parts = parse_complete(
            b"<CompleteMultipartUpload><Part><ETag>\"ab\"</ETag><PartNumber>2</PartNumber>\
              <ChecksumCRC32>NhCmhg==</ChecksumCRC32></Part></CompleteMultipartUpload>",
        )
        .unwrap();
        assert_eq!((parts[0].number, parts[0].crc32), (2, Some(0x3610_a686)));
        for bad in [
            &b"<CompleteMultipartUpload><Part><PartNumber>1</PartNumber></Part></CompleteMultipartUpload>"[..],
            b"<Delete/>",
            b"<CompleteMultipartUpload><x/></CompleteMultipartUpload>",
        ] {
            assert!(parse_complete(bad).is_err());
        }
    }
}
