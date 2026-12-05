//! Tagging of objects and buckets.

use super::*;
use crate::store::{Tags, invalid_tag};

/// `<Tagging><TagSet><Tag><Key/><Value/></Tag></TagSet></Tagging>`.
pub(super) fn parse(body: &[u8]) -> Result<Vec<(String, String)>> {
    let body = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(body).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "Tagging" {
        return Err(S3Error::malformed_xml());
    }
    let mut sets = root.children().filter(|n| n.is_element());
    let (Some(set), None) = (sets.next(), sets.next()) else {
        return Err(S3Error::malformed_xml());
    };
    if set.tag_name().name() != "TagSet" {
        return Err(S3Error::malformed_xml());
    }
    set.children().filter(|n| n.is_element()).map(tag).collect()
}

fn document(tags: &Tags) -> Response {
    // By key, as Ceph answers.
    let mut pairs = tags.pairs().to_vec();
    pairs.sort();
    let xml = Xml::new().root("Tagging", |x| {
        x.element("TagSet", |x| write_tags(x, &pairs));
    });
    Response::xml(200, xml)
}

/// `<Tag>`, as in a tagging document or a lifecycle filter.
pub(super) fn tag(node: roxmltree::Node) -> Result<(String, String)> {
    if node.tag_name().name() != "Tag" {
        return Err(S3Error::malformed_xml());
    }
    let (mut key, mut value) = (None, None);
    for field in node.children().filter(|n| n.is_element()) {
        if field.children().any(|n| n.is_element()) {
            return Err(S3Error::malformed_xml());
        }
        let text: String = field.children().filter_map(|n| n.text()).collect();
        let slot = match field.tag_name().name() {
            "Key" => &mut key,
            "Value" => &mut value,
            _ => return Err(S3Error::malformed_xml()),
        };
        if slot.replace(text).is_some() {
            return Err(S3Error::malformed_xml());
        }
    }
    key.zip(value).ok_or_else(S3Error::malformed_xml)
}

pub(super) fn write_tags(x: &mut Xml, pairs: &[(String, String)]) {
    for (key, value) in pairs {
        x.element("Tag", |x| {
            x.text("Key", key);
            x.text("Value", value);
        });
    }
}

/// The `x-amz-tagging` header: pairs as in a query string of a form, where `+`
/// stands for a space. No header, no tags.
pub(super) fn asked(request: &Request) -> Result<Tags> {
    let Some(header) = request.header("x-amz-tagging") else {
        return Ok(Tags::default());
    };
    let decode = |s: &str| {
        percent_decode(&s.replace('+', " "))
            .and_then(|b| String::from_utf8(b).ok())
            .ok_or_else(|| invalid_tag("x-amz-tagging is not properly encoded"))
    };
    let pairs = header
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap_or((p, ""));
            Ok((decode(k)?, decode(v)?))
        })
        .collect::<Result<Vec<_>>>()?;
    Tags::new(pairs)
}

/// The tags a copy is to have; `None`: those of its source.
pub(super) fn of_copy(request: &Request) -> Result<Option<Tags>> {
    match request.header("x-amz-tagging-directive") {
        Some("REPLACE") => Ok(Some(asked(request)?)),
        None | Some("COPY") if request.header("x-amz-tagging").is_none() => Ok(None),
        None | Some("COPY") => Err(S3Error::invalid_argument(
            "Tags for a copy need the REPLACE tagging directive",
        )),
        Some(_) => Err(S3Error::invalid_argument("Unknown tagging directive")),
    }
}

impl Service {
    pub(super) fn get_bucket_tags(&self, bucket: &str) -> Result<Response> {
        let tags = self.store.bucket_tags(bucket)?;
        if tags.is_empty() {
            return Err(S3Error::new(
                404,
                "NoSuchTagSet",
                "The TagSet does not exist",
            ));
        }
        Ok(document(&tags))
    }

    pub(super) fn put_bucket_tags(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        let tags = Tags::of_bucket(parse(body)?)?;
        self.store.set_bucket_tags(bucket, tags)?;
        Ok(Response::new(204))
    }

    /// `?tagging` of an object.
    pub(super) fn object_tagging<R: BufRead>(
        &self,
        request: &Request,
        bucket: &str,
        key: &str,
        query: &Query,
        payload: impl FnOnce() -> Result<Payload<R>>,
    ) -> Result<Response> {
        query.only(&["tagging", "versionId"])?;
        let id = query.get("versionId")?;
        match request.method.as_str() {
            "GET" => {
                let (tags, version) = self.store.tags(bucket, key, id)?;
                Ok(document(&tags).version(version))
            }
            "PUT" => {
                let tags = Tags::new(parse(&read_small(payload()?)?)?)?;
                let version = self.store.set_tags(bucket, key, id, tags)?;
                Ok(Response::new(200).version(version))
            }
            "DELETE" => {
                let version = self.store.set_tags(bucket, key, id, Tags::default())?;
                Ok(Response::new(204).version(version))
            }
            _ => Err(method_not_allowed()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn documents() {
        let ok = b"<Tagging><TagSet><Tag><Key>a</Key><Value/></Tag>\
            <Tag><Value>x &amp; y</Value><Key>b</Key></Tag></TagSet></Tagging>";
        let tags = Tags::new(parse(ok).unwrap()).unwrap();
        assert_eq!(
            tags.pairs(),
            [("a".into(), String::new()), ("b".into(), "x & y".into())]
        );
        assert!(parse(b"<Tagging><TagSet/></Tagging>").unwrap().is_empty());
        for bad in [
            "<Tagging/>",
            "<Tagging><TagSet/><TagSet/></Tagging>",
            "<TagSet/>",
            "<Tagging><TagSet><Tag><Key>a</Key></Tag></TagSet></Tagging>",
            "<Tagging><TagSet><Tag><Key>a</Key><Key>a</Key><Value/></Tag></TagSet></Tagging>",
            "<Tagging><TagSet><Other/></TagSet></Tagging>",
        ] {
            assert_eq!(
                parse(bad.as_bytes()).unwrap_err().code,
                "MalformedXML",
                "{bad}"
            );
        }
    }

    #[test]
    fn headers() {
        let request = |value: &str| Request {
            method: "PUT".into(),
            path: "/b/k".into(),
            query: String::new(),
            headers: vec![("x-amz-tagging".into(), value.into())],
        };
        let tags = asked(&request("a=1&b+c=%26%3D+%2B&d")).unwrap();
        let pair = |k: &str, v: &str| (k.to_string(), v.to_string());
        assert_eq!(
            tags.pairs(),
            [pair("a", "1"), pair("b c", "&= +"), pair("d", "")]
        );
        for bad in ["=1", "a=1&a=2", "a=%zz", "a=%ff"] {
            assert_eq!(
                asked(&request(bad)).unwrap_err().code,
                "InvalidTag",
                "{bad}"
            );
        }
    }
}
