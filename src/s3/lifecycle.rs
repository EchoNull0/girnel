//! The lifecycle configuration of a bucket.
//!
//! Rules delete data, so a document is taken only if every part of it is
//! understood: a condition that was dropped would widen what a rule removes.

use super::*;
use crate::store::{DAY, Expiration, Form, Noncurrent, Rule, Scope, Tags};
use crate::util::parse_iso8601;
use roxmltree::Node;

const MAX_RULES: usize = 1000;
const MAX_ID: usize = 255;
const MAX_KEPT: u32 = 100;

fn elements<'a, 'input>(
    node: Node<'a, 'input>,
) -> impl Iterator<Item = (&'input str, Node<'a, 'input>)> {
    node.children()
        .filter(|n| n.is_element())
        .map(|n| (n.tag_name().name(), n))
}

fn text(node: Node) -> Result<String> {
    if node.children().any(|n| n.is_element()) {
        return Err(S3Error::malformed_xml());
    }
    Ok(node.children().filter_map(|n| n.text()).collect())
}

/// Sets a field that may be given only once.
fn once<T>(field: &mut Option<T>, value: T) -> Result<()> {
    match field.replace(value) {
        None => Ok(()),
        Some(_) => Err(S3Error::malformed_xml()),
    }
}

fn number<T: std::str::FromStr>(node: Node) -> Result<T> {
    text(node)?
        .trim()
        .parse()
        .map_err(|_| S3Error::malformed_xml())
}

fn days(node: Node) -> Result<u32> {
    let n: i64 = number(node)?;
    u32::try_from(n)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| S3Error::invalid_argument("A number of days must be a positive integer"))
}

/// A day, as `2030-01-01` or its midnight in UTC written out.
fn date(node: Node) -> Result<u64> {
    let given = text(node)?;
    let given = given.trim();
    let full = if given.len() == 10 {
        format!("{given}T00:00:00Z")
    } else {
        given.to_string()
    };
    parse_iso8601(&full)
        .filter(|ms| ms.is_multiple_of(DAY))
        .ok_or_else(|| S3Error::invalid_argument("A date must be a midnight in UTC, in ISO 8601"))
}

/// `Prefix`, the two sizes and `Tag`, as found in a `Filter` or its `And`.
fn condition(
    scope: &mut Scope,
    tags: &mut Vec<(String, String)>,
    name: &str,
    node: Node,
) -> Result<()> {
    match name {
        "Prefix" => once(&mut scope.prefix, text(node)?),
        "ObjectSizeGreaterThan" => once(&mut scope.larger, number(node)?),
        "ObjectSizeLessThan" => once(&mut scope.smaller, number(node)?),
        "Tag" => {
            tags.push(super::tags::tag(node)?);
            Ok(())
        }
        _ => Err(S3Error::malformed_xml()),
    }
}

fn filter(node: Node) -> Result<Scope> {
    let mut scope = Scope::default();
    let mut tags = Vec::new();
    let mut inside = elements(node);
    let first = inside.next();
    // More than one condition needs an `And`.
    if inside.next().is_some() {
        return Err(S3Error::malformed_xml());
    }
    match first {
        None => {}
        Some(("And", and)) => {
            scope.form = Form::And;
            for (name, node) in elements(and) {
                condition(&mut scope, &mut tags, name, node)?;
            }
        }
        Some((name, node)) => condition(&mut scope, &mut tags, name, node)?,
    }
    scope.tags = Tags::new(tags)?;
    Ok(scope)
}

fn expiration(node: Node) -> Result<Expiration> {
    let mut found = None;
    for (name, node) in elements(node) {
        let value = match name {
            "Days" => Expiration::Days(days(node)?),
            "Date" => Expiration::Date(date(node)?),
            "ExpiredObjectDeleteMarker" => match text(node)?.trim() {
                "true" => Expiration::Marker(true),
                "false" => Expiration::Marker(false),
                _ => return Err(S3Error::malformed_xml()),
            },
            _ => return Err(S3Error::malformed_xml()),
        };
        once(&mut found, value)?;
    }
    found.ok_or_else(S3Error::malformed_xml)
}

fn noncurrent(node: Node) -> Result<Noncurrent> {
    let (mut age, mut keep) = (None, None);
    for (name, node) in elements(node) {
        match name {
            "NoncurrentDays" => once(&mut age, days(node)?)?,
            "NewerNoncurrentVersions" => {
                let n = days(node)?;
                if n > MAX_KEPT {
                    return Err(S3Error::invalid_argument(
                        "At most 100 newer noncurrent versions can be kept",
                    ));
                }
                once(&mut keep, n)?;
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    Ok(Noncurrent {
        days: age.ok_or_else(S3Error::malformed_xml)?,
        keep,
    })
}

fn abort(node: Node) -> Result<u32> {
    let mut after = None;
    for (name, node) in elements(node) {
        match name {
            "DaysAfterInitiation" => once(&mut after, days(node)?)?,
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    after.ok_or_else(S3Error::malformed_xml)
}

fn rule(node: Node) -> Result<Rule> {
    let mut rule = Rule::default();
    let (mut id, mut status, mut scope, mut prefix) = (None, None, None, None);
    for (name, node) in elements(node) {
        match name {
            "ID" => once(&mut id, text(node)?)?,
            "Status" => once(
                &mut status,
                match text(node)?.as_str() {
                    "Enabled" => true,
                    "Disabled" => false,
                    _ => return Err(S3Error::malformed_xml()),
                },
            )?,
            "Filter" => once(&mut scope, filter(node)?)?,
            "Prefix" => once(&mut prefix, text(node)?)?,
            "Expiration" => once(&mut rule.expiration, expiration(node)?)?,
            "NoncurrentVersionExpiration" => once(&mut rule.noncurrent, noncurrent(node)?)?,
            "AbortIncompleteMultipartUpload" => once(&mut rule.abort, abort(node)?)?,
            "Transition" | "NoncurrentVersionTransition" => {
                return Err(S3Error::not_implemented(
                    "There are no storage classes to move objects between",
                ));
            }
            _ => return Err(S3Error::malformed_xml()),
        }
    }
    rule.enabled = status.ok_or_else(S3Error::malformed_xml)?;
    rule.scope = match (scope, prefix) {
        (Some(scope), None) => scope,
        (None, Some(prefix)) => Scope {
            form: Form::Prefix,
            prefix: Some(prefix),
            ..Scope::default()
        },
        _ => return Err(S3Error::malformed_xml()),
    };
    rule.id = id.unwrap_or_default();
    if rule.id.len() > MAX_ID {
        return Err(S3Error::invalid_argument("A rule ID is at most 255 bytes"));
    }
    if rule.expiration.is_none() && rule.noncurrent.is_none() && rule.abort.is_none() {
        return Err(S3Error::invalid_request("A rule needs an action"));
    }
    let sized = rule.scope.larger.is_some() || rule.scope.smaller.is_some();
    if sized && (rule.abort.is_some() || matches!(rule.expiration, Some(Expiration::Marker(_)))) {
        return Err(S3Error::invalid_request(
            "Uploads and delete markers cannot be chosen by size",
        ));
    }
    let tagged = !rule.scope.tags.is_empty();
    if tagged && (rule.abort.is_some() || matches!(rule.expiration, Some(Expiration::Marker(_)))) {
        return Err(S3Error::invalid_request(
            "Uploads and delete markers cannot be chosen by tags",
        ));
    }
    Ok(rule)
}

/// `<LifecycleConfiguration>`.
fn parse(body: &[u8]) -> Result<Vec<Rule>> {
    let body = std::str::from_utf8(body).map_err(|_| S3Error::malformed_xml())?;
    let document = roxmltree::Document::parse(body).map_err(|_| S3Error::malformed_xml())?;
    let root = document.root_element();
    if root.tag_name().name() != "LifecycleConfiguration" {
        return Err(S3Error::malformed_xml());
    }
    let mut rules: Vec<Rule> = Vec::new();
    for (name, node) in elements(root) {
        if name != "Rule" || rules.len() == MAX_RULES {
            return Err(S3Error::malformed_xml());
        }
        rules.push(rule(node)?);
    }
    if rules.is_empty() {
        return Err(S3Error::malformed_xml());
    }
    let mut ids = std::collections::HashSet::new();
    for r in &rules {
        if !r.id.is_empty() && !ids.insert(r.id.clone()) {
            return Err(S3Error::invalid_argument("Rule IDs must differ"));
        }
    }
    // Every rule has a name to be told by.
    let mut next = 0;
    for r in &mut rules {
        while r.id.is_empty() {
            next += 1;
            let id = format!("rule-{next}");
            if ids.insert(id.clone()) {
                r.id = id;
            }
        }
    }
    Ok(rules)
}

fn write(x: &mut Xml, rule: &Rule) {
    x.text("ID", &rule.id);
    let scope = &rule.scope;
    let conditions = |x: &mut Xml| {
        if let Some(p) = &scope.prefix {
            x.text("Prefix", p);
        }
        if let Some(n) = scope.larger {
            x.text("ObjectSizeGreaterThan", &n.to_string());
        }
        if let Some(n) = scope.smaller {
            x.text("ObjectSizeLessThan", &n.to_string());
        }
        super::tags::write_tags(x, scope.tags.pairs());
    };
    match scope.form {
        Form::Prefix => conditions(x),
        Form::Filter => x.element("Filter", conditions),
        Form::And => x.element("Filter", |x| x.element("And", conditions)),
    }
    x.text("Status", if rule.enabled { "Enabled" } else { "Disabled" });
    if let Some(e) = rule.expiration {
        x.element("Expiration", |x| match e {
            Expiration::Days(n) => x.text("Days", &n.to_string()),
            Expiration::Date(ms) => x.text("Date", &iso8601(ms)),
            Expiration::Marker(on) => x.text("ExpiredObjectDeleteMarker", &on.to_string()),
        });
    }
    if let Some(n) = rule.noncurrent {
        x.element("NoncurrentVersionExpiration", |x| {
            x.text("NoncurrentDays", &n.days.to_string());
            if let Some(keep) = n.keep {
                x.text("NewerNoncurrentVersions", &keep.to_string());
            }
        });
    }
    if let Some(n) = rule.abort {
        x.element("AbortIncompleteMultipartUpload", |x| {
            x.text("DaysAfterInitiation", &n.to_string());
        });
    }
}

impl Service {
    pub(super) fn get_lifecycle(&self, bucket: &str) -> Result<Response> {
        let rules = self.store.lifecycle(bucket)?;
        if rules.is_empty() {
            return Err(S3Error::new(
                404,
                "NoSuchLifecycleConfiguration",
                "The lifecycle configuration does not exist",
            ));
        }
        let xml = Xml::new().root("LifecycleConfiguration", |x| {
            for rule in &rules {
                x.element("Rule", |x| write(x, rule));
            }
        });
        Ok(Response::xml(200, xml))
    }

    pub(super) fn put_lifecycle(&self, bucket: &str, body: &[u8]) -> Result<Response> {
        self.store.set_lifecycle(bucket, parse(body)?)?;
        Ok(Response::new(200))
    }

    /// Adds when the current object under `key` expires, if a rule says so.
    pub(super) fn expiration(&self, r: Response, bucket: &str, key: &str) -> Response {
        match self.store.expiry(bucket, key) {
            Some((when, id)) => r.header(
                "x-amz-expiration",
                format!(
                    "expiry-date=\"{}\", rule-id=\"{}\"",
                    http_date(when),
                    uri_encode(id.as_bytes(), false)
                ),
            ),
            None => r,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(rules: &str) -> std::result::Result<Vec<Rule>, &'static str> {
        parse(format!("<LifecycleConfiguration>{rules}</LifecycleConfiguration>").as_bytes())
            .map_err(|e| e.code)
    }

    fn one(inside: &str) -> std::result::Result<Vec<Rule>, &'static str> {
        config(&format!("<Rule><Status>Enabled</Status>{inside}</Rule>"))
    }

    #[test]
    fn documents_read_back_as_written() {
        let rules = config(
            "<Rule><ID>a&amp;b</ID><Prefix> x </Prefix><Status>Disabled</Status>\
             <Expiration><Date>2030-01-01</Date></Expiration></Rule>\
             <Rule><Filter><And><Prefix/><ObjectSizeGreaterThan>5</ObjectSizeGreaterThan></And>\
             </Filter><Status>Enabled</Status><NoncurrentVersionExpiration>\
             <NoncurrentDays>2</NoncurrentDays><NewerNoncurrentVersions>3</NewerNoncurrentVersions>\
             </NoncurrentVersionExpiration></Rule>\
             <Rule><ID>rule-1</ID><Filter/><Status>Enabled</Status><AbortIncompleteMultipartUpload>\
             <DaysAfterInitiation>1</DaysAfterInitiation></AbortIncompleteMultipartUpload></Rule>\
             <Rule><Filter><And><Prefix>p</Prefix><Tag><Key>a</Key><Value>1</Value></Tag>\
             <Tag><Key>b</Key><Value/></Tag></And></Filter><Status>Enabled</Status>\
             <Expiration><Days>1</Days></Expiration></Rule>\
             <Rule><Filter><Tag><Key>a</Key><Value>1</Value></Tag></Filter><Status>Enabled</Status>\
             <Expiration><Days>1</Days></Expiration></Rule>",
        )
        .unwrap();
        assert_eq!(rules[0].scope.prefix.as_deref(), Some(" x "));
        assert_eq!(rules[1].id, "rule-2");
        let xml = Xml::new().root("LifecycleConfiguration", |x| {
            for r in &rules {
                x.element("Rule", |x| write(x, r));
            }
        });
        assert_eq!(parse(xml.as_bytes()).unwrap(), rules);
    }

    /// Nothing that narrows a rule may be passed over.
    #[test]
    fn what_is_not_understood_is_refused() {
        let expire = "<Expiration><Days>1</Days></Expiration>";
        assert!(one(&format!("<Filter/>{expire}")).is_ok());
        for (scope, code) in [
            ("", "MalformedXML"),
            ("<Filter/><Prefix/>", "MalformedXML"),
            (
                "<Filter><Prefix>a</Prefix><ObjectSizeLessThan>1</ObjectSizeLessThan></Filter>",
                "MalformedXML",
            ),
            ("<Filter><Perfix>a</Perfix></Filter>", "MalformedXML"),
            ("<Filter><Prefix><b/></Prefix></Filter>", "MalformedXML"),
            (
                "<Filter><And><Prefix>a</Prefix><Prefix>b</Prefix></And></Filter>",
                "MalformedXML",
            ),
            ("<Filter><Tag><Key>a</Key></Tag></Filter>", "MalformedXML"),
            (
                "<Filter><Tag><Key>a</Key><Value/></Tag><Tag><Key>b</Key><Value/></Tag></Filter>",
                "MalformedXML",
            ),
            (
                "<Filter><And><Tag><Key>a</Key><Value/></Tag><Tag><Key>a</Key><Value/></Tag>\
                 </And></Filter>",
                "InvalidTag",
            ),
        ] {
            assert_eq!(one(&format!("{scope}{expire}")), Err(code), "{scope}");
        }
        for (action, code) in [
            ("", "InvalidRequest"),
            ("<Expiration/>", "MalformedXML"),
            ("<Expiration><Days>0</Days></Expiration>", "InvalidArgument"),
            (
                "<Expiration><Days>1</Days><Date>2030-01-01</Date></Expiration>",
                "MalformedXML",
            ),
            (
                "<Expiration><Date>20300101</Date></Expiration>",
                "InvalidArgument",
            ),
            (
                "<Expiration><Date>2030-01-01T01:00:00Z</Date></Expiration>",
                "InvalidArgument",
            ),
            ("<Transition><Days>1</Days></Transition>", "NotImplemented"),
        ] {
            assert_eq!(one(&format!("<Filter/>{action}")), Err(code), "{action}");
        }
        let tagged = "<Filter><Tag><Key>a</Key><Value>b</Value></Tag></Filter>";
        for action in [
            "<Expiration><ExpiredObjectDeleteMarker>true</ExpiredObjectDeleteMarker></Expiration>",
            "<AbortIncompleteMultipartUpload><DaysAfterInitiation>1</DaysAfterInitiation>\
             </AbortIncompleteMultipartUpload>",
        ] {
            assert_eq!(
                one(&format!("{tagged}{action}")),
                Err("InvalidRequest"),
                "{action}"
            );
        }
    }
}
