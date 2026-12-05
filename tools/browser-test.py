#!/usr/bin/env python3
"""A page in a real browser uses a girnel binary on another origin.

usage: browser-test.py PATH-TO-GIRNEL [chromium|firefox|webkit ...]

Needs boto3 and playwright with the browsers installed.
"""
import hashlib, http.server, importlib.util, os, shutil, sys, tempfile, threading

from playwright.sync_api import sync_playwright

spec = importlib.util.spec_from_file_location(
    "sdk_test", os.path.join(os.path.dirname(os.path.abspath(__file__)), "sdk-test.py"))
sdk = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sdk)

SMALL = 3 * 1024 * 1024
BIG = 32 * 1024 * 1024


def pattern(n):
    return (bytes(range(251)) * (n // 251 + 1))[:n]


class Page(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b"<!doctype html><meta charset=utf-8><title>app</title>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


def site():
    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Page)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return "http://127.0.0.1:%d" % httpd.server_address[1]


# fetch() as a page would call it. A refusal by CORS shows only as "blocked".
FETCH = """async ({url, method, headers, size, fields}) => {
  const bytes = n => { const a = new Uint8Array(n); for (let i = 0; i < n; i++) a[i] = i % 251; return a; };
  let body;
  if (fields) {
    body = new FormData();
    for (const [name, value] of Object.entries(fields)) body.append(name, value);
    body.append("file", new Blob([bytes(size)]), "photo.bin");
  } else if (size !== null) {
    body = bytes(size);
  }
  let r;
  try {
    r = await fetch(url, {method, headers, body});
  } catch (e) {
    return {blocked: String(e)};
  }
  const data = await r.arrayBuffer();
  const digest = await crypto.subtle.digest("SHA-256", data);
  return {
    status: r.status,
    headers: Object.fromEntries(r.headers),
    length: data.byteLength,
    sha256: Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, "0")).join(""),
    text: data.byteLength < 4000 ? new TextDecoder().decode(data) : "",
  };
}"""

# A plain HTML form, submitted by the browser itself. The file is set by script.
SUBMIT = """({url, fields, size}) => {
  const form = document.createElement("form");
  form.action = url;
  form.method = "post";
  form.enctype = "multipart/form-data";
  for (const [name, value] of Object.entries(fields)) {
    const input = document.createElement("input");
    input.type = "hidden";
    input.name = name;
    input.value = value;
    form.append(input);
  }
  const file = document.createElement("input");
  file.type = "file";
  file.name = "file";
  const a = new Uint8Array(size);
  for (let i = 0; i < size; i++) a[i] = i % 251;
  const list = new DataTransfer();
  list.items.add(new File([a], "보고서 1.bin"));
  file.files = list.files;
  form.append(file);
  document.body.append(form);
  form.submit();
}"""


def fetch(page, url, method="GET", headers=None, size=None, fields=None):
    return page.evaluate(FETCH, {
        "url": url, "method": method, "headers": headers or {}, "size": size, "fields": fields})


def status(result, want, code=None, what=""):
    assert result.get("status") == want, (what, want, code, result)
    if code:
        assert "<Code>%s</Code>" % code in result["text"], (code, result)


def run(browser, server, app, other):
    s3 = server.client(signature="s3v4")
    bucket = "web-" + browser.browser_type.name
    s3.create_bucket(Bucket=bucket)
    s3.put_bucket_cors(Bucket=bucket, CORSConfiguration={"CORSRules": [{
        "AllowedOrigins": [app], "AllowedMethods": ["GET", "PUT", "POST", "HEAD", "DELETE"],
        "AllowedHeaders": ["*"], "ExposeHeaders": ["ETag", "x-amz-meta-color", "Location"]}]})

    def url(operation, **params):
        return s3.generate_presigned_url(operation, Params=dict(Bucket=bucket, **params), ExpiresIn=600)

    def keys():
        return [o["Key"] for o in s3.list_objects_v2(Bucket=bucket).get("Contents", [])]

    def stored(key):
        return s3.get_object(Bucket=bucket, Key=key)["Body"].read()

    page = browser.new_page()
    page.goto(app + "/")
    data = pattern(SMALL)
    key = "dir/사진 +1.bin"

    put = url("put_object", Key=key, ContentType="application/x-test", Metadata={"color": "blue"})
    sent = {"Content-Type": "application/x-test", "x-amz-meta-color": "blue"}
    r = fetch(page, put, "PUT", sent, SMALL)
    status(r, 200)
    assert r["headers"]["etag"] == '"%s"' % hashlib.md5(data).hexdigest(), r
    assert stored(key) == data
    print("  presigned PUT")

    r = fetch(page, url("get_object", Key=key))
    status(r, 200)
    assert (r["length"], r["sha256"]) == (SMALL, hashlib.sha256(data).hexdigest()), r
    assert r["headers"]["x-amz-meta-color"] == "blue", r
    r = fetch(page, url("get_object", Key=key), headers={"Range": "bytes=1000-1999"})
    status(r, 206)
    assert r["sha256"] == hashlib.sha256(data[1000:2000]).hexdigest(), r
    r = fetch(page, url("head_object", Key=key), "HEAD")
    status(r, 200)
    assert r["headers"]["content-length"] == str(SMALL), r
    print("  presigned GET, range, HEAD")

    # Refusals must reach the page, also when most of the body is still on its way.
    status(fetch(page, url("get_object", Key="absent")), 404, "NoSuchKey")
    status(fetch(page, url("get_object", Key=key) + "0"), 403, "SignatureDoesNotMatch")
    status(fetch(page, url("put_object", Key="refused") + "0", "PUT", size=BIG),
           403, "SignatureDoesNotMatch", "large PUT")
    assert "refused" not in keys()
    print("  refusals are readable")

    # A page of another origin gets nothing, and its preflighted PUT never happens.
    stranger = browser.new_page()
    stranger.goto(other + "/")
    r = fetch(stranger, url("get_object", Key=key))
    assert "blocked" in r, r
    r = fetch(stranger, put, "PUT", sent, SMALL // 3)
    assert "blocked" in r, r
    assert stored(key) == data
    stranger.close()
    print("  another origin is refused")

    def policy(key, extra=None, conditions=None):
        return s3.generate_presigned_post(
            bucket, key, Fields=extra, Conditions=conditions, ExpiresIn=600)

    p = policy("up/${filename}", {"success_action_status": "201"},
               [{"success_action_status": "201"}, ["content-length-range", 0, SMALL]])
    r = fetch(page, p["url"], "POST", size=SMALL, fields=p["fields"])
    status(r, 201)
    assert "<Key>up/photo.bin</Key>" in r["text"], r
    assert stored("up/photo.bin") == data
    p = policy("up/small", conditions=[["content-length-range", 0, 1000]])
    status(fetch(page, p["url"], "POST", size=1001, fields=p["fields"]),
           400, "EntityTooLarge", "just over the limit")
    status(fetch(page, p["url"], "POST", size=BIG, fields=p["fields"]),
           400, "EntityTooLarge", "far over the limit")
    assert "up/small" not in keys()
    print("  form data by fetch")

    done = app + "/done"
    p = policy("form/${filename}", {"success_action_redirect": done},
               [{"success_action_redirect": done}])
    page.evaluate(SUBMIT, {"url": p["url"], "fields": p["fields"], "size": SMALL})
    page.wait_for_url(done + "?**")
    assert "bucket=" + bucket in page.url, page.url
    assert stored("form/보고서 1.bin") == data, keys()
    print("  HTML form with redirect")

    status(fetch(page, url("delete_object", Key=key), "DELETE"), 204)
    assert key not in keys()
    print("  presigned DELETE")
    page.close()


def main():
    binary = os.path.abspath(sys.argv[1])
    names = sys.argv[2:] or ["chromium", "firefox", "webkit"]
    data = tempfile.mkdtemp(prefix="girnel-browser-")
    server = sdk.Server(binary, os.path.join(data, "store"))
    try:
        app, other = site(), site()
        failed = []
        with sync_playwright() as p:
            for name in names:
                browser = getattr(p, name).launch()
                print(name, browser.version, flush=True)
                try:
                    run(browser, server, app, other)
                except Exception as e:
                    # Go on, so one run tells about every browser.
                    print("  FAILED: %s" % str(e)[:3000], flush=True)
                    failed.append(name)
                finally:
                    browser.close()
        if failed:
            raise SystemExit("failed: " + " ".join(failed))
        print("ok")
    finally:
        server.stop()
        shutil.rmtree(data, ignore_errors=True)


if __name__ == "__main__":
    main()
