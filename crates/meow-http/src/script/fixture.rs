//! Local-only fixture runner. The CLI launches the sibling kernel to use the
//! same engine, body bridge, output validator and deadlines as live traffic.
use super::*;
use http_body_util::BodyExt;
use std::io::Read;
use std::path::Path;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    request: RequestInput,
    response: Option<ResponseInput>,
    argument: Option<String>,
}

#[derive(Deserialize)]
struct RequestInput {
    url: String,
    method: Option<String>,
    headers: Option<Fields>,
    body: Option<String>,
}

#[derive(Deserialize)]
struct ResponseInput {
    status: u16,
    headers: Option<Fields>,
    body: Option<String>,
}

#[derive(Default)]
struct Store(parking_lot::Mutex<std::collections::HashMap<String, String>>);

impl Storage for Store {
    fn read(&self, key: Option<&str>) -> Option<String> {
        self.0.lock().get(key.unwrap_or_default()).cloned()
    }

    fn write(&self, key: Option<&str>, data: Option<&str>) -> bool {
        let mut map = self.0.lock();
        let key = key.unwrap_or_default();
        if let Some(data) = data {
            if data.len() > 4 << 20
                || map
                    .iter()
                    .filter(|(k, _)| k.as_str() != key)
                    .map(|(k, v)| k.len() + v.len())
                    .sum::<usize>()
                    + key.len()
                    + data.len()
                    > MAX_BODY
            {
                return false;
            }
            map.insert(key.to_owned(), data.to_owned());
        } else {
            map.remove(key);
        }
        true
    }
}

fn read(path: &Path, max: usize) -> Result<String> {
    let mut data = String::new();
    std::fs::File::open(path)?
        .take(max as u64 + 1)
        .read_to_string(&mut data)?;
    ensure!(data.len() <= max, "fixture input too large");
    Ok(data)
}

/// Run a trusted local text fixture in a fresh, in-memory profile.
pub async fn test_script(path: &Path, input: &Path) -> Result<String> {
    let source = read(path, 4 << 20)?;
    let fixture = serde_json::from_str(&read(input, MAX_MESSAGE)?)?;
    let name = path
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or("fixture.js");
    let report = evaluate(name, &source, fixture).await?;
    Ok(serde_json::to_string_pretty(&report)?)
}

async fn evaluate(name: &str, source: &str, fixture: Fixture) -> Result<Value> {
    let mut policy = PolicyBuilder::default();
    let kind = if fixture.response.is_some() {
        "http-response"
    } else {
        "http-request"
    };
    let declaration =
        format!("fixture = type={kind},pattern=.,script-path=test.js,requires-body=true");
    let mut scripts = meow_module::parse_scripts([declaration.as_str()], std::env::consts::OS)?;
    let script = &mut scripts[0];
    script.name = name.to_owned();
    if let Some(argument) = fixture.argument {
        script.options.insert("argument".into(), argument);
    }
    // Catch errors only for explicit local tests. The daemon never retains
    // guest messages or stacks, which can contain decrypted request data.
    let storage = Arc::new(Store::default());
    let error_key = Uuid::new_v4().simple().to_string();
    let source = format!(
        r#"
        try {{ (0,eval)({}); }}
        catch (e) {{
            $persistentStore.write([String(e), e?.stack, e?.line].join("\n").slice(0,4096), "{error_key}");
            throw e;
        }}"#,
        serde_json::to_string(source)?
    );
    policy.add_script(script, source.into(), Arc::<Store>::clone(&storage))?;
    let input = fixture.request;
    let mut url = input.url;
    let (uri, _) = routed_uri(&url, &url)?;
    let mut request = Request::builder()
        .uri(uri)
        .method(input.method.as_deref().unwrap_or("GET"))
        .header(
            header::HOST,
            url.parse::<Uri>()?
                .authority()
                .context("missing authority")?
                .as_str(),
        )
        .body(body::full(input.body.unwrap_or_default().into()))?;
    if let Some(fields) = input.headers {
        fields.replace(request.headers_mut())?;
    }
    let scripts = &policy.scripts;
    let id = scripts.request_id();
    let response = if let Some(input) = fixture.response {
        let mut response = Response::builder()
            .status(input.status)
            .body(body::full(input.body.unwrap_or_default().into()))?;
        if let Some(fields) = input.headers {
            fields.replace(response.headers_mut())?;
        }
        scripts
            .response_hook(&url, &id, &mut request)
            .context("no response hook")?
            .apply(&mut response)
            .await?;
        Some(response)
    } else {
        scripts.request(&mut request, &mut url, &id).await?
    };
    if let Some(message) = storage.read(Some(&error_key)) {
        anyhow::bail!("{}: {}", label(name), serde_json::to_string(&message)?);
    }
    let event = policy
        .history
        .recent()
        .pop()
        .context("missing fixture result")?;
    ensure!(
        matches!(
            event["result"].as_str(),
            Some("pass" | "modified" | "local-response")
        ),
        "fixture failed: {event}"
    );
    let mut report = json!({"diagnostic":event,"url":url});
    let body = if let Some(response) = response {
        report["status"] = response.status().as_u16().into();
        report["headers"] = headers(response.headers(), true);
        response.into_body()
    } else {
        report["headers"] = headers(request.headers(), true);
        request.into_body()
    };
    let bytes = body.collect().await?.to_bytes();
    report["body"] = std::str::from_utf8(&bytes)?.into();
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fixture_uses_live_validator_and_local_exception_details() {
        let input = || {
            serde_json::from_str(r#"{"request":{"url":"https://unit.test/x"},"response":{"status":200,"body":"test"}}"#).unwrap()
        };
        let report = evaluate(
            "reply.js",
            "$done({status:201,body:$response.body+'!'})",
            input(),
        )
        .await
        .unwrap();
        assert_eq!(report["status"], 201);
        assert_eq!(report["body"], "test!");
        assert_eq!(report["diagnostic"]["result"], "modified");
        let error = evaluate("reply.js", "throw Error('fixture failure')", input())
            .await
            .unwrap_err();
        assert!(error.to_string().contains("fixture failure"), "{error}");
        assert!(evaluate(
            "reply.js",
            "$persistentStore.write=()=>false;throw Error()",
            input()
        )
        .await
        .is_err());
        assert!(evaluate("reply.js", "$done({status:999})", input())
            .await
            .is_err());
    }
}
