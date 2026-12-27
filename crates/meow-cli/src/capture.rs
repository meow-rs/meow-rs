use crate::{format::Table, print, print_json, Ctx};
use anyhow::{ensure, Context, Result};
use hyper::Method;
use serde_json::{json, Value};
use uuid::Uuid;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Start a bounded recording, replacing the previous stopped recording
    Start {
        /// Exact hostname, without port
        #[arg(long)]
        host: Option<String>,
        /// Case-sensitive substring of the original URL
        #[arg(long)]
        keyword: Option<String>,
        #[arg(long, default_value_t = 180)]
        seconds: u64,
        #[arg(long, default_value_t = 100)]
        limit: usize,
        /// Preview bytes per message. Zero keeps headers only
        #[arg(long, default_value_t = 65536)]
        body_bytes: usize,
        /// Combined session byte budget
        #[arg(long)]
        max_bytes: Option<usize>,
    },
    /// Stop collecting and freeze the current session
    Stop,
    /// Show the current session or a saved session
    List {
        #[arg(long)]
        saved: Option<Uuid>,
    },
    /// Show one exchange including headers and body previews
    Show {
        index: usize,
        #[arg(long)]
        saved: Option<Uuid>,
    },
    /// Write one JSON record per line to stdout
    Export {
        #[arg(long)]
        saved: Option<Uuid>,
    },
    /// Archive the current stopped session
    Save,
    /// List the saved sessions
    Saved,
    /// Discard the in-memory capture, or delete one saved session
    Clear {
        #[arg(long)]
        saved: Option<Uuid>,
    },
}

pub async fn run(ctx: &Ctx, command: Command) -> Result<()> {
    let saved = match command {
        Command::Start {
            host,
            keyword,
            seconds,
            limit,
            body_bytes,
            max_bytes,
        } => {
            let mut options = json!({
                "host": host.unwrap_or_default(), "keyword": keyword.unwrap_or_default(),
                "seconds": seconds, "limit": limit, "body_bytes": body_bytes
            });
            if let Some(bytes) = max_bytes {
                options["max_bytes"] = bytes.into();
            }
            let view = ctx
                .client
                .call(Method::POST, "/capture", Some(&options))
                .await?
                .context("missing capture session")?;
            return list(ctx, &view);
        }
        Command::Saved => return print_json(&ctx.client.get("/capture/saved").await?),
        Command::Clear { saved: Some(id) } => {
            ctx.client
                .call(Method::DELETE, &format!("/capture/saved/{id}"), None)
                .await?;
            return ctx.done("Deleted saved session");
        }
        Command::List { saved } | Command::Show { saved, .. } | Command::Export { saved } => saved,
        _ => None,
    };
    let mut path = saved.map_or_else(|| "/capture".into(), |id| format!("/capture/saved/{id}"));
    let view = ctx.client.get(&path).await?;
    if matches!(command, Command::List { .. }) {
        return list(ctx, &view);
    }
    if saved.is_none() {
        let id: Uuid = view["id"].as_str().context("no current session")?.parse()?;
        path = format!("/capture/{id}");
    }
    match command {
        Command::Stop => {
            let stopped = ctx
                .client
                .call(Method::POST, &format!("{path}/stop"), None)
                .await?
                .context("missing stopped session")?;
            list(ctx, &stopped)
        }
        Command::Clear { .. } => {
            ctx.client.call(Method::DELETE, &path, None).await?;
            ctx.done("Cleared capture")
        }
        Command::Save => {
            ctx.client
                .call(Method::POST, &format!("{path}/save"), None)
                .await?;
            ctx.done("Saved capture")
        }
        Command::Show { index, .. } => {
            let mut record = ctx.client.get(&format!("{path}/{index}")).await?;
            if !ctx.json {
                decode_text(&mut record);
            }
            print_json(&record)
        }
        Command::Export { .. } => {
            ensure!(!view["stopped"].is_null(), "stop capture before exporting");
            for index in 0..entries(&view)?.len() {
                let record = ctx.client.get(&format!("{path}/{index}")).await?;
                print(&format!("{record}\n"))?;
            }
            Ok(())
        }
        _ => unreachable!("handled before resolving the capture"),
    }
}

fn entries(view: &Value) -> Result<&Vec<Value>> {
    view["entries"]
        .as_array()
        .context("missing capture entries")
}

fn list(ctx: &Ctx, view: &Value) -> Result<()> {
    if ctx.json {
        return print_json(view);
    }
    if view.is_null() {
        return print("No capture session\n");
    }
    let mut table = Table::new(&["INDEX", "METHOD", "STATUS", "MS", "URL"]);
    for entry in entries(view)? {
        table.row(
            ["index", "method", "status", "elapsed_ms", "url"]
                .map(|field| match &entry[field] {
                    Value::String(s) => s.chars().filter(|c| !c.is_control()).collect(),
                    Value::Number(n) => n.to_string(),
                    _ => "-".into(),
                })
                .into(),
        );
    }
    let state = if view["stopped"].is_null() {
        "Recording"
    } else {
        "Stopped"
    };
    print(&format!(
        "{state} {} ({} bytes)\n{}",
        view["id"],
        view["bytes"],
        table.render()
    ))
}

fn decode_text(record: &mut Value) {
    use base64::{engine::general_purpose::STANDARD, Engine};
    for stage in ["request", "upstream_request", "origin_response", "response"] {
        let Some(message) = record[stage].as_object_mut() else {
            continue;
        };
        let Some(encoded) = message.get("body_base64").and_then(Value::as_str) else {
            continue;
        };
        if let Some(text) = STANDARD
            .decode(encoded)
            .ok()
            .and_then(|data| String::from_utf8(data).ok())
        {
            message.remove("body_base64");
            message.insert("body".into(), Value::String(text));
        }
    }
}
