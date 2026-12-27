use crate::{format::Table, print, print_json, Ctx};
use anyhow::{ensure, Context, Result};
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(clap::Subcommand)]
pub enum Command {
    /// Show the active request and response hooks
    List,
    /// Show recent HTTPS and script diagnostics
    Logs {
        /// Poll once per second for new events
        #[arg(long)]
        follow: bool,
    },
    /// Use the sibling meow kernel to run a trusted script locally
    Test {
        script: PathBuf,
        #[arg(long)]
        input: PathBuf,
    },
}

pub fn test(script: &Path, input: &Path) -> Result<()> {
    let binary =
        std::env::current_exe()?.with_file_name(format!("meow{}", std::env::consts::EXE_SUFFIX));
    let status = std::process::Command::new(binary)
        .arg("script-test")
        .arg("--input")
        .arg(std::path::absolute(input)?)
        .arg(std::path::absolute(script)?)
        .status()
        .context("cannot start the sibling meow executable")?;
    ensure!(status.success(), "script test failed");
    Ok(())
}

pub async fn run(ctx: &Ctx, command: Command) -> Result<()> {
    let (path, follow) = match command {
        Command::List => ("/scripts", false),
        Command::Logs { follow } => ("/scripts/logs", follow),
        Command::Test { .. } => unreachable!("handled before resolving the controller"),
    };
    let mut cursor = None;
    loop {
        let response = ctx.client.get(path).await?;
        let rows = response.as_array().context("expected script records")?;
        let first = cursor
            .and_then(|id| rows.iter().position(|row| row["id"].as_u64() == Some(id)))
            .map_or(0, |index| index + 1);
        if let Some(last) = rows.last() {
            cursor = last["id"].as_u64();
        }
        if !follow || first < rows.len() {
            if ctx.json && follow {
                for row in &rows[first..] {
                    print(&format!("{row}\n"))?;
                }
            } else if ctx.json {
                print_json(&Value::Array(rows[first..].to_vec()))?;
            } else {
                let mut table = Table::new(&[
                    "PHASE",
                    "ENGINE",
                    "HOST",
                    "RESULT",
                    "QUEUE µs",
                    "RUN µs",
                    "MODULE",
                    "NAME",
                ]);
                for row in &rows[first..] {
                    let hook = row.get("script").unwrap_or(row);
                    table.row(vec![
                        cell(&row["phase"]),
                        cell(&hook["engine"]),
                        cell(&row["host"]),
                        cell(&row["result"]),
                        cell(&row["queue_us"]),
                        cell(&row["execution_us"]),
                        cell(&hook["module"]),
                        cell(&hook["name"]),
                    ]);
                }
                print(&table.render())?;
            }
        }
        if !follow {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
}

fn cell(value: &Value) -> String {
    match value {
        Value::String(text) => text.chars().filter(|c| !c.is_control()).collect(),
        Value::Number(n) => n.to_string(),
        _ => "-".into(),
    }
}
