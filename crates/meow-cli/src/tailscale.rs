//! `meow-cli tailscale`: status, interactive login/logout, exit-node selection,
//! and DISCO peer ping over `/tailscale/*`.

use std::fmt::Write as _;
use std::time::Duration;

use anyhow::{bail, Context as _};
use clap::Subcommand;
use hyper::Method;
use meow_common::{
    TailscaleExitNodeRequest, TailscaleLoginResponse, TailscaleNodeDetail, TailscaleNodeSummary,
    TailscalePingRequest, TailscalePingResult,
};
use serde::Deserialize;
use serde_json::json;

use crate::client::encode;
use crate::format::{self, Table};
use crate::{print, print_json, Ctx};

#[derive(Subcommand)]
pub enum TailscaleCommand {
    /// Status of every Tailscale node, or one node with its peer table
    Status {
        /// Show details and peers for one node
        name: Option<String>,
    },
    /// Start or refresh interactive login and print the auth URL
    Login { name: String },
    /// Rotate the node key and disconnect from the tailnet
    Logout { name: String },
    /// Route through a Tailnet exit node, or clear it
    ExitNode {
        name: String,
        /// Exit-node hostname, FQDN, Tailnet IP, or `auto:any`
        target: Option<String>,
        /// Stop using an exit node
        #[arg(long, conflicts_with = "target")]
        clear: bool,
    },
    /// Send a DISCO ping to a Tailnet peer IP or hostname
    Ping { name: String, target: String },
}

#[derive(Deserialize)]
struct NodesEnvelope {
    nodes: Vec<TailscaleNodeSummary>,
}

pub async fn dispatch(ctx: &Ctx, command: TailscaleCommand) -> anyhow::Result<()> {
    match command {
        TailscaleCommand::Status { name: None } => list_status(ctx).await,
        TailscaleCommand::Status { name: Some(name) } => node_status(ctx, &name).await,
        TailscaleCommand::Login { name } => login(ctx, &name).await,
        TailscaleCommand::Logout { name } => logout(ctx, &name).await,
        TailscaleCommand::ExitNode {
            name,
            target,
            clear,
        } => exit_node(ctx, &name, target.as_deref(), clear).await,
        TailscaleCommand::Ping { name, target } => ping(ctx, &name, &target).await,
    }
}

async fn list_status(ctx: &Ctx) -> anyhow::Result<()> {
    let value = ctx.client.get("/tailscale").await?;
    ctx.show(value, |env: NodesEnvelope| {
        if env.nodes.is_empty() {
            return Ok(String::from("no tailscale nodes configured\n"));
        }
        let mut table = Table::new(&["STATE", "IPS", "DERP", "PEERS", "EXIT", "NAME"]);
        for node in env.nodes {
            let ips = if node.tailnet_ips.is_empty() {
                String::from("-")
            } else {
                node.tailnet_ips
                    .iter()
                    .map(ToString::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let derp = node
                .home_derp
                .map_or_else(|| String::from("-"), |id| format!("derp-{id}"));
            let peers = format!("{}/{}", node.online_peers, node.total_peers);
            let exit = node.exit_node.unwrap_or_else(|| String::from("-"));
            table.row(vec![node.backend_state, ips, derp, peers, exit, node.name]);
        }
        Ok(table.render())
    })
}

async fn node_status(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    let path = format!("/tailscale/{}", encode(name));
    let value = ctx.client.get(&path).await?;
    ctx.show(value, |detail: TailscaleNodeDetail| {
        let mut out = String::new();
        let ips = if detail.tailnet_ips.is_empty() {
            String::from("-")
        } else {
            detail
                .tailnet_ips
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let _ = writeln!(out, "node:         {}", detail.name);
        let _ = writeln!(out, "state:        {}", detail.backend_state);
        let _ = writeln!(out, "control:      {}", detail.control_url);
        if !detail.hostname.is_empty() {
            let _ = writeln!(out, "hostname:     {}", detail.hostname);
        }
        let _ = writeln!(out, "tailnet-ips:  {ips}");
        if let Some(suffix) = &detail.magic_dns_suffix {
            let _ = writeln!(out, "magic-dns:    {suffix}");
        }
        if let Some(derp) = detail.home_derp {
            let _ = writeln!(out, "home-derp:    derp-{derp}");
        }
        if let Some(exit) = &detail.exit_node {
            let _ = writeln!(out, "exit-node:    {exit}");
        }
        if let Some(auth_url) = &detail.auth_url {
            let _ = writeln!(out, "auth-url:     {auth_url}");
        }
        if let Some(err) = &detail.last_error {
            let _ = writeln!(out, "last-error:   {err}");
        }
        if !detail.peers.is_empty() {
            out.push('\n');
            let mut table = Table::new(&["PATH", "RTT", "RX", "TX", "IPS", "PEER"]);
            for peer in detail.peers {
                let path_col = if peer.exit_node_active {
                    format!("{} [exit]", peer.active_path)
                } else if peer.exit_node_option {
                    format!("{} (exit-opt)", peer.active_path)
                } else {
                    peer.active_path
                };
                let rtt = peer
                    .rtt_ms
                    .map_or_else(|| String::from("-"), |ms| format!("{ms:.1}ms"));
                let rx = format::bytes(peer.rx_bytes);
                let tx = format::bytes(peer.tx_bytes);
                let peer_ips = if peer.ips.is_empty() {
                    String::from("-")
                } else {
                    peer.ips
                        .iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(",")
                };
                let label = if peer.dns_name.is_empty() {
                    peer.hostname
                } else {
                    peer.dns_name
                };
                table.row(vec![path_col, rtt, rx, tx, peer_ips, label]);
            }
            out.push_str(&table.render());
        }
        Ok(out)
    })
}

async fn login(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    let path = format!("/tailscale/{}/login", encode(name));
    let client = ctx.client.waiting_at_least(Duration::from_secs(15));
    let value = client
        .call(Method::POST, &path, None)
        .await?
        .context("login endpoint answered with no body")?;
    if ctx.json {
        return print_json(&value);
    }
    let resp: TailscaleLoginResponse =
        serde_json::from_value(value).context("meow answered in an unknown shape")?;
    if let Some(url) = resp.auth_url {
        print(&format!("state: {}\nauth-url: {url}\n", resp.state))
    } else {
        print(&format!("state: {}\n", resp.state))
    }
}

async fn logout(ctx: &Ctx, name: &str) -> anyhow::Result<()> {
    let path = format!("/tailscale/{}/logout", encode(name));
    let client = ctx.client.waiting_at_least(Duration::from_secs(10));
    let value = client
        .call(Method::POST, &path, None)
        .await?
        .context("logout endpoint answered with no body")?;
    if ctx.json {
        return print_json(&value);
    }
    let resp: TailscaleLoginResponse =
        serde_json::from_value(value).context("meow answered in an unknown shape")?;
    ctx.done(&format!("logged out '{name}' (state: {})", resp.state))
}

async fn exit_node(ctx: &Ctx, name: &str, target: Option<&str>, clear: bool) -> anyhow::Result<()> {
    let desired = if clear {
        ""
    } else if let Some(t) = target.map(str::trim).filter(|s| !s.is_empty()) {
        t
    } else {
        bail!("specify an exit-node target or pass --clear");
    };
    let req = TailscaleExitNodeRequest {
        exit_node: desired.to_owned(),
    };
    let body = json!(req);
    let path = format!("/tailscale/{}/exit-node", encode(name));
    let value = ctx
        .client
        .call(Method::PUT, &path, Some(&body))
        .await?
        .context("exit-node endpoint answered with no body")?;
    if ctx.json {
        return print_json(&value);
    }
    let summary: TailscaleNodeSummary =
        serde_json::from_value(value).context("meow answered in an unknown shape")?;
    match summary.exit_node {
        Some(active) => ctx.done(&format!("'{name}' exit-node -> {active}")),
        None => ctx.done(&format!("'{name}' exit-node cleared")),
    }
}

async fn ping(ctx: &Ctx, name: &str, target: &str) -> anyhow::Result<()> {
    let req = TailscalePingRequest {
        target: target.to_owned(),
    };
    let body = json!(req);
    let path = format!("/tailscale/{}/ping", encode(name));
    let client = ctx.client.waiting_at_least(Duration::from_secs(10));
    let value = client
        .call(Method::POST, &path, Some(&body))
        .await?
        .context("ping endpoint answered with no body")?;
    ctx.show(value, |res: TailscalePingResult| {
        let ip = res.ip.map_or_else(String::new, |addr| format!(" ({addr})"));
        Ok(format!(
            "pong from {}{ip} via {} ({}) in {:.2}ms\n",
            res.peer, res.path, res.endpoint, res.rtt_ms
        ))
    })
}
