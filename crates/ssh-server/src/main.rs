//! Service entrypoint.

use anyhow::Context as _;
use clap::Parser;
use ssh_core::config::Config;

#[derive(Debug, Parser)]
#[command(name = "mcp-ssh-rs", about = "MCP-mediated SSH access for AI agents")]
struct Args {
    /// Probe a running instance and exit non-zero if it is not serving.
    ///
    /// The container healthcheck runs this against itself rather than shipping
    /// a shell or curl in the runtime image, which keeps the image without a
    /// usable command interpreter.
    #[arg(long)]
    healthcheck: bool,
}

fn main() -> anyhow::Result<std::process::ExitCode> {
    let args = Args::parse();
    let config = Config::from_env().context("reading configuration")?;

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting the async runtime")?;

    if args.healthcheck {
        return runtime
            .block_on(healthcheck(&config))
            .map(|()| std::process::ExitCode::SUCCESS);
    }

    let settings = ssh_server::settings::Settings::from_env().context("reading settings")?;
    let outputs = settings
        .process
        .open_outputs()
        .context("opening output sinks")?;
    use tracing_subscriber::prelude::*;
    let levels = match std::env::var(tracing_subscriber::EnvFilter::DEFAULT_ENV) {
        Ok(levels) => levels,
        Err(std::env::VarError::NotPresent) => "info".to_owned(),
        Err(error) => return Err(error).context("reading RUST_LOG"),
    };
    let levels = tracing_subscriber::EnvFilter::try_new(&levels)
        .with_context(|| format!("RUST_LOG is not a valid log setting: {levels:?}"))?;
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .json()
                .with_writer(std::sync::Mutex::new(outputs.diagnostics)),
        )
        .with(levels)
        .init();

    let result = runtime.block_on(ssh_server::serve(&config, settings, outputs.audit));
    // Tokio's stdin reader can remain blocked after a signal-driven shutdown.
    runtime.shutdown_timeout(std::time::Duration::from_secs(1));
    match result {
        Ok(()) => Ok(std::process::ExitCode::SUCCESS),
        Err(error) => {
            tracing::error!(
                error = format!("{error:#}"),
                "service stopped with an error"
            );
            Ok(std::process::ExitCode::FAILURE)
        }
    }
}

/// Asks the local instance whether it is serving.
async fn healthcheck(config: &Config) -> anyhow::Result<()> {
    let url = format!(
        "http://{}{}",
        ssh_server::probe_address(config.listen),
        ssh_server::HEALTH_PATH
    );
    // No proxy, ever. A default client discovers HTTP_PROXY and friends from
    // the environment, which would send this loopback probe out of the
    // container: the service would be healthy, the probe would fail, and the
    // request would have left the machine to establish it.
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .context("building the health probe client")?;
    let response = client
        .get(&url)
        .send()
        .await
        .context("probing the health endpoint")?;
    anyhow::ensure!(
        response.status().is_success(),
        "health endpoint returned {}",
        response.status()
    );
    Ok(())
}
