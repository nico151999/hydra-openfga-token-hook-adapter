use std::path::PathBuf;
use std::sync::Arc;

use clap::Parser;

use hydra_openfga_token_hook_adapter::config::ConfigManager;
use hydra_openfga_token_hook_adapter::{server, telemetry};

#[derive(Debug, Parser)]
#[command(
    name = "hydra-openfga-token-hook-adapter",
    version,
    about = "Generic Ory Hydra oauth2.token_hook adapter backed by OpenFGA"
)]
struct Args {
    /// Path to the YAML configuration file.
    #[arg(
        long,
        env = "TOKEN_HOOK_CONFIG",
        default_value = "/etc/hydra-token-hook/config.yaml"
    )]
    config: PathBuf,
}

#[tokio::main]
async fn main() {
    telemetry::init();

    let args = Args::parse();
    let manager = match ConfigManager::load(args.config.clone()) {
        Ok(manager) => Arc::new(manager),
        Err(err) => {
            tracing::error!(%err, path = %args.config.display(), "failed to load configuration");
            std::process::exit(1);
        }
    };

    if let Err(err) = server::run(manager).await {
        tracing::error!(%err, "server exited with an error");
        std::process::exit(1);
    }
}
