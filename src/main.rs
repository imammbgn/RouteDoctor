mod attack;
mod cli;
#[path = "../doctor-identity/brand.rs"]
mod doctor_brand;
mod output;
mod pivot;
mod protocol;
mod socks;
mod tls;

use cli::{Color, Command, Role};
use output::Output;

const VERSION: &str = env!("CARGO_PKG_VERSION");

fn help(role: Option<Role>, output: Output) {
    output.text(
        false,
        format!("RouteDoctor {VERSION} - native TCP pivot and diagnosis"),
    );
    match role {
        Some(Role::Attack) => output.text(true, "Usage: routedoctor attack --advertise ATTACK_IP [--listen HOST:8787] [--socks-port 1080] [--probe HOST:PORT] [--color auto|always|never]"),
        Some(Role::Pivot) => output.text(true, "Usage: routedoctor pivot --connect ATTACK_IP:8787 --token TOKEN --fingerprint SHA256 [--color auto|always|never]"),
        None => {
            output.text(true, "Usage: routedoctor attack --advertise ATTACK_IP [--probe HOST:PORT]");
            output.text(true, "       routedoctor pivot --connect ATTACK_IP:8787 --token TOKEN --fingerprint SHA256");
            output.text(true, "       routedoctor --version");
            output.text(false, "Use attack --help or pivot --help for role options.");
        }
    }
}

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = match cli::parse(&args) {
        Ok(c) => c,
        Err(e) => {
            Output { color: Color::Auto }.status(true, "ERROR", e);
            std::process::exit(2);
        }
    };
    let options = match command {
        Command::Version(color) => {
            Output { color }.text(false, format!("RouteDoctor {VERSION}"));
            return;
        }
        Command::Help(role, color) => {
            let output = Output { color };
            output.banner(role, VERSION);
            help(role, output);
            return;
        }
        Command::Run(options) => options,
    };
    let output = Output {
        color: options.color,
    };
    output.banner(Some(options.role), VERSION);
    let result = tokio::select! {
        result = async {
            match options.role { Role::Attack => attack::run(&options, output).await, Role::Pivot => pivot::run(&options, output).await }
        } => result,
        signal = tokio::signal::ctrl_c() => {
            match signal { Ok(()) => { output.status(true, "STOPPED", "session stopped; closing owned listeners and streams"); Ok(()) }, Err(e) => Err(e.into()) }
        }
    };
    if let Err(e) = result {
        output.status(true, "ERROR", format!("{e:#}"));
        std::process::exit(1);
    }
}
