//! `beam`: the Beam command-line client. It speaks the same protocol as the
//! desktop app (`beam-proto`) and uses the same profiles (`beam-store`).

mod pair;
mod receive;
mod send;
mod session;
mod term;
mod verify;

use beam_proto::{container, net};
use beam_store::Profile;
use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "beam", version, about = "Send messages and files to Beam devices on the local network.")]
struct Cli {
    /// Profile to use (default: $BEAM_PROFILE, else "default"). Each profile has its own
    /// identity, contacts, history and received files, shared with the app.
    #[arg(long, global = true, value_name = "NAME")]
    profile: Option<String>,

    /// Also find devices through a discovery server, across the internet. Plain `--server`
    /// uses https://beam-discovery.mmccann.dev. While `receive` runs, this device's name,
    /// key and public IP address are listed on the server, where anyone can read them.
    #[arg(long, global = true, value_name = "URL", num_args = 0..=1, require_equals = true, default_missing_value = beam_proto::discovery_server::DEFAULT)]
    server: Option<String>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// List Beam devices on the local network.
    Peers {
        /// Seconds to listen for devices.
        #[arg(long, default_value_t = 3, value_name = "SECS")]
        wait: u64,
    },

    /// Send a file or a text message. The receiver has to accept it.
    #[command(override_usage = "beam send [OPTIONS] <PEER> <FILE>\n       beam send [OPTIONS] <PEER> --text <TEXT>")]
    Send {
        /// Who to send to: a name or ID from `beam peers`, an IP address, or IP:PORT.
        peer: String,

        #[command(flatten)]
        what: What,

        /// Seconds to look for the peer on the network.
        #[arg(long, default_value_t = 5, value_name = "SECS")]
        wait: u64,
    },

    /// Wait for messages and files, and ask before accepting each one.
    ///
    /// Messages are printed. Files are stored encrypted in the profile, like in the app;
    /// get the plaintext with `beam decrypt`. Runs until stopped with Ctrl-C.
    Receive {
        /// Accept everything from this saved contact without asking. Can be repeated.
        /// The name, ID or IP must match exactly one saved contact, and only that
        /// contact's key is trusted: another device using the same name is still asked.
        #[arg(long, value_name = "PEER")]
        accept_from: Vec<String>,
    },

    /// Compare safety numbers with a device and mark it verified.
    ///
    /// Shows a 16-digit number computed from both devices' keys. Open the same
    /// comparison on the other device; if the numbers match, answer yes.
    Verify {
        /// A name or ID from `beam peers`, an IP address, or IP:PORT.
        peer: String,
        /// Seconds to look for the peer on the network.
        #[arg(long, default_value_t = 5, value_name = "SECS")]
        wait: u64,
    },

    /// Pair with a device using a six-digit code. Pairing verifies both devices.
    ///
    /// One device shows a code (`beam pair show`, or "Show pairing code" in the
    /// app); the other types it (`beam pair with PEER`, or "Pair with code").
    Pair {
        #[command(subcommand)]
        action: PairAction,
    },

    /// Show, or turn on or off, "only accept from contacts".
    ///
    /// When on, offers from devices that aren't saved contacts are refused before
    /// any prompt. Shared with the app.
    ContactsOnly {
        #[arg(value_enum)]
        set: Option<OnOff>,
    },

    /// Decrypt a received file (`.beam`) that this profile stored.
    Decrypt {
        /// The stored `.beam` file.
        file: PathBuf,
        /// Where to write the plaintext. A folder means "this folder, under the original name".
        out: PathBuf,
        /// Replace OUT if it exists.
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PairAction {
    /// Show a code here and wait up to 2 minutes for a device to pair with it.
    /// Works with "only accept from contacts" on.
    Show,
    /// Pair with a device that is showing a code.
    With {
        /// A name or ID from `beam peers`, an IP address, or IP:PORT.
        peer: String,
        /// The code it shows. Without this, `beam` asks for it.
        #[arg(long, value_name = "DIGITS")]
        code: Option<String>,
        /// Seconds to look for the peer on the network.
        #[arg(long, default_value_t = 5, value_name = "SECS")]
        wait: u64,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum OnOff {
    On,
    Off,
}

#[derive(Args)]
#[group(required = true, multiple = false)]
struct What {
    /// The file to send.
    file: Option<PathBuf>,
    /// Send this text message instead of a file.
    #[arg(long, value_name = "TEXT")]
    text: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let profile = beam_store::profile_name(cli.profile);
    let server = cli.server.as_deref();
    let result = match cli.command {
        Command::Peers { wait } => session::peers(&profile, Duration::from_secs(wait), server),
        Command::Send { peer, what, wait } => {
            let payload = match (what.file, what.text) {
                (Some(file), _) => send::Content::File(file),
                (None, Some(text)) => send::Content::Text(text),
                (None, None) => unreachable!("clap requires a file or --text"),
            };
            send::run(&profile, &peer, payload, Duration::from_secs(wait), server)
        }
        Command::Receive { accept_from } => receive::run(&profile, accept_from, server),
        Command::Verify { peer, wait } => verify::run(&profile, &peer, Duration::from_secs(wait), server),
        Command::Pair { action: PairAction::Show } => pair::show(&profile, server),
        Command::Pair { action: PairAction::With { peer, code, wait } } => pair::with(&profile, &peer, code, Duration::from_secs(wait), server),
        Command::ContactsOnly { set } => verify::contacts_only(&profile, set.map(|s| matches!(s, OnOff::On))),
        Command::Decrypt { file, out, force } => decrypt(&profile, &file, out, force),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            term::clear_progress();
            eprintln!("beam: {e}");
            ExitCode::FAILURE
        }
    }
}

fn decrypt(profile: &str, file: &Path, out: PathBuf, force: bool) -> Result<(), String> {
    let master = Profile::existing_master_key(profile).map_err(|e| e.to_string())?;
    let out = if out.is_dir() {
        let name = file.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        out.join(net::safe_name(name.strip_suffix(".beam").unwrap_or(&name)))
    } else {
        out
    };
    if out.exists() && !force {
        return Err(format!("{} already exists. Use --force to replace it.", out.display()));
    }
    container::decrypt(file, &master, &out).map_err(|e| {
        let hint = if e.to_string().contains("wrong key") {
            format!(" (was it received with another profile? This is profile \"{profile}\")")
        } else {
            String::new()
        };
        format!("cannot decrypt {}: {e}{hint}", file.display())
    })?;
    println!("{}", out.display());
    Ok(())
}
