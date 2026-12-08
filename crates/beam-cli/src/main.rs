//! `beam`: the Beam command-line client. It speaks the same protocol as the
//! desktop app (`beam-proto`) and uses the same profiles (`beam-store`).

mod pair;
mod receive;
mod rooms;
mod send;
mod session;
mod term;
mod verify;

use beam_proto::{container, net};
use beam_store::Profile;
use clap::{Args, CommandFactory, Parser, Subcommand, ValueEnum};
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

    /// Send a file or a text message to a device, or to everyone in a group room.
    ///
    /// The receiver has to accept it. With --room, it is offered to each member
    /// that is online, and the result for each member is printed.
    ///
    /// Exit status: 0 if it was delivered (with --room: to at least one member),
    /// 1 otherwise, including when it was declined or nobody could be reached;
    /// 2 for a usage error.
    #[command(
        override_usage = "beam send [OPTIONS] <PEER> <FILE>\n       beam send [OPTIONS] <PEER> --text <TEXT>\n       beam send [OPTIONS] --room <ROOM> <FILE>\n       beam send [OPTIONS] --room <ROOM> --text <TEXT>"
    )]
    Send {
        /// Who to send to: a name or ID from `beam peers`, an IP address, or IP:PORT.
        /// Left out with --room.
        peer: Option<String>,

        /// Send to every member of this group room instead: a name or ID from `beam rooms`.
        #[arg(long, value_name = "ROOM")]
        room: Option<String>,

        #[command(flatten)]
        what: What,

        /// Seconds to look for the peer (with --room, the members) on the network.
        #[arg(long, default_value_t = 5, value_name = "SECS")]
        wait: u64,
    },

    /// List this profile's group rooms and their members.
    ///
    /// Rooms are created in the app; they show up here because the app and the
    /// CLI share the profile.
    Rooms,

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

        /// Accept everything sent to this group room by its members without asking,
        /// files included. Can be repeated. Takes a name or ID from `beam rooms`.
        /// Members are those this profile's copy of the room lists, by key: a
        /// device that isn't listed is still asked. Messages from members are
        /// accepted without asking even without this flag, as in the app.
        #[arg(long, value_name = "ROOM")]
        accept_room: Vec<String>,
    },

    /// Compare safety numbers with a device and mark it verified.
    ///
    /// Shows a 16-digit number computed from both devices' keys. Run `beam verify`
    /// on the other device too; if the numbers match, answer yes. The app doesn't
    /// show safety numbers: verify a device running it with `beam pair`.
    Verify {
        /// A name or ID from `beam peers`, an IP address, or IP:PORT.
        peer: String,
        /// Seconds to look for the peer on the network.
        #[arg(long, default_value_t = 5, value_name = "SECS")]
        wait: u64,
    },

    /// Pair with a device using a six-digit code. Pairing verifies both devices.
    ///
    /// One device shows a code (`beam pair show`, or "Verify" then "Show your code" in the
    /// app); the other types it (`beam pair with PEER`, or "Verify" in its conversation).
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

// Which of PEER, FILE and --text are needed depends on --room, so `send_args` checks them.
#[derive(Args)]
#[group(multiple = false)]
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
        Command::Send { peer, room, what, wait } => {
            let wait = Duration::from_secs(wait);
            match send_args(peer, room, what) {
                (Target::Room(room), payload) => rooms::send(&profile, &room, payload, wait, server),
                (Target::Peer(peer), payload) => send::run(&profile, &peer, payload, wait, server),
            }
        }
        Command::Rooms => rooms::list(&profile),
        Command::Receive { accept_from, accept_room } => receive::run(&profile, accept_from, accept_room, server),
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

enum Target {
    Peer(String),
    Room(String),
}

/// Sorts out `beam send`'s arguments. With --room there is no PEER, so a lone
/// positional argument is the file. Exits with a usage error if they don't fit.
fn send_args(peer: Option<String>, room: Option<String>, what: What) -> (Target, send::Content) {
    use clap::error::ErrorKind;
    let fail = |msg: &str| -> ! {
        let mut cli = Cli::command();
        cli.build();
        cli.find_subcommand_mut("send").expect("send is a subcommand").error(ErrorKind::MissingRequiredArgument, msg).exit()
    };
    let (target, file) = match (room, peer, what.file) {
        (Some(_), Some(_), Some(_)) => fail("with --room, give only the file (or --text), not a device"),
        (Some(room), lone, None) => (Target::Room(room), lone.map(PathBuf::from)),
        (Some(room), None, file) => (Target::Room(room), file),
        (None, Some(peer), file) => (Target::Peer(peer), file),
        (None, None, _) => fail("say who to send to: a device, or --room ROOM"),
    };
    let content = match (file, what.text) {
        (Some(_), Some(_)) => fail("send a file or --text, not both"),
        (Some(file), None) => send::Content::File(file),
        (None, Some(text)) => send::Content::Text(text),
        (None, None) => fail("say what to send: a file, or --text TEXT"),
    };
    (target, content)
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
