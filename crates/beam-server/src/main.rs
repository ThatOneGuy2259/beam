use beam_server::{serve, Registry, SOCKET_TIMEOUT, TTL};
use clap::Parser;
use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;

/// The Beam discovery server. Devices register their public address, and clients list who is online.
#[derive(Parser)]
#[command(version)]
struct Args {
    /// Address and port to listen on. Keep it on loopback when a Cloudflare tunnel sits in front.
    #[arg(long, default_value = "127.0.0.1:47998")]
    listen: SocketAddr,
}

fn main() {
    let args = Args::parse();
    let server = match TcpListener::bind(args.listen).map_err(Into::into).and_then(|l| tiny_http::Server::from_listener_with_timeout(l, None, Some(SOCKET_TIMEOUT))) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            eprintln!("beam-server: cannot listen on {}: {e}", args.listen);
            std::process::exit(1);
        }
    };
    eprintln!("beam-server: listening on http://{}", args.listen);
    if !args.listen.ip().is_loopback() {
        eprintln!("beam-server: warning: reachable beyond this machine. CF-Connecting-IP is honoured only on loopback connections");
    }
    serve(server, Arc::new(Registry::new(TTL)));
}
