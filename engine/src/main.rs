mod api;
mod detector;
mod fuzzer;
mod types;

use std::{env, net::SocketAddr, process};

use tokio::net::TcpListener;

#[derive(Debug)]
struct Config {
    bind_addr: SocketAddr,
    allowed_hosts: Vec<String>,
}

impl Config {
    fn from_env_and_args() -> Result<Self, String> {
        let mut bind_value =
            env::var("FUZZWAVE_BIND").unwrap_or_else(|_| "127.0.0.1:8080".to_owned());
        let mut args = env::args().skip(1);

        while let Some(arg) = args.next() {
            match arg.as_str() {
                "--bind" => {
                    bind_value = args.next().ok_or_else(|| {
                        "--bind membutuhkan alamat, misalnya 127.0.0.1:8080".to_owned()
                    })?;
                }
                "--help" | "-h" => {
                    println!("Usage: fuzzwave-engine [--bind <HOST:PORT>]");
                    println!("Default bind: 127.0.0.1:8080");
                    process::exit(0);
                }
                unknown => {
                    return Err(format!("argumen tidak dikenal: {unknown}"));
                }
            }
        }

        let bind_addr: SocketAddr = bind_value
            .parse()
            .map_err(|error| format!("alamat bind tidak valid ({bind_value}): {error}"))?;

        let allowed_hosts = env::var("FUZZWAVE_ALLOWED_HOSTS")
            .unwrap_or_default()
            .split(',')
            .map(str::trim)
            .filter(|host| !host.is_empty())
            .map(str::to_ascii_lowercase)
            .collect::<Vec<_>>();
        if !bind_addr.ip().is_loopback() && allowed_hosts.is_empty() {
            return Err(
                "bind address di luar loopback memerlukan FUZZWAVE_ALLOWED_HOSTS".to_owned(),
            );
        }

        Ok(Self {
            bind_addr,
            allowed_hosts,
        })
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env_and_args().map_err(|message| {
        eprintln!("Error: {message}");
        eprintln!("Jalankan `fuzzwave-engine --help` untuk bantuan.");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, message)
    })?;

    let listener = TcpListener::bind(config.bind_addr).await?;
    println!(
        "fuzzwave-engine listening on http://{}",
        listener.local_addr()?
    );
    if !config.allowed_hosts.is_empty() {
        println!(
            "Target scope dibatasi ke: {}",
            config.allowed_hosts.join(", ")
        );
    }
    println!("REST /jobs dan WebSocket /jobs/{{id}}/live aktif.");

    axum::serve(listener, api::router()).await?;
    Ok(())
}
