#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use pci_643_worker::handle_worker_request;

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "--version") {
        println!("pci-643-worker 1.0.1");
        return;
    }

    if args.iter().any(|a| a == "--selftest") {
        let resp = handle_worker_request(r#"{"op":"sha384_sri","data":"abc"}"#);
        println!("{resp}");
        return;
    }

    if args.iter().any(|a| a == "--worker") {
        let stdin = io::stdin();
        let stdout = io::stdout();
        let mut out = stdout.lock();
        for line_res in stdin.lock().lines() {
            match line_res {
                Ok(line) => {
                    let resp = handle_worker_request(&line);
                    if writeln!(out, "{resp}").is_err() || out.flush().is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        return;
    }

    eprintln!("Usage: pci-643-worker [--worker | --selftest | --version]");
    std::process::exit(2);
}
