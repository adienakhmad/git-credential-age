use anyhow::{Context, Result};
use lexopt::prelude::*;
use std::io::{stdin, stdout};

mod app;
mod store;

use app::{App, AppConfig};
use store::Store;

struct Args {
    action: Option<String>,
    show_help: bool,
    show_version: bool,
}

fn parse_args() -> Result<Args, lexopt::Error> {
    let mut action = None;
    let mut show_help = false;
    let mut show_version = false;
    let mut parser = lexopt::Parser::from_env();

    while let Some(arg) = parser.next()? {
        match arg {
            Short('h') | Long("help") => {
                show_help = true;
            }
            Short('v') | Long("version") => {
                show_version = true;
            }
            Value(val) => {
                action = Some(val.into_string()?);
            }
            _ => return Err(arg.unexpected()),
        }
    }

    Ok(Args {
        action,
        show_help,
        show_version,
    })
}

fn main() -> Result<()> {
    let args = match parse_args() {
        Ok(args) => args,
        Err(e) => {
            eprintln!("Error: {}", e);
            std::process::exit(1);
        }
    };

    if args.show_help {
        print_help();
        return Ok(());
    }

    if args.show_version {
        println!("git-credential-age version {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }

    let action = match args.action {
        Some(act) => act,
        None => {
            print_help();
            std::process::exit(1);
        }
    };

    if action != "get" && action != "store" && action != "erase" && action != "init" {
        println!();
        return Ok(());
    }

    let project_dirs =
        directories::ProjectDirs::from("", "", "gca").context("Failed to resolve application home directories")?;

    let config_dir = project_dirs.config_dir().to_path_buf();
    let data_dir = project_dirs.data_dir().join("store");

    let app_config = AppConfig {
        data_dir,
        recipients_path: config_dir.join("recipients.txt"),
        identities_path: config_dir.join("keys.txt"),
    };

    if action == "init" {
        let store = Store::new(
            app_config.data_dir,
            app_config.recipients_path,
            app_config.identities_path,
        );
        if store.init()? {
            eprintln!("Generated a new age identity:");
            eprintln!("  identities: {}", store.keys_path().display());
            eprintln!("  recipients: {}", store.recipients_path().display());
        } else {
            eprintln!("key files already exist");
            eprintln!("  identities: {}", store.keys_path().display());
            eprintln!("  recipients: {}", store.recipients_path().display());
        }
        return Ok(());
    }

    let stdin = stdin();
    let stdout = stdout();

    let mut app = App::new(stdin.lock(), stdout.lock(), app_config);

    if let Err(e) = app.run(&action) {
        eprintln!("Error: {}", e);
        std::process::exit(1);
    }

    Ok(())
}

fn print_help() {
    println!(
        "git-credential-age (gca) - age-encrypted Git credential helper\n\n\
         USAGE:\n    \
         git-credential-age [OPTIONS] <init|get|store|erase>\n\n\
         COMMANDS:\n    \
         init             Generate an age identity and recipient if none exist\n    \
         get|store|erase  Git credential helper operations\n\n\
         OPTIONS:\n    \
         -h, --help       Print help information\n    \
         -v, --version    Print version information\n\n\
         Run `init` once to create your keys, then configure this helper in Git."
    );
}
