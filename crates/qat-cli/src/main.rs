use clap::Parser;
use qat_cli::{run, Cli};

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("qat: {error:#}");
        std::process::exit(1);
    }
}
