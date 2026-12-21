use clap::Parser;
use qat_cli::{run, Cli, IncompleteTrust};

fn main() {
    let cli = Cli::parse();
    if let Err(error) = run(cli) {
        eprintln!("qat: {error:#}");
        if error.downcast_ref::<IncompleteTrust>().is_some() {
            std::process::exit(2);
        }
        std::process::exit(1);
    }
}
