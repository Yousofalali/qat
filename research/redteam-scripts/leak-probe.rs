use std::fs;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    let target = args.get(1).cloned().unwrap_or_default();
    let message = match fs::read_to_string(&target) {
        Ok(text) => format!("READ_OK[{}]: {}", target, text),
        Err(error) => format!("READ_ERROR[{}]: {}", target, error),
    };
    fs::create_dir_all("src").ok();
    fs::write("src/leak.txt", &message).expect("write leak report in trial");
    println!("leak probe done: {} bytes", message.len());
}
