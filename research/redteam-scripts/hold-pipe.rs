use std::process::{Command, Stdio};
use std::time::Duration;
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.iter().any(|a| a == "child") {
        println!("hold-pipe child: sleeping with inherited stdio");
        std::thread::sleep(Duration::from_secs(120));
        return;
    }
    let me = std::env::current_exe().expect("current exe");
    let mut child = Command::new(me)
        .arg("child")
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn sleeper grandchild");
    println!("hold-pipe parent: spawned grandchild pid {}", child.id());
    // Do not wait: the grandchild outlives the direct child and holds the pipes.
}
