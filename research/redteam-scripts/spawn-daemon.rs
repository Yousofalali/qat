use std::process::{Command, Stdio};
fn main() {
    // Spawn a long-lived grandchild that inherits Aegis's stdout/stderr pipes,
    // then exit immediately. Aegis sees its direct child exit, but the pipe
    // reader threads block until the grandchild closes the handles.
    let mut child = Command::new("ping.exe")
        .args(["-n", "120", "127.0.0.1"])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn ping grandchild");
    println!("spawn-daemon: spawned grandchild pid {}", child.id());
    // Intentionally do not wait: the grandchild outlives the direct child.
}
