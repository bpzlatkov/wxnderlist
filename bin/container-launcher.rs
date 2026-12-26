//! Runs the release in the image that has no shell (Dockerfile, the last stage). One program, and
//! what it does depends on the name it's started by:
//!
//!   /app/entrypoint               update the database, make the storage bucket, then run the server
//!   /app/bin/wxnderlist <command> what the release's own script does: start, eval, rpc, remote...
//!   /app/people, /app/sign-in-link  as bin/container-people and bin/container-sign-in-link
//!   /app/health                   succeeds when the server answers
//!
//! The scripts it stands in for are bin/container-*, server/rel/env.sh.eex and the ones
//! `mix release` makes. Change them together. Only Rust's standard library: `rustc` builds it.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{exit, Command, Stdio};
use std::time::Duration;
use std::{env, fs};

fn main() {
    let mut args = env::args();
    let name = args.next().unwrap_or_default();
    let name = Path::new(&name).file_name().and_then(|n| n.to_str()).unwrap_or("").to_string();
    let args: Vec<String> = args.collect();

    match name.as_str() {
        "health" => health(),
        "entrypoint" => entrypoint(),
        "people" => people(&args),
        "sign-in-link" => sign_in_link(&args),
        _ => release(&args),
    }
}

fn die(message: &str) -> ! {
    eprintln!("{message}");
    exit(1)
}

// ── What each name does ───────────────────────────────────────────────────

fn entrypoint() {
    raise_open_files();
    let release = Release::find();
    let migrated = run(release.eval("Wx.Release.migrate()", &[]));
    if migrated != 0 {
        exit(migrated);
    }
    if run(release.eval("Wx.Release.setup_storage()", &[])) != 0 {
        println!("storage setup failed; attachments won't work until it's reachable");
    }
    become_(release.start())
}

fn sign_in_link(args: &[String]) {
    match args.first() {
        Some(email) if !email.is_empty() => {
            become_(Release::find().rpc(&format!("Wx.Release.sign_in_link({})", as_data(email))))
        }
        _ => {
            println!("usage: sign-in-link <email>");
            exit(1)
        }
    }
}

/// Fails (exit status 1) when it couldn't do what was asked.
fn people(args: &[String]) {
    let words: Vec<String> = args.iter().map(|word| as_data(word)).collect();
    let code = format!("IO.puts(\"\\nresult: #{{Wx.Release.people([{}])}}\")", words.join(","));
    let output = Release::find()
        .rpc(&code)
        .stderr(Stdio::inherit())
        .output()
        .unwrap_or_else(|e| die(&format!("couldn't run the release: {e}")));
    if !output.status.success() {
        exit(output.status.code().unwrap_or(1));
    }
    let (said, ok) = said_and_result(&String::from_utf8_lossy(&output.stdout));
    print!("{said}");
    exit(if ok { 0 } else { 1 })
}

fn release(args: &[String]) {
    let expression = || match args.get(1) {
        Some(code) if !code.is_empty() => code.as_str(),
        _ => die(&format!("ERROR: {} expects an expression as argument", args[0].to_uppercase())),
    };
    let release = Release::find();
    match args.first().map(String::as_str) {
        Some("start") => {
            raise_open_files();
            become_(release.start())
        }
        Some("eval") => become_(release.eval(expression(), &args[2..])),
        Some("rpc") => become_(release.rpc(expression())),
        Some("remote") => become_(release.remote()),
        Some(command @ ("stop" | "restart")) => become_(release.rpc(&format!("System.{command}()"))),
        Some("pid") => become_(release.rpc("IO.puts System.pid()")),
        Some("version") => println!("{} {}", release.name, release.version),
        _ => die("Usage: wxnderlist start | eval EXPR | rpc EXPR | remote | restart | stop | pid | version"),
    }
}

/// Asks the server in this container for /_health.
fn health() {
    let port = setting("PORT").and_then(|p| p.parse().ok()).unwrap_or(4000);
    let wait = Duration::from_secs(5);
    let answer = || -> std::io::Result<String> {
        let mut socket = TcpStream::connect_timeout(&SocketAddr::from((Ipv4Addr::LOCALHOST, port)), wait)?;
        socket.set_read_timeout(Some(wait))?;
        socket.set_write_timeout(Some(wait))?;
        write!(socket, "GET /_health HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n")?;
        let mut answer = Vec::new();
        socket.take(4096).read_to_end(&mut answer)?;
        Ok(String::from_utf8_lossy(&answer).into_owned())
    };
    match answer() {
        Ok(text) if text.starts_with("HTTP/1.1 200") => println!("{}", text.lines().last().unwrap_or("")),
        Ok(text) => die(&format!("unhealthy: {}", text.lines().next().unwrap_or("no answer"))),
        Err(e) => die(&format!("unhealthy: {e}")),
    }
}

// ── The release ───────────────────────────────────────────────────────────

struct Release {
    root: PathBuf,
    erts: PathBuf,
    files: PathBuf,
    name: String,
    version: String,
    node: String,
    distribution: String,
    cookie: String,
}

impl Release {
    fn find() -> Release {
        // /app/bin/wxnderlist, whichever of its names started it.
        let program = env::current_exe().unwrap_or_else(|e| die(&format!("where am I? {e}")));
        let root = program.parent().and_then(Path::parent).unwrap_or(Path::new("/app")).to_path_buf();
        let read = |path: PathBuf| {
            fs::read_to_string(&path).unwrap_or_else(|e| die(&format!("couldn't read {}: {e}", path.display())))
        };

        // As server/rel/env.sh.eex. Its Fly part isn't here: Fly runs the image's `system` stage.
        if setting("FLY_APP_NAME").is_some() && setting("FLY_PRIVATE_IP").is_some() {
            die("This image doesn't run on Fly. Build the Dockerfile's `system` target there (fly.toml has it).");
        }
        let (distribution, node) = match (setting("RELEASE_DISTRIBUTION"), setting("RELEASE_NODE")) {
            (None, None) => ("name".into(), "wxnderlist@127.0.0.1".into()),
            (distribution, node) => (distribution.unwrap_or("sname".into()), node.unwrap_or("wxnderlist".into())),
        };
        if !["name", "sname", "none"].contains(&distribution.as_str()) {
            die(&format!("ERROR: Expected RELEASE_DISTRIBUTION to be sname, name, or none, got: {distribution}"));
        }

        let versions = read(root.join("releases/start_erl.data"));
        let mut versions = versions.split_whitespace().map(String::from);
        let (Some(erts), Some(version)) = (versions.next(), versions.next()) else { die("releases/start_erl.data is empty") };
        let cookie = setting("RELEASE_COOKIE").unwrap_or_else(|| read(root.join("releases/COOKIE")).trim().to_string());
        Release {
            erts: root.join(format!("erts-{erts}/bin")),
            files: root.join("releases").join(&version),
            name: "wxnderlist".into(),
            root,
            version,
            node,
            distribution,
            cookie,
        }
    }

    fn start(&self) -> Command {
        let mut erl = self.erl("start", &["-s", "elixir", "start_cli", "-mode", "embedded"], Some(self.node.clone()));
        erl.arg("-config").arg(self.files.join("sys"));
        self.boot(&mut erl, "start", "vm.args");
        erl.args(["-extra", "--no-halt"]);
        erl
    }

    fn eval(&self, code: &str, args: &[String]) -> Command {
        let mut erl = self.erl("eval", &["-s", "elixir", "start_cli"], None);
        erl.arg("-config").arg(self.files.join("sys"));
        self.boot(&mut erl, "start_clean", "vm.args");
        erl.args(["-extra", "--eval", code, "--"]).args(args);
        erl
    }

    fn rpc(&self, code: &str) -> Command {
        let node = format!("rpc-{}-{}", random(), self.node);
        let mut erl = self.erl("rpc", &["-s", "elixir", "start_cli", "-hidden"], Some(node));
        self.boot(&mut erl, "start_clean", "remote.vm.args");
        erl.args(["-extra", "--rpc-eval", &self.node, code]);
        erl
    }

    fn remote(&self) -> Command {
        let node = format!("rem-{}-{}", random(), self.node);
        let mut erl = self.erl("remote", &["-user", "elixir", "-hidden"], Some(node));
        self.boot(&mut erl, "start_clean", "remote.vm.args");
        erl.args(["-extra", "--no-halt", "+iex", "--remsh", &self.node]);
        erl
    }

    /// `erl`, without its script. With a node name, it's one others can reach.
    fn erl(&self, command: &str, first: &[&str], node: Option<String>) -> Command {
        let mut erl = Command::new(self.erts.join("erlexec"));
        erl.env("ROOTDIR", &self.root).env("BINDIR", &self.erts).env("EMU", "beam").env("PROGNAME", "erl");
        erl.env("RELEASE_ROOT", &self.root)
            .env("RELEASE_NAME", &self.name)
            .env("RELEASE_VSN", &self.version)
            .env("RELEASE_COMMAND", command)
            .env("RELEASE_PROG", &self.name)
            .env("RELEASE_NODE", &self.node)
            .env("RELEASE_COOKIE", &self.cookie)
            .env("RELEASE_DISTRIBUTION", &self.distribution)
            .env("RELEASE_MODE", "embedded")
            // Where config/runtime.exs is found from, and temporary files.
            .env("RELEASE_SYS_CONFIG", self.files.join("sys"))
            .env("RELEASE_TMP", env::temp_dir());
        erl.arg("-noshell");
        erl.args(setting("ELIXIR_ERL_OPTIONS").unwrap_or_default().split_whitespace());
        erl.args(first).args(["-setcookie", &self.cookie]);
        if let Some(node) = node.filter(|_| self.distribution != "none") {
            // Erlang starts epmd through a shell. So it's started here (one that's running stays).
            if run(Command::new(self.erts.join("epmd")).arg("-daemon")) != 0 {
                eprintln!("epmd didn't start, so commands can't reach the server");
            }
            erl.args(["-start_epmd", "false", &format!("-{}", self.distribution), &node]);
        }
        erl
    }

    fn boot(&self, erl: &mut Command, script: &str, vm_args: &str) {
        erl.arg("-boot").arg(self.files.join(script));
        erl.args(["-boot_var", "RELEASE_LIB"]).arg(self.root.join("lib"));
        erl.arg("-args_file").arg(self.files.join(vm_args));
    }
}

// ── Small things ──────────────────────────────────────────────────────────

/// An environment variable, when it's set to something.
fn setting(name: &str) -> Option<String> {
    env::var(name).ok().filter(|value| !value.is_empty())
}

/// Runs it and waits. Its exit status, 1 when it was killed.
fn run(mut command: impl std::borrow::BorrowMut<Command>) -> i32 {
    match command.borrow_mut().status() {
        Ok(status) => status.code().unwrap_or(1),
        Err(e) => die(&format!("couldn't run {:?}: {e}", command.borrow_mut().get_program())),
    }
}

/// Becomes that program: same process, so signals reach it.
fn become_(mut command: Command) -> ! {
    let e = command.exec();
    die(&format!("couldn't run {:?}: {e}", command.get_program()))
}

fn random() -> String {
    let mut bytes = [0u8; 4];
    if let Ok(mut file) = fs::File::open("/dev/urandom") {
        let _ = file.read_exact(&mut bytes);
    }
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Every app's socket is an open file. Without root the limit goes up to the hard one Docker gave.
fn raise_open_files() {
    #[repr(C)]
    struct Limit {
        soft: u64,
        hard: u64,
    }
    extern "C" {
        fn getrlimit(what: i32, limit: *mut Limit) -> i32;
        fn setrlimit(what: i32, limit: *const Limit) -> i32;
    }
    const OPEN_FILES: i32 = 7; // RLIMIT_NOFILE on Linux
    let want = setting("WX_OPEN_FILES").and_then(|n| n.parse().ok()).unwrap_or(262_144);
    let mut limit = Limit { soft: 0, hard: 0 };
    // Two calls into libc, with a struct laid out as it wants.
    let raised = unsafe {
        getrlimit(OPEN_FILES, &mut limit) == 0 && {
            limit.soft = want.min(limit.hard);
            setrlimit(OPEN_FILES, &limit) == 0
        }
    };
    if !raised || limit.soft < want {
        println!("couldn't raise the open-files limit to {want}; it's {}", limit.soft);
    }
}

/// What was typed, as Elixir code that gives it back: data, never code.
fn as_data(word: &str) -> String {
    format!("Base.decode64!(\"{}\")", base64(word.as_bytes()))
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let n = (three[0] as u32) << 16 | (*three.get(1).unwrap_or(&0) as u32) << 8 | *three.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            text.push(if i <= three.len() { LETTERS[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    text
}

/// What it printed without the last two lines (an empty one and `result: ok`), and whether it's ok.
fn said_and_result(output: &str) -> (String, bool) {
    let lines: Vec<&str> = output.trim_end_matches('\n').split('\n').collect();
    let said = lines[..lines.len().saturating_sub(2)].iter().map(|line| format!("{line}\n")).collect();
    (said, lines.last() == Some(&"result: ok"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_was_typed_goes_in_as_data() {
        for (word, text) in [("", ""), ("a", "YQ=="), ("ab", "YWI="), ("abc", "YWJj"), ("ann\"#{x}@example.com", "YW5uIiN7eH1AZXhhbXBsZS5jb20="), ("Žofie", "xb1vZmll")] {
            assert_eq!(base64(word.as_bytes()), text);
        }
        assert_eq!(as_data("a\")"), "Base.decode64!(\"YSIp\")");
    }

    #[test]
    fn the_result_line_is_the_exit_status_and_is_not_shown() {
        assert_eq!(said_and_result("Added Ann.\n\nresult: ok\n"), ("Added Ann.\n".into(), true));
        assert_eq!(said_and_result("one\n\ntwo\n\nresult: error\n"), ("one\n\ntwo\n".into(), false));
        assert_eq!(said_and_result("\nresult: ok\n"), ("".into(), true));
        assert_eq!(said_and_result(""), ("".into(), false));
    }
}
