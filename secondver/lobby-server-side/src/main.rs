mod utilities;

use std::{
    io::{self, Write},
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

use serde_json::Value;
use utilities::{
    SHARED_KEY,
    Request,
    Response,
    send_frame,
    recv_frame,
    send_db_frame,
    recv_db_frame,
};

const APP_ADDR: &str = "127.0.0.1:8081";
const DB_ADDR:  &str = "127.0.0.1:9000";

#[derive(Debug, Clone)]
struct UserCtx {
    username: String,
    email: String,
    role: String,
}

#[derive(Debug, Clone)]
struct LobbyCtx {
    ip: String,
    name: String,
    passcode: String,      // we will try to read from DB; if empty, no check
    server_ip: String,
    capacity: i32,
    user_email: String,
}

type ClientList = Arc<Mutex<Vec<(String, Arc<Mutex<TcpStream>>)>>>;
// (username, writable stream)

/// Read line from stdin
fn read_line_trim(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;

    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

/// Login against app_server (which forwards Login to DB),
/// using the `lobbyadmin:` prefix so app_server routes to the admin handler.
fn login_via_app_server(stream: &mut TcpStream, key: &[u8; 32]) -> io::Result<UserCtx> {
    loop {
        println!("\n=== Lobby Admin Sign in ===");
        let username = read_line_trim("Username: ")?;
        let password = read_line_trim("Password: ")?;

        // Prefix so app_server knows this is an admin client, not a normal chat client.
        let wire_username = format!("lobbyadmin:{}", username);

        let req = Request::Login {
            username: wire_username,
            password: password.clone(),
        };

        let payload = serde_json::to_vec(&req).unwrap();
        send_frame(stream, &payload, key)?;

        let raw = recv_frame(stream, key)?;
        let resp: Response = serde_json::from_slice(&raw).unwrap();

        println!("[APP] login response: ok={} message={}", resp.ok, resp.message);

        if !resp.ok {
            println!("Login failed. Try again.");
            continue;
        }

        // Expect data: { "username": ..., "email": ..., "role": ... }
        let (email, role) = if let Some(data) = resp.data {
            let email = data.get("email").and_then(|v| v.as_str()).unwrap_or("").to_string();
            let role  = data.get("role").and_then(|v| v.as_str()).unwrap_or("user").to_string();
            (email, role)
        } else {
            ("".to_string(), "user".to_string())
        };

        if email.is_empty() {
            println!("Login response missing email. Try again.");
            continue;
        }

        println!("Login successful as '{}' ({})", username, role);
        return Ok(UserCtx { username, email, role });
    }
}

/// Ask DB (through app_server) if this user already has a lobby.
/// We expect DB GetMyLobby returning something like:
/// { "ip", "name", "capacity", "user_email", "server_ip", "passcode" (optional) }
fn fetch_my_lobby(
    stream: &mut TcpStream,
    key: &[u8; 32],
    user: &UserCtx,
) -> io::Result<Option<LobbyCtx>> {
    let req = Request::GetMyLobby {
        user_email: user.email.clone(),
    };

    let payload = serde_json::to_vec(&req).unwrap();
    send_frame(stream, &payload, key)?;

    let raw = recv_frame(stream, key)?;
    let resp: Response = serde_json::from_slice(&raw).unwrap();

    if !resp.ok {
        if let Some(data) = resp.data {
            if data.get("error").and_then(|v| v.as_str()) == Some("no_lobby_for_user") {
                return Ok(None);
            }
        }
        println!("GetMyLobby failed: {}", resp.message);
        return Ok(None);
    }

    let data: Value = match resp.data {
        Some(v) => v,
        None => return Ok(None),
    };

    let ip        = data.get("ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let name      = data.get("name").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let capacity  = data.get("capacity").and_then(|v| v.as_i64()).unwrap_or(0) as i32;
    let server_ip = data.get("server_ip").and_then(|v| v.as_str()).unwrap_or("").to_string();
    // Try to read passcode if DB provides it; otherwise empty string
    let passcode  = data.get("passcode").and_then(|v| v.as_str()).unwrap_or("").to_string();
    let user_email = user.email.clone();

    if ip.is_empty() || name.is_empty() || server_ip.is_empty() {
        println!("GetMyLobby returned incomplete data, treating as no lobby.");
        return Ok(None);
    }

    Ok(Some(LobbyCtx {
        ip,
        name,
        passcode,
        server_ip,
        capacity,
        user_email,
    }))
}

/// Create a new lobby via app_server (which proxies CreateLobby to DB).
fn create_lobby_via_app_server(
    stream: &mut TcpStream,
    key: &[u8; 32],
    user: &UserCtx,
) -> io::Result<Option<LobbyCtx>> {
    println!("\n=== Create Lobby ===");
    println!("(Type Ctrl+C to abort at any time.)");

    let name = loop {
        let n = read_line_trim("Lobby name: ")?;
        if n.is_empty() {
            println!("Lobby name cannot be empty.");
        } else {
            break n;
        }
    };

    let ip = loop {
        let ip = read_line_trim("Lobby IP:PORT (e.g. 127.0.0.1:9002): ")?;
        if ip.is_empty() || !ip.contains(':') {
            println!("Please enter a valid IP:PORT.");
        } else {
            break ip;
        }
    };

    let capacity = loop {
        let s = read_line_trim("Lobby capacity (integer > 0): ")?;
        match s.parse::<i32>() {
            Ok(v) if v > 0 => break v,
            _ => println!("Please enter a positive integer."),
        }
    };

    let passcode = loop {
        let p = read_line_trim("4 digit numeric lobby passcode: ")?;
        if p.len() == 4 && p.chars().all(|c| c.is_ascii_digit()) {
            break p;
        } else {
            println!("Passcode must be exactly 4 digits (0-9).");
        }
    };

    // IMPORTANT: this must match servers.ip that you used in db-server-side register_server
    // For your current code, that is "127.0.0.1", NOT "127.0.0.1:8081".
    let server_ip = loop {
        let s = read_line_trim("Server IP (logical server id, e.g. 127.0.0.1): ")?;
        if s.is_empty() {
            println!("Server IP cannot be empty.");
        } else {
            break s;
        }
    };

    println!("\nCreating lobby '{}' on {} via app_server...", name, server_ip);

    let req = Request::CreateLobby {
        ip: ip.clone(),
        name: name.clone(),
        capacity,
        user_email: user.email.clone(),
        server_ip: server_ip.clone(),
        passcode: passcode.clone(),
    };

    let payload = serde_json::to_vec(&req).unwrap();
    send_frame(stream, &payload, key)?;

    let raw = recv_frame(stream, key)?;
    let resp: Response = serde_json::from_slice(&raw).unwrap();

    if !resp.ok {
        println!("CreateLobby failed: {}", resp.message);
        if let Some(data) = resp.data {
            println!("Details: {}", data);
        }
        return Ok(None);
    }

    println!("Lobby created successfully: '{}'", name);

    Ok(Some(LobbyCtx {
        ip,
        name,
        passcode,
        server_ip,
        capacity,
        user_email: user.email.clone(),
    }))
}

/// Send Request::LogMsg to DB to store a message
fn log_msg_to_db(lobby_ip: &str, sender: &str, body: &str) {
    let req = Request::LogMsg {
        lobby_ip: lobby_ip.to_string(),
        sender: sender.to_string(),
        body: body.to_string(),
    };

    let payload = match serde_json::to_vec(&req) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[LOG] serde error: {e}");
            return;
        }
    };

    let mut stream = match TcpStream::connect(DB_ADDR) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[LOG] Cannot connect to DB @ {DB_ADDR}: {e}");
            return;
        }
    };

    if let Err(e) = send_db_frame(&mut stream, &payload) {
        eprintln!("[LOG] send_db_frame error: {e}");
        return;
    }

    let _ = recv_db_frame(&mut stream);
}

/// Send Request::Report to DB to store a moderation report
fn log_report_to_db(
    reporter: &str,
    reported: &str,
    severity: u8,
    lobby_ip: &str,
    reason: &str,
) {
    let req = Request::Report {
        reporter_email: reporter.to_string(),
        reported_username: reported.to_string(),
        severity,
        lobby_ip: lobby_ip.to_string(),
        reason: reason.to_string(),
    };

    let payload = match serde_json::to_vec(&req) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("[REPORT] serde error: {e}");
            return;
        }
    };

    let mut stream = match TcpStream::connect(DB_ADDR) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[REPORT] Cannot connect to DB server: {e}");
            return;
        }
    };

    let _ = send_db_frame(&mut stream, &payload);
    let _ = recv_db_frame(&mut stream);
}

/// Broadcast a message string to all connected clients
fn broadcast(clients: &ClientList, msg: &str, key: &[u8; 32]) {
    let resp = Response {
        ok: true,
        message: msg.to_string(),
        data: None,
    };

    let payload = match serde_json::to_vec(&resp) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("broadcast serde error: {}", e);
            return;
        }
    };

    let mut dead_indices = Vec::new();

    {
        let mut guard = clients.lock().unwrap();
        for (idx, (_username, stream_arc)) in guard.iter_mut().enumerate() {
            if let Ok(mut s) = stream_arc.lock() {
                if let Err(e) = send_frame(&mut *s, &payload, key) {
                    eprintln!("broadcast send error: {}", e);
                    dead_indices.push(idx);
                }
            }
        }

        dead_indices.sort_unstable_by(|a, b| b.cmp(a));
        for i in dead_indices {
            guard.remove(i);
        }
    }
}

/// Handle a single client inside the lobby chat server
fn handle_lobby_client(
    mut read_stream: TcpStream,
    clients: ClientList,
    lobby_ip: String,
    key: [u8; 32],
) {
    // Expect Login first
    let first_raw = match recv_frame(&mut read_stream, &key) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[lobby] error reading first frame: {}", e);
            return;
        }
    };

    let first_req: Request = match serde_json::from_slice(&first_raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("[lobby] invalid JSON in first frame: {}", e);
            return;
        }
    };

    let username = match first_req {
        Request::Login { username, .. } => username,
        other => {
            eprintln!("[lobby] first request must be Login, got {:?}", other);
            let resp = Response {
                ok: false,
                message: "first_request_must_be_login".into(),
                data: None,
            };
            if let Ok(mut writer) = read_stream.try_clone() {
                let _ = send_frame(&mut writer, &serde_json::to_vec(&resp).unwrap(), &key);
            }
            return;
        }
    };

    let writer_stream = match read_stream.try_clone() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("[lobby] try_clone error: {}", e);
            return;
        }
    };
    let writer_arc = Arc::new(Mutex::new(writer_stream));

    {
        let mut guard = clients.lock().unwrap();
        guard.push((username.clone(), writer_arc.clone()));
    }

    println!("[lobby] {} joined", username);
    let join_msg = format!("* {} joined the lobby *", username);
    broadcast(&clients, &join_msg, &key);

    loop {
        let raw = match recv_frame(&mut read_stream, &key) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[lobby] read error for {}: {}", username, e);
                break;
            }
        };

        let req: Request = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("[lobby] invalid JSON from {}: {}", username, e);
                continue;
            }
        };

        match req {
            Request::SendMessage { message } => {
                if message.trim().is_empty() {
                    continue;
                }

                let line = format!("{}: {}", username, message);
                println!("[lobby] {}", line);
                broadcast(&clients, &line, &key);
                log_msg_to_db(&lobby_ip, &username, &message);
            }

            Request::Quit => {
                println!("[lobby] {} requested quit", username);
                break;
            }

            Request::Report {
                reporter_email,
                reported_username,
                severity,
                lobby_ip: _,
                reason,
            } => {
                println!(
                    "[lobby] REPORT: {} → {} (sev {}) reason='{}'",
                    reporter_email, reported_username, severity, reason
                );

                log_report_to_db(
                    &reporter_email,
                    &reported_username,
                    severity,
                    &lobby_ip,
                    &reason,
                );

                let ack = format!(
                    "* report submitted: {} (severity {}) *",
                    reported_username, severity
                );
                broadcast(&clients, &ack, &key);
            }

            other => {
                println!("[lobby] ignoring request from {}: {:?}", username, other);
            }
        }
    }

    {
        let mut guard = clients.lock().unwrap();
        if let Some(pos) = guard.iter().position(|(u, _)| *u == username) {
            guard.remove(pos);
        }
    }

    let leave_msg = format!("* {} left the lobby *", username);
    broadcast(&clients, &leave_msg, &key);
    println!("[lobby] {} disconnected", username);
}

/// Register this lobby runtime with app_server so clients can discover it.
fn register_with_app_server(lobby: &LobbyCtx, key: &[u8; 32]) -> io::Result<()> {
    println!(
        "[register] Connecting to app_server at {} to register lobby '{}'",
        APP_ADDR, lobby.name
    );
    let mut stream = TcpStream::connect(APP_ADDR)?;

    let req = Request::JoinServer {
        server_ip: lobby.server_ip.clone(),
        lobby_name: lobby.name.clone(),
        capacity: lobby.capacity.to_string(),
        lobby_ip: lobby.ip.clone(),
    };

    let payload = serde_json::to_vec(&req).unwrap();
    send_frame(&mut stream, &payload, key)?;

    let raw = recv_frame(&mut stream, key)?;
    let resp: Response = serde_json::from_slice(&raw).unwrap();

    println!(
        "[register] app_server response: ok={} message={}",
        resp.ok, resp.message
    );

    if !resp.ok {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            "JoinServer rejected by app_server",
        ));
    }

    Ok(())
}

/// Block here and run the actual lobby chat server for this lobby.
fn run_lobby_server(lobby: &LobbyCtx) -> io::Result<()> {
    let key: [u8; 32] = SHARED_KEY;
    let clients: ClientList = Arc::new(Mutex::new(Vec::new()));

    // Register with app_server so clients see this lobby in the lobby list
    register_with_app_server(lobby, &key)?;

    println!("\n[lobby] Binding TCP listener on {} ...", lobby.ip);
    let listener = TcpListener::bind(&lobby.ip)?;
    println!("[lobby] Lobby '{}' is live at {}", lobby.name, lobby.ip);
    println!("[lobby] Waiting for clients...\n");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let clients_clone = Arc::clone(&clients);
                let lobby_ip_clone = lobby.ip.clone();
                let key_copy = key;

                thread::spawn(move || {
                    handle_lobby_client(s, clients_clone, lobby_ip_clone, key_copy);
                });
            }
            Err(e) => {
                eprintln!("accept error: {}", e);
            }
        }
    }

    Ok(())
}

/// Simple manage menu: right now only "start lobby server" and back.
fn manage_lobby_menu(lobby: &LobbyCtx) -> io::Result<()> {
    println!("\n=== Manage Lobby ===");
    println!("Lobby: '{}' at {}", lobby.name, lobby.ip);
    println!("Capacity: {}, Server IP: {}", lobby.capacity, lobby.server_ip);

    loop {
        println!("\n1) Start lobby server runtime");
        println!("2) Back to main menu");

        let choice = read_line_trim("Choose [1-2]: ")?;

        match choice.as_str() {
            "1" => {
                if !lobby.passcode.is_empty() {
                    let entered = read_line_trim("Enter lobby passcode: ")?;
                    if entered != lobby.passcode {
                        println!("Incorrect passcode.");
                        continue;
                    }
                } else {
                    println!("(No passcode stored – skipping passcode check.)");
                }

                println!("Starting lobby server...");
                if let Err(e) = run_lobby_server(lobby) {
                    eprintln!("Lobby runtime error: {}", e);
                }
            }
            "2" => return Ok(()),
            _ => println!("Invalid choice."),
        }
    }
}

fn main() -> io::Result<()> {
    println!("==== Lobby Admin + Lobby Server ====");
    println!("Flow:");
    println!("  1) Login via app_server");
    println!("  2) Check DB if you already own a lobby");
    println!("  3) If yes: manage or start lobby");
    println!("  4) If no: create lobby");
    println!();

    let key: [u8; 32] = SHARED_KEY;

    // Connect to app_server for admin operations
    let mut app_stream = TcpStream::connect(APP_ADDR)?;
    println!("Connected to app_server at {APP_ADDR}");

    // Login first
    let user = login_via_app_server(&mut app_stream, &key)?;

    loop {
        // Refresh lobby info each time
        let current_lobby = fetch_my_lobby(&mut app_stream, &key, &user)?;

        println!("\n=== Main Lobby Menu ===");
        println!("Logged in as: {} ({}, role={})", user.username, user.email, user.role);

        match current_lobby {
            Some(ref lobby) => {
                println!("You already have a lobby:");
                println!("  Name: {}", lobby.name);
                println!("  IP:   {}", lobby.ip);
                println!("  Cap:  {}", lobby.capacity);
                println!();
                println!("1) Manage / start my lobby");
                println!("2) Quit");

                let choice = read_line_trim("Choose: ")?;
                match choice.as_str() {
                    "1" => {
                        manage_lobby_menu(lobby)?;
                    }
                    "2" => {
                        println!("Goodbye.");
                        break;
                    }
                    _ => println!("Invalid choice."),
                }
            }
            None => {
                println!("You do not own any lobby yet.");
                println!("1) Create lobby");
                println!("2) Quit");

                let choice = read_line_trim("Choose: ")?;
                match choice.as_str() {
                    "1" => {
                        let maybe_lobby =
                            create_lobby_via_app_server(&mut app_stream, &key, &user)?;
                        if let Some(lobby) = maybe_lobby {
                            println!("Lobby created. Next time menu will show Manage.");
                            // Optional: manage_lobby_menu(&lobby)?;
                            // For now, just go back to main loop so fetch_my_lobby picks it up.
                        }
                    }
                    "2" => {
                        println!("Goodbye.");
                        break;
                    }
                    _ => println!("Invalid choice."),
                }
            }
        }
    }

    Ok(())
}
