// src/main.rs

mod utilities;
mod bridge_client;

use std::io::{self, Write};
use std::net::TcpStream;
use std::thread;

use bridge_client::{auth_and_get_lobbies, join_lobby, AuthMode, LobbyInfo};
use utilities::{SHARED_KEY, Request, Response, send_frame, recv_frame};

fn read_line_trimmed(prompt: &str) -> io::Result<String> {
    print!("{}", prompt);
    io::stdout().flush()?;

    let mut buf = String::new();
    io::stdin().read_line(&mut buf)?;
    Ok(buf.trim().to_string())
}

fn read_line_or_quit(prompt: &str) -> io::Result<Option<String>> {
    let line = read_line_trimmed(prompt)?;
    if line == r"\quit" {
        Ok(None)
    } else {
        Ok(Some(line))
    }
}

fn choose_auth_mode() -> io::Result<Option<AuthMode>> {
    loop {
        println!();
        println!("==== Welcome ====");
        println!("1) Sign in");
        println!("2) Sign up");
        println!(r"Type \quit at any time to exit.");

        let choice = read_line_trimmed("Choose [1/2]: ")?;

        if choice == r"\quit" {
            return Ok(None);
        }

        match choice.as_str() {
            "1" => return Ok(Some(AuthMode::Login)),
            "2" => return Ok(Some(AuthMode::Signup)),
            _ => {
                println!("Invalid option, please choose 1 or 2.");
            }
        }
    }
}

fn do_signup_flow(server_addr: &str) -> io::Result<Option<(TcpStream, Vec<LobbyInfo>, String, String)>> {
    loop {
        println!("\n=== Sign up ===");
        let username = match read_line_or_quit("Username: ")? {
            Some(s) => s,
            None => return Ok(None),
        };
        let password = match read_line_or_quit("Password: ")? {
            Some(s) => s,
            None => return Ok(None),
        };
        let email = match read_line_or_quit("Email: ")? {
            Some(s) => s,
            None => return Ok(None),
        };
        let phone = match read_line_or_quit("Phone: ")? {
            Some(s) => s,
            None => return Ok(None),
        };

        match auth_and_get_lobbies(
            server_addr,
            AuthMode::Signup,
            &username,
            &password,
            Some(&email),
            Some(&phone),
        ) {
            Ok((stream, lobbies, _user_email)) => {
                // For signup we already know the email we used, no need to trust server
                println!("Signup successful and authenticated.");
                return Ok(Some((stream, lobbies, username, email)));
            }
            Err(e) => {
                println!("Signup failed: {}", e);
                println!("Try again or type \\quit to exit.");
            }
        }
    }
}

fn do_login_flow(server_addr: &str) -> io::Result<Option<(TcpStream, Vec<LobbyInfo>, String, String)>> {
    loop {
        println!("\n=== Sign in ===");
        let username = match read_line_or_quit("Username: ")? {
            Some(s) => s,
            None => return Ok(None),
        };
        let password = match read_line_or_quit("Password: ")? {
            Some(s) => s,
            None => return Ok(None),
        };

        match auth_and_get_lobbies(
            server_addr,
            AuthMode::Login,
            &username,
            &password,
            None,
            None,
        ) {
            Ok((stream, lobbies, user_email)) => {
                println!("Login successful.");
                return Ok(Some((stream, lobbies, username, user_email)));
            }
            Err(e) => {
                println!("Login failed: {}", e);
                println!("Try again or type \\quit to exit.");
            }
        }
    }
}

fn choose_lobby(lobbies: &[LobbyInfo]) -> io::Result<Option<String>> {
    if lobbies.is_empty() {
        println!("No lobbies available right now.");
        return Ok(None);
    }

    println!("\n=== Available lobbies ===");
    for (i, lobby) in lobbies.iter().enumerate() {
        println!("{}: {} ({})", i + 1, lobby.name, lobby.ip);
    }
    println!(r"Type \quit to exit.");

    loop {
        let choice = read_line_trimmed("Choose lobby by number: ")?;
        if choice == r"\quit" {
            return Ok(None);
        }

        let idx: usize = match choice.parse() {
            Ok(n) => n,
            Err(_) => {
                println!("Please enter a valid number.");
                continue;
            }
        };

        if idx == 0 || idx > lobbies.len() {
            println!("Out of range, try again.");
            continue;
        }

        let picked = lobbies[idx - 1].name.clone();
        return Ok(Some(picked));
    }
}

/// Try to parse a line like:
///   /report-username-3-spamming links
/// into a Request::Report.
///
/// If parsing fails, returns None and caller will treat it as a normal message.
fn try_build_report(
    line: &str,
    lobby_ip: &str,
    reporter_email: &str,
) -> Option<Request> {
    if !line.starts_with("/report-") {
        return None;
    }

    // Strip prefix: "username-3-some reason"
    let rest = &line["/report-".len()..];

    // Split on '-', at least username and severity
    let parts: Vec<&str> = rest.split('-').collect();
    if parts.len() < 2 {
        println!("Invalid report format. Use: /report-username-3-optional reason");
        return None;
    }

    let reported_username = parts[0].trim();
    let sev_str = parts[1].trim();

    if reported_username.is_empty() {
        println!("Report username missing.");
        return None;
    }

    let severity: u8 = match sev_str.parse() {
        Ok(v) => v,
        Err(_) => {
            println!("Severity must be a number 1 to 9.");
            return None;
        }
    };

    let reason = if parts.len() > 2 {
        parts[2..].join("-").trim().to_string()
    } else {
        String::from("")
    };

    Some(Request::Report {
        reporter_email: reporter_email.to_string(),
        reported_username: reported_username.to_string(),
        severity,
        lobby_ip: lobby_ip.to_string(),
        reason,
    })
}

/// After join_lobby gives us lobby_ip, connect to lobby and run simple chat.
///
/// Protocol:
/// - send Request::Login { username, password: "ignored" }
/// - reader thread:
///     recv_frame, parse Response, print response.message
/// - main thread:
///     read stdin lines:
///       "\quit" -> send Quit, break
///       "/report-username-3-some reason" -> Request::Report
///       else -> Request::SendMessage { message: line }
fn run_chat(username: &str, user_email: &str, lobby_ip: &str) -> io::Result<()> {
    println!("\nConnecting to lobby at {}...", lobby_ip);

    let key: [u8; 32] = SHARED_KEY;

    let mut stream = TcpStream::connect(lobby_ip)?;

    // Send Login to lobby
    let login_req = Request::Login {
        username: username.to_string(),
        password: "ignored".to_string(),
    };
    let payload = serde_json::to_vec(&login_req)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
    send_frame(&mut stream, &payload, &key)?;

    println!("Joined lobby. Type messages, or \\quit to exit.");
    println!("To report someone, use: /report-username-3-optional reason text");

    // Clone for reader
    let mut read_stream = stream.try_clone()?;
    let username_for_reader = username.to_string();

    // Reader thread
    thread::spawn(move || {
        loop {
            match recv_frame(&mut read_stream, &key) {
                Ok(raw) => {
                    let resp: Result<Response, _> = serde_json::from_slice(&raw);
                    match resp {
                        Ok(r) => {
                            // Lobby broadcasts via Response.message = "sender: message" or status texts
                            println!("{}", r.message);
                        }
                        Err(e) => {
                            eprintln!("Failed to parse lobby response: {}", e);
                            break;
                        }
                    }
                }
                Err(e) => {
                    eprintln!("Lobby read error: {}", e);
                    break;
                }
            }
        }

        println!("[{}] Disconnected from lobby.", username_for_reader);
    });

    // Main thread: stdin -> SendMessage / Report / Quit
    loop {
        let mut buf = String::new();
        io::stdin().read_line(&mut buf)?;
        let line = buf.trim().to_string();

        if line == r"\quit" {
            let quit_req = Request::Quit;
            let payload = serde_json::to_vec(&quit_req)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
            let _ = send_frame(&mut stream, &payload, &key); // ignore errors
            break;
        }

        if line.is_empty() {
            continue;
        }

        // Check if this is a report command
        if let Some(report_req) = try_build_report(&line, lobby_ip, user_email) {
            let payload = serde_json::to_vec(&report_req)
                .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
            if let Err(e) = send_frame(&mut stream, &payload, &key) {
                eprintln!("Send report error: {}", e);
                break;
            }
            continue;
        }

        // Otherwise, normal chat message
        let msg_req = Request::SendMessage { message: line.clone() };
        let payload = serde_json::to_vec(&msg_req)
            .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
        if let Err(e) = send_frame(&mut stream, &payload, &key) {
            eprintln!("Send error: {}", e);
            break;
        }
    }

    println!("Exiting chat.");
    Ok(())
}

fn main() -> io::Result<()> {
    let server_addr = "127.0.0.1:8081";

    // 1) Choose Login or Signup
    let mode = match choose_auth_mode()? {
        Some(m) => m,
        None => {
            println!("Goodbye.");
            return Ok(());
        }
    };

    // 2) Run chosen auth flow
    let auth_result = match mode {
        AuthMode::Signup => do_signup_flow(server_addr)?,
        AuthMode::Login  => do_login_flow(server_addr)?,
    };

    let (mut app_stream, lobbies, username, user_email) = match auth_result {
        Some(t) => t,
        None => {
            println!("Goodbye.");
            return Ok(());
        }
    };

    // 3) Choose lobby
    let lobby_name = match choose_lobby(&lobbies)? {
        Some(name) => name,
        None => {
            println!("Goodbye.");
            return Ok(());
        }
    };

    // 4) Ask app server for lobby_ip
    let lobby_ip = match join_lobby(&mut app_stream, &lobby_name) {
        Ok(ip) => ip,
        Err(e) => {
            println!("Failed to join lobby via app server: {}", e);
            return Ok(());
        }
    };

    // 5) Connect to lobby and chat
    if let Err(e) = run_chat(&username, &user_email, &lobby_ip) {
        println!("Chat error: {}", e);
    }

    println!("Bye.");
    Ok(())
}
