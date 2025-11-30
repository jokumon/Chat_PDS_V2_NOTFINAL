use chrono::Utc;
use serde_json::json;
use std::{
    collections::HashMap,
    io::{BufRead, BufReader, Write},
    net::{Shutdown, TcpListener, TcpStream, UdpSocket},
    sync::{Arc, Mutex},
    thread,
};

mod utilities;
use utilities::{db_request, send_json, Response};

type SharedStream = Arc<Mutex<TcpStream>>;

#[derive(Clone)]
struct ClientInfo {
    username: String,
    stream: SharedStream,
    lobby: Option<String>, // lobby ip string
}

type Clients = Arc<Mutex<HashMap<String, ClientInfo>>>; // username -> info

/// Small helper to discover local IP (same as other servers)
fn get_ip() -> String {
    let socket = UdpSocket::bind("0.0.0.0:0").expect("bind failed");
    socket
        .connect("8.8.8.8:80")
        .expect("connect failed for IP detect");
    socket.local_addr().unwrap().ip().to_string()
}

/// Broadcast a raw message (plaintext or any packet) to all clients currently in `lobby_ip`.
/// Returns number of clients message was delivered to.
fn broadcast_to_lobby(clients: &Clients, lobby_ip: &str, from_username: &str, payload: &str) -> usize {
    let guard = clients.lock().unwrap();
    let mut sent = 0usize;
    for (uname, info) in guard.iter() {
        if let Some(ref li) = info.lobby {
            if li == lobby_ip && uname != from_username {
                let mut s =  {
                let guard = info.stream.lock().unwrap();
                guard.try_clone().unwrap()
                };
                let _ = writeln!(s, "MSG {} {}", from_username, payload);
                sent += 1;
            }
        }
    }
    sent
}

/// Handle a single connected client socket.
/// Protocol (line oriented):
/// - Client should send: IDENT USER <username> <password>\n
///   (server will forward this to DB server as: "LOGIN <username> <password")
/// - After auth success, client may send:
///   JOIN <lobby_ip>
///   LEAVE
///   MSG <message...>
///   QUIT
fn handle_client(stream: TcpStream, clients: Clients, db_addr: String) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    println!("Client connected: {}", peer);

    let shared = Arc::new(Mutex::new(stream.try_clone().unwrap()));
    let mut reader = BufReader::new(stream.try_clone().unwrap());

    // 1) ask for identification
    {
    let mut guard = shared.lock().unwrap();
    if writeln!(&mut *guard, "IDENTIFY").is_err() {
        return;
    }
    }

    let mut line = String::new();

    // read first line (IDENT USER ...)
    line.clear();
    if reader.read_line(&mut line).is_err() {
        eprintln!("read error for {} during IDENT", peer);
        return;
    }
    let trimmed = line.trim();
    let mut parts = trimmed.split_whitespace();
    match parts.next() {
        Some("IDENT") => {}
        _ => {
            let mut guard = shared.lock().unwrap();
            let _ = writeln!(&mut *guard, "ERR need IDENT");
            return;
        }
    }

    // expect "USER <username> <password>"
    match parts.next() {
        Some("USER") => {
            let username = parts.next().unwrap_or("").to_string();
            let password = parts.next().unwrap_or("").to_string();
            if username.is_empty() || password.is_empty() {
                let mut guard = shared.lock().unwrap();
                let _ = writeln!(&mut *guard, "ERR invalid IDENT USER <user> <pass>");
                return;
            }

            // call db server to verify
            let cmd = format!("LOGIN {} {}", username, password);
            match db_request(&db_addr, &cmd) {
                Ok(resp) => {
                    if !resp.ok {
                        let mut guard = shared.lock().unwrap();
                        let _ = writeln!(&mut *guard, "ERR login failed: {}", resp.message);
                        return;
                    } else {
                        // success; register client
                        println!("User '{}' authenticated", username);
                        let info = ClientInfo {
                            username: username.clone(),
                            stream: Arc::clone(&shared),
                            lobby: None,
                        };
                        clients.lock().unwrap().insert(username.clone(), info);
                        let mut guard = shared.lock().unwrap();
                        let _ = writeln!(&mut *guard, "OK logged_in");
                    }
                }
                Err(e) => {
                    eprintln!("db_request error during login: {}", e);
                    let mut guard = shared.lock().unwrap();
                    let _ = writeln!(&mut *guard, "ERR db unreachable");
                    return;
                }
            }
        }
        _ => {
            let mut guard = shared.lock().unwrap();
            let _ = writeln!(&mut *guard, "ERR expected USER ");
            return;
        }
    }

    // Now enter command loop
    loop {
        line.clear();
        match reader.read_line(&mut line) {
            Ok(0) => {
                // client closed
                break;
            }
            Ok(_) => {
                let s = line.trim();
                if s.is_empty() {
                    continue;
                }
                // parse commands
                let mut it = s.split_whitespace();
                match it.next() {
                    Some("JOIN") => {
                        if let Some(lobby_ip) = it.next() {
                            // verify lobby exists via DB: LOBBY_START <ip>
                            match db_request(&db_addr, &format!("LOBBY_START {}", lobby_ip)) {
                                Ok(resp) => {
                                    if resp.ok {
                                        // store lobby in client info
                                        // find username
                                        let uname = {
                                            // we stored the username under clients map earlier; find it by stream
                                            // simpler: ask client for username from the map by matching the Arc pointer address
                                            // We'll search by TcpStream peer addr
                                            let guard = clients.lock().unwrap();
                                            guard.iter().find_map(|(u, info)| {
                                                if Arc::ptr_eq(&info.stream, &shared) {
                                                    Some(u.clone())
                                                } else {
                                                    None
                                                }
                                            })
                                        };
                                        if let Some(uname) = uname {
                                            clients.lock().unwrap().entry(uname.clone()).and_modify(|inf| {
                                                inf.lobby = Some(lobby_ip.to_string());
                                            });
                                            let mut guard = shared.lock().unwrap();
                                            let _ = writeln!(&mut *guard, "OK joined {}", lobby_ip);
                                        } else {
                                            let mut guard = shared.lock().unwrap();
                                            let _ = writeln!(&mut *guard, "ERR internal: username not found");
                                        }
                                    } else {
                                        let mut guard = shared.lock().unwrap();
                                        let _ = writeln!(&mut *guard, "ERR lobby not found");
                                    }
                                }
                                Err(e) => {
                                    eprintln!("db_request LOBBY_START err: {}", e);
                                    let mut guard = shared.lock().unwrap();
                                    let _ = writeln!(&mut *guard, "ERR db unreachable");
                                }
                            }
                        } else {
                            let mut guard = shared.lock().unwrap();
                            let _ = writeln!(&mut *guard, "ERR usage: JOIN <lobby_ip>");
                        }
                    }

                    Some("LEAVE") => {
                        // remove lobby assignment
                        let maybe_user = {
                            let guard = clients.lock().unwrap();
                            guard.iter().find_map(|(u, info)| {
                                if Arc::ptr_eq(&info.stream, &shared) {
                                    Some(u.clone())
                                } else {
                                    None
                                }
                            })
                        };
                        if let Some(u) = maybe_user {
                            clients.lock().unwrap().entry(u.clone()).and_modify(|inf| {
                                inf.lobby = None;
                            });
                            let mut guard = shared.lock().unwrap();
                            let _ = writeln!(&mut *guard, "OK left");
                        } else {
                            let mut guard = shared.lock().unwrap();
                            let _ = writeln!(&mut *guard, "ERR username not found");
                        }
                    }

                    Some("MSG") => {
                        // rest is message
                        let body = it.collect::<Vec<&str>>().join(" ");
                        if body.is_empty() {
                            let mut guard = shared.lock().unwrap();
                            let _ = writeln!(&mut *guard, "ERR usage: MSG <text>");
                            continue;
                        }

                        // find sender username and lobby
                        let (maybe_user, maybe_lobby) = {
                            let guard = clients.lock().unwrap();
                            guard.iter().find_map(|(u, info)| {
                                if Arc::ptr_eq(&info.stream, &shared) {
                                    Some((u.clone(), info.lobby.clone()))
                                } else {
                                    None
                                }
                            }).unwrap_or((String::new(), None))
                        };

                        if maybe_user.is_empty() {
                            let mut guard = shared.lock().unwrap();
                            let _ = writeln!(&mut *guard, "ERR internal: username not registered");
                            continue;
                        }
                        let lobby_ip = match maybe_lobby {
                            Some(l) => l,
                            None => {
                                let mut guard = shared.lock().unwrap();
                                let _ = writeln!(&mut *guard, "ERR not in a lobby");
                                continue;
                            }
                        };

                        // broadcast to lobby (simple plaintext broadcast)
                        let delivered = broadcast_to_lobby(&clients, &lobby_ip, &maybe_user, &body);

                        // log to DB
                        let ts = Utc::now().to_rfc3339();
                        let cmd = format!("LOG_MSG {} {} {} {}", lobby_ip, maybe_user, ts, body.replace("\n", " "));
                        match db_request(&db_addr, &cmd) {
                            Ok(resp) => {
                                if resp.ok {
                                    let mut guard = shared.lock().unwrap();
                                    let _ = writeln!(&mut *guard, "OK delivered:{} log_ok", delivered);
                                } else {
                                    let mut guard = shared.lock().unwrap();
                                    let _ = writeln!(&mut *guard, "OK delivered:{} log_failed:{}", delivered, resp.message);
                                }
                            }
                            Err(e) => {
                                eprintln!("db_request LOG_MSG err: {}", e);
                                let mut guard = shared.lock().unwrap();
                                let _ = writeln!(&mut *guard, "OK delivered:{} log_err", delivered);
                            }
                        }
                    }

                    Some("QUIT") | Some("EXIT") => {
                        let mut guard = shared.lock().unwrap();
                        let _ = writeln!(&mut *guard, "BYE");
                        break;
                    }

                    Some(other) => {
                        let mut guard = shared.lock().unwrap();
                        let _ = writeln!(&mut *guard, "ERR unknown command: {}", other);
                    }

                    None => {}
                }
            }
            Err(e) => {
                eprintln!("read_line error for {}: {}", peer, e);
                break;
            }
        }
    }

    // cleanup: remove client from client map
    let removed = {
        let mut guard = clients.lock().unwrap();
        let maybe_username = guard.iter()
            .find_map(|(u, info)| if Arc::ptr_eq(&info.stream, &shared) { Some(u.clone()) } else { None });
        if let Some(u) = maybe_username {
            guard.remove(&u);
            Some(u)
        } else {
            None
        }
    };
    if let Some(u) = removed {
        println!("Client {} disconnected and removed", u);
    }
    // shutdown the stream
    let _ = shared.lock().unwrap().shutdown(Shutdown::Both);

}

fn main() -> std::io::Result<()> {
    // ask for DB server address
    print!("Enter DB server address (host:port), e.g. 127.0.0.1:9000: ");
    std::io::stdout().flush()?;
    let mut db_addr = String::new();
    std::io::stdin().read_line(&mut db_addr)?;
    let db_addr = db_addr.trim().to_string();

    let local_ip = get_ip();
    println!("Lobby node starting on: {} (will connect to DB at {})", local_ip, db_addr);

    let listener = TcpListener::bind("0.0.0.0:8080")?;
    let clients: Clients = Arc::new(Mutex::new(HashMap::new()));

    println!("Lobby listening on 0.0.0.0:8080");

    for stream_res in listener.incoming() {
        match stream_res {
            Ok(stream) => {
                let clients_clone = Arc::clone(&clients);
                let db_clone = db_addr.clone();
                thread::spawn(move || {
                    handle_client(stream, clients_clone, db_clone);
                });
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }

    Ok(())
}
