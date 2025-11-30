mod utilities;

use std::{
    collections::HashMap,
    net::{TcpListener, TcpStream},
    sync::{Arc, Mutex},
    thread,
};

use serde_json::{self, Value, json};
use utilities::{
    SHARED_KEY,
    Request,
    Response,
    LobbyIdentifier,
    send_frame,
    recv_frame,
    send_db_frame,
    recv_db_frame,
};

type ClientMap = Arc<Mutex<HashMap<String, TcpStream>>>;
type LobbyMap  = Arc<Mutex<HashMap<String, String>>>; // lobby_name -> lobby_addr

/// Generic helper to forward any Request to DB and parse Response.
///
/// Used for:
/// - Signup
/// - Login
/// - CreateLobby
/// - GetMyLobby
/// - later: Report, GetMessages, etc.
fn forward_to_db(db_addr: &str, req: &Request) -> Option<Response> {
    let mut db_stream = TcpStream::connect(db_addr).ok()?;
    let payload = serde_json::to_vec(req).ok()?;
    send_db_frame(&mut db_stream, &payload).ok()?;
    let resp_raw = recv_db_frame(&mut db_stream).ok()?;
    serde_json::from_slice::<Response>(&resp_raw).ok()
}

// Flow for lobby process:
//
//   lobby_server -> app_server: JoinServer { server_ip, lobby_name, capacity }
//
//   app_server:
//     - derives lobby_addr from peer_addr (real ip:port of lobby_server)
//     - stores in-memory: lobbies.insert(lobby_name, lobby_addr)
//     - replies "Lobby registered" over AES
//
// DB "CreateLobby" is handled by the lobby-admin CLI via Request::CreateLobby.
// We do NOT try to CreateLobby here; we only register the runtime address.
fn handle_lobby_connection(
    mut stream: TcpStream,
    lobbies: LobbyMap,
    key: &[u8; 32],
    server_ip: String,
    lobby_name: String,
    capacity: String,
    lobby_ip: String,
) {
    // let peer_addr = match stream.peer_addr() {
    //     Ok(a) => a,
    //     Err(e) => {
    //         eprintln!("Failed to get lobby peer addr: {}", e);
    //         return;
    //     }
    // };

     let lobby_addr = lobby_ip.clone();  // e.g. "127.0.0.1:9001" where lobby_server is listening

    {
        let mut guard = lobbies.lock().unwrap();
        guard.insert(lobby_name.clone(), lobby_addr.clone());
    }

    println!(
        "Lobby '{}' registered at {} (server_ip {}, capacity {})",
        lobby_name, lobby_addr, server_ip, capacity
    );

    let resp = Response {
        ok: true,
        message: "Lobby registered".into(),
        data: None,
    };

    let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);

    // For now: we just acknowledge and drop the connection.
    // Runtime chat traffic is direct: client <-> lobby_server.
}

// Flow for client:
//
//   1) Signup or Login (first frame must be one of these)
//   2) app_server forwards to DB and returns that Response
//   3) app_server sends lobby list (from in-memory lobbies map)
//   4) client sends JoinLobby { lobby: LobbyIdentifier, passcode: Option<String> }
//   5) app_server returns lobby_ip so client can connect to lobby

fn handle_admin_connection(
    mut stream: TcpStream,
    db_addr: &str,
    key: &[u8; 32],
    login_req_for_db: Request,
) {
    // 1) Forward Login to DB
    let auth_resp = match forward_to_db(db_addr, &login_req_for_db) {
        Some(resp) => resp,
        None => {
            let resp = Response {
                ok: false,
                message: "db_unreachable".into(),
                data: None,
            };
            let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            return;
        }
    };

    // 2) Send login response back to admin client
    let _ = send_frame(&mut stream, &serde_json::to_vec(&auth_resp).unwrap(), key);

    if !auth_resp.ok {
        println!("Admin auth failed, closing connection");
        return;
    }

    println!("Admin authenticated, entering admin loop");

    // 3) Proxy admin commands until Quit / error
    loop {
        let raw = match recv_frame(&mut stream, key) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Admin loop read error: {}", e);
                break;
            }
        };

        let req: Request = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("Admin loop invalid JSON: {}", e);
                let resp = Response {
                    ok: false,
                    message: "invalid_json".into(),
                    data: None,
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
                continue;
            }
        };

        match req {
            // All the admin / DB-ish things you want to proxy
            r @ Request::GetMyLobby { .. }
            | r @ Request::CreateLobby { .. }
            | r @ Request::KickUser { .. }
            | r @ Request::SuspendUser { .. }
            | r @ Request::UnsuspendUser { .. }
            | r @ Request::SetPrivilege { .. }
            | r @ Request::UnsetPrivilege { .. }
            | r @ Request::ViewProfile { .. } =>
            {
                if let Some(db_resp) = forward_to_db(db_addr, &r) {
                    let _ = send_frame(&mut stream, &serde_json::to_vec(&db_resp).unwrap(), key);
                } else {
                    let resp = Response {
                        ok: false,
                        message: "db_unreachable".into(),
                        data: None,
                    };
                    let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
                }
            }

            Request::Quit => {
                println!("Admin client requested quit");
                break;
            }

            other => {
                // Anything else from admin is currently unsupported
                eprintln!("Unsupported admin request: {:?}", other);
                let resp = Response {
                    ok: false,
                    message: "unsupported_admin_request".into(),
                    data: None,
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            }
        }
    }

    println!("Admin loop ended");
}


fn handle_client_connection(
    mut stream: TcpStream,
    _clients: ClientMap,
    lobbies: LobbyMap,
    db_addr: &str,
    key: &[u8; 32],
    first_req: Request,
) {
    // 1) Handle signup or signin
    let auth_resp = match first_req {
        Request::Signup { .. } | Request::Login { .. } => {
            match forward_to_db(db_addr, &first_req) {
                Some(resp) => resp,
                None => {
                    let resp = Response {
                        ok: false,
                        message: "db_unreachable".into(),
                        data: None,
                    };
                    let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
                    return;
                }
            }
        }
        _ => {
            let resp = Response {
                ok: false,
                message: "first_request_must_be_login_or_signup".into(),
                data: None,
            };
            let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            return;
        }
    };

    // Send DB response back to client
    let _ = send_frame(&mut stream, &serde_json::to_vec(&auth_resp).unwrap(), key);

    // Stop if login or signup failed
    if !auth_resp.ok {
        println!("Client auth failed, closing connection");
        return;
    }

    println!("Client authenticated, sending lobby list");

    // 2) Send list of lobbies
    let lobby_list: Vec<Value> = {
        let guard = lobbies.lock().unwrap();
        guard
            .iter()
            .map(|(name, addr)| {
                json!({
                    "name": name,
                    "ip": addr,
                })
            })
            .collect()
    };

    let lobby_resp = Response {
        ok: true,
        message: "Lobby list".into(),
        data: Some(Value::Array(lobby_list)),
    };

    let _ = send_frame(&mut stream, &serde_json::to_vec(&lobby_resp).unwrap(), key);

    // 3) Wait for a JoinLobby request (with optional passcode)
    let raw = match recv_frame(&mut stream, key) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error reading JoinLobby from client: {}", e);
            return;
        }
    };

    let req: Request = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Invalid JSON JoinLobby from client: {}", e);
            return;
        }
    };

    if let Request::JoinLobby { lobby, passcode: _ } = req {
        // Later: verify passcode via DB if you want.
        let lobby_name = match lobby {
            LobbyIdentifier::Name(name) => name,
            LobbyIdentifier::Ip(_) => {
                let resp = Response {
                    ok: false,
                    message: "Cannot join by IP from user request".into(),
                    data: None,
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
                return;
            }
        };

        let lobby_ip = {
            let guard = lobbies.lock().unwrap();
            guard.get(&lobby_name).cloned()
        };

        match lobby_ip {
            Some(ip) => {
                let resp = Response {
                    ok: true,
                    message: "Lobby IP provided".into(),
                    data: Some(json!({ "lobby_ip": ip })),
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            }
            None => {
                let resp = Response {
                    ok: false,
                    message: "Lobby not found".into(),
                    data: None,
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            }
        }
    } else {
        let resp = Response {
            ok: false,
            message: "expected JoinLobby after lobby list".into(),
            data: None,
        };
        let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
    }

    // After sending lobby_ip, client connects directly to lobby_server, so we’re done.
}

// Top level connection router
//
// First AES frame decides:
//
//   - GetMyLobby / CreateLobby from a lobby-admin CLI: proxy to DB.
//   - JoinServer from lobby process: register lobby runtime address.
//   - anything else: treat as user client and expect Signup or Login as first frame.



fn handle_connection(
    mut stream: TcpStream,
    clients: ClientMap,
    lobbies: LobbyMap,
    db_addr: &str,
    key: &[u8; 32],
) {
    let raw = match recv_frame(&mut stream, key) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Error reading first frame: {}", e);
            return;
        }
    };

    let req: Request = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("Invalid JSON in first frame: {}", e);
            return;
        }
    };

    match req {
        Request::GetMyLobby { .. } | Request::CreateLobby { .. } => {
            if let Some(resp) = forward_to_db(db_addr, &req) {
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            } else {
                let resp = Response {
                    ok: false,
                    message: "db_unreachable".into(),
                    data: None,
                };
                let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap(), key);
            }
        }

        Request::JoinServer { server_ip, lobby_name, capacity, lobby_ip } => {
            handle_lobby_connection(stream, lobbies, key, server_ip, lobby_name, capacity, lobby_ip );
        }

        // *** NEW: Login gets split into admin vs normal ***
        Request::Login { username, password } => {
            if username.starts_with("lobbyadmin:") {
                let real_username = username.trim_start_matches("lobbyadmin:").to_string();
                let login_req = Request::Login {
                    username: real_username,
                    password,
                };
                handle_admin_connection(stream, db_addr, key, login_req);
            } else {
                // Normal chat client login flow
                handle_client_connection(
                    stream,
                    clients,
                    lobbies,
                    db_addr,
                    key,
                    Request::Login { username, password },
                );
            }
        }

        // Normal chat client signup
        Request::Signup { .. } => {
            handle_client_connection(stream, clients, lobbies, db_addr, key, req);
        }

        // Fallback – treat anything else as a normal client first frame
        other => {
            handle_client_connection(stream, clients, lobbies, db_addr, key, other);
        }
    }
}


// Server registration / startup with DB

fn register_server(
    db_addr: &str,
    server_ip: &str,
    name: &str,
    user_email: &str,
    capacity: &str,
) {
    let mut db_stream = TcpStream::connect(db_addr).unwrap();
    let payload = Request::ServerRegister {
        ip: server_ip.to_string(),
        name: name.to_string(),
        user_email: user_email.to_string(),
        capacity: capacity.to_string(),
    };
    send_db_frame(&mut db_stream, &serde_json::to_vec(&payload).unwrap()).unwrap();

    let resp_raw = recv_db_frame(&mut db_stream).unwrap();
    let resp: Response = serde_json::from_slice(&resp_raw).unwrap();
    println!("Server registration response: {:?}", resp);
}

fn start_server(db_addr: &str, server_ip: &str) {
    let mut db_stream = TcpStream::connect(db_addr).unwrap();
    let payload = Request::ServerStart;
    send_db_frame(&mut db_stream, &serde_json::to_vec(&payload).unwrap()).unwrap();

    let resp_raw = recv_db_frame(&mut db_stream).unwrap();
    let resp: Response = serde_json::from_slice(&resp_raw).unwrap();

    if resp.ok {
        println!("ServerStart acknowledged by DB: {}", resp.message);
        if let Some(data) = resp.data {
            println!("ServerStart data from DB: {}", data);
        }
    } else {
        println!("Failed to start server in DB: {}", resp.message);
    }
}

fn main() {
    let db_addr = "127.0.0.1:9000";
    let server_ip = "127.0.0.1";
    let server_name = "MyServer";
    let user_email = "admin@example.com";

    let clients: ClientMap = Arc::new(Mutex::new(HashMap::new()));
    let lobbies: LobbyMap = Arc::new(Mutex::new(HashMap::new()));

    let key: [u8; 32] = SHARED_KEY;

    register_server(db_addr, server_ip, server_name, user_email, "50");
    start_server(db_addr, server_ip);

    let listener = TcpListener::bind("0.0.0.0:8081").unwrap();
    println!("App server listening on 8081");

    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let clients_clone = Arc::clone(&clients);
            let lobbies_clone = Arc::clone(&lobbies);
            let db_addr = db_addr.to_string();
            let key_copy = key;

            thread::spawn(move || {
                handle_connection(s, clients_clone, lobbies_clone, &db_addr, &key_copy);
            });
        }
    }
}
