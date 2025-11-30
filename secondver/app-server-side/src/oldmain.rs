use serde_json::json;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::thread;
use std::collections::HashMap;

mod utilities;

use utilities::*;

/// A thin helper: call DB server with a Request and get Response
fn db_request(db_addr: &str, req: Request) -> Result<Response, String> {
    let mut stream = TcpStream::connect(db_addr).map_err(|e| e.to_string())?;
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    send_frame(&mut stream, &body).map_err(|e| e.to_string())?;
    let raw = recv_frame(&mut stream).map_err(|e| e.to_string())?;
    let resp: Response = serde_json::from_slice(&raw).map_err(|e| e.to_string())?;
    Ok(resp)
}

type ClientMap = Arc<Mutex<HashMap<String, TcpStream>>>; // username -> stream

fn handle_client(mut stream: TcpStream, clients: ClientMap, db_addr: String) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    println!("App: connection from {}", peer);

    // first we expect a login or signup flow from this simple example
    // We'll read a single line text command (not framed) for demo simplicity
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    let mut line = String::new();

    // read a single line command: "LOGIN username password" or "SIGNUP ..."
    if reader.read_line(&mut line).is_err() {
        eprintln!("failed read from {}", peer);
        return;
    }
    let parts: Vec<&str> = line.trim().split_whitespace().collect();
    if parts.is_empty() {
        let _ = writeln!(stream, "expected command");
        return;
    }

    match parts[0].to_uppercase().as_str() {
        "LOGIN" => {
            if parts.len() < 3 {
                let _ = writeln!(stream, "usage: LOGIN username password");
                return;
            }
            let username = parts[1].to_string();
            let password = parts[2].to_string();

            let req = Request::Login { username: username.clone(), password: password.clone() };
            match db_request(&db_addr, req) {
                Ok(resp) => {
                    if resp.ok {
                        let _ = writeln!(stream, "LOGIN_OK");
                        // register in local clients map
                        clients.lock().unwrap().insert(username.clone(), stream.try_clone().unwrap());
                    } else {
                        let _ = writeln!(stream, "LOGIN_FAIL: {}", resp.message);
                        return;
                    }
                }
                Err(e) => {
                    let _ = writeln!(stream, "DB error: {}", e);
                    return;
                }
            }
        }
        "SIGNUP" => {
            if parts.len() < 5 {
                let _ = writeln!(stream, "usage: SIGNUP username password email phone");
                return;
            }
            let username = parts[1].to_string();
            let password = parts[2].to_string();
            let email = parts[3].to_string();
            let phone = parts[4].to_string();

            let req = Request::Signup { username: username.clone(), password, email, phone };
            match db_request(&db_addr, req) {
                Ok(resp) => {
                    if resp.ok {
                        let _ = writeln!(stream, "SIGNUP_OK");
                    } else {
                        let _ = writeln!(stream, "SIGNUP_FAIL: {}", resp.message);
                        return;
                    }
                }
                Err(e) => {
                    let _ = writeln!(stream, "DB error: {}", e);
                    return;
                }
            }
        }
        other => {
            let _ = writeln!(stream, "unknown command: {}", other);
            return;
        }
    }

    // Simple loop to echo messages to all connected clients (broadcast)
    let username = {
        // find username by stream (inefficient; just demo)
        let lock = clients.lock().unwrap();
        lock.iter().find_map(|(u, s)| if s.peer_addr().ok() == stream.peer_addr().ok() { Some(u.clone()) } else { None })
    };

    let my_uname = match username {
        Some(u) => u,
        None => { let _ = writeln!(stream, "internal error: username not found"); return; }
    };

    loop {
        let mut buf = String::new();
        match reader.read_line(&mut buf) {
            Ok(0) => { println!("client disconnected"); break; }
            Ok(_) => {
                let msg = buf.trim().to_string();
                if msg.is_empty() { continue; }
                // broadcast
                let mut dead = vec![];
                let mut lock = clients.lock().unwrap();
                for (uname, client_stream) in lock.iter_mut() {
                    if uname != &my_uname {
                        if writeln!(client_stream, "{}: {}", my_uname, msg).is_err() {
                            dead.push(uname.clone());
                        }
                    }
                }
                for d in dead { lock.remove(&d); }
            }
            Err(_) => break,
        }
    }
}

fn main() -> std::io::Result<()> {
    // DB server address
    let db_addr = std::env::var("DB_SERVER").unwrap_or_else(|_| "127.0.0.1:9000".into());

    let listener = TcpListener::bind("0.0.0.0:8081")?;
    println!("App server listening on 0.0.0.0:8081, talking to DB at {}", db_addr);

    let clients: ClientMap = Arc::new(Mutex::new(HashMap::new()));

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let c = clients.clone();
                let db = db_addr.clone();
                thread::spawn(move || {
                    handle_client(s, c, db);
                });
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }
    Ok(())
}
