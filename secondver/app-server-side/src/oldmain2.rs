// app_server.rs
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::collections::HashMap;
use std::thread;
use utilities::{Request, Response, send_frame, recv_frame};
use serde_json;

type ClientMap = Arc<Mutex<HashMap<String, TcpStream>>>;

fn handle_client(mut stream: TcpStream, clients: ClientMap, db_addr: &str) {
    // 1) receive login/signup as JSON
    let raw = match recv_frame(&mut stream) { Ok(r) => r, Err(_) => return };
    let req: Request = match serde_json::from_slice(&raw) { Ok(r) => r, Err(_) => return };
    // forward to DB
    let mut db_stream = TcpStream::connect(db_addr).unwrap();
    send_frame(&mut db_stream, &serde_json::to_vec(&req).unwrap()).unwrap();
    let resp_raw = recv_frame(&mut db_stream).unwrap();
    let resp: Response = serde_json::from_slice(&resp_raw).unwrap();

    if resp.ok {
        // add to clients map if login
        if let Request::Login { username, .. } = req {
            clients.lock().unwrap().insert(username, stream.try_clone().unwrap());
        }
    }
    let _ = send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap());

    // 2) message loop
    loop {
        let raw = match recv_frame(&mut stream) {
            Ok(r) => r,
            Err(_) => break,
        };
        let req: Request = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(_) => continue,
        };
        match req {
            Request::SendMessage { message } => {
                let username = {
                    let clients_guard = clients.lock().unwrap();
                    clients_guard.iter().find_map(|(u, s)| if s.peer_addr().ok() == stream.peer_addr().ok() { Some(u.clone()) } else { None })
                };
                if let Some(u) = username {
                    let mut dead = vec![];
                    for (uname, client) in clients.lock().unwrap().iter_mut() {
                        if uname != &u {
                            let broadcast = serde_json::to_vec(&Response { ok:true, message: message.clone(), data: None }).unwrap();
                            if send_frame(client, &broadcast).is_err() { dead.push(uname.clone()) }
                        }
                    }
                    for d in dead { clients.lock().unwrap().remove(&d); }
                }
            }
            Request::Quit => break,
            _ => {}
        }
    }
}

fn main() {
    let db_addr = "127.0.0.1:9000";
    let clients: ClientMap = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("0.0.0.0:8081").unwrap();
    println!("App server listening on 8081");

    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let clients_clone = Arc::clone(&clients);
            let db_addr = db_addr.to_string();
            thread::spawn(move || handle_client(s, clients_clone, &db_addr));
        }
    }
}
