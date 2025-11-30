// lobby_server.rs

mod utilities;

use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};
use std::collections::HashMap;
use std::thread;
use utilities::{Request, Response, send_frame, recv_frame};
use serde_json;

type SharedStream = Arc<Mutex<TcpStream>>;
type Clients = Arc<Mutex<HashMap<String, SharedStream>>>;

//global variables

static server_ip: String;
static db_ip: String;


pub fn recv_req(mut stream: TcpListener) -> Result<Request, String>
    {
        let raw = match recv_frame(&mut stream) { Ok(r) => r, Err(_) => break };
        match serde_json::from_slice(&raw) { Ok(r) => r, Err(e) => e };
    }

mod client_manager
{
    use super::*;

    

    pub fn handle_client(mut stream: TcpStream, clients: Clients /*, db_addr: &str*/) {
        let shared = Arc::new(Mutex::new(stream.try_clone().unwrap()));

        // 1) receive login
        /*
        let raw = recv_frame(&mut stream).unwrap();
        let req: Request = serde_json::from_slice(&raw).unwrap();
        let mut db_stream = TcpStream::connect(db_addr).unwrap();
        send_frame(&mut db_stream, &serde_json::to_vec(&req).unwrap()).unwrap();
        let resp_raw = recv_frame(&mut db_stream).unwrap();
        let resp: Response = serde_json::from_slice(&resp_raw).unwrap();
        

        send_frame(&mut stream, &serde_json::to_vec(&resp).unwrap()).unwrap();

        if !resp.ok { return; }
        

        let username = if let Request::Login { username, .. } = req { username } else { return; };
        */
        
        clients.lock().unwrap().insert(username.clone(), Arc::clone(&shared));

        loop {
            let req: Request = recv_client_req(stream);

            broadcast(stream, clients, username);
        }

        clients.lock().unwrap().remove(&username);
    }

    pub fn broadcast (mut stream: TcpStream, clients: Clients, sender: String)
    {
        match req {
                Request::SendMessage { message } => {
                    let clients_guard = clients.lock().unwrap();
                    for (uname, cstream) in clients_guard.iter() {
                        if uname != &sender {
                            let mut s = cstream.lock().unwrap();
                            let _ = send_frame(&mut *s, &serde_json::to_vec(&Response{ ok:true, message: message.clone(), data: None }).unwrap());
                        }
                    }
                }
                Request::Quit => return,
                _ => {}
            }
    }
}

mod server_manager
{
    use std::net::TcpStream;

    use crate::utilities::{Request, recv_frame, send_frame};

    pub fn connect(addr: String, lob_name:String, capacity: String)
    {
        let mut stream = TcpStream::connect(addr);

        let payload:Request = Request::JoinServer { server_ip: (addr), lobby_name: (lob_name), capacity: (capacity) };
        send_frame(stream, &serde_json::to_vec(&payload).unwrap());

        match recv_frame(stream)
        {
            Ok(res) => //if response is positive (ok: true), print success message as failure message
            Err(e) => //print detailed error
        }
    }
}

fn main() {
    let db_addr = "127.0.0.1:9000";
    let clients: Clients = Arc::new(Mutex::new(HashMap::new()));
    let listener = TcpListener::bind("0.0.0.0:8080").unwrap();
    println!("Lobby listening on 8080");

    for stream in listener.incoming() {
        if let Ok(s) = stream {
            let clients_clone = Arc::clone(&clients);
            let db_addr = db_addr.to_string();
            thread::spawn(move || handle_client(s, clients_clone, &db_addr));
        }
    }
}
