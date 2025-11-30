// db_server/src/main.rs
use mysql::{prelude::*, params, Pool, TxOpts};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::{io::BufReader, thread};

mod utilities;
use utilities::{read_exact_length, send_json, Response};

#[derive(Deserialize, Debug)]
struct Request {
    cmd: String,
    #[serde(default)]
    params: Value,
}

fn create_schema_if_missing(pool: &Pool) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS users (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            username VARCHAR(64) NOT NULL UNIQUE,
            email VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            phone VARCHAR(32),
            role VARCHAR(32) DEFAULT 'normal',
            is_suspended TINYINT DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS servers (
            ip VARCHAR(64) PRIMARY KEY,
            name VARCHAR(128),
            capacity INT,
            current_online INT DEFAULT 0,
            contact_email VARCHAR(255)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS lobbies (
            ip VARCHAR(64) PRIMARY KEY,
            name VARCHAR(128),
            capacity INT,
            creator_email VARCHAR(255),
            server_ip VARCHAR(64),
            FOREIGN KEY (server_ip) REFERENCES servers(ip) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS messages (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            lobby_ip VARCHAR(64),
            sender VARCHAR(128),
            body TEXT,
            ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            deleted TINYINT DEFAULT 0
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    Ok(())
}

fn handle_client(mut stream: TcpStream, pool: Arc<Pool>) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    println!("DB connection from {}", peer);
    loop {
        // Read request (length-prefixed)
        let raw = match read_exact_length(&mut stream) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("read error {}: {}", peer, e);
                return;
            }
        };

        let req_json = match String::from_utf8(raw) {
            Ok(s) => s,
            Err(e) => {
                let _ = send_json(&mut stream, &Response::err_msg(format!("invalid utf8: {}", e), None));
                continue;
            }
        };

        let req: Request = match serde_json::from_str(&req_json) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_json(&mut stream, &Response::err_msg(format!("invalid JSON request: {}", e), None));
                continue;
            }
        };

        // Dispatch commands
        match req.cmd.as_str() {
            "SIGNUP" => {
                // params: username, password, email, phone
                if let (Some(username), Some(password), Some(email), Some(phone)) =
                    (req.params.get("username"), req.params.get("password"), req.params.get("email"), req.params.get("phone"))
                {
                    let username = username.as_str().unwrap_or_default();
                    let password = password.as_str().unwrap_or_default();
                    let email = email.as_str().unwrap_or_default();
                    let phone = phone.as_str().unwrap_or_default();
                    match signup(pool.clone(), username, password, email, phone) {
                        Ok(_) => { let _ = send_json(&mut stream, &Response::ok_msg("signup_ok", None)); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("signup_failed", Some(json!(e.to_string())))); }
                    }
                } else {
                    let _ = send_json(&mut stream, &Response::err_msg("usage SIGNUP {username,password,email,phone}", None));
                }
            }

            "LOGIN" => {
                if let (Some(username), Some(password)) = (req.params.get("username"), req.params.get("password")) {
                    let username = username.as_str().unwrap_or_default();
                    let password = password.as_str().unwrap_or_default();
                    match login(pool.clone(), username, password) {
                        Ok(val) => { let _ = send_json(&mut stream, &Response::ok_msg("login_ok", Some(val))); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("login_failed", Some(json!(e)))); }
                    }
                } else {
                    let _ = send_json(&mut stream, &Response::err_msg("usage LOGIN {username,password}", None));
                }
            }

            "SERVER_REGISTER" => {
                if let (Some(ip), Some(name), Some(cap), Some(email)) = (req.params.get("ip"), req.params.get("name"), req.params.get("capacity"), req.params.get("email")) {
                    let ip = ip.as_str().unwrap_or_default();
                    let name = name.as_str().unwrap_or_default();
                    let cap = cap.as_i64().unwrap_or(0) as i32;
                    let email = email.as_str().unwrap_or_default();
                    match server_register(pool.clone(), ip, name, cap, email) {
                        Ok(_) => { let _ = send_json(&mut stream, &Response::ok_msg("server_registered", None)); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage SERVER_REGISTER {ip,name,capacity,email}", None)); }
            }

            "SERVER_START" => {
                if let Some(ip_v) = req.params.get("ip") {
                    let ip = ip_v.as_str().unwrap_or_default();
                    match server_start(pool.clone(), ip) {
                        Ok(payload) => { let _ = send_json(&mut stream, &Response::ok_msg("ok", Some(payload))); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage SERVER_START {ip}", None)); }
            }

            "LOBBY_REGISTER" => {
                if let (Some(ip), Some(name), Some(cap), Some(creator), Some(server_ip)) =
                    (req.params.get("ip"), req.params.get("name"), req.params.get("capacity"), req.params.get("creator_email"), req.params.get("server_ip"))
                {
                    let ip = ip.as_str().unwrap_or_default();
                    let name = name.as_str().unwrap_or_default();
                    let cap = cap.as_i64().unwrap_or(0) as i32;
                    let creator = creator.as_str().unwrap_or_default();
                    let server_ip = server_ip.as_str().unwrap_or_default();
                    match lobby_register(pool.clone(), ip, name, cap, creator, server_ip) {
                        Ok(_) => { let _ = send_json(&mut stream, &Response::ok_msg("lobby_registered", None)); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage LOBBY_REGISTER {ip,name,capacity,creator_email,server_ip}", None)); }
            }

            "LOBBY_START" => {
                if let Some(ip_v) = req.params.get("ip") {
                    let ip = ip_v.as_str().unwrap_or_default();
                    match lobby_start(pool.clone(), ip) {
                        Ok(payload) => { let _ = send_json(&mut stream, &Response::ok_msg("ok", Some(payload))); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage LOBBY_START {ip}", None)); }
            }

            "LOG_MSG" => {
                if let (Some(lobby_ip), Some(sender), Some(body)) = (req.params.get("lobby_ip"), req.params.get("sender"), req.params.get("body")) {
                    let lobby_ip = lobby_ip.as_str().unwrap_or_default();
                    let sender = sender.as_str().unwrap_or_default();
                    let body = body.as_str().unwrap_or_default();
                    match log_msg(pool.clone(), lobby_ip, sender, body) {
                        Ok(id) => { let _ = send_json(&mut stream, &Response::ok_msg("logged", Some(json!({ "msg_id": id })))); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage LOG_MSG {lobby_ip,sender,body}", None)); }
            }

            "DELETE_MSG" => {
                if let Some(idv) = req.params.get("id") {
                    if let Some(id) = idv.as_u64() {
                        match delete_msg(pool.clone(), id) {
                            Ok(_) => { let _ = send_json(&mut stream, &Response::ok_msg("deleted", None)); }
                            Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                        }
                    } else { let _ = send_json(&mut stream, &Response::err_msg("usage DELETE_MSG {id:uint}", None)); }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage DELETE_MSG {id:uint}", None)); }
            }

            "VIEW_PROFILE" => {
                if let Some(email_v) = req.params.get("email") {
                    let email = email_v.as_str().unwrap_or_default();
                    match view_profile(pool.clone(), email) {
                        Ok(doc) => { let _ = send_json(&mut stream, &Response::ok_msg("profile", Some(doc))); }
                        Err(e) => { let _ = send_json(&mut stream, &Response::err_msg("db_error", Some(json!(e.to_string())))); }
                    }
                } else { let _ = send_json(&mut stream, &Response::err_msg("usage VIEW_PROFILE {email}", None)); }
            }

            _ => {
                let _ = send_json(&mut stream, &Response::err_msg("unknown command", None));
            }
        }
    }
}

// Database helper functions

fn signup(pool: Arc<Pool>, username: &str, password: &str, email: &str, phone: &str) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    let found: Option<String> = tx.exec_first("SELECT username FROM users WHERE username = :u", params! { "u" => username })?;
    if found.is_some() { return Err(mysql::Error::from_string("username_exists".into())); }
    let found_e: Option<String> = tx.exec_first("SELECT email FROM users WHERE email = :e", params! { "e" => email })?;
    if found_e.is_some() { return Err(mysql::Error::from_string("email_exists".into())); }
    tx.exec_drop(
        "INSERT INTO users (username, email, password_hash, phone) VALUES (:u, :e, :p, :ph)",
        params! { "u"=>username, "e"=>email, "p"=>password, "ph"=>phone }
    )?;
    tx.commit()?;
    Ok(())
}

fn login(pool: Arc<Pool>, username: &str, password: &str) -> Result<Value, String> {
    let mut conn = pool.get_conn().map_err(|e| e.to_string())?;
    let row: Option<(String, String, String, u8)> = conn.exec_first(
        "SELECT username, email, password_hash, is_suspended FROM users WHERE username = :u",
        params! { "u" => username },
    ).map_err(|e| e.to_string())?;
    match row {
        None => Ok(json!({"error":"user_not_found"})),
        Some((usr, email, pass_hash, is_suspended)) => {
            if is_suspended != 0 { Ok(json!({"error":"user_suspended"})) }
            else if pass_hash != password { Ok(json!({"error":"invalid_password"})) }
            else { Ok(json!({"username": usr, "email": email})) }
        }
    }
}

fn server_register(pool: Arc<Pool>, ip: &str, name: &str, capacity: i32, email: &str) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "INSERT INTO servers (ip, name, capacity, contact_email) VALUES (:ip, :name, :cap, :email)",
        params! { "ip"=>ip, "name"=>name, "cap"=>capacity, "email"=>email }
    )?;
    tx.commit()?;
    Ok(())
}

fn server_start(pool: Arc<Pool>, ip: &str) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    let server_row: Option<(String, String, i32, i32, Option<String>)> = tx.exec_first(
        "SELECT ip, name, capacity, current_online, contact_email FROM servers WHERE ip = :ip",
        params! { "ip"=>ip }
    )?;
    let lobbies: Vec<(String, String, i32, String)> = tx.exec_map(
        "SELECT ip, name, capacity, creator_email FROM lobbies WHERE server_ip = :ip",
        params! { "ip"=>ip },
        |(lip, lname, lcap, lcreator)| (lip, lname, lcap, lcreator),
    )?;
    tx.commit()?;

    match server_row {
        Some((ip, name, capacity, current_online, contact_email)) => {
            let server_json = json!({
                "server": { "ip": ip, "name": name, "capacity": capacity, "current_online": current_online, "contact_email": contact_email },
                "lobbies": lobbies.iter().map(|(lip, lname, lcap, lcreator)| json!({"ip": lip, "name": lname, "capacity": lcap, "creator": lcreator})).collect::<Vec<_>>()
            });
            Ok(server_json)
        }
        None => Ok(json!({"error": "server_not_found"})),
    }
}

fn lobby_register(pool: Arc<Pool>, ip: &str, name: &str, capacity: i32, creator_email: &str, server_ip: &str) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "INSERT INTO lobbies (ip, name, capacity, creator_email, server_ip) VALUES (:ip, :name, :cap, :creator, :serverip)",
        params! { "ip"=>ip, "name"=>name, "cap"=>capacity, "creator"=>creator_email, "serverip"=>server_ip }
    )?;
    tx.commit()?;
    Ok(())
}

fn lobby_start(pool: Arc<Pool>, ip: &str) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;
    let row: Option<(String, String, i32, String)> = conn.exec_first(
        "SELECT ip, name, capacity, creator_email FROM lobbies WHERE ip = :ip",
        params! { "ip"=>ip }
    )?;
    Ok(match row {
        Some((lip, lname, lcap, creator)) => json!({"ip": lip, "name": lname, "capacity": lcap, "creator": creator}),
        None => json!({"error":"not_found"})
    })
}

fn log_msg(pool: Arc<Pool>, lobby_ip: &str, sender: &str, body: &str) -> mysql::Result<u64> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop("INSERT INTO messages (lobby_ip, sender, body) VALUES (:lobby, :sender, :body)", params! { "lobby"=>lobby_ip, "sender"=>sender, "body"=>body })?;
    let id: Option<u64> = tx.exec_first("SELECT LAST_INSERT_ID()", ())?;
    tx.commit()?;
    Ok(id.unwrap_or_default())
}

fn delete_msg(pool: Arc<Pool>, msg_id: u64) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop("UPDATE messages SET deleted = 1 WHERE id = :id", params! { "id" => msg_id })?;
    tx.commit()?;
    Ok(())
}

fn view_profile(pool: Arc<Pool>, email: &str) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;
    let row: Option<(String, String, String, Option<String>, String, u8)> = conn.exec_first(
        "SELECT username, email, password_hash, phone, role, is_suspended FROM users WHERE email = :e",
        params! { "e" => email }
    )?;
    Ok(match row {
        Some((username, email, _pass, phone, role, suspended)) => json!({
            "username": username,
            "email": email,
            "phone": phone,
            "role": role,
            "suspended": suspended != 0
        }),
        None => json!({"error": "not_found"})
    })
}

fn main() -> std::io::Result<()> {
    // Change DB URL to match your installation
    let url = "mysql://root:password@127.0.0.1:3306/messenger";
    let pool = Pool::new(url).expect("Could not create pool (check DB URL & credentials)");

    create_schema_if_missing(&pool).expect("Could not create DB schema");

    let pool = Arc::new(pool);
    let listener = TcpListener::bind("0.0.0.0:9000")?;
    println!("DB server listening on 0.0.0.0:9000");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let pool_clone = pool.clone();
                thread::spawn(move || handle_client(s, pool_clone));
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }
    Ok(())
}
