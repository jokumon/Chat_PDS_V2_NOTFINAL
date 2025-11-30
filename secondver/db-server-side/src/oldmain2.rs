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
        let raw = match read_exact_length(&mut stream) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("read error {}: {}", peer, e);
                return;
            }
        };

        let req: Request = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                let _ = send_json(&mut stream, &Response::err_msg(&format!("invalid JSON: {}", e), None));
                continue;
            }
        };

        let resp = match req {
            Request::Signup { username, password, email, phone } => {
                match signup(pool.clone(), &username, &password, &email, &phone) {
                    Ok(_) => Response::ok_msg("signup_ok", None),
                    Err(e) => Response::err_msg("signup_failed", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::Login { username, password } => {
                match login(pool.clone(), &username, &password) {
                    Ok(data) => Response::ok_msg("login_ok", Some(data)),
                    Err(e) => Response::err_msg("login_failed", Some(serde_json::json!(e)))
                }
            }

            Request::ServerRegister { ip, name, capacity, email } => {
                match server_register(pool.clone(), &ip, &name, capacity, &email) {
                    Ok(_) => Response::ok_msg("server_registered", None),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::ServerStart { ip } => {
                match server_start(pool.clone(), &ip) {
                    Ok(data) => Response::ok_msg("server_info", Some(data)),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::LobbyRegister { ip, name, capacity, creator_email, server_ip } => {
                match lobby_register(pool.clone(), &ip, &name, capacity, &creator_email, &server_ip) {
                    Ok(_) => Response::ok_msg("lobby_registered", None),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::LobbyStart { ip } => {
                match lobby_start(pool.clone(), &ip) {
                    Ok(data) => Response::ok_msg("lobby_info", Some(data)),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::LogMsg { lobby_ip, sender, body } => {
                match log_msg(pool.clone(), &lobby_ip, &sender, &body) {
                    Ok(id) => Response::ok_msg("logged", Some(serde_json::json!({ "msg_id": id }))),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::DeleteMsg { id } => {
                match delete_msg(pool.clone(), id) {
                    Ok(_) => Response::ok_msg("deleted", None),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }

            Request::ViewProfile { email } => {
                match view_profile(pool.clone(), &email) {
                    Ok(data) => Response::ok_msg("profile", Some(data)),
                    Err(e) => Response::err_msg("db_error", Some(serde_json::json!(e.to_string())))
                }
            }
        };

        let _ = send_json(&mut stream, &resp);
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
