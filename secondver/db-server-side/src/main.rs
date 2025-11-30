// db_server/src/main.rs
use mysql::{prelude::*, params, Pool, TxOpts};
use serde_json::{json, Value};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::{io::BufReader, thread};
use crate::utilities::SignupError;
use chrono::Local;

mod utilities;
use utilities::{recv_db_frame, send_db_frame, recv_frame, send_frame, Request, Response};

// Generate custom message ID: LOBBYID + USERID + DDMMYYHHMMSS
fn generate_msg_id(lobby_ip: &str, user_email: &str) -> String {
    let now = Local::now();
    let timestamp = now.format("%d%m%y%H%M%S").to_string();
    
    // Sanitize lobby_ip and email to create compact IDs
    let lobby_id: String = lobby_ip.chars()
        .filter(|c| c.is_alphanumeric())
        .take(8)
        .collect();
    let user_id: String = user_email.chars()
        .filter(|c| c.is_alphanumeric())
        .take(8)
        .collect();
    
    format!("{}{}{}", lobby_id, user_id, timestamp)
}

fn create_schema_if_missing(pool: &Pool) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    
    // Users table with enhanced roles
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS users (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            username VARCHAR(64) NOT NULL UNIQUE,
            email VARCHAR(255) NOT NULL UNIQUE,
            password_hash VARCHAR(255) NOT NULL,
            phone VARCHAR(32),
            role VARCHAR(32) DEFAULT 'user',
            is_suspended TINYINT DEFAULT 0,
            INDEX idx_email (email),
            INDEX idx_username (username)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Servers table
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS servers (
            ip VARCHAR(64) PRIMARY KEY,
            name VARCHAR(128),
            capacity INT,
            current_online INT DEFAULT 0,
            contact_email VARCHAR(255),
            admin_email VARCHAR(255),
            INDEX idx_admin (admin_email)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Lobbies table with 4-digit passcode
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS lobbies (
            ip VARCHAR(64) PRIMARY KEY,
            name VARCHAR(128),
            capacity INT,
            creator_email VARCHAR(255),
            passcode CHAR(4),
            server_ip VARCHAR(64),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (server_ip) REFERENCES servers(ip) ON DELETE CASCADE,
            INDEX idx_server (server_ip)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Messages table - stores messages with custom ID
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS messages (
            msg_id VARCHAR(64) PRIMARY KEY,
            lobby_ip VARCHAR(64),
            sender_email VARCHAR(255),
            sender_username VARCHAR(64),
            body TEXT,
            ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            deleted TINYINT DEFAULT 0,
            INDEX idx_lobby (lobby_ip),
            INDEX idx_sender (sender_email),
            INDEX idx_timestamp (ts)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;
    
    // Server-Lobbies relationship (which lobbies belong to which server)
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS server_lobbies (
            server_ip VARCHAR(64),
            lobby_ip VARCHAR(64),
            PRIMARY KEY (server_ip, lobby_ip),
            FOREIGN KEY (server_ip) REFERENCES servers(ip) ON DELETE CASCADE,
            FOREIGN KEY (lobby_ip) REFERENCES lobbies(ip) ON DELETE CASCADE
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Lobby-Members relationship with privilege levels
    // privilege_level: 0=User, 1=LobbyAdmin, 2=Admin (full access)
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS lobby_members (
            lobby_ip VARCHAR(64),
            user_email VARCHAR(255),
            privilege_level TINYINT DEFAULT 0,
            joined_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            PRIMARY KEY (lobby_ip, user_email),
            FOREIGN KEY (lobby_ip) REFERENCES lobbies(ip) ON DELETE CASCADE,
            FOREIGN KEY (user_email) REFERENCES users(email) ON DELETE CASCADE,
            INDEX idx_privilege (privilege_level)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Reports table for /report command
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS reports (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            reporter_email VARCHAR(255),
            reported_username VARCHAR(64),
            severity TINYINT,
            lobby_ip VARCHAR(64),
            reason TEXT,
            ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            resolved TINYINT DEFAULT 0,
            INDEX idx_reported (reported_username),
            INDEX idx_severity (severity),
            INDEX idx_resolved (resolved)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    // Commands table to log all commands executed
    conn.query_drop(
        r"CREATE TABLE IF NOT EXISTS commands (
            id BIGINT PRIMARY KEY AUTO_INCREMENT,
            user_email VARCHAR(255),
            command_type VARCHAR(64),
            command_args TEXT,
            lobby_ip VARCHAR(64),
            ts TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            success TINYINT DEFAULT 1,
            INDEX idx_user (user_email),
            INDEX idx_type (command_type),
            INDEX idx_timestamp (ts)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;",
    )?;

    Ok(())
}

fn handle_client(mut stream: TcpStream, pool: Arc<Pool>, key: &[u8;32]) {
    let peer = stream.peer_addr().map(|a| a.to_string()).unwrap_or_default();
    println!("DB connection from {}", peer);

    loop {
        let raw = match recv_db_frame(&mut stream) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("read error {}: {}", peer, e);
                return;
            }
        };

        let req: Request = match serde_json::from_slice(&raw) {
            Ok(r) => r,
            Err(e) => {
                let resp = Response {
                    ok: false,
                    message: format!("invalid JSON: {}", e),
                    data: None,
                };
                let _ = send_db_frame(&mut stream, &serde_json::to_vec(&resp).unwrap());
                continue;
            }
        };

        let resp = match req {
            Request::Signup { username, password, email, phone } => {
                match signup(pool.clone(), &username, &password, &email, &phone) {
                    Ok(_) => Response { ok: true, message: "signup_ok".into(), data: None },
                    Err(e) => Response { ok: false, message: "signup_failed".into(), data: Some(json!(e.to_string())) }
                }
            }
            Request::Login { username, password } => {
                match login(pool.clone(), &username, &password) {
                    Ok(data) => Response { ok: true, message: "login_ok".into(), data: Some(data) },
                    Err(e) => Response { ok: false, message: "login_failed".into(), data: Some(json!({ "error": e })), }
                }
            }
            Request::ServerRegister { ip, name, user_email, capacity } => {
                match server_register(pool.clone(), &ip, &name, capacity.parse().unwrap_or(0), &user_email, &key) {
                    Ok(_) => Response { ok: true, message: "server_registered".into(), data: None },
                    Err(e) => Response { ok: false, message: "db_error".into(), data: Some(json!(e.to_string())) }
                }
            }
            Request::ServerStart => {
                Response { ok: true, message: "server_started".into(), data: None }
            }
            Request::LogMsg { lobby_ip, sender, body } => {
                match log_msg(pool.clone(), &lobby_ip, &sender, &body, &key) {
                    Ok(msg_id) => Response {
                        ok: true,
                        message: "logged".into(),
                        data: Some(json!({ "msg_id": msg_id })),
                    },
                    Err(e) => Response {
                        ok: false,
                        message: "db_error".into(),
                        data: Some(json!(e.to_string())),
                    }
                }
            }
            Request::DeleteMsg { msg_id } => {
                match delete_msg(pool.clone(), &msg_id, key) {
                    Ok(_) => Response {
                        ok: true,
                        message: "deleted".into(),
                        data: None,
                    },
                    Err(e) => Response {
                        ok: false,
                        message: "db_error".into(),
                        data: Some(json!(e.to_string())),
                    },
                }
            }

            Request::ViewProfile { email } => {
                match view_profile(pool.clone(), &email, &key) {
                    Ok(data) => Response {
                        ok: true,
                        message: "profile".into(),
                        data: Some(data),
                    },
                    Err(e) => Response {
                        ok: false,
                        message: "db_error".into(),
                        data: Some(json!(e.to_string())),
                    }
                }
            }

            Request::CreateLobby { ip, name, capacity, user_email, server_ip, passcode } => {
                match create_lobby(pool.clone(), &ip, &name, capacity, &user_email, &server_ip, &passcode, key) {
                    Ok(data) => Response {
                        ok: true,
                        message: "lobby_created".into(),
                        data: Some(data),
                    },
                    Err(e) => Response {
                        ok: false,
                        message: "create_lobby_failed".into(),
                        data: Some(json!(e.to_string())),
                    },
                }
            }

            Request::GetMyLobby { user_email } => {
                match get_my_lobby(pool.clone(), &user_email, key) {
                    Ok(data) => Response {
                        ok: true,
                        message: "my_lobby".into(),
                        data: Some(data),
                    },
                    Err(e) => Response {
                        ok: false,
                        message: "get_my_lobby_failed".into(),
                        data: Some(json!(e.to_string())),
                    },
                }
            }

            Request::KickUser { lobby_ip, target } => {
                match kick_user(pool.clone(), &lobby_ip, &target, key) {
                    Ok(_) => Response { ok: true, message: "user_kicked".into(), data: None },
                    Err(e) => Response { ok: false, message: "kick_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            Request::SuspendUser { target } => {
                match suspend_user(pool.clone(), &target, key) {
                    Ok(_) => Response { ok: true, message: "user_suspended".into(), data: None },
                    Err(e) => Response { ok: false, message: "suspend_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            Request::UnsuspendUser { target } => {
                match unsuspend_user(pool.clone(), &target, key) {
                    Ok(_) => Response { ok: true, message: "user_unsuspended".into(), data: None },
                    Err(e) => Response { ok: false, message: "unsuspend_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            Request::SetPrivilege { lobby_ip, target, level } => {
                match set_privilege(pool.clone(), &lobby_ip, &target, level as i32, key) {
                    Ok(_) => Response { ok: true, message: "privilege_set".into(), data: None },
                    Err(e) => Response { ok: false, message: "privilege_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            Request::UnsetPrivilege { lobby_ip, target } => {
                match unset_privilege(pool.clone(), &lobby_ip, &target, key) {
                    Ok(_) => Response { ok: true, message: "privilege_unset".into(), data: None },
                    Err(e) => Response { ok: false, message: "unset_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // New: handle reports
            Request::Report { reporter_email, reported_username, severity, lobby_ip, reason } => {
                match log_report(pool.clone(), &reporter_email, &reported_username, severity, &lobby_ip, &reason, key) {
                    Ok(_) => Response { ok: true, message: "report_logged".into(), data: None },
                    Err(e) => Response { ok: false, message: "report_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // New: handle command logging
            Request::LogCommand { user_email, command_type, command_args, lobby_ip, success } => {
                match log_command(pool.clone(), &user_email, &command_type, &command_args, &lobby_ip, success, key) {
                    Ok(_) => Response { ok: true, message: "command_logged".into(), data: None },
                    Err(e) => Response { ok: false, message: "log_command_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // New: fetch messages
            Request::GetMessages { lobby_ip, limit } => {
                match get_messages(pool.clone(), &lobby_ip, limit, key) {
                    Ok(data) => Response { ok: true, message: "messages".into(), data: Some(data) },
                    Err(e) => Response { ok: false, message: "get_messages_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // New: fetch reports (admin)
            Request::GetReports { resolved } => {
                match get_reports(pool.clone(), resolved, key) {
                    Ok(data) => Response { ok: true, message: "reports".into(), data: Some(data) },
                    Err(e) => Response { ok: false, message: "get_reports_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // New: resolve report
            Request::ResolveReport { report_id } => {
                match resolve_report(pool.clone(), report_id, key) {
                    Ok(_) => Response { ok: true, message: "report_resolved".into(), data: None },
                    Err(e) => Response { ok: false, message: "resolve_report_failed".into(), data: Some(json!(e.to_string())) },
                }
            }

            // Things DB should never see directly in normal flow
            Request::JoinServer { .. }
            | Request::JoinLobby { .. }
            | Request::LeaveServer
            | Request::LeaveLobby
            | Request::SendMessage { .. }
            | Request::Quit => {
                Response { ok: true, message: "IGNORING REQUEST FOR NOW (MAINTAINENCE)".into(), data: None }
            }
        };

        let _ = send_db_frame(&mut stream, &serde_json::to_vec(&resp).unwrap());
    }
}

// Database helper functions

fn signup(pool: Arc<Pool>, username: &str, password: &str, email: &str, phone: &str) -> Result<(), SignupError> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    let found: Option<String> = tx.exec_first("SELECT username FROM users WHERE username = :u", params! { "u" => username })?;
    if found.is_some() { return Err(SignupError::UsernameExists);  }
    let found_e: Option<String> = tx.exec_first("SELECT email FROM users WHERE email = :e", params! { "e" => email })?;
    if found_e.is_some() { return Err(SignupError::EmailExists);  }
    tx.exec_drop(
        "INSERT INTO users (username, email, password_hash, phone, role) VALUES (:u, :e, :p, :ph, 'user')",
        params! { "u"=>username, "e"=>email, "p"=>password, "ph"=>phone }
    )?;
    tx.commit()?;
    Ok(())
}

fn login(pool: Arc<Pool>, username: &str, password: &str) -> Result<Value, String> {
    let mut conn = pool.get_conn().map_err(|e| e.to_string())?;
    let row: Option<(String, String, String, String, u8)> = conn.exec_first(
        "SELECT username, email, password_hash, role, is_suspended FROM users WHERE username = :u",
        params! { "u" => username },
    ).map_err(|e| e.to_string())?;
    match row {
        None => Err("user_not_found".to_string()),
        Some((usr, email, pass_hash, role, is_suspended)) => {
            if is_suspended != 0 { Err("user_suspended".to_string()) }
            else if pass_hash != password { Err("invalid_password".to_string()) }
            else { Ok(json!({"username": usr, "email": email, "role": role})) }
        }
    }
}

fn server_register(pool: Arc<Pool>, ip: &str, name: &str, capacity: i32, email: &str, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "INSERT INTO servers (ip, name, capacity, contact_email, admin_email) VALUES (:ip, :name, :cap, :email, :admin)",
        params! { "ip"=>ip, "name"=>name, "cap"=>capacity, "email"=>email, "admin"=>email }
    )?;
    tx.commit()?;
    Ok(())
}

fn log_msg(pool: Arc<Pool>, lobby_ip: &str, sender_email: &str, body: &str, key: &[u8;32]) -> mysql::Result<String> {
    let mut conn = pool.get_conn()?;
    
    // Get sender username
    let username: Option<String> = conn.exec_first(
        "SELECT username FROM users WHERE email = :e",
        params! { "e" => sender_email }
    )?;
    let sender_username = username.unwrap_or_else(|| "unknown".to_string());
    
    // Generate custom message ID
    let msg_id = generate_msg_id(lobby_ip, sender_email);
    
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "INSERT INTO messages (msg_id, lobby_ip, sender_email, sender_username, body) VALUES (:id, :lobby, :email, :username, :body)",
        params! { "id"=>msg_id.clone(), "lobby"=>lobby_ip, "email"=>sender_email, "username"=>sender_username, "body"=>body }
    )?;
    tx.commit()?;
    
    Ok(msg_id)
}

fn delete_msg(pool: Arc<Pool>, msg_id: &str, _key: &[u8; 32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "UPDATE messages SET deleted = 1 WHERE msg_id = :id",
        params! { "id" => msg_id },
    )?;
    tx.commit()?;
    Ok(())
}

fn view_profile(pool: Arc<Pool>, email: &str, key: &[u8;32]) -> mysql::Result<Value> {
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

fn kick_user(pool: Arc<Pool>, lobby_ip: &str, target_email: &str, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "DELETE FROM lobby_members WHERE lobby_ip = :lobby AND user_email = :email",
        params! { "lobby"=>lobby_ip, "email"=>target_email }
    )?;
    tx.commit()?;
    Ok(())
}

fn suspend_user(pool: Arc<Pool>, target_email: &str, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "UPDATE users SET is_suspended = 1 WHERE email = :e",
        params! { "e"=>target_email }
    )?;
    tx.commit()?;
    Ok(())
}

fn unsuspend_user(pool: Arc<Pool>, target_email: &str, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "UPDATE users SET is_suspended = 0 WHERE email = :e",
        params! { "e"=>target_email }
    )?;
    tx.commit()?;
    Ok(())
}

fn set_privilege(pool: Arc<Pool>, lobby_ip: &str, target_email: &str, level: i32, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "UPDATE lobby_members SET privilege_level = :level WHERE lobby_ip = :lobby AND user_email = :email",
        params! { "level"=>level, "lobby"=>lobby_ip, "email"=>target_email }
    )?;
    tx.commit()?;
    Ok(())
}

fn unset_privilege(pool: Arc<Pool>, lobby_ip: &str, target_email: &str, key: &[u8;32]) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        "UPDATE lobby_members SET privilege_level = 0 WHERE lobby_ip = :lobby AND user_email = :email",
        params! { "lobby"=>lobby_ip, "email"=>target_email }
    )?;
    tx.commit()?;
    Ok(())
}

fn create_lobby(
    pool: Arc<Pool>,
    ip: &str,
    name: &str,
    capacity: i32,
    user_email: &str,
    server_ip: &str,
    passcode: &str,
    _key: &[u8; 32],
) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;

    // Ensure creator exists
    let user_exists: Option<String> = tx.exec_first(
        "SELECT email FROM users WHERE email = :e",
        params! { "e" => user_email },
    )?;
    if user_exists.is_none() {
        return Err(mysql::Error::from(mysql::Error::MySqlError(
            mysql::error::MySqlError {
                state: "45000".into(),
                code: 10001,
                message: "creator_not_found".into(),
            },
        )));
    }

    // Insert lobby
    tx.exec_drop(
        r"INSERT INTO lobbies (ip, name, capacity, creator_email, passcode, server_ip)
          VALUES (:ip, :name, :cap, :creator, :passcode, :server_ip)",
        params! {
            "ip" => ip,
            "name" => name,
            "cap" => capacity,
            "creator" => user_email,
            "passcode" => passcode,
            "server_ip" => server_ip,
        },
    )?;

    // Link lobby to server
    tx.exec_drop(
        r"INSERT INTO server_lobbies (server_ip, lobby_ip)
          VALUES (:server_ip, :lobby_ip)",
        params! {
            "server_ip" => server_ip,
            "lobby_ip" => ip,
        },
    )?;

    // Add creator as lobby member with privilege_level = 1 (LobbyAdmin)
    tx.exec_drop(
        r"INSERT INTO lobby_members (lobby_ip, user_email, privilege_level)
          VALUES (:lobby_ip, :email, 1)
          ON DUPLICATE KEY UPDATE privilege_level = VALUES(privilege_level)",
        params! {
            "lobby_ip" => ip,
            "email" => user_email,
        },
    )?;

    // Optionally bump role from 'user' to 'lobbyadmin'
    tx.exec_drop(
        r"UPDATE users
          SET role = 'lobbyadmin'
          WHERE email = :email AND role = 'user'",
        params! { "email" => user_email },
    )?;

    tx.commit()?;

    Ok(json!({
        "ip": ip,
        "name": name,
        "capacity": capacity,
        "creator_email": user_email,
        "server_ip": server_ip,
        "passcode_set": true
    }))
}

fn get_my_lobby(
    pool: Arc<Pool>,
    user_email: &str,
    _key: &[u8; 32],
) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;

    // Note the extra l.passcode
    let row: Option<(String, String, i32, String, String, String)> = conn.exec_first(
        r"SELECT l.ip, l.name, l.capacity, l.creator_email, l.server_ip, l.passcode
          FROM lobbies l
          JOIN lobby_members m ON l.ip = m.lobby_ip
          WHERE m.user_email = :email
            AND m.privilege_level >= 1
          ORDER BY l.created_at DESC
          LIMIT 1",
        params! { "email" => user_email },
    )?;

    Ok(match row {
        Some((ip, name, capacity, creator_email, server_ip, passcode)) => json!({
            "ip": ip,
            "name": name,
            "capacity": capacity,
            "creator_email": creator_email,
            "server_ip": server_ip,
            "passcode": passcode
        }),
        None => json!({ "error": "no_lobby_for_user" }),
    })
}


// New helper: log report into reports table
fn log_report(
    pool: Arc<Pool>,
    reporter_email: &str,
    reported_username: &str,
    severity: u8,
    lobby_ip: &str,
    reason: &str,
    _key: &[u8; 32],
) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        r"INSERT INTO reports (reporter_email, reported_username, severity, lobby_ip, reason)
          VALUES (:reporter_email, :reported_username, :severity, :lobby_ip, :reason)",
        params! {
            "reporter_email" => reporter_email,
            "reported_username" => reported_username,
            "severity" => severity,
            "lobby_ip" => lobby_ip,
            "reason" => reason,
        },
    )?;
    tx.commit()?;
    Ok(())
}

// New helper: log commands into commands table
fn log_command(
    pool: Arc<Pool>,
    user_email: &str,
    command_type: &str,
    command_args: &str,
    lobby_ip: &str,
    success: bool,
    _key: &[u8; 32],
) -> mysql::Result<()> {
    let success_val: u8 = if success { 1 } else { 0 };
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        r"INSERT INTO commands (user_email, command_type, command_args, lobby_ip, success)
          VALUES (:user_email, :command_type, :command_args, :lobby_ip, :success)",
        params! {
            "user_email" => user_email,
            "command_type" => command_type,
            "command_args" => command_args,
            "lobby_ip" => lobby_ip,
            "success" => success_val,
        },
    )?;
    tx.commit()?;
    Ok(())
}

// New helper: fetch messages from messages table
fn get_messages(
    pool: Arc<Pool>,
    lobby_ip: &str,
    limit: Option<i32>,
    _key: &[u8; 32],
) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;
    let lim = limit.unwrap_or(50).max(1).min(500); // clamp between 1 and 500
    let rows: Vec<(String, String, String, String, String)> = conn.exec(
        r"SELECT msg_id, sender_username, sender_email, body, ts
          FROM messages
          WHERE lobby_ip = :lobby_ip AND deleted = 0
          ORDER BY ts DESC
          LIMIT :lim",
        params! {
            "lobby_ip" => lobby_ip,
            "lim" => lim,
        },
    )?;

    let msgs: Vec<Value> = rows
        .into_iter()
        .map(|(msg_id, sender_username, sender_email, body, ts)| {
            json!({
                "msg_id": msg_id,
                "sender_username": sender_username,
                "sender_email": sender_email,
                "body": body,
                "ts": ts,
            })
        })
        .collect();

    Ok(json!(msgs))
}

// New helper: fetch reports
fn get_reports(
    pool: Arc<Pool>,
    resolved: Option<bool>,
    _key: &[u8; 32],
) -> mysql::Result<Value> {
    let mut conn = pool.get_conn()?;

    let rows: Vec<(i64, String, String, u8, String, String, u8, String)> = match resolved {
        Some(flag) => {
            let res_val: u8 = if flag { 1 } else { 0 };
            conn.exec(
                r"SELECT id, reporter_email, reported_username, severity, lobby_ip, reason, resolved, ts
                  FROM reports
                  WHERE resolved = :res
                  ORDER BY ts DESC",
                params! { "res" => res_val },
            )?
        }
        None => {
            conn.query(
                r"SELECT id, reporter_email, reported_username, severity, lobby_ip, reason, resolved, ts
                FROM reports
                ORDER BY ts DESC",
            )?
        }
    };

    let items: Vec<Value> = rows
        .into_iter()
        .map(|(id, reporter_email, reported_username, severity, lobby_ip, reason, resolved, ts)| {
            json!({
                "id": id,
                "reporter_email": reporter_email,
                "reported_username": reported_username,
                "severity": severity,
                "lobby_ip": lobby_ip,
                "reason": reason,
                "resolved": resolved != 0,
                "ts": ts,
            })
        })
        .collect();

    Ok(json!(items))
}

// New helper: set a report as resolved
fn resolve_report(
    pool: Arc<Pool>,
    report_id: i64,
    _key: &[u8; 32],
) -> mysql::Result<()> {
    let mut conn = pool.get_conn()?;
    let mut tx = conn.start_transaction(TxOpts::default())?;
    tx.exec_drop(
        r"UPDATE reports
          SET resolved = 1
          WHERE id = :id",
        params! { "id" => report_id },
    )?;
    tx.commit()?;
    Ok(())
}

fn main() -> std::io::Result<()> {
    let url = "mysql://chatapp:password@127.0.0.1:3306/messenger";
    let pool = Pool::new(url).expect("Could not create pool (check DB URL & credentials)");

    let key: [u8;32] = utilities::SHARED_KEY;

    create_schema_if_missing(&pool).expect("Could not create DB schema");

    let pool = Arc::new(pool);
    let listener = TcpListener::bind("0.0.0.0:9000")?;
    println!("DB server listening on 0.0.0.0:9000");
    println!("Schema ensured to be made with necessary tables");

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                let pool_clone = pool.clone();
                thread::spawn(move || handle_client(s, pool_clone, &key));
            }
            Err(e) => eprintln!("accept error: {}", e),
        }
    }
    Ok(())
}
