// utilities.rs
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::{fmt, io};
use mysql;

//----------------teststart----------------------------------------
#[derive(Debug)]
pub enum SignupError {
    UsernameExists,
    EmailExists,
    DatabaseError(mysql::Error),
}

impl From<mysql::Error> for SignupError {
    fn from(err: mysql::Error) -> Self {
        SignupError::DatabaseError(err)
    }
}

impl std::fmt::Display for SignupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SignupError::UsernameExists => write!(f, "Username already exists"),
            SignupError::EmailExists => write!(f, "Email already exists"),
            SignupError::DatabaseError(e) => write!(f, "Database error: {}", e),
        }
    }
}

impl std::error::Error for SignupError {}

//----------------------testfin----------------------------------------------------

use aes_gcm::{
    aead::{Aead, KeyInit, OsRng, generic_array::GenericArray},
    Aes256Gcm, Nonce
};
use getrandom;

pub const SHARED_KEY: [u8; 32] = *b"01234567012345670123456701234567";

pub fn send_frame(stream: &mut TcpStream, data: &[u8], key: &[u8;32]) -> std::io::Result<()> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let mut nonce_bytes = [0u8;12];
    getrandom::getrandom(&mut nonce_bytes).unwrap();
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher.encrypt(nonce, data).unwrap();

    let total_len = (12 + ciphertext.len()) as u32;
    stream.write_all(&total_len.to_be_bytes())?;
    stream.write_all(&nonce_bytes)?;
    stream.write_all(&ciphertext)?;
    Ok(())
}

pub fn recv_frame(stream: &mut TcpStream, key: &[u8;32]) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8;4];
    stream.read_exact(&mut len_bytes)?;
    let total_len = u32::from_be_bytes(len_bytes);

    let mut nonce_bytes = [0u8;12];
    stream.read_exact(&mut nonce_bytes)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext_len = total_len as usize - 12;
    let mut ciphertext = vec![0u8; ciphertext_len];
    stream.read_exact(&mut ciphertext)?;

    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let plaintext = cipher.decrypt(nonce, ciphertext.as_ref()).unwrap();
    Ok(plaintext)
}

pub fn send_db_frame(stream: &mut TcpStream, data: &[u8]) -> io::Result<()> {
    let len = data.len() as u32;
    let len_bytes = len.to_be_bytes();
    stream.write_all(&len_bytes)?;
    stream.write_all(data)?;
    Ok(())
}

pub fn recv_db_frame(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;      
    let len = u32::from_be_bytes(len_bytes) as usize;

    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;             
    Ok(buf)
}

#[derive(Serialize, Deserialize, Debug)]
pub enum LobbyIdentifier {
    Name(String),
    Ip(String),
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Request {
    Login { username: String, password: String },
    Signup { username: String, password: String, email: String, phone: String },
    JoinServer { server_ip: String, lobby_name: String, capacity: String, lobby_ip: String },
    LeaveServer,
    JoinLobby { lobby: LobbyIdentifier, passcode: Option<String> },
    LeaveLobby,
    ServerRegister { ip: String, name: String, user_email: String, capacity: String },
    ServerStart,
    SendMessage { message: String },
    LogMsg { lobby_ip: String, sender: String, body: String },
    DeleteMsg { msg_id: String },
    ViewProfile { email: String },

    // Admin/Moderation
    KickUser { lobby_ip: String, target: String },
    SuspendUser { target: String },
    UnsuspendUser { target: String },
    SetPrivilege { lobby_ip: String, target: String, level: u8 },
    UnsetPrivilege { lobby_ip: String, target: String },

    // Report
    Report {
        reporter_email: String,
        reported_username: String,
        severity: u8,
        lobby_ip: String,
        reason: String,
    },

    // Create lobby with passcode
    CreateLobby {
        ip: String,
        name: String,
        capacity: i32,
        user_email: String,
        server_ip: String,
        passcode: String,
    },

    GetMyLobby {
        user_email: String,
    },

    // Log command
    LogCommand {
        user_email: String,
        command_type: String,
        command_args: String,
        lobby_ip: String,
        success: bool,
    },

    // Fetch messages
    GetMessages { lobby_ip: String, limit: Option<i32> },

    // Admin-only reports view
    GetReports { resolved: Option<bool> },

    // Resolve a single report
    ResolveReport { report_id: i64 },

    Quit,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct Response {
    pub ok: bool,
    pub message: String,
    pub data: Option<serde_json::Value>,
}

impl Response {
    pub fn ok_msg<S: Into<String>>(msg: S, data: Option<Value>) -> Self {
        Response { ok: true, message: msg.into(), data }
    }
    pub fn err_msg<S: Into<String>>(msg: S, data: Option<Value>) -> Self {
        Response { ok: false, message: msg.into(), data }
    }
}

/// Read exactly 4 bytes then read the message body of that length.
/// Returns the raw body as Vec<u8>.
pub fn read_exact_length(stream: &mut TcpStream) -> io::Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf)?;
    let msg_len = u32::from_be_bytes(len_buf) as usize;

    let mut buffer = vec![0u8; msg_len];
    stream.read_exact(&mut buffer)?;
    Ok(buffer)
}

/// Send a Response as length-prefixed JSON.
pub fn send_json(stream: &mut TcpStream, resp: &Response) -> io::Result<()> {
    let body = serde_json::to_vec(resp)?;
    let len_header = (body.len()).to_be_bytes();
    stream.write_all(&len_header)?;
    stream.write_all(&body)?;
    Ok(())
}

/// Connect to DB server, send a length-prefixed JSON `msg` string, and parse Response.
/// `db_addr` example: "127.0.0.1:9000"
pub fn db_request(db_addr: &str, msg: &str) -> Result<Response, String> {
    let mut stream = TcpStream::connect(db_addr).map_err(|e| format!("TCP connect error: {}", e))?;

    let body = msg.as_bytes();
    let len_header = (body.len() as u32).to_be_bytes();
    stream.write_all(&len_header).map_err(|e| format!("Failed to write len header: {}", e))?;
    stream.write_all(body).map_err(|e| format!("Failed to write body: {}", e))?;

    // Read reply
    let raw = read_exact_length(&mut stream).map_err(|e| format!("TCP read error: {}", e))?;
    let raw_string = String::from_utf8(raw).map_err(|e| format!("Invalid UTF-8: {}", e))?;
    let parsed: Response = serde_json::from_str(&raw_string).map_err(|e| format!("JSON parse error: {}\nRaw: {}", e, raw_string))?;
    Ok(parsed)
}