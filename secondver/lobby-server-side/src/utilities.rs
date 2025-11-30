use aes_gcm::{
    aead::{Aead, KeyInit, generic_array::GenericArray},
    Aes256Gcm, Nonce,
};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{Read, Write};
use std::net::TcpStream;

/// Shared symmetric key for AES frames (clients, app_server, lobby_server).
/// Change this in one place if you want to regenerate.
pub const SHARED_KEY: [u8; 32] = *b"01234567012345670123456701234567";

/// Encrypt + frame over TCP:
///
///   [4 bytes length][12 bytes nonce][ciphertext]
///
/// The length is (nonce + ciphertext) in bytes.
pub fn send_frame(stream: &mut TcpStream, data: &[u8], key: &[u8; 32]) -> std::io::Result<()> {
    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));

    // Random nonce
    let mut nonce_bytes = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Encrypt
    let ciphertext = cipher
        .encrypt(nonce, data)
        .expect("encryption failed");

    let total_len = (12 + ciphertext.len()) as u32;

    // Frame: len + nonce + ciphertext
    stream.write_all(&total_len.to_be_bytes())?;
    stream.write_all(&nonce_bytes)?;
    stream.write_all(&ciphertext)?;
    Ok(())
}

/// Decrypt + deframe:
///
///   read [4 bytes length][12 bytes nonce][ciphertext]
pub fn recv_frame(stream: &mut TcpStream, key: &[u8; 32]) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let total_len = u32::from_be_bytes(len_bytes) as usize;

    if total_len < 12 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "frame too short",
        ));
    }

    let mut nonce_bytes = [0u8; 12];
    stream.read_exact(&mut nonce_bytes)?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    let ciphertext_len = total_len - 12;
    let mut ciphertext = vec![0u8; ciphertext_len];
    stream.read_exact(&mut ciphertext)?;

    let cipher = Aes256Gcm::new(GenericArray::from_slice(key));
    let plaintext = cipher
        .decrypt(nonce, ciphertext.as_ref())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, format!("decrypt error: {e}")))?;

    Ok(plaintext)
}

/// DB framing: plain length prefixed JSON (no AES).
///
/// Frame:
///   [4 bytes length][raw JSON bytes]
pub fn send_db_frame(stream: &mut TcpStream, data: &[u8]) -> std::io::Result<()> {
    let len = data.len() as u32;
    stream.write_all(&len.to_be_bytes())?;
    stream.write_all(data)?;
    Ok(())
}

/// DB deframing (plain, no AES).
pub fn recv_db_frame(stream: &mut TcpStream) -> std::io::Result<Vec<u8>> {
    let mut len_bytes = [0u8; 4];
    stream.read_exact(&mut len_bytes)?;
    let len = u32::from_be_bytes(len_bytes) as usize;

    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf)?;
    Ok(buf)
}

/// How a client refers to a lobby.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum LobbyIdentifier {
    Name(String),
    Ip(String),
}

/// Main protocol request enum used everywhere:
///
/// - client ↔ app_server
/// - app_server ↔ db_server
/// - lobby_server ↔ db_server
/// - client ↔ lobby_server
#[derive(Serialize, Deserialize, Debug, Clone)]
pub enum Request {
    // ------------------
    // Auth
    // ------------------
    Login { username: String, password: String },
    Signup { username: String, password: String, email: String, phone: String },

    // ------------------
    // Server / Lobby runtime registration
    // ------------------

    /// Lobby runtime process connects to app_server and registers itself.
    /// app_server stores lobby_name -> peer_addr in memory.
    JoinServer {
        server_ip: String,
        lobby_name: String,
        capacity: String,
        lobby_ip: String,
    },
    LeaveServer,

    /// Client asks app_server to join a lobby.
    /// app_server replies with lobby_ip, then client connects directly to lobby_server.
    JoinLobby {
        lobby: LobbyIdentifier,
        /// Optional passcode for that lobby. app_server can verify via DB later.
        passcode: Option<String>,
    },
    LeaveLobby,

    /// app_server registers itself in DB.
    ServerRegister {
        ip: String,
        name: String,
        user_email: String,
        /// For simplicity, capacity kept as String to match your existing code.
        capacity: String,
    },
    ServerStart,

    // ------------------
    // Chat and message logging
    // ------------------

    /// From client to lobby_server: user typed a chat message.
    SendMessage {
        message: String,
    },

    /// From lobby_server to db_server: log a chat message.
    ///
    /// `sender` is interpreted as sender_email in DB.
    LogMsg {
        lobby_ip: String,
        sender: String,
        body: String,
    },

    /// Request to soft delete a message in DB.
    DeleteMsg {
        /// Custom string ID (your LOBBYID+USERID+timestamp).
        msg_id: String,
    },

    // ------------------
    // Profile / view
    // ------------------
    ViewProfile {
        email: String,
    },

    // ------------------
    // Lobby metadata / admin (DB controlled)
    // ------------------

    /// Admin CLI creates lobby via app_server → db_server.
    CreateLobby {
        ip: String,
        name: String,
        capacity: i32,
        user_email: String,
        server_ip: String,
        passcode: String,
    },

    /// Admin CLI asks DB which lobby this user administrates.
    GetMyLobby {
        user_email: String,
    },

    // ------------------
    // Moderation
    // ------------------

    /// Remove a user from a lobby_members row.
    KickUser {
        lobby_ip: String,
        target: String, // target_email
    },

    SuspendUser {
        target: String, // target_email
    },

    UnsuspendUser {
        target: String, // target_email
    },

    SetPrivilege {
        lobby_ip: String,
        target: String, // target_email
        level: u8,
    },

    UnsetPrivilege {
        lobby_ip: String,
        target: String, // target_email
    },

    // ------------------
    // Reports / commands / history (DB can implement later)
    // ------------------

    /// User reports another user in a lobby.
    Report {
        reporter_email: String,
        reported_username: String,
        lobby_ip: String,
        severity: u8,
        reason: String,
    },

    /// Log commands like /kick, /ban etc for audit.
    LogCommand {
        user_email: String,
        command_type: String,
        command_args: String,
        lobby_ip: Option<String>,
        success: bool,
    },

    /// Fetch recent messages for a lobby (not implemented yet in DB).
    GetMessages {
        lobby_ip: String,
        /// If None, DB can use a default like 50.
        limit: Option<u32>,
    },

    /// Fetch reports (for admin dashboards).
    GetReports {
        lobby_ip: Option<String>,
        only_unresolved: bool,
    },

    /// Mark a report as resolved.
    ResolveReport {
        report_id: u64,
    },

    // ------------------
    // Utility
    // ------------------
    Quit,
}

/// Generic response used everywhere.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Response {
    pub ok: bool,
    pub message: String,
    pub data: Option<Value>,
}
