// src/client_net.rs

use crate::utilities::{
    Request,
    Response,
    LobbyIdentifier,
    send_frame,
    recv_frame,
    SHARED_KEY,
};

use std::io;
use std::net::TcpStream;

use serde_json::Value;

#[derive(Debug)]
pub struct LobbyInfo {
    pub name: String,
    pub ip: String,
}

#[derive(Debug, Clone, Copy)]
pub enum AuthMode {
    Login,
    Signup,
}

/// Do Signup or Login via the app server and then receive the lobby list.
///
/// Returns:
///   (TcpStream to app_server, Vec<LobbyInfo>, user_email)
pub fn auth_and_get_lobbies(
    server_addr: &str,
    mode: AuthMode,
    username: &str,
    password: &str,
    email: Option<&str>,  // only for Signup
    phone: Option<&str>,  // only for Signup
) -> io::Result<(TcpStream, Vec<LobbyInfo>, String)> {
    let key: [u8; 32] = SHARED_KEY;

    // 1) Connect
    let mut stream = TcpStream::connect(server_addr)?;

    // 2) Build first request
    let first_req = match mode {
        AuthMode::Login => Request::Login {
            username: username.to_string(),
            password: password.to_string(),
        },
        AuthMode::Signup => {
            let email = email.unwrap_or_default();
            let phone = phone.unwrap_or_default();
            Request::Signup {
                username: username.to_string(),
                password: password.to_string(),
                email: email.to_string(),
                phone: phone.to_string(),
            }
        }
    };

    // 3) Send first frame
    let payload = serde_json::to_vec(&first_req)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
    send_frame(&mut stream, &payload, &key)?;

    // 4) Receive auth response
    let raw = recv_frame(&mut stream, &key)?;
    let auth_resp: Response = serde_json::from_slice(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("invalid auth JSON: {}", e)))?;

    println!("[APP] auth response: ok={} message={}", auth_resp.ok, auth_resp.message);

    // Determine user_email to carry forward
    let mut user_email = String::new();

    match mode {
        AuthMode::Signup => {
            if !auth_resp.ok {
                let extra = auth_resp
                    .data
                    .as_ref()
                    .and_then(|d| d.as_str())
                    .unwrap_or("");
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("signup failed: {} {}", auth_resp.message, extra),
                ));
            }
            // For signup we already know the email we used.
            user_email = email.unwrap_or_default().to_string();
        }
        AuthMode::Login => {
            if !auth_resp.ok {
                // DB already put details into data
                let extra = auth_resp
                    .data
                    .as_ref()
                    .and_then(|d| d.get("error"))
                    .and_then(|e| e.as_str())
                    .unwrap_or("");
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    format!("login failed: {} {}", auth_resp.message, extra),
                ));
            }

            // DB login returns data: { "username": ..., "email": ..., "role": ... }
            if let Some(data) = &auth_resp.data {
                if let Some(e) = data.get("email").and_then(|v| v.as_str()) {
                    user_email = e.to_string();
                }
            }

            if user_email.is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::Other,
                    "login ok but missing email in response",
                ));
            }
        }
    }

    // 5) Receive lobby list response
    let raw_lobbies = recv_frame(&mut stream, &key)?;
    let lobby_resp: Response = serde_json::from_slice(&raw_lobbies)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("invalid lobby JSON: {}", e)))?;

    if !lobby_resp.ok {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("failed to get lobby list: {}", lobby_resp.message),
        ));
    }

    let lobbies = parse_lobbies_from_response(&lobby_resp)?;
    Ok((stream, lobbies, user_email))
}

fn parse_lobbies_from_response(resp: &Response) -> io::Result<Vec<LobbyInfo>> {
    let mut result = Vec::new();

    let data = match &resp.data {
        Some(d) => d,
        None => return Ok(result),
    };

    let arr = match data.as_array() {
        Some(a) => a,
        None => return Ok(result),
    };

    for item in arr {
        if let (Some(name), Some(ip)) = (
            item.get("name").and_then(|v| v.as_str()),
            item.get("ip").and_then(|v| v.as_str()),
        ) {
            result.push(LobbyInfo {
                name: name.to_string(),
                ip: ip.to_string(),
            });
        }
    }

    Ok(result)
}

/// After auth_and_get_lobbies, call this once user chooses a lobby name.
/// Returns the lobby TCP address (e.g. "127.0.0.1:8080").
pub fn join_lobby(
    stream: &mut TcpStream,
    lobby_name: &str,
) -> io::Result<String> {
    let key: [u8; 32] = SHARED_KEY;

    let req = Request::JoinLobby {
        lobby: LobbyIdentifier::Name(lobby_name.to_string()),
        passcode: None, // passcode not used for now
    };

    let payload = serde_json::to_vec(&req)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("serde error: {}", e)))?;
    send_frame(stream, &payload, &key)?;

    let raw = recv_frame(stream, &key)?;
    let resp: Response = serde_json::from_slice(&raw)
        .map_err(|e| io::Error::new(io::ErrorKind::Other, format!("invalid joinLobby JSON: {}", e)))?;

    if !resp.ok {
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("join lobby failed: {}", resp.message),
        ));
    }

    let lobby_ip = resp
        .data
        .as_ref()
        .and_then(|d| d.get("lobby_ip"))
        .and_then(Value::as_str)
        .ok_or_else(|| io::Error::new(io::ErrorKind::Other, "missing lobby_ip in response"))?
        .to_string();

    println!("[APP] got lobby ip: {}", lobby_ip);

    Ok(lobby_ip)
}
