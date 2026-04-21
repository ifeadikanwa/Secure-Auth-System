# Secure Authentication System (DHKE + AES)

A distributed authentication system built in C that uses Diffie-Hellman Key Exchange (DHKE) and AES encryption to securely authenticate users across multiple applications.

---

## Overview

This project simulates a secure login system involving three components:

- **User App (UA)** – handles user interaction
- **Server App (SA)** – manages authentication and database
- **TOTPA App** – generates secure session keys

The system uses:
- Diffie-Hellman Key Exchange to establish a shared session key
- AES encryption to securely transmit sensitive data
- UDP sockets for inter-process communication

---

## Key Features

- Secure key exchange using DHKE
- AES-128 encryption for credentials
- Multi-process distributed architecture
- Session-based authentication
- Timeout handling and key regeneration
- Salted password hashing
- Custom network protocol using structs

---

## System Architecture

```
User App <----> Server App <----> TOTPA App
_______________________________/
Secure Key Flow
```

---

## How It Works

### 1. TOTPA Registration

- TOTPA registers with the server
- Server confirms registration
- Handshake completes

---

### 2. Key Exchange (DHKE)

- Server generates private/public key
- TOTPA generates private/public key
- Both compute shared session key

---

### 3. Secure Authentication

- Server requests password
- User requests session key from TOTPA
- User encrypts credentials with AES
- Server decrypts and verifies

---

### 4. Password Storage

- Passwords are salted and hashed
- Stored in in-memory database

---

### 5. Timeout Handling

- If user delays:
  - Server regenerates session key
  - Restarts authentication flow

---

## Core Concepts Demonstrated

- Diffie-Hellman Key Exchange
- Symmetric encryption (AES)
- Secure session management
- UDP socket programming
- Multi-application coordination
- Authentication system design
- Timeout + retry mechanisms

---

## File Structure

```
secure-auth-system/
│
├── server_app.c # Main authentication server
├── user_app.c # User interface
├── totpa_app.c # Key generation service
│
├── dhke.c / dhke.h # Key exchange logic
├── aes.c / aes.h # AES implementation
├── aes_util.c / .h # Encryption helpers
│
├── db.c / db.h # User database
├── shared.h # Shared message structures
├── quit_with_error.c # Error handling
│
├── README.md
```

---

## How to Compile

```bash
# User app
gcc user_app.c aes.c aes_util.c quit_with_error.c -o user_app

# Server app
gcc server_app.c dhke.c aes.c aes_util.c db.c quit_with_error.c -o server_app

# TOTPA app
gcc totpa_app.c dhke.c quit_with_error.c -o totpa_app

```

## How to Run

```bash
Run in separate terminals:

./server_app
./totpa_app
./user_app
```

## Example Flow

1. TOTPA registers with server
2. User starts login
3. Server requests session key
4. DHKE establishes shared key
5. User encrypts credentials
6. Server decrypts and verifies
7. Login success/failure returned

## Limitations

- Uses UDP (no guaranteed delivery)
- Small in-memory database
- Simple hash function (not production secure)
- AES ECB mode (not secure for real-world use)
- No replay attack protection

## Future Improvements

- Replace UDP with TCP or TLS
- Use secure hash (bcrypt / SHA-256)
- Switch AES mode (CBC/CTR with IV)
- Add persistent database
- Add replay protection (nonces/timestamps)
- Implement full 2FA system

## Why This Project Matters

This project demonstrates:

- Strong understanding of cryptography fundamentals
- Secure system design
- Network communication across multiple services
- Handling real-world edge cases (timeouts, stale keys)

## Author

Ify Eze