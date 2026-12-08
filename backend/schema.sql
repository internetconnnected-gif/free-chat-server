-- PostgreSQL Schema v5 for GK Messenger (with Call Logs + WebRTC)

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    gmail VARCHAR(255) UNIQUE NOT NULL,
    username VARCHAR(50) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name VARCHAR(100) NOT NULL,
    dp_url TEXT DEFAULT '',
    about_text VARCHAR(255) DEFAULT 'Hey there! I am using GK Messenger.',
    role VARCHAR(20) DEFAULT 'user',
    is_online BOOLEAN DEFAULT FALSE,
    last_seen TIMESTAMP DEFAULT NOW(),
    privacy_last_seen VARCHAR(20) DEFAULT 'everyone',
    privacy_dp VARCHAR(20) DEFAULT 'everyone',
    privacy_read_receipts BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_contacts (
    id SERIAL PRIMARY KEY,
    owner_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    contact_user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    saved_name VARCHAR(100),
    created_at TIMESTAMP DEFAULT NOW(),
    UNIQUE(owner_id, contact_user_id)
);

CREATE TABLE IF NOT EXISTS user_configs (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    only_msg BOOLEAN DEFAULT FALSE,
    allow_call BOOLEAN DEFAULT TRUE,
    allow_media BOOLEAN DEFAULT TRUE,
    allow_voice_note BOOLEAN DEFAULT TRUE,
    allow_location BOOLEAN DEFAULT TRUE,
    updated_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS messages (
    id SERIAL PRIMARY KEY,
    sender_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    receiver_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    msg_type VARCHAR(20) DEFAULT 'text',
    content TEXT NOT NULL,
    media_url TEXT DEFAULT '',
    reply_to_id INTEGER NULL,
    reply_preview TEXT DEFAULT '',
    is_edited BOOLEAN DEFAULT FALSE,
    status VARCHAR(20) DEFAULT 'sent',
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS call_logs (
    id SERIAL PRIMARY KEY,
    caller_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    receiver_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    call_type VARCHAR(20) DEFAULT 'audio', -- 'audio' or 'video'
    status VARCHAR(20) DEFAULT 'missed',   -- 'answered', 'missed', 'rejected'
    created_at TIMESTAMP DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS auto_reply_rules (
    id SERIAL PRIMARY KEY,
    target_user_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE,
    keyword VARCHAR(255) NOT NULL,
    match_type VARCHAR(20) DEFAULT 'contains',
    reply_text TEXT NOT NULL,
    delay_seconds INTEGER DEFAULT 2,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW()
);
