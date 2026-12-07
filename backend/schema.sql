-- PostgreSQL Schema (Compatible with Neon.tech Free Tier)

CREATE TABLE IF NOT EXISTS users (
    id SERIAL PRIMARY KEY,
    gmail VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    display_name VARCHAR(100) NOT NULL,
    dp_url TEXT DEFAULT '',
    about_text VARCHAR(255) DEFAULT 'Hey there! I am using ChatApp.',
    role VARCHAR(20) DEFAULT 'user', -- 'user' or 'admin'
    is_online BOOLEAN DEFAULT FALSE,
    last_seen TIMESTAMP DEFAULT NOW(),
    -- User-based privacy settings
    privacy_last_seen VARCHAR(20) DEFAULT 'everyone', -- 'everyone', 'nobody'
    privacy_dp VARCHAR(20) DEFAULT 'everyone',        -- 'everyone', 'nobody'
    privacy_read_receipts BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW()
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
    msg_type VARCHAR(20) DEFAULT 'text', -- 'text', 'image', 'audio', 'location'
    content TEXT NOT NULL,
    media_url TEXT DEFAULT '',
    status VARCHAR(20) DEFAULT 'sent', -- 'sent', 'delivered', 'read'
    created_at TIMESTAMP DEFAULT NOW()
);

-- Admin Auto-Reply Rules Table (Expandable from Admin Panel)
CREATE TABLE IF NOT EXISTS auto_reply_rules (
    id SERIAL PRIMARY KEY,
    target_user_id INTEGER NULL REFERENCES users(id) ON DELETE CASCADE, -- NULL = applies to all users
    keyword VARCHAR(255) NOT NULL,
    match_type VARCHAR(20) DEFAULT 'contains', -- 'exact' or 'contains'
    reply_text TEXT NOT NULL,
    delay_seconds INTEGER DEFAULT 2,
    is_active BOOLEAN DEFAULT TRUE,
    created_at TIMESTAMP DEFAULT NOW()
);
